#!/usr/bin/env python3
"""Tests des garde-fous de gui/sonar-incident (aucun root, aucun accès réseau, aucune règle nftables réelle).

Lancement :  python3 -I tests/incident/test_guardrails.py -v
"""
import builtins
import importlib.machinery
import importlib.util
import io
import json
import os
import pwd
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "gui" / "sonar-incident"


def load():
    loader = importlib.machinery.SourceFileLoader("sonar_incident", str(SRC))
    spec = importlib.util.spec_from_loader("sonar_incident", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


si = load()

# Faux système : tout ce qui doit être protégé, avec son adresse documentaire (RFC 5737 / 3849).
SELF4, GW4, DNS4 = "192.0.2.10", "192.0.2.1", "198.51.100.53"
WAZUH, NETBIRD, WGEP = "203.0.113.20", "100.64.0.7", "203.0.113.99"
SELF6, GW6 = "2001:db8::10", "2001:db8::1"
FILES = {
    "/etc/resolv.conf": f"# test\nnameserver {DNS4}\nsearch lan\n",
    "/var/ossec/etc/ossec.conf": f"<ossec_config><client><server><address>{WAZUH}</address></server></client></ossec_config>",
    si.NB_HOSTS: f"{NETBIRD} peer.netbird.example\n",
}
WG_CONF = f"[Peer]\nEndpoint = {WGEP}:51820\n"


class FakeSystem:
    """Remplace run(), open() et os.listdir() pour simuler une machine sans toucher à la vraie."""

    def __init__(self):
        self.calls = []
        self._open, self._listdir = builtins.open, os.listdir

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        out = ""
        if argv[:3] == ["ip", "-j", "addr"]:
            out = json.dumps([{"addr_info": [{"local": SELF4}, {"local": SELF6}]}])
        elif argv[:2] == ["ip", "-j"] and argv[3:5] == ["route", "show"]:
            out = json.dumps([{"gateway": GW4 if argv[2] == "-4" else GW6}])
        return subprocess.CompletedProcess(argv, 0, out, "")

    def open(self, path, *a, **kw):
        path = str(path)
        if path in FILES:
            return io.StringIO(FILES[path])
        if path == "/etc/wireguard/proton.conf":
            return io.StringIO(WG_CONF)
        if path.startswith(("/etc/", "/var/ossec")):
            raise FileNotFoundError(path)
        return self._open(path, *a, **kw)

    def listdir(self, path):
        return ["proton.conf", "notes.txt"] if str(path) == "/etc/wireguard" else self._listdir(path)

    def __enter__(self):
        self.saved = (si.run, builtins.open, os.listdir, os.geteuid)
        si.run, builtins.open, os.listdir = self.run, self.open, self.listdir
        os.geteuid = lambda: 0                      # need_root() satisfait ; rien n'est réellement exécuté
        return self

    def __exit__(self, *exc):
        si.run, builtins.open, os.listdir, os.geteuid = self.saved

    def nft_writes(self):
        return [c for c in self.calls if c and c[0] == "nft"]


def exit_code(fn, *a):
    err = io.StringIO()
    with redirect_stderr(err):
        try:
            fn(*a)
        except SystemExit as e:
            return e.code, err.getvalue()
    return None, err.getvalue()


class ParseIp(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(str(si.parse_ip(" 203.0.113.5 ")), "203.0.113.5")
        self.assertEqual(str(si.parse_ip("2001:db8::5")), "2001:db8::5")

    def test_ipv4_mapped_is_unwrapped(self):          # F-01
        ip = si.parse_ip("::ffff:192.0.2.1")
        self.assertEqual(ip.version, 4)
        self.assertEqual(str(ip), "192.0.2.1")

    def test_zone_id_rejected(self):                  # F-05
        for bad in ("fe80::1%eth0", "2001:db8::1%1"):
            self.assertEqual(exit_code(si.parse_ip, bad)[0], 1, bad)

    def test_garbage_rejected(self):
        for bad in ("", "abc", "1.2.3", "1.2.3.4/24", "1.2.3.4; rm -rf /", "999.1.1.1", "$(id)", "1.2.3.4\n5.6.7.8"):
            self.assertEqual(exit_code(si.parse_ip, bad)[0], 1, repr(bad))


class ParseTtl(unittest.TestCase):
    def test_units(self):
        self.assertEqual(si.parse_ttl("30"), 30)
        self.assertEqual(si.parse_ttl("30s"), 30)
        self.assertEqual(si.parse_ttl("30m"), 1800)
        self.assertEqual(si.parse_ttl("2h"), 7200)
        self.assertEqual(si.parse_ttl("7d"), 7 * 86400)

    def test_bounds(self):
        for bad in ("9", "9s", "8d", "604801", "0", "-5", "1w", "1h30m", "", "1e3", " 5m"):
            self.assertEqual(exit_code(si.parse_ttl, bad)[0], 1, repr(bad))


class Guardrails(unittest.TestCase):
    """Chaque adresse protégée doit être REFUSÉE (code 2) et ne doit déclencher AUCUNE écriture nft."""

    def check_refused(self, addr, expect):
        with FakeSystem() as fs:
            code, err = exit_code(si.cmd_block, si.parse_ip(addr), 600, "test")
            self.assertEqual(code, 2, f"{addr} aurait dû être refusée : {err}")
            self.assertIn("REFUSÉ", err)
            self.assertIn(expect, err)
            self.assertEqual(fs.nft_writes(), [], f"{addr} : une règle nft a été tentée malgré le refus")

    def test_protected(self):
        cases = [
            (SELF4, "adresse de cette machine"), (SELF6, "adresse de cette machine"),
            (GW4, "passerelle"), (GW6, "passerelle"),
            (DNS4, "résolveur DNS"), (WAZUH, "Wazuh"), (NETBIRD, "NetBird"), (WGEP, "endpoint WireGuard"),
            (f"::ffff:{GW4}", "passerelle"),                # F-01 : forme IPv6 mappée de la passerelle
            (f"::ffff:{DNS4}", "résolveur DNS"),
        ]
        for addr, why in cases:
            with self.subTest(addr=addr):
                self.check_refused(addr, why)

    def test_special_ranges(self):
        for addr in ("127.0.0.1", "::1", "224.0.0.1", "ff02::1", "169.254.1.1", "0.0.0.0", "::", "240.0.0.1"):
            with self.subTest(addr=addr):
                self.check_refused(addr, "adresse spéciale")

    def test_ordinary_address_is_blocked(self):
        with FakeSystem() as fs:
            ip = si.parse_ip("203.0.113.5")
            self.assertIsNone(si.refuse_reason(ip))
            si.ensure_table = lambda: None
            si.log_action = lambda *a, **k: None
            code, _ = exit_code(si.cmd_block, ip, 600, "test")
            self.assertIsNone(code)
            add = [c for c in fs.nft_writes() if c[1:3] == ["add", "element"]]
            self.assertEqual(len(add), 1)
            self.assertIn("203.0.113.5 timeout 600s", add[0][-1])

    def test_missing_config_files_do_not_crash(self):
        # Wazuh / NetBird / WireGuard absents : la protection de base (soi-même, passerelle) reste active.
        with FakeSystem():
            for k in list(FILES):
                FILES.pop(k)
            try:
                self.assertEqual(si.refuse_reason(si.parse_ip(GW4)), "passerelle par défaut")
            finally:
                FILES.update({
                    "/etc/resolv.conf": f"nameserver {DNS4}\n",
                    "/var/ossec/etc/ossec.conf": f"<address>{WAZUH}</address>",
                    si.NB_HOSTS: f"{NETBIRD}\n",
                })

    def test_block_requires_root(self):
        saved = os.geteuid
        os.geteuid = lambda: 1000
        try:
            self.assertEqual(exit_code(si.cmd_block, si.parse_ip("203.0.113.5"), 600, "")[0], 1)
        finally:
            os.geteuid = saved


class ProtectedCommand(unittest.TestCase):
    """`sonar-incident protected` alimente l'allowlist CrowdSec : elle doit lister tout ce dont dépend la connexion."""

    def test_lists_vital_addresses(self):
        from contextlib import redirect_stdout
        out = io.StringIO()
        with FakeSystem(), redirect_stdout(out):
            si.main(["protected"])
        rows = dict(line.split("\t") for line in out.getvalue().splitlines())
        for addr, why in ((GW4, "passerelle"), (GW6, "passerelle"), (DNS4, "DNS"), (WAZUH, "Wazuh"),
                          (NETBIRD, "NetBird"), (WGEP, "WireGuard")):
            self.assertIn(addr, rows)
            self.assertIn(why, rows[addr])
        self.assertTrue(all("\t" not in k for k in rows))


class Environment(unittest.TestCase):
    def test_real_root_ignores_environment(self):     # F-03
        saved = (si.real_root, os.environ.get("SONAR_IR_DIR"))
        os.environ["SONAR_IR_DIR"] = "/tmp/evil"
        try:
            si.real_root = lambda: True
            self.assertEqual(si.env("SONAR_IR_DIR", "/var/lib/sonar-deck/incidents"), "/var/lib/sonar-deck/incidents")
            si.real_root = lambda: False
            self.assertEqual(si.env("SONAR_IR_DIR", "x"), "/tmp/evil")
        finally:
            si.real_root = saved[0]
            os.environ.pop("SONAR_IR_DIR", None)


class Deliver(unittest.TestCase):
    """F-02 : la livraison du rapport ne doit jamais suivre un lien symbolique posé par l'utilisateur."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name, "home")
        self.home.mkdir()
        self.work = Path(self.tmp.name, "work", "203.0.113.5")
        self.work.mkdir(parents=True)
        self.src = self.work / "report.md"
        self.src.write_text("rapport")
        me = pwd.getpwuid(os.getuid())
        fake = types.SimpleNamespace(pw_dir=str(self.home), pw_uid=me.pw_uid, pw_gid=me.pw_gid)
        self._get = pwd.getpwuid
        pwd.getpwuid = lambda uid: fake
        self.uid = me.pw_uid

    def tearDown(self):
        pwd.getpwuid = self._get
        self.tmp.cleanup()

    def test_normal_delivery(self):
        out = si.deliver(str(self.src), self.uid)
        self.assertIsNotNone(out)
        self.assertEqual(Path(out).read_text(), "rapport")
        self.assertEqual(oct(Path(out).stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct((self.home / "sonar-incident-reports").stat().st_mode & 0o777), "0o700")

    def test_symlinked_reports_dir_refused(self):
        target = Path(self.tmp.name, "victim")
        target.mkdir()
        (self.home / "sonar-incident-reports").symlink_to(target)
        self.assertIsNone(si.deliver(str(self.src), self.uid))
        self.assertEqual(list(target.iterdir()), [])

    def test_symlinked_ip_dir_refused(self):
        (self.home / "sonar-incident-reports").mkdir()
        target = Path(self.tmp.name, "victim")
        target.mkdir()
        (self.home / "sonar-incident-reports" / "203.0.113.5").symlink_to(target)
        self.assertIsNone(si.deliver(str(self.src), self.uid))
        self.assertEqual(list(target.iterdir()), [])

    def test_symlinked_file_refused_and_not_overwritten(self):
        d = self.home / "sonar-incident-reports" / "203.0.113.5"
        d.mkdir(parents=True)
        victim = Path(self.tmp.name, "victim.txt")
        victim.write_text("intact")
        (d / "report.md").symlink_to(victim)
        self.assertIsNone(si.deliver(str(self.src), self.uid))
        self.assertEqual(victim.read_text(), "intact")

    def test_existing_file_not_overwritten(self):
        d = self.home / "sonar-incident-reports" / "203.0.113.5"
        d.mkdir(parents=True)
        (d / "report.md").write_text("ancien")
        self.assertIsNone(si.deliver(str(self.src), self.uid))
        self.assertEqual((d / "report.md").read_text(), "ancien")


if __name__ == "__main__":
    unittest.main()
