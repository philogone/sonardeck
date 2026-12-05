#!/usr/bin/env python3
"""SONAR DECK // WIREFRAME : console de bureau (GTK3), sans navigateur.

Lecture seule en utilisateur ; les bascules DIRECT / VPN / TOR passent par
`pkexec /usr/local/bin/sonar-mode` (authentification KDE/polkit).
Usage : sonar-deck-gui.py [--widget | --demo | --selftest | --screenshot FICHIER.png]
  --demo   : données synthétiques (captures d'écran, démonstration, aucune requête réseau)
  --widget : fond de bureau transparent, sans bordure, clics traversants sauf sur les boutons (style conky / BGInfo)
"""
import sys as _sys, os as _os
if "--widget" in _sys.argv:                      # XWayland : position, "below" et click-through fiables
    _os.environ.setdefault("GDK_BACKEND", "x11")
import collections
import glob
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request

import cairo

MODE_HELPER = "/usr/local/bin/sonar-mode"
MODE_ARM_HELPER = "/usr/local/bin/sonar-mode-arm"   # vpn / profiles : n'ARME que la protection (auth gardée ~5 min)
INCIDENT = "/usr/local/bin/sonar-incident"
MODULES_BIN = "/usr/local/bin/sonar-modules"
VIEW_BIN = "/usr/local/bin/sonar-module-view"
HEALTH = {"OK": ("#39ff14", "  OK  "), "WARN": ("#ffb000", "ATTENTION"), "KO": ("#ff453a", "  KO  "), "INFO": ("#4dd0e1", " INFO ")}
DEMO_VIEW = {
    "suricata": ("OK service actif\nOK 41873 règles chargées\nOK interface écoutée : wlan0\nOK 1284503 paquets analysés\nINFO 3 alerte(s) au total\n\n"
                 "== Signatures les plus fréquentes\n      2 ET SCAN Suspicious inbound to PostgreSQL port 5432\n      1 SURICATA STREAM reassembly overlap\n\n"
                 "== 15 dernières alertes\n12/05/2026-14:02:11  [**] [1:2010939:3] ET SCAN Suspicious inbound to PostgreSQL port 5432 [**] {TCP} 203.0.113.77:51514 -> 192.0.2.10:5432"),
    "rkhunter": ("WARN dernier contrôle il y a 31 h\nWARN 2 avertissement(s) : à examiner (certains sont de faux positifs courants)\n\n== Avertissements\n"
                 "Warning: The command '/usr/bin/lwp-request' has been replaced by a script\nWarning: Hidden file found: /etc/.updated"),
}
OLLAMA_URL = "http://127.0.0.1:11434"   # IA locale : jamais d'autre hôte
AI_SYSTEM = ("Tu es l'assistant de sécurité local de SONAR DECK. Réponds en français, de façon concise et concrète. "
             "Tu aides à comprendre des sondes réseau, scans et échecs d'authentification, et proposes des mesures DÉFENSIVES "
             "(blocage, durcissement, signalement). Tu ne proposes jamais de contre-attaque. Les adresses viennent d'un capteur local "
             "et peuvent être usurpées.")
KVPN = "/usr/local/bin/kvpn"
PROFILES_LIST = "/etc/sonar-deck/profiles.list"
EVENTS = os.environ.get("SONAR_EVENTS", "/run/sonar-deck/events.log")
RE_TS = re.compile(r"^(\d+\.\d+)\s")
RE_SRC = re.compile(r"SRC=(\S+)")
RE_DPT = re.compile(r"DPT=(\d+)")
RE_PROTO = re.compile(r"PROTO=(\w+)")
DEMO = "--demo" in _sys.argv
NO_EXTIP = os.environ.get("SONAR_NO_EXTIP") == "1"
BG_ALPHA = [1.0]          # 1.0 = console ; <1 = widget transparent
STAGE_DIR = os.path.expanduser("~/wg-profiles")
NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Services SURVEILLÉS s'ils sont installés (aucun n'est requis). Ajoutez les vôtres dans
# ~/.config/sonar-deck/services.conf : une ligne « unité  ÉTIQUETTE » (ex. « suricata SURICATA »).
DEFAULT_SERVICES = [
    ("wazuh-agent", "WAZUH AGENT"),
    ("ollama", "OLLAMA"),
    ("netbird", "NETBIRD"),
    ("tor", "TOR"),
    ("sonar-fw", "KILL-SWITCH"),
    ("sonar-deck", "WEB DECK :8787"),
]
USER_SERVICES = os.path.expanduser("~/.config/sonar-deck/services.conf")

PALETTES = {
    "P1": dict(fg="#39ff14", dim="#1b7a0a", bg="#050a05", panel="#081208", warn="#ffb000", crit="#ff3b30"),
    "P3": dict(fg="#ffb000", dim="#7a5200", bg="#0a0703", panel="#110c04", warn="#ffe08a", crit="#ff3b30"),
}
COL = dict(PALETTES["P1"])


def rgb(hexstr):
    h = hexstr.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4))


def sh(args, timeout=3):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.stdout.strip()
    except Exception:
        return ""


def split_addr(s):
    """'1.2.3.4:443' | '[::1]:22' | '192.168.0.2%wlan0:68' -> (ip | None, port)"""
    try:
        host, _, port = s.rpartition(":")
        host = host.strip("[]").split("%")[0]
        ip = ipaddress.ip_address("0.0.0.0" if host == "*" else host)
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        return ip, int(port) if port.isdigit() else 0
    except ValueError:
        return None, 0


def sector_for(port):
    if port in (80, 443, 8080, 8443):
        return "WEB"
    if port in (53, 853, 5353):
        return "DNS"
    if port in (25, 110, 143, 465, 587, 993, 995):
        return "MAIL"
    if port == 22:
        return "SSH"
    if port in (51820, 1194, 3478, 9001, 9030, 9050, 9051):
        return "VPN"
    if port in (1514, 1515, 123, 67, 68, 11434, 8787):
        return "SYS"
    return "OTHER"


SHARED = ipaddress.ip_network("100.64.0.0/10")   # CGNAT : plage NetBird
UNDERLAY_PROCS = {"netbird"}                    # sous-couche du mesh : signalée, pas comptée en fuite


def classify(pip, iface, mode):
    """Niveau de protection d'une connexion, d'après l'interface de sortie."""
    if pip.is_loopback or iface == "lo":
        return "LOCAL"
    if iface.startswith("wt") or pip in SHARED:
        return "MESH"
    if re.match(r"(wg|tun|tap)", iface):
        return "TUNNEL"
    if pip.is_private or pip.is_link_local:
        return "LAN"
    if mode == "TOR":
        return "TOR"
    return "DIRECT"


def norm_profile(name):
    return re.sub(r"[^a-zA-Z0-9_=+.-]", "_", name)[:15]


def read_profiles():
    try:
        with open(PROFILES_LIST) as f:
            names = [l.strip() for l in f if l.strip()]
        if names:
            return names
    except OSError:
        pass
    return sorted(norm_profile(os.path.basename(p)[:-5]) for p in glob.glob(os.path.join(STAGE_DIR, "*.conf")))


# ---------------------------------------------------------------- télémétrie --
class Collector(threading.Thread):
    def __init__(self, on_data):
        super().__init__(daemon=True)
        self.on_data = on_data
        self.wake = threading.Event()
        self.prev_cpu = None
        self.prev_net = None
        self.prev_t = None
        self.ip = {"val": "…", "tor": None, "ts": 0.0, "key": None, "busy": False}
        self.logs = ["[NO ANOMALY LOGGED]"]
        self.logs_ts = 0.0
        self.seen_logs, self.logs_seeded, self.pending_drops = set(), False, []
        self.seen_ev = set()
        self.svc_list, self.svc_known, self.svc_ts = [], set(), 0.0

    def force(self):
        self.ip["ts"] = 0.0
        self.wake.set()

    def run(self):
        while True:
            try:
                data = self.collect()
            except Exception as e:  # ne jamais tuer le thread
                data = {"error": str(e)}
            self.on_data_safe(data)
            self.wake.wait(3)
            self.wake.clear()

    def on_data_safe(self, data):
        try:
            from gi.repository import GLib
            GLib.idle_add(self.on_data, data)
        except Exception:
            self.on_data(data)

    # -- métriques système
    def cpu_pct(self):
        with open("/proc/stat") as f:
            v = [int(x) for x in f.readline().split()[1:]]
        idle, total = v[3] + v[4], sum(v)
        prev, self.prev_cpu = self.prev_cpu, (idle, total)
        if not prev or total == prev[1]:
            return 0.0
        return round(100.0 * (1 - (idle - prev[0]) / (total - prev[1])), 1)

    @staticmethod
    def mem():
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0])
        total, avail = info["MemTotal"], info.get("MemAvailable", info["MemTotal"])
        st, sf = info.get("SwapTotal", 0), info.get("SwapFree", 0)
        return (round((total - avail) / total * 100, 1), round(total / 1048576, 1),
                round((st - sf) / st * 100, 1) if st else 0.0)

    @staticmethod
    def temp():
        best = None
        for p in glob.glob("/sys/class/thermal/thermal_zone*/temp") + glob.glob("/sys/class/hwmon/hwmon*/temp*_input"):
            try:
                with open(p) as f:
                    t = int(f.read().strip()) / 1000.0
                if 0 < t < 130:
                    best = t if best is None else max(best, t)
            except (OSError, ValueError):
                pass
        return best

    def net_rates(self):
        rx = tx = 0
        with open("/proc/net/dev") as f:
            for line in list(f)[2:]:
                name, rest = line.split(":", 1)
                name = name.strip()
                if name == "lo" or re.match(r"(wg|wt|tun|tap|docker|veth|br-|virbr)", name):
                    continue
                c = rest.split()
                rx += int(c[0])
                tx += int(c[8])
        now = time.monotonic()
        prev, self.prev_net, pt, self.prev_t = self.prev_net, (rx, tx), self.prev_t, now
        if not prev or not pt or now <= pt:
            return 0.0, 0.0
        return (rx - prev[0]) / (now - pt), (tx - prev[1]) / (now - pt)

    # -- IP de sortie (thread dédié, ne bloque pas la boucle)
    def _fetch_ip(self, key):
        val, tor = "OFFLINE", None
        try:
            with NOPROXY.open("https://check.torproject.org/api/ip", timeout=6) as r:
                j = json.loads(r.read(2048))
            val, tor = str(j.get("IP", "?")), bool(j.get("IsTor"))
        except Exception:
            try:                                          # repli : sans indication Tor
                with NOPROXY.open("https://api.ipify.org", timeout=6) as r:
                    cand = r.read(64).decode("ascii", "replace").strip()
                if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", cand):
                    val = cand
            except Exception:
                pass
        self.ip.update(val=val, tor=tor, ts=time.time(), key=key, busy=False)

    def ext_ip(self, key):
        if NO_EXTIP:
            return "DISABLED", None
        ttl = 60 if self.ip["val"] not in ("OFFLINE", "…") else 8
        if not self.ip["busy"] and (self.ip["key"] != key or time.time() - self.ip["ts"] > ttl):
            self.ip["busy"] = True
            threading.Thread(target=self._fetch_ip, args=(key,), daemon=True).start()
        return self.ip["val"], self.ip["tor"]

    def ai_models(self):
        if time.time() - getattr(self, "ai_ts", 0) > 60:
            try:
                with NOPROXY.open(OLLAMA_URL + "/api/tags", timeout=1.5) as r:
                    self.ai_cache = [m["name"] for m in json.loads(r.read(262144)).get("models", [])]
            except Exception:
                self.ai_cache = []
            self.ai_ts = time.time()
        return getattr(self, "ai_cache", [])

    def modules(self):
        """État des modules (sans privilèges), mis en cache 20 s."""
        if time.time() - getattr(self, "mod_ts", 0) > 20:
            try:
                self.mod_cache = json.loads(sh([MODULES_BIN, "status", "--json"], timeout=15) or "[]")
            except ValueError:
                self.mod_cache = []
            self.mod_ts = time.time()
        return getattr(self, "mod_cache", [])

    def service_list(self):
        """Services affichés : ceux de DEFAULT_SERVICES réellement installés + ceux du fichier utilisateur."""
        if time.time() - self.svc_ts > 60:
            out = sh(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"], timeout=4)
            self.svc_known = {l.split()[0][:-8] for l in out.splitlines() if l.split() and l.split()[0].endswith(".service")}
            lst = [(u, lbl) for u, lbl in DEFAULT_SERVICES if u in self.svc_known]
            try:
                with open(USER_SERVICES) as f:
                    for line in f:
                        parts = line.split("#")[0].split(None, 1)
                        if parts and all(parts[0] != u for u, _ in lst):
                            lst.append((parts[0].removesuffix(".service"), (parts[1].strip() if len(parts) > 1 else parts[0]).upper()))
            except OSError:
                pass
            self.svc_list, self.svc_ts = lst, time.time()
        return self.svc_list

    @staticmethod
    def addr_map():
        m = {}
        for line in sh(["ip", "-o", "addr", "show"]).splitlines():
            p = line.split()
            if len(p) >= 4 and p[2] in ("inet", "inet6"):
                try:
                    m[ipaddress.ip_address(p[3].split("/")[0])] = p[1]
                except ValueError:
                    pass
        return m

    @staticmethod
    def _fmt_event(l):
        m = RE_TS.match(l)
        t = time.strftime("%H:%M:%S", time.localtime(float(m.group(1)))) if m else "--:--:--"
        tag = re.search(r"SONAR_(\w+)", l)
        if tag:
            kv = " ".join("%s=%s" % (k, r.search(l).group(1)) for k, r in
                          (("SRC", RE_SRC), ("PROTO", RE_PROTO), ("DPT", RE_DPT)) if r.search(l))
            return "%s %-9s %s" % (t, tag.group(1), kv)
        body = re.sub(r"^\S+\s+", "", l[m.end():] if m else l)
        return ("%s AUTH      %s" % (t, body))[:150]

    def events(self, d, now):
        """Modèle de menace : sondes entrantes, scans, échecs d'authentification, ports exposés."""
        try:
            with open(EVENTS) as f:
                lines, sensor = f.read().splitlines()[-600:], True
        except OSError:
            lines, sensor = [], False

        ltcp, ludp, exposed = set(), set(), []
        for line in sh(["ss", "-H", "-ltnu"]).splitlines():
            p = line.split()
            if len(p) < 5:
                continue
            ip, port = split_addr(p[4])
            if ip is None:
                continue
            (ltcp if p[0] == "tcp" else ludp).add(port)
            if not (ip.is_loopback or ip in SHARED or "%lo" in p[4]):
                tag = "%s/%d" % (p[0], port)
                if tag not in exposed:
                    exposed.append(tag)

        probes, auth, outs, shown = [], [], [], []
        for l in lines:
            m = RE_TS.match(l)
            if not m or now - float(m.group(1)) > 300:
                continue
            ts = float(m.group(1))
            dp = RE_DPT.search(l)
            dport = int(dp.group(1)) if dp else 0
            if "SONAR_PROBE" in l:
                sm, pm = RE_SRC.search(l), RE_PROTO.search(l)
                probes.append((ts, sm.group(1) if sm else "?", dport, pm.group(1).lower() if pm else "?"))
                shown.append(l)
            elif "SONAR_OUT_BLOCK" in l or "SONAR_DNS_BLOCK" in l:
                outs.append((ts, dport))
                shown.append(l)
            elif "SONAR_IN_DROP" not in l:
                auth.append((ts, l))
                shown.append(l)

        def weight(proto, dport):           # port fermé = plus suspect qu'un service à l'écoute
            if proto == "tcp":
                return 1.5 if dport in ltcp else 3.0
            if proto == "udp":
                return 0.3 if dport in ludp else 2.0
            return 1.0

        src = {}
        for ts, ip, dp, pr in probes:
            e = src.setdefault(ip, {"hits": 0, "ports": set(), "recent": set(), "last": 0.0, "w": 0.0})
            e["hits"] += 1
            e["ports"].add(dp)
            e["last"] = max(e["last"], ts)
            e["w"] += weight(pr, dp)
            if now - ts <= 60:
                e["recent"].add(dp)
        scans = [ip for ip, e in src.items() if len(e["recent"]) >= 6]
        score = int(min(100, sum(e["w"] for e in src.values()) * 2.5 + (35 if scans else 0) + min(30, len(auth) * 10)))
        level = "CALM" if score < 15 else "PROBED" if score < 45 else "HOSTILE"
        top = ["%-30s %3dx %2d ports %4ds%s" % (ip[:30], e["hits"], len(e["ports"]), now - e["last"], "  SCAN" if ip in scans else "")
               for ip, e in sorted(src.items(), key=lambda kv: -kv[1]["w"])[:6]]
        d["threat"] = {"sensor": sensor, "score": score, "level": level, "probes": len(probes), "sources": len(src),
                       "scans": scans, "auth": len(auth), "top": top, "exposed": exposed,
                       "ips": [ip for ip, _ in sorted(src.items(), key=lambda kv: -kv[1]["w"])[:6]]}

        keys = {("p", ts, ip, dp) for ts, ip, dp, _ in probes} | {("o", ts, dp) for ts, dp in outs}
        fresh = [sector_for(k[-1]) for k in keys - self.seen_ev] if self.logs_seeded and sensor else []
        self.seen_ev, self.logs_seeded = keys, sensor or self.logs_seeded
        d["drops"] = fresh
        d["logs"] = [self._fmt_event(l) for l in shown[-8:]] or ["[NO ANOMALY LOGGED]"]

    def ollama(self):
        if "ollama" not in self.svc_known and shutil.which("ollama") is None:
            return "N/A"
        try:
            with NOPROXY.open("http://127.0.0.1:11434/api/ps", timeout=1) as r:
                models = json.loads(r.read(65536)).get("models") or []
            return ("ACTIVE " + models[0].get("name", "?")) if models else "IDLE"
        except Exception:
            return "DOWN"

    def collect(self):
        d = {}
        kv = sh([KVPN, "status"]).splitlines() or ["WG_DOWN"]
        d["wg"] = kv[0]
        d["wg_up"] = kv[0].startswith("WG_UP")
        d["wg_iface"] = kv[0].split()[1] if d["wg_up"] and len(kv[0].split()) > 1 else ""
        d["mesh"] = next((l for l in kv[1:] if l.startswith("MESH_UP")), "")

        try:
            a = json.loads(sh(["anonsurf", "status", "--json"]) or "{}")
        except ValueError:
            a = {}
        d["tor"] = bool(a.get("anonsurf_active"))
        d["dns_state"] = a.get("dns_state", "?")
        d["dns"] = ", ".join(a.get("dns_addresses") or []) or "NONE"

        svc = self.service_list()
        units = [u for u, _ in svc]
        states = (sh(["systemctl", "is-active"] + units).splitlines() + [""] * len(units))[:len(units)] if units else []
        d["service_list"] = svc
        d["modules"] = self.modules() if os.path.exists(MODULES_BIN) else []
        d["ai_models"] = self.ai_models()
        d["services"] = {u: states[i] or "unknown" for i, u in enumerate(units)}
        d["fw_up"] = d["services"].get("sonar-fw") == "active"
        d["caps"] = {"incident": os.path.exists(INCIDENT), "helper": os.path.exists(MODE_HELPER), "polkit": shutil.which("pkexec") is not None,
                     "kvpn": os.path.exists(KVPN), "tor": shutil.which("anonsurf") is not None,
                     "profiles": bool(read_profiles())}

        if d["tor"]:
            d["mode"] = "TOR"
        elif d["wg_up"]:
            d["mode"] = "VPN"
        elif d["fw_up"]:
            d["mode"] = "LOCKDOWN"
        else:
            d["mode"] = "DIRECT"

        toks = sh(["ip", "-o", "route", "show", "default"]).split()
        d["iface"] = toks[toks.index("dev") + 1] if "dev" in toks and toks.index("dev") + 1 < len(toks) else "NONE"
        d["ip"], d["is_tor"] = self.ext_ip((d["mode"], d["iface"], d["wg"]))

        d["cpu"] = self.cpu_pct()
        d["mem_pct"], d["mem_gb"], d["swap_pct"] = self.mem()
        d["load1"] = os.getloadavg()[0]
        d["cores"] = os.cpu_count() or 1
        du = shutil.disk_usage("/")
        d["disk_pct"] = round(du.used / du.total * 100, 1)
        d["temp"] = self.temp()
        d["rx"], d["tx"] = self.net_rates()
        try:
            with open("/proc/uptime") as f:
                d["uptime"] = int(float(f.read().split()[0]))
        except OSError:
            d["uptime"] = 0
        d["ollama"] = self.ollama()

        addr_if = self.addr_map()
        conns, blips = [], []
        for line in sh(["ss", "-H", "-tupn"]).splitlines():
            p = line.split()
            if len(p) < 6 or p[1] not in ("ESTAB", "SYN-SENT"):
                continue
            lip, lport = split_addr(p[4])
            pip, pport = split_addr(p[5])
            if lip is None or pip is None:
                continue
            m = re.search(r'\("([^"]+)"', p[6]) if len(p) > 6 else None
            proc = m.group(1) if m else ""
            iface = addr_if.get(lip, "?")
            cls = classify(pip, iface, d["mode"])
            underlay = proc in UNDERLAY_PROCS and cls == "DIRECT"
            leak = d["mode"] == "VPN" and cls == "DIRECT" and not underlay
            peer = ("[%s]:%d" if pip.version == 6 else "%s:%d") % (pip, pport)
            conns.append("%-4s :%-6s -> %-40s %-12s %s%s" % (p[0], lport, peer, proc[:12], cls, "  !! FUITE" if leak else ""))
            blips.append({"key": "%s:%d>%s" % (lip, lport, peer), "cls": cls, "sector": sector_for(pport),
                          "peer": peer, "proc": proc, "iface": iface, "leak": leak, "underlay": underlay})
        d["conns"], d["blips"] = conns[:18], blips[:80]

        self.events(d, time.time())
        d["profiles"] = read_profiles()
        return d


class DemoCollector(Collector):
    """Données synthétiques (adresses de documentation RFC 5737) : captures d'écran et démonstrations."""

    PEERS = [
        ("tcp", "198.51.100.10:443", "firefox-esr", "WEB", "TUNNEL"),
        ("tcp", "198.51.100.24:443", "firefox-esr", "WEB", "TUNNEL"),
        ("tcp", "198.51.100.77:443", "code", "WEB", "TUNNEL"),
        ("tcp", "198.51.100.90:22", "ssh", "SSH", "TUNNEL"),
        ("tcp", "198.51.100.5:587", "thunderbird", "MAIL", "TUNNEL"),
        ("udp", "198.51.100.53:853", "systemd-resolve", "DNS", "TUNNEL"),
        ("tcp", "100.64.0.12:1514", "wazuh-agentd", "SYS", "MESH"),
        ("udp", "100.64.0.20:51820", "netbird", "VPN", "MESH"),
        ("tcp", "192.168.1.10:445", "smbclient", "OTHER", "LAN"),
        ("udp", "192.168.1.1:67", "NetworkManager", "SYS", "LAN"),
        ("tcp", "203.0.113.50:443", "updater", "WEB", "DIRECT"),
        ("udp", "203.0.113.8:3478", "netbird", "VPN", "DIRECT"),
    ]

    def __init__(self, on_data):
        super().__init__(on_data)
        self.t0 = time.time()
        self.rng = random.Random(7)
        self.cpu, self.rx, self.tx = 14.0, 180e3, 45e3

    def collect(self):
        t, r = time.time() - self.t0, self.rng
        self.cpu = max(3.0, min(80.0, self.cpu + r.uniform(-5, 5)))
        self.rx = max(4e3, min(4e6, self.rx * r.uniform(0.6, 1.5)))
        self.tx = max(2e3, min(1e6, self.tx * r.uniform(0.6, 1.5)))
        blips, conns = [], []
        for i, (proto, peer, proc, sector, cls) in enumerate(self.PEERS):
            leak = cls == "DIRECT" and proc == "updater"
            under = cls == "DIRECT" and proc == "netbird"
            blips.append({"key": "demo%d" % i, "cls": cls, "sector": sector, "peer": peer, "proc": proc,
                          "iface": "wg0" if cls == "TUNNEL" else "wt0" if cls == "MESH" else "wlan0",
                          "leak": leak, "underlay": under})
            conns.append("%-4s :%-6d -> %-40s %-12s %s%s" % (proto, 40000 + i * 97, peer, proc[:12], cls,
                                                            "  !! FUITE" if leak else ""))
        score = int(max(0, min(100, 42 + 38 * math.sin(t / 7.0))))
        level = "CALM" if score < 15 else "PROBED" if score < 45 else "HOSTILE"
        top = ["%-30s %3dx %2d ports %4ds  SCAN" % ("203.0.113.77", 14, 9, 6 + int(t) % 20),
               "%-30s %3dx %2d ports %4ds" % ("198.51.100.200", 3, 2, 41),
               "%-30s %3dx %2d ports %4ds" % ("2001:db8::bad:c0de", 1, 1, 133)]
        hh = lambda k: time.strftime("%H:%M:%S", time.localtime(time.time() - k))
        return {
            "wg": "WG_UP us-free-137", "wg_up": True, "wg_iface": "us-free-137", "mesh": "MESH_UP wt0",
            "tor": False, "dns_state": "clearnet", "dns": "10.2.0.1",
            "service_list": [(u, l) for u, l in DEFAULT_SERVICES],
            "ai_models": ["qwen2.5-coder:7b"],
            "modules": [
                {"name": "opencanary", "title": "OpenCanary : pièges réseau (honeypot)", "risk": "local", "apt": [], "has_view": True, "has_check": False, "state": "activé", "missing": [], "status": "actif — 12 évènement(s)"},
                {"name": "suricata", "title": "Suricata : détection d'intrusion réseau (IDS)", "risk": "passive", "apt": [], "state": "activé", "missing": [], "has_view": True, "has_check": True, "check_label": "METTRE À JOUR LES RÈGLES", "status": "actif — 3 alertes"},
                {"name": "rkhunter", "title": "rkhunter : recherche de rootkits", "risk": "passive", "apt": [], "state": "activé", "missing": [], "has_view": True, "has_check": True, "check_label": "LANCER UN CONTRÔLE", "status": "dernier contrôle : il y a 31 h"},
                {"name": "fail2ban", "title": "Fail2ban : bannissement des brute-force", "risk": "local", "apt": ["fail2ban"], "state": "indisponible", "missing": ["fail2ban-client"], "status": ""},
                {"name": "lynis", "title": "Lynis : score de durcissement", "risk": "passive", "apt": ["lynis"], "state": "activé", "missing": [], "status": "indice de durcissement : 71/100"},
                {"name": "nmap-self", "title": "Nmap : auditer ses propres ports", "risk": "audit", "apt": ["nmap"], "state": "disponible", "missing": [], "status": ""}],
            "caps": {"incident": True, "helper": True, "polkit": True, "kvpn": True, "tor": True, "profiles": True},
            "services": {"wazuh-agent": "active", "ollama": "active", "netbird": "active", "tor": "inactive",
                         "sonar-fw": "active", "sonar-deck": "active"},
            "fw_up": True, "mode": "VPN", "iface": "wlan0", "ip": "198.51.100.23", "is_tor": False,
            "cpu": round(self.cpu, 1), "mem_pct": 41.5, "mem_gb": 15.5, "swap_pct": 0.0,
            "load1": 0.35 + self.cpu / 40, "cores": 8, "disk_pct": 37.0, "temp": 46.0 + self.cpu / 8,
            "rx": self.rx, "tx": self.tx, "uptime": 93784, "ollama": "IDLE",
            "conns": conns, "blips": blips,
            "drops": [r.choice(SECTORS_DEMO)] if int(t) % 6 == 0 and r.random() < 0.5 else [],
            "logs": ["%s PROBE     SRC=203.0.113.77 PROTO=TCP DPT=3389" % hh(12),
                     "%s PROBE     SRC=203.0.113.77 PROTO=TCP DPT=445" % hh(11),
                     "%s PROBE     SRC=198.51.100.200 PROTO=TCP DPT=22" % hh(41),
                     "%s OUT_BLOCK SRC=192.168.1.20 PROTO=UDP DPT=53" % hh(90)],
            "threat": {"sensor": True, "ips": ["203.0.113.77", "198.51.100.200", "2001:db8::bad:c0de"], "score": score, "level": level, "probes": 18, "sources": 3,
                       "scans": ["203.0.113.77"], "auth": 0, "top": top,
                       "exposed": ["tcp/22", "tcp/80", "udp/51820"]},
            "profiles": ["nl-free-12", "us-free-137"],
        }


SECTORS_DEMO = ["WEB", "DNS", "SSH", "SYS", "OTHER"]


# ------------------------------------------------------------------ widgets --
WIDGET_PARTS = (                       # (clé, libellé, description, activé par défaut)
    ("shield", "Verdict de connexion", "Sécurisée / anonymisée / fuite… en gros, avec la liste des contrôles", True),
    ("radar", "Radar des connexions", "Le sonar et la liste des connexions par zone", True),
    ("metrics", "Métriques système", "CPU, mémoire, disque, température, réseau (prend de la place)", False),
    ("threat", "Cadran d'intrusion", "Niveau de menace, sources, boutons BLOQUER / CAPTURE / RAPPORT", True),
    ("mode", "Mode réseau", "Boutons DIRECT / VPN / TOR et profil", True),
    ("routing", "Routage et identité", "Mode, IP de sortie, interface, pare-feu, DNS", True),
    ("services", "Services surveillés", "Wazuh, NetBird, kill-switch…", False),
    ("modules", "Modules activés", "Santé de chaque module, boutons VOIR / DÉSACTIVER", True),
)
WIDGET_TRIM = ("services", "modules", "metrics", "routing", "radar")   # masqués automatiquement dans cet ordre si ça dépasse l'écran
WIDGET_CFG = os.path.join(os.path.expanduser("~"), ".config", "sonar-deck", "widget.json")


def load_widget_cfg():
    cfg = {k: dflt for k, _l, _d, dflt in WIDGET_PARTS}
    try:
        raw = json.load(open(WIDGET_CFG))
        for k in cfg:
            if isinstance(raw.get(k), bool):
                cfg[k] = raw[k]
    except (OSError, ValueError, AttributeError):
        pass
    return cfg


def save_widget_cfg(cfg):
    try:
        os.makedirs(os.path.dirname(WIDGET_CFG), exist_ok=True)
        tmp = WIDGET_CFG + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cfg, f, indent=1)
        os.replace(tmp, WIDGET_CFG)
    except OSError:
        pass


def secure_status(d):
    """Verdict de protection de la connexion à cet instant, d'après l'état LOCAL observé.
    Retourne (niveau ok|warn|crit, titre, détail, [(OK|WARN|KO|INFO, texte), ...]).
    Honnêteté : un VPN SÉCURISE (chiffre, masque l'IP) mais n'ANONYMISE pas face au fournisseur ; seul Tor anonymise."""
    mode, ip = d["mode"], d.get("ip", "?")
    leaks = sum(1 for b in d.get("blips", []) if b.get("leak"))
    chk = []
    if mode == "TOR":
        chk.append(("OK", "Trafic acheminé par Tor (anonsurf actif)"))
        if d.get("is_tor") is True:
            chk.append(("OK", "Sortie Tor confirmée par check.torproject.org"))
            return ("ok", "CONNEXION ANONYMISÉE", "Trafic acheminé par Tor · sortie Tor confirmée · aucune IP personnelle visible des sites", chk + [("INFO", "IP de sortie : %s" % ip)])
        chk.append(("WARN", "Sortie Tor NON confirmée (service de vérification injoignable ?)"))
        return ("warn", "TOR ACTIF — NON CONFIRMÉ", "Tor est lancé mais la sortie n'a pas pu être vérifiée", chk + [("INFO", "IP de sortie : %s" % ip)])
    if mode == "VPN":
        chk.append(("OK", "Tunnel chiffré actif (%s)" % (d.get("wg_iface") or "WireGuard")))
        chk.append(("OK" if d.get("fw_up") else "KO", "Kill-switch armé : une coupure du VPN bloque tout" if d.get("fw_up")
                    else "Kill-switch NON armé : une coupure du VPN exposerait votre IP réelle"))
        chk.append(("OK" if not leaks else "KO", "Aucune connexion hors tunnel" if not leaks else "%d connexion(s) hors tunnel (FUITE)" % leaks))
        chk.append(("INFO", "IP de sortie : %s" % ip))
        if ip == "OFFLINE":
            return ("warn", "TUNNEL ACTIF — SANS INTERNET", "Le tunnel est monté mais rien ne sort : vérifiez le fournisseur", chk)
        if leaks:
            return ("crit", "FUITE DÉTECTÉE", "%d connexion(s) sortent hors du tunnel alors que le VPN est actif" % leaks, chk)
        if not d.get("fw_up"):
            return ("warn", "PROTÉGÉ, MAIS PAS VERROUILLÉ", "Chiffré tant que le VPN tient ; armez le kill-switch (sudo kvpn fw on)", chk)
        return ("ok", "CONNEXION SÉCURISÉE", "Trafic chiffré par le VPN · IP réelle masquée · le fournisseur VPN voit votre trafic (pas d'anonymat total ; pour cela : mode TOR)", chk)
    if mode == "LOCKDOWN":
        return ("warn", "HORS LIGNE — VERROUILLÉ", "Kill-switch armé : aucun trafic ne sort (choisissez VPN ou TOR pour retrouver Internet)",
                [("OK", "Kill-switch armé : rien ne peut fuiter"), ("WARN", "Aucun tunnel actif : pas de connexion Internet")])
    if ip == "OFFLINE":
        return ("warn", "HORS LIGNE", "Pas de connexion Internet détectée", [("INFO", "Mode DIRECT sans réseau")])
    return ("crit", "NON PROTÉGÉ", "Connexion directe : votre IP réelle est visible de tous les sites et services",
            [("KO", "Aucun tunnel chiffré"), ("KO", "Aucune protection de l'IP"), ("INFO", "IP visible : %s" % ip)])


ZONE_OF = {"LOCAL": "LAN", "LAN": "LAN", "TUNNEL": "SECURE", "MESH": "SECURE", "TOR": "SECURE", "DIRECT": "EXPOSED"}
# zone du cadran -> (libellé, couleur, rang de tri). La couleur n'est jamais le seul indicateur : le libellé est affiché.
ZONES = {"LEAK": ("FUITE", "#ff453a", 0), "EXPOSED": ("EXPOSED", "#ffb000", 1),
         "SECURE": ("SECURE", "#39ff14", 2), "LAN": ("LAN", "#4dd0e1", 3)}


def build_widgets():
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gtk, GLib

    class WireBar(Gtk.DrawingArea):
        def __init__(self, warn=65, crit=85):
            super().__init__()
            self.pct, self.warn, self.crit = 0.0, warn, crit
            self.set_size_request(-1, 14)
            self.connect("draw", self.on_draw)

        def set_pct(self, pct):
            self.pct = max(0.0, min(100.0, pct))
            self.queue_draw()

        def on_draw(self, w, cr):
            W, H = w.get_allocated_width(), w.get_allocated_height()
            cr.set_source_rgba(*rgb(COL["bg"]), BG_ALPHA[0] * 0.8)
            cr.paint()
            cr.set_line_width(1)
            cr.set_source_rgb(*rgb(COL["dim"]))
            cr.rectangle(0.5, 0.5, W - 1, H - 1)
            cr.stroke()
            n = max(1, int((W - 6) / 6))
            filled = int(round(n * self.pct / 100))
            color = COL["crit"] if self.pct > self.crit else COL["warn"] if self.pct > self.warn else COL["fg"]
            for i in range(n):
                if i < filled:
                    cr.set_source_rgb(*rgb(color))
                else:
                    cr.set_source_rgba(*rgb(COL["dim"]), 0.3)
                cr.rectangle(3 + i * 6, 3, 4, H - 6)
                cr.fill()

    class Spark(Gtk.DrawingArea):
        def __init__(self):
            super().__init__()
            self.rx = collections.deque([0.0] * 60, maxlen=60)
            self.tx = collections.deque([0.0] * 60, maxlen=60)
            self.set_size_request(-1, 56)
            self.connect("draw", self.on_draw)

        def push(self, rx, tx):
            self.rx.append(rx)
            self.tx.append(tx)
            self.queue_draw()

        def on_draw(self, w, cr):
            W, H = w.get_allocated_width(), w.get_allocated_height()
            cr.set_source_rgba(*rgb(COL["bg"]), BG_ALPHA[0] * 0.8)
            cr.paint()
            cr.set_line_width(1)
            cr.set_source_rgb(*rgb(COL["dim"]))
            cr.rectangle(0.5, 0.5, W - 1, H - 1)
            cr.stroke()
            top = max(max(self.rx), max(self.tx), 10 * 1024)
            for series, color in ((self.rx, COL["fg"]), (self.tx, COL["warn"])):
                cr.set_source_rgb(*rgb(color))
                for i, v in enumerate(series):
                    x = 2 + i * (W - 4) / (len(series) - 1)
                    y = H - 3 - (H - 6) * v / top
                    cr.line_to(x, y) if i else cr.move_to(x, y)
                cr.stroke()

    SECTORS = ["WEB", "DNS", "MAIL", "SSH", "VPN", "SYS", "OTHER"]
    RINGS = (0.28, 0.62, 0.95)
    RING_NAMES = ("LAN", "SECURE", "EXPOSED")
    BAND = {"LOCAL": 0.14, "LAN": 0.21, "TUNNEL": 0.45, "MESH": 0.45, "TOR": 0.45, "DIRECT": 0.80}

    class Radar(Gtk.DrawingArea):
        """Rayon = niveau de protection (LAN / SECURE / EXPOSED), angle = type de service."""

        def __init__(self):
            super().__init__()
            self.set_size_request(300, 270)
            self.set_has_tooltip(True)
            self.angle, self.last = 0.0, time.monotonic()
            self.blips, self.seen, self.first, self.flashes = [], {}, True, []
            self.connect("draw", self.on_draw)
            self.connect("query-tooltip", self.on_tip)
            GLib.timeout_add(40, self.tick)

        def set_blips(self, blips):
            now = time.monotonic()
            cur = {}
            for b in blips:
                cur[b["key"]] = self.seen.get(b["key"], 0.0 if self.first else now)
                h = hashlib.md5((b["peer"] + b["proc"]).encode(), usedforsecurity=False).digest()
                b["h1"], b["h2"] = h[0] / 255.0, h[1] / 255.0
            self.seen, self.first, self.blips = cur, False, blips

        def flash(self, sector):
            self.flashes = (self.flashes + [(sector, time.monotonic())])[-20:]

        def tick(self):
            now = time.monotonic()
            self.angle = (self.angle + (now - self.last) * 1.6) % (2 * math.pi)
            self.last = now
            self.queue_draw()
            return True

        def geom(self):
            W, H = self.get_allocated_width(), self.get_allocated_height()
            return W / 2, H / 2, min(W, H) * 0.40

        @staticmethod
        def sector_angle(i, frac):
            return -math.pi / 2 + (i + frac) * 2 * math.pi / len(SECTORS)

        def pos(self, b, cx, cy, R):
            a = self.sector_angle(SECTORS.index(b["sector"]), 0.12 + 0.76 * b["h1"])
            r = (BAND.get(b["cls"], 0.8) + (b["h2"] - 0.5) * 0.10) * R
            return a, cx + math.cos(a) * r, cy + math.sin(a) * r

        def on_tip(self, _w, x, y, _kb, tip):
            best, bd = None, 110.0
            for b in self.blips:
                if "x" in b:
                    d = (b["x"] - x) ** 2 + (b["y"] - y) ** 2
                    if d < bd:
                        best, bd = b, d
            if not best:
                return False
            txt = "%s -> %s\n%s via %s [%s]" % (best["proc"] or "?", best["peer"], best["cls"], best["iface"], best["sector"])
            if best["leak"]:
                txt += "\n!! HORS TUNNEL (fuite)"
            elif best["underlay"]:
                txt += "\nsous-couche NetBird"
            tip.set_text(txt)
            return True

        def on_draw(self, w, cr):
            cx, cy, R = self.geom()
            fg, dim, warn, crit = rgb(COL["fg"]), rgb(COL["dim"]), rgb(COL["warn"]), rgb(COL["crit"])
            now = time.monotonic()
            cr.set_source_rgba(*rgb(COL["bg"]), BG_ALPHA[0] * 0.8)
            cr.paint()
            cr.select_font_face("DejaVu Sans Mono", 0, 0)
            cr.set_font_size(8)
            cr.set_line_width(1)
            cr.set_source_rgb(*dim)
            for f in RINGS:
                cr.new_sub_path()
                cr.arc(cx, cy, R * f, 0, 2 * math.pi)
            cr.stroke()
            for i, name in enumerate(SECTORS):
                a0, am = self.sector_angle(i, 0), self.sector_angle(i, 0.5)
                cr.set_source_rgba(*dim, 0.55)
                cr.move_to(cx + math.cos(a0) * R * RINGS[0], cy + math.sin(a0) * R * RINGS[0])
                cr.line_to(cx + math.cos(a0) * R * RINGS[2], cy + math.sin(a0) * R * RINGS[2])
                cr.stroke()
                ext = cr.text_extents(name)
                cr.set_source_rgb(*dim)
                cr.move_to(cx + math.cos(am) * R * 1.17 - ext[2] / 2, cy + math.sin(am) * R * 1.17 + ext[3] / 2)
                cr.show_text(name)
            for f, name in zip(RINGS, RING_NAMES):
                cr.set_source_rgb(*dim)
                cr.move_to(cx + 3, cy - R * f + 9)
                cr.show_text(name)
            for i in range(36):
                a = self.angle - i * 0.04
                cr.set_source_rgba(*fg, 0.30 * (1 - i / 36))
                cr.move_to(cx, cy)
                cr.arc_negative(cx, cy, R * RINGS[2], a, a - 0.04)
                cr.close_path()
                cr.fill()
            cr.set_source_rgb(*fg)
            cr.set_line_width(1.5)
            cr.move_to(cx, cy)
            cr.line_to(cx + math.cos(self.angle) * R * RINGS[2], cy + math.sin(self.angle) * R * RINGS[2])
            cr.stroke()
            self.flashes = [(s_, t) for s_, t in self.flashes if now - t < 3]
            for sec, t in self.flashes:
                i = SECTORS.index(sec)
                cr.set_source_rgba(*crit, 1 - (now - t) / 3)
                cr.set_line_width(4)
                cr.new_sub_path()
                cr.arc(cx, cy, R * RINGS[2] + 2, self.sector_angle(i, 0), self.sector_angle(i, 1))
                cr.stroke()
            for b in self.blips:
                a, x, y = self.pos(b, cx, cy, R)
                b["x"], b["y"] = x, y
                glow = max(0.25, 1 - ((self.angle - a) % (2 * math.pi)) / (2 * math.pi))
                age = now - self.seen.get(b["key"], 0.0)
                if b["leak"]:
                    cr.set_source_rgba(*crit, glow)
                    cr.move_to(x, y - 4); cr.line_to(x + 4, y); cr.line_to(x, y + 4); cr.line_to(x - 4, y)
                    cr.close_path()
                    cr.fill()
                    ph = (now * 1.5) % 1.0
                    cr.set_source_rgba(*crit, 1 - ph)
                    cr.set_line_width(1)
                    cr.new_sub_path()
                    cr.arc(x, y, 5 + 8 * ph, 0, 2 * math.pi)
                    cr.stroke()
                else:
                    col = warn if b["underlay"] else fg
                    low = b["cls"] in ("LOCAL", "LAN")
                    cr.set_source_rgba(*col, glow * (0.55 if low else 1.0))
                    cr.rectangle(x - 2, y - 2, 4, 4)
                    cr.fill()
                if age < 6:
                    cr.set_source_rgba(*warn, 1 - age / 6)
                    cr.set_line_width(1)
                    cr.new_sub_path()
                    cr.arc(x, y, 3 + 12 * age / 6, 0, 2 * math.pi)
                    cr.stroke()

    class ThreatDial(Gtk.DrawingArea):
        """Cadran analogique 0-100 : CALM / PROBED / HOSTILE (aiguille amortie)."""

        def __init__(self):
            super().__init__()
            self.set_size_request(-1, 156)
            self.target = self.value = 0.0
            self.level, self.sub = "NO SENSOR", ""
            self.connect("draw", self.on_draw)
            GLib.timeout_add(40, self.tick)

        def set_state(self, score, level, sub):
            self.target, self.level, self.sub = float(score), level, sub

        def tick(self):
            self.value += (self.target - self.value) * 0.12
            self.queue_draw()
            return True

        def on_draw(self, w, cr):
            W, H = w.get_allocated_width(), w.get_allocated_height()
            cx, cy = W / 2, H - 50
            R = max(20, min(W / 2 - 16, H - 66))
            fg, dim, warn, crit = rgb(COL["fg"]), rgb(COL["dim"]), rgb(COL["warn"]), rgb(COL["crit"])
            cr.set_source_rgba(*rgb(COL["bg"]), BG_ALPHA[0] * 0.8)
            cr.paint()
            zones = ((0, 15, fg), (15, 45, warn), (45, 100, crit))
            cr.set_line_width(9)
            for lo, hi, col in zones:
                active = lo <= self.value < hi or (hi == 100 and self.value >= 100)
                cr.set_source_rgba(*col, 0.95 if active else 0.30)
                cr.new_sub_path()
                cr.arc(cx, cy, R, math.pi + math.pi * lo / 100, math.pi + math.pi * hi / 100)
                cr.stroke()
            cr.set_line_width(1)
            cr.set_source_rgb(*dim)
            for t in range(0, 101, 10):
                a = math.pi + math.pi * t / 100
                r0 = R - (13 if t % 50 == 0 else 9)
                cr.move_to(cx + math.cos(a) * r0, cy + math.sin(a) * r0)
                cr.line_to(cx + math.cos(a) * (R - 5), cy + math.sin(a) * (R - 5))
            cr.stroke()
            cr.select_font_face("DejaVu Sans Mono", 0, 0)
            cr.set_font_size(8)
            for t in (0, 50, 100):
                a = math.pi + math.pi * t / 100
                cr.move_to(cx + math.cos(a) * (R + 11) - 5, cy + math.sin(a) * (R + 11) + 3)
                cr.show_text(str(t))
            lvl_col = {"CALM": fg, "PROBED": warn, "HOSTILE": crit}.get(self.level, dim)
            a = math.pi + math.pi * max(0.0, min(100.0, self.value)) / 100
            cr.set_source_rgb(*lvl_col)
            cr.set_line_width(2)
            cr.move_to(cx, cy)
            cr.line_to(cx + math.cos(a) * (R - 4), cy + math.sin(a) * (R - 4))
            cr.stroke()
            cr.new_sub_path()
            cr.arc(cx, cy, 5, 0, 2 * math.pi)
            cr.fill()
            if self.level == "HOSTILE":
                ph = (time.monotonic() * 1.5) % 1.0
                cr.set_source_rgba(*crit, 1 - ph)
                cr.set_line_width(2)
                cr.rectangle(1, 1, W - 2, H - 2)
                cr.stroke()
            cr.set_source_rgb(*lvl_col)
            cr.set_font_size(15)
            ext = cr.text_extents(self.level)
            cr.move_to(cx - ext[2] / 2, cy + 24)
            cr.show_text(self.level)
            cr.set_source_rgb(*dim)
            cr.set_font_size(9)
            ext = cr.text_extents(self.sub)
            cr.move_to(cx - ext[2] / 2, cy + 40)
            cr.show_text(self.sub)

    return WireBar, Spark, Radar, ThreatDial


CSS_BODY = """
window { background-color: @bg; }
window.popup { background-color: @popbg; }
* { font-family: "DejaVu Sans Mono", monospace; font-size: 12px; color: @fg; }
.panel { border: 1px solid @fg; background-color: @panel; padding: 8px; border-radius: 0; }
.ptitle { font-weight: bold; letter-spacing: 1px; border-bottom: 1px dashed @dim; padding-bottom: 3px; margin-bottom: 6px; }
.dim { color: @dim; }
.warn { color: @warn; }
.crit { color: @crit; }
.ok { color: @fg; }
.big { font-size: 15px; font-weight: bold; }
button { background-image: none; background-color: transparent; border: 1px solid @fg; border-radius: 0; box-shadow: none; text-shadow: none; padding: 5px 12px; }
button:hover { background-color: @fg; }
treeview, treeview.view { background-color: @bg; color: @fg; }
treeview.view:selected { background-color: @panel; }
treeview header button { background-image: none; background-color: @panel; border: 1px solid @dim; border-radius: 0; padding: 3px 6px; }
entry { background-image: none; background-color: transparent; border: 1px solid @fg; border-radius: 0; box-shadow: none; caret-color: @fg; padding: 4px 6px; }
button:hover label { color: @bg; }
button.active { background-color: @fg; }
button.active label { color: @bg; font-weight: bold; }
button:disabled { opacity: 0.35; }
scrolledwindow { border: 1px solid @dim; }
textview, textview text { background-color: transparent; color: @fg; }
combobox button { padding: 4px 8px; }
"""


WIDGET_CSS = """
window.deckwidget { background-color: transparent; }
.deckwidget label { text-shadow: 0 0 4px rgba(0,0,0,0.95), 0 0 2px rgba(0,0,0,0.95); }
.deckwidget * { font-size: 11px; }
.panel { padding: 5px 7px; }
.ptitle { margin-bottom: 2px; padding-bottom: 1px; }
"""


def panel_insets():
    """Marges réservées par la barre des tâches (GTK sous XWayland ne les voit pas). KDE Plasma uniquement ;
    ailleurs, ou en cas d'échec : aucune marge."""
    ins = {"top": 0, "bottom": 0, "left": 0, "right": 0}
    for tool in ("qdbus6", "qdbus", "qdbus-qt6"):
        if shutil.which(tool):
            out = sh([tool, "org.kde.plasmashell", "/PlasmaShell", "org.kde.PlasmaShell.evaluateScript",
                      'var a=panels(); for (var i=0;i<a.length;i++){print("PANEL "+a[i].location+" "+a[i].height+" "+a[i].floating)}'],
                     timeout=3)
            for line in out.splitlines():
                m = re.match(r"PANEL (top|bottom|left|right) (\d+) (true|false)", line.strip())
                if m:
                    ins[m.group(1)] = max(ins[m.group(1)], int(m.group(2)) + (10 if m.group(3) == "true" else 0))
            break
    return ins


def hex_rgba(hexstr, alpha):
    r, g, b = (int(c * 255) for c in rgb(hexstr))
    return "rgba(%d,%d,%d,%.2f)" % (r, g, b, alpha)


def main():
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gtk, Gdk, GLib

    WireBar, Spark, Radar, ThreatDial = build_widgets()

    def fmt_rate(b):
        for unit in ("B/s", "KB/s", "MB/s"):
            if b < 1024:
                return "%.0f %s" % (b, unit)
            b /= 1024
        return "%.1f GB/s" % b

    def fmt_up(s):
        d, r = divmod(s, 86400)
        h, r = divmod(r, 3600)
        return "%dd %02dh %02dm" % (d, h, r // 60)

    class Deck(Gtk.Window):
        def __init__(self, widget=False):
            super().__init__(title="SONAR DECK // WIREFRAME")
            self.is_widget = widget
            if widget:
                self.get_style_context().add_class("deckwidget")
            self.wcfg = load_widget_cfg()
            if widget:
                self.set_default_size(800, 10)
            else:
                mon = Gdk.Display.get_default().get_primary_monitor() or Gdk.Display.get_default().get_monitor(0)
                wa = mon.get_workarea()
                self.set_default_size(min(1760, wa.width - 40), min(1060, wa.height - 90))
            self.palette = "P1"
            self.busy = False
            self.mode_ok = {"direct": True, "vpn": True, "tor": True}
            self.mod_ok_caps = True
            self.cur_mode = ""
            self.profiles = []
            self.provider = Gtk.CssProvider()
            Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), self.provider,
                                                     Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
            if widget:
                BG_ALPHA[0] = 0.0
                self.set_decorated(False)
                self.set_skip_taskbar_hint(True)
                self.set_skip_pager_hint(True)
                self.set_accept_focus(False)
                self.set_app_paintable(True)
                vis = Gdk.Screen.get_default().get_rgba_visual()
                if vis:
                    self.set_visual(vis)
                self.stick()
                self.set_keep_below(True)
                self.connect("realize", self.on_realize_widget)
            self.apply_css()
            self.build()
            self.connect("destroy", Gtk.main_quit)
            self.connect("key-press-event", self.on_key)
            self.collector = (DemoCollector if DEMO else Collector)(self.apply)
            self.collector.start()
            GLib.timeout_add_seconds(1, self.tick)

        # ---- thème
        def apply_css(self):
            pal = dict(COL)
            extra = ""
            if self.is_widget:
                pal["panel"] = hex_rgba(COL["panel"], 0.55)
                pal["bg"] = "transparent"
                extra = WIDGET_CSS
            pal["popbg"] = COL["bg"]                       # fenêtres secondaires : toujours opaques, même depuis le widget
            colors = "".join("@define-color %s %s;\n" % (k, v) for k, v in pal.items())
            self.provider.load_from_data((colors + CSS_BODY + extra).encode())

        def on_realize_widget(self, _w):
            self.update_input_shape()
            GLib.timeout_add_seconds(2, self.update_input_shape)   # suit les changements de taille / de panneaux

        def update_input_shape(self):
            """Widget transparent aux clics, SAUF sur les zones interactives (bouton P1/P3, radar)."""
            gw = self.get_window()
            if gw is None:
                return True
            region = cairo.Region()

            def walk(w):
                if isinstance(w, (Gtk.Button, Gtk.ComboBox)) or w is self.radar:
                    if w.get_mapped():
                        pos = w.translate_coordinates(self, 0, 0)
                        if pos:
                            region.union(cairo.Region(cairo.RectangleInt(pos[0], pos[1], w.get_allocated_width(), w.get_allocated_height())))
                elif isinstance(w, Gtk.Container):
                    w.foreach(walk)
            walk(self)
            gw.input_shape_combine_region(region, 0, 0)
            return True

        def fit_widget(self):
            """Compacte le widget et, s'il dépasse encore ~70 % de la hauteur de l'écran, masque les panneaux secondaires."""
            mon = Gdk.Display.get_default().get_primary_monitor() or Gdk.Display.get_default().get_monitor(0)
            self.insets = panel_insets()
            self.layout_widget()
            self.unmaximize()                          # KWin maximise la fenêtre si elle dépasse la zone utile à l'ouverture
            self.resize(800, 10)
            GLib.timeout_add(250, self.place_widget)
            return False

        def widget_limit(self):
            mon = Gdk.Display.get_default().get_primary_monitor() or Gdk.Display.get_default().get_monitor(0)
            g = mon.get_geometry()
            ins = getattr(self, "insets", None) or {"top": 0, "bottom": 0}
            return min(int(g.height * 0.92), g.height - ins["top"] - ins["bottom"] - 40)

        def layout_widget(self):
            """Affiche ce que l'utilisateur a choisi (réglages), puis masque les panneaux les moins importants tant que ça
            dépasse l'écran. Recalculé à chaque changement de contenu : le widget ne sort plus de l'écran."""
            cfg = getattr(self, "wcfg", None) or load_widget_cfg()
            d = self.last_d or {}
            mods_on = any(m["state"] == "activé" for m in d.get("modules", []))
            want = dict(cfg)
            want["modules"] = cfg["modules"] and mods_on

            def show(wn):
                self.shield_panel.set_visible(wn["shield"])
                for w in self.radar_parts:
                    w.set_visible(wn["radar"])
                for w in self.metric_parts:
                    w.set_visible(wn["metrics"])
                self.radar_panel.set_visible(wn["radar"] or wn["metrics"])
                self.threat_panel.set_visible(wn["threat"])
                self.mode_panel.set_visible(wn["mode"])
                self.route_panel.set_visible(wn["routing"])
                self.svc_panel.set_visible(wn["services"])
                self.mod_panel.set_visible(wn["modules"])
            show(want)
            limit = self.widget_limit()
            for k in WIDGET_TRIM:
                if self.get_preferred_height()[1] <= limit:
                    break
                if want[k]:
                    want[k] = False
                    show(want)
            self.widget_trimmed = [k for k in WIDGET_TRIM if (cfg[k] and (k != "modules" or mods_on)) and not want[k]]
            # alignement : le dernier panneau visible de la colonne centrale absorbe l'espace libre
            lastp = next((p for p, k in ((self.mod_panel, "modules"), (self.svc_panel, "services"), (self.route_panel, "routing")) if want[k]), None)
            for pnl in (self.route_panel, self.svc_panel, self.mod_panel):
                self.mid_col.child_set_property(pnl, "expand", pnl is lastp)
                self.mid_col.child_set_property(pnl, "fill", pnl is lastp)
            return False

        def relayout_if_needed(self):
            """Appelé à chaque rafraîchissement : si la hauteur voulue a changé, recompacte et replace."""
            before = self.get_preferred_height()[1]
            self.layout_widget()
            h = self.get_preferred_height()[1]
            if h != getattr(self, "_wh", None) or before != h:
                self._wh = h
                if not getattr(self, "_relay_pending", False):
                    self._relay_pending = True

                    def go():
                        self._relay_pending = False
                        self.unmaximize()
                        self.resize(800, 10)
                        GLib.timeout_add(250, self.place_widget)
                        return False
                    GLib.timeout_add(400, go)
            return False

        def show_widget_settings(self, *_):
            if getattr(self, "settings_win", None):
                self.settings_win.present()
                return
            w = Gtk.Window(title="RÉGLAGES DU WIDGET", transient_for=self)
            w.get_style_context().add_class("popup")
            w.set_keep_above(True)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            box.set_border_width(12)
            head = Gtk.Label(label="Choisissez ce que le widget affiche. Les changements s'appliquent tout de suite.", xalign=0)
            head.set_line_wrap(True)
            box.pack_start(head, False, False, 0)
            self.settings_note = Gtk.Label(xalign=0)
            self.settings_note.set_line_wrap(True)
            checks = {}

            def refresh_note():
                tr = [lbl for k, lbl, _d, _f in WIDGET_PARTS if k in getattr(self, "widget_trimmed", [])]
                self.settings_note.set_text(("Masqués automatiquement faute de place à l'écran : " + ", ".join(tr)) if tr else
                                            "Tout ce qui est coché tient à l'écran.")

            def toggled(btn, key):
                self.wcfg[key] = btn.get_active()
                save_widget_cfg(self.wcfg)
                self.relayout_if_needed()
                GLib.timeout_add(600, lambda: (refresh_note(), False)[1])
            for key, label, desc, _dflt in WIDGET_PARTS:
                cb = Gtk.CheckButton(label=label)
                cb.set_active(self.wcfg[key])
                cb.set_tooltip_text(desc)
                cb.connect("toggled", toggled, key)
                checks[key] = cb
                box.pack_start(cb, False, False, 0)
                dl = Gtk.Label(label="    " + desc, xalign=0)
                dl.get_style_context().add_class("dim")
                dl.set_line_wrap(True)
                box.pack_start(dl, False, False, 0)
            box.pack_start(self.settings_note, False, False, 6)

            def reset(_b):
                for k, _l, _d, dflt in WIDGET_PARTS:
                    checks[k].set_active(dflt)
            bar = Gtk.Box(spacing=8)
            rb = Gtk.Button(label="VALEURS PAR DÉFAUT")
            rb.connect("clicked", reset)
            cb2 = Gtk.Button(label="FERMER")
            cb2.connect("clicked", lambda *_: w.destroy())
            bar.pack_start(rb, False, False, 0)
            bar.pack_end(cb2, False, False, 0)
            box.pack_start(bar, False, False, 0)
            w.add(box)
            w.connect("key-press-event", lambda _w, e: w.destroy() if e.keyval == Gdk.KEY_Escape else False)
            w.connect("destroy", lambda *_: setattr(self, "settings_win", None))
            self.settings_win = w
            refresh_note()
            w.show_all()

        def place_widget(self):
            mon = Gdk.Display.get_default().get_primary_monitor() or Gdk.Display.get_default().get_monitor(0)
            geo = mon.get_geometry()
            w, _h = self.get_size()
            ins = getattr(self, "insets", None) or {"top": 0, "right": 0}
            x, y = geo.x + geo.width - w - 24 - ins["right"], geo.y + ins["top"] + 16
            self.move(x, y)
            gw = self.get_window()
            want = self.get_preferred_height()[1]
            if gw is not None and abs(gw.get_height() - want) > 4:      # le gestionnaire de fenêtres peut garder une hauteur obsolète
                gw.move_resize(x, y, w, want)
            return False

        def open_console(self, *_):
            """Ouvre la console complète (fenêtre) dans un processus séparé ; une seule à la fois."""
            proc = getattr(self, "console_proc", None)
            if proc is not None and proc.poll() is None:
                self.log_action("la console est déjà ouverte")
                return
            env = dict(os.environ)
            env.pop("GDK_BACKEND", None)                  # le widget force x11 ; la console utilise le backend natif
            try:
                self.console_proc = subprocess.Popen(
                    [sys.executable, os.path.abspath(__file__)] + (["--demo"] if DEMO else []),
                    env=env, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError as e:
                self.log_action("ouverture de la console impossible : %s" % e)

        def toggle_phosphor(self, *_):
            self.palette = "P3" if self.palette == "P1" else "P1"
            COL.update(PALETTES[self.palette])
            self.apply_css()
            self.queue_draw()

        # ---- construction
        @staticmethod
        def panel(title):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            box.get_style_context().add_class("panel")
            lbl = Gtk.Label(label=title, xalign=0)
            lbl.get_style_context().add_class("ptitle")
            box.pack_start(lbl, False, False, 0)
            return box

        @staticmethod
        def set_cls(widget, cls):
            ctx = widget.get_style_context()
            for c in ("ok", "warn", "crit", "dim"):
                ctx.remove_class(c)
            ctx.add_class(cls)

        def kv(self, box, key):
            row = Gtk.Box(spacing=8)
            k = Gtk.Label(label=key, xalign=0)
            v = Gtk.Label(label="--", xalign=1, selectable=True)
            v.set_ellipsize(3)
            row.pack_start(k, False, False, 0)
            row.pack_end(v, True, True, 0)
            box.pack_start(row, False, False, 1)
            self._last_row = row
            return v

        def metric(self, box, name, **kw):
            row = Gtk.Box()
            row.pack_start(Gtk.Label(label=name, xalign=0), True, True, 0)
            val = Gtk.Label(label="--", xalign=1)
            row.pack_end(val, False, False, 0)
            bar = WireBar(**kw)
            box.pack_start(row, False, False, 0)
            box.pack_start(bar, False, False, 3)
            return val, bar

        def text_area(self, height):
            sw = Gtk.ScrolledWindow()
            sw.set_min_content_height(height)
            sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            tv = Gtk.TextView(editable=False, cursor_visible=False, monospace=True)
            tv.set_wrap_mode(Gtk.WrapMode.NONE)
            sw.add(tv)
            return sw, tv.get_buffer(), tv

        def build(self):
            root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            root.set_border_width(10)
            if self.is_widget:
                self.add(root)
            else:                                   # la fenêtre ne dépasse jamais l'écran : défilement si besoin
                scroller = Gtk.ScrolledWindow()
                scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
                scroller.add(root)
                self.add(scroller)

            top = self.panel("")
            top.remove(top.get_children()[0])
            hb = Gtk.Box(spacing=10)
            title = Gtk.Label(label="[ SONAR DECK // WIREFRAME ]" + ("  — DEMO DATA" if DEMO else ""), xalign=0)
            title.get_style_context().add_class("big")
            self.clock = Gtk.Label(label="--:--:--")
            phos = self.phos = Gtk.Button(label="P1 / P3")
            phos.set_tooltip_text("Phosphore vert / ambre")
            phos.connect("clicked", self.toggle_phosphor)
            hb.pack_start(title, True, True, 0)
            hb.pack_end(phos, False, False, 0)
            self.console_btn = Gtk.Button(label="CONSOLE")
            self.console_btn.set_tooltip_text("Ouvrir la console complète (fenêtre)")
            self.console_btn.connect("clicked", self.open_console)
            hb.pack_end(self.console_btn, False, False, 0)
            self.cfg_btn = Gtk.Button(label="RÉGLAGES")
            self.cfg_btn.set_tooltip_text("Choisir ce que le widget affiche")
            self.cfg_btn.connect("clicked", self.show_widget_settings)
            hb.pack_end(self.cfg_btn, False, False, 0)
            hb.pack_end(self.clock, False, False, 8)
            top.pack_start(hb, False, False, 0)
            root.pack_start(top, False, False, 0)

            sp = self.shield_panel = self.panel("")
            sp.remove(sp.get_children()[0])
            self.shield_title = Gtk.Label(xalign=0)
            self.shield_title.set_use_markup(True)
            self.shield_sub = Gtk.Label(xalign=0)
            self.shield_sub.set_line_wrap(True)
            self.shield_sub.get_style_context().add_class("dim")
            self.shield_checks = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            sp.pack_start(self.shield_title, False, False, 0)
            sp.pack_start(self.shield_sub, False, False, 0)
            if not self.is_widget:
                sp.pack_start(self.shield_checks, False, False, 2)
            sp.set_tooltip_text("Verdict calculé d'après l'état local (tunnel, kill-switch, connexions observées, sortie Tor). "
                                "Il ne prouve pas l'anonymat absolu : un VPN sécurise, seul Tor anonymise.")
            root.pack_start(sp, False, False, 0)

            cols = Gtk.Box(spacing=8, homogeneous=False)
            root.pack_start(cols, True, True, 0)
            left = self.left_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            mid = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            left.set_size_request(320, -1)
            cols.pack_start(left, False, False, 0)
            cols.pack_start(mid, True, True, 0)
            self.mid_col = mid
            if self.is_widget:
                col3 = mid                          # le widget garde sa mise en page compacte
            else:
                col3 = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
                mid.set_size_request(400, -1)
                col3.set_size_request(380, -1)
                right.set_size_request(330, -1)
                cols.pack_start(col3, True, True, 0)
            cols.pack_start(right, True, True, 0)

            # -- gauche : radar + métriques
            p = self.panel("SONAR & PERIMETER SWEEP")
            self.radar_panel = p
            self.radar = Radar()
            self.radar.add_events(Gdk.EventMask.BUTTON_PRESS_MASK)
            self.radar.connect("button-press-event", lambda *_: self.show_radar_list())
            self.radar.set_tooltip_text("Clic : liste détaillée des connexions, par zone")
            p.pack_start(self.radar, False, False, 0)
            self.list_btn = Gtk.Button(label="LISTE DES CONNEXIONS  (clic sur le sonar)")
            self.list_btn.connect("clicked", lambda *_: self.show_radar_list())
            p.pack_start(self.list_btn, False, False, 2)
            self.radar_lbl = Gtk.Label(label="--", xalign=0)
            p.pack_start(self.radar_lbl, False, False, 0)
            self.leaks_seen = set()
            self.radar_parts = p.get_children()[1:]          # tout sauf le titre : radar, bouton, libellé
            n_before = len(p.get_children())
            self.m_cpu = self.metric(p, "CPU")
            self.m_load = self.metric(p, "LOAD 1M")
            self.m_ram = self.metric(p, "RAM USAGE")
            self.m_disk = self.metric(p, "DISK /", warn=80, crit=92)
            self.m_temp = self.metric(p, "TEMP", warn=70, crit=85)
            self.net_lbl = Gtk.Label(label="NET  rx -- / tx --", xalign=0)
            self.spark = Spark()
            p.pack_start(self.net_lbl, False, False, 0)
            p.pack_start(self.spark, False, False, 2)
            self.sys_lbl = Gtk.Label(label="UP --", xalign=0)
            p.pack_start(self.sys_lbl, False, False, 0)
            self.metric_parts = p.get_children()[n_before:]
            left.pack_start(p, True, True, 0)

            # -- milieu : menace + mode + identité + services
            p = self.panel("THREAT MONITOR // INTRUSION DIAL")
            self.threat_panel = p
            self.dial = ThreatDial()
            p.pack_start(self.dial, False, False, 0)
            sw, self.threat_buf, _ = self.text_area(74)
            self.threat_sw = sw
            p.pack_start(sw, False, False, 0)
            self.ir_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            self.ir_combo = Gtk.ComboBoxText()
            self.ir_combo.set_tooltip_text("Source suspecte (adresses vues par le capteur)")
            self.ir_box.pack_start(self.ir_combo, True, True, 0)
            for label, act, tip in (("BLOQUER 1h", "block", "Bloque l'entrant depuis cette adresse pendant 1 h (passerelle, DNS, Wazuh, NetBird, VPN jamais bloqués)"),
                                    ("CAPTURE 60s", "capture", "Capture les paquets échangés avec cette adresse (60 s)"),
                                    ("RAPPORT", "report", "Rapport complet : identification passive, chronologie, IOC, MITRE ATT&CK")):
                b = Gtk.Button(label=label)
                b.set_tooltip_text(tip)
                b.connect("clicked", self.on_incident, act)
                self.ir_box.pack_start(b, False, False, 0)
            p.pack_start(self.ir_box, False, False, 2)
            self.ir_ips = []
            self.exposed_lbl = Gtk.Label(label="PORTS EXPOSÉS : --", xalign=0)
            self.exposed_lbl.set_line_wrap(True)
            p.pack_start(self.exposed_lbl, False, False, 2)
            mid.pack_start(p, False, False, 0)
            self.scans_seen = set()

            p = self.panel("NETWORK MODE  (pkexec)")
            self.mode_panel = p
            row = Gtk.Box(spacing=6, homogeneous=True)
            self.mode_btns = {}
            for key, label in (("direct", "DIRECT"), ("vpn", "VPN"), ("tor", "TOR")):
                b = Gtk.Button(label=label)
                b.connect("clicked", self.on_mode, key)
                row.pack_start(b, True, True, 0)
                self.mode_btns[key] = b
            p.pack_start(row, False, False, 2)
            row2 = Gtk.Box(spacing=6)
            row2.pack_start(Gtk.Label(label="PROFIL", xalign=0), False, False, 0)
            self.combo = Gtk.ComboBoxText()
            row2.pack_start(self.combo, True, True, 0)
            self.newid_btn = Gtk.Button(label="NEW IDENTITY")
            self.newid_btn.connect("clicked", self.on_newid)
            row2.pack_start(self.newid_btn, False, False, 0)
            p.pack_start(row2, False, False, 2)
            self.busy_lbl = Gtk.Label(label="READY", xalign=0)
            p.pack_start(self.busy_lbl, False, False, 2)
            mid.pack_start(p, False, False, 0)

            p = self.panel("ROUTING & IDENTITY VECTOR")
            self.route_panel = p
            self.v_mode = self.kv(p, "MODE")
            self.v_ip = self.kv(p, "EXT IP")
            self.v_tor = self.kv(p, "TOR EXIT")
            self.v_iface = self.kv(p, "IFACE")
            self.v_wg = self.kv(p, "WIREGUARD")
            self.v_mesh = self.kv(p, "MESH")
            self.v_fw = self.kv(p, "FIREWALL")
            self.v_dns = self.kv(p, "DNS")
            self.v_ai = self.kv(p, "AI ENGINE")
            mid.pack_start(p, False, False, 0)

            p = self.panel("SERVICES  (détectés)")
            self.svc_panel, self.svc, self.svc_rows, self.svc_cur = p, {}, [], None
            self.svc_empty = Gtk.Label(label="aucun service surveillé détecté", xalign=0)
            self.svc_empty.get_style_context().add_class("dim")
            p.pack_start(self.svc_empty, False, False, 0)
            col3.pack_start(p, False, False, 0)

            p = self.panel("MODULES  (sonar-modules)")
            self.mod_panel, self.mod_rows, self.mod_cur = p, [], None
            self.mod_empty = Gtk.Label(label="bibliothèque de modules non installée (gui/install.sh)", xalign=0)
            self.mod_empty.get_style_context().add_class("dim")
            p.pack_start(self.mod_empty, False, False, 0)
            col3.pack_start(p, False, False, 0)

            # -- droite : sockets + action log
            p = self.panel("ACTIVE SOCKETS (ss -tupn)")
            sw, self.sock_buf, _ = self.text_area(200)
            p.pack_start(sw, True, True, 0)
            right.pack_start(p, True, True, 0)
            self.right_col = right

            p = self.panel("IA LOCALE  (Ollama · 127.0.0.1)")
            self.ai_panel, self.ai_busy, self.ai_hist, self.last_d, self.ai_models_cur = p, False, [], None, None
            self.ai_note = Gtk.Label(label="Ollama non détecté (facultatif)", xalign=0)
            self.ai_note.get_style_context().add_class("dim")
            p.pack_start(self.ai_note, False, False, 0)
            self.ai_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            top = Gtk.Box(spacing=6)
            self.ai_combo = Gtk.ComboBoxText()
            top.pack_start(self.ai_combo, True, True, 0)
            self.ai_threat_btn = Gtk.Button(label="ANALYSER LA MENACE")
            self.ai_threat_btn.set_tooltip_text("Envoie à l'IA LOCALE le contexte du cadran (sources, scans, ports exposés). Rien ne quitte la machine.")
            self.ai_threat_btn.connect("clicked", self.on_ai_threat)
            top.pack_start(self.ai_threat_btn, False, False, 0)
            term = Gtk.Button(label="TERMINAL")
            term.set_tooltip_text("Ouvre `ollama run` dans un terminal")
            term.connect("clicked", self.on_ai_terminal)
            top.pack_start(term, False, False, 0)
            self.ai_box.pack_start(top, False, False, 0)
            sw, self.ai_buf, self.ai_view = self.text_area(150)
            self.ai_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            self.ai_box.pack_start(sw, True, True, 0)
            row = Gtk.Box(spacing=6)
            self.ai_entry = Gtk.Entry()
            self.ai_entry.set_placeholder_text("Posez une question à l'IA locale…")
            self.ai_entry.connect("activate", self.on_ai_send)
            row.pack_start(self.ai_entry, True, True, 0)
            self.ai_send_btn = Gtk.Button(label="ENVOYER")
            self.ai_send_btn.connect("clicked", self.on_ai_send)
            row.pack_start(self.ai_send_btn, False, False, 0)
            self.ai_box.pack_start(row, False, False, 0)
            p.pack_start(self.ai_box, True, True, 0)
            col3.pack_start(p, True, True, 0)

            p = self.panel("ACTION LOG")
            sw, self.act_buf, self.act_view = self.text_area(120)
            p.pack_start(sw, True, True, 0)
            right.pack_start(p, True, True, 0)

            # -- bas : logs périmètre
            p = self.panel("KERNEL / PERIMETER LOG STREAM")
            sw, self.log_buf, _ = self.text_area(90)
            p.pack_start(sw, False, False, 0)
            root.pack_start(p, False, False, 0)
            self.log_panel = p

            self.log_action("console prête — Ctrl+P phosphore, Ctrl+Q quitter")

        # ---- événements
        def on_key(self, _w, ev):
            ctrl = ev.state & Gdk.ModifierType.CONTROL_MASK
            name = Gdk.keyval_name(ev.keyval)
            if ctrl and name in ("q", "Q"):
                Gtk.main_quit()
            elif ctrl and name in ("p", "P"):
                self.toggle_phosphor()
            elif ctrl and name in ("n", "N"):
                self.on_newid(None)
            return False

        def tick(self):
            self.clock.set_text("LOC " + time.strftime("%H:%M:%S"))
            return True

        def log_action(self, text):
            end = self.act_buf.get_end_iter()
            self.act_buf.insert(end, "[%s] %s\n" % (time.strftime("%H:%M:%S"), text))
            GLib.idle_add(lambda: self.act_view.scroll_to_iter(self.act_buf.get_end_iter(), 0, False, 0, 0) and False)

        def set_busy(self, busy, text="READY"):
            self.busy = busy
            self.busy_lbl.set_text(text)
            self.set_cls(self.busy_lbl, "warn" if busy else "dim")
            self.refresh_sensitivity()
            self.combo.set_sensitive(not busy and self.mode_ok.get("vpn", False))
            self.newid_btn.set_sensitive(not busy and self.cur_mode == "TOR")

        def refresh_sensitivity(self):
            for key, b in self.mode_btns.items():
                b.set_sensitive(not self.busy and self.mode_ok.get(key, False))

        def apply_caps(self, caps):
            """Désactive proprement (avec explication) ce dont les modules ne sont pas installés."""
            base = caps["helper"] and caps["polkit"]
            why_base = ("bascules indisponibles : " + ("helper sonar-mode absent (relancez gui/install.sh)" if not caps["helper"]
                                                        else "pkexec/polkit absent"))
            self.mode_ok = {
                "direct": base,
                "vpn": base and caps["kvpn"] and caps["profiles"],
                "tor": base and caps["tor"],
            }
            tips = {
                "direct": "" if self.mode_ok["direct"] else why_base,
                "vpn": "" if self.mode_ok["vpn"] else (why_base if not base else
                       "module VPN absent : installez deploy/sonar-deck-deploy.sh" if not caps["kvpn"] else
                       "aucun profil WireGuard : déposez un .conf dans ~/wg-profiles puis `sudo kvpn import`"),
                "tor": "" if self.mode_ok["tor"] else (why_base if not base else
                       "anonsurf introuvable (propre à Parrot OS) : le mode TOR n'est pas disponible"),
            }
            for key, b in self.mode_btns.items():
                b.set_tooltip_text(tips[key] or None)
            self.refresh_sensitivity()
            if not self.busy and not (self.mode_ok["vpn"] or self.mode_ok["tor"]):
                self.busy_lbl.set_text("SURVEILLANCE SEULE : aucun module VPN / Tor détecté")
                self.set_cls(self.busy_lbl, "dim")

        def rebuild_services(self, lst):
            for r in self.svc_rows:
                self.svc_panel.remove(r)
            self.svc, self.svc_rows, self.svc_cur = {}, [], lst
            for unit, label in lst:
                self.svc[unit] = self.kv(self.svc_panel, label)
                self.svc_rows.append(self._last_row)
                self._last_row.show_all()
            self.svc_empty.set_visible(not lst)

        # ---- liste du sonar (popup)
        def zone_key(self, b):
            return "LEAK" if b["leak"] else ZONE_OF.get(b["cls"], "EXPOSED")

        def show_radar_list(self):
            if getattr(self, "radar_win", None):
                self.radar_win.present()
                return
            w = Gtk.Window(title="SONAR // LISTE DES CONNEXIONS", transient_for=self)
            w.get_style_context().add_class("popup")
            w.set_keep_above(True)
            w.set_default_size(1000, 560)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            box.set_border_width(10)
            self.radar_legend = Gtk.Label(xalign=0)
            self.radar_legend.set_use_markup(True)
            self.radar_legend.set_line_wrap(True)
            box.pack_start(self.radar_legend, False, False, 0)
            note = Gtk.Label(label="Zones = anneaux du radar. SECURE : via tunnel VPN / mesh / Tor · LAN : réseau local · "
                                   "EXPOSED : directement vers Internet · FUITE : hors tunnel alors que le VPN est actif.", xalign=0)
            note.set_line_wrap(True)
            note.get_style_context().add_class("dim")
            box.pack_start(note, False, False, 0)
            self.radar_store = Gtk.ListStore(str, str, str, str, str, str, str)   # zone, process, peer, iface, service, note, couleur
            tv = Gtk.TreeView(model=self.radar_store)
            tv.set_headers_visible(True)
            tv.get_selection().set_mode(Gtk.SelectionMode.NONE)
            for i, title in enumerate(("ZONE", "PROCESSUS", "DESTINATION", "INTERFACE", "SERVICE", "NOTE")):
                r = Gtk.CellRendererText()
                col = Gtk.TreeViewColumn(title, r, text=i, foreground=6)
                col.set_resizable(True)
                col.set_sort_column_id(i)
                tv.append_column(col)
            sw = Gtk.ScrolledWindow()
            sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            sw.add(tv)
            box.pack_start(sw, True, True, 0)
            w.add(box)
            w.connect("key-press-event", lambda _w, e: w.destroy() if e.keyval == Gdk.KEY_Escape else False)
            w.connect("destroy", lambda *_: setattr(self, "radar_win", None))
            self.radar_win = w
            self.refresh_radar_list(self.last_d["blips"] if self.last_d else [])
            w.show_all()

        def refresh_radar_list(self, blips):
            if not getattr(self, "radar_win", None):
                return
            rows = sorted(blips, key=lambda b: (ZONES[self.zone_key(b)][2], b["proc"], b["peer"]))
            self.radar_store.clear()
            count = {k: 0 for k in ZONES}
            for b in rows:
                z = self.zone_key(b)
                count[z] += 1
                note = ("HORS TUNNEL : FUITE" if b["leak"] else "sous-couche NetBird" if b["underlay"] else
                        {"LOCAL": "boucle locale", "MESH": "mesh NetBird", "TUNNEL": "tunnel VPN", "TOR": "via Tor"}.get(b["cls"], ""))
                self.radar_store.append([ZONES[z][0], b["proc"] or "?", b["peer"], b["iface"], b["sector"], note, ZONES[z][1]])
            self.radar_legend.set_markup("   ".join('<span foreground="%s"><b>■ %s %d</b></span>' % (ZONES[k][1], ZONES[k][0], count[k])
                                                    for k in ("LEAK", "EXPOSED", "SECURE", "LAN")) +
                                         "      <span foreground='#888888'>%d connexion(s)</span>" % len(rows))

        # ---- IA locale (Ollama sur 127.0.0.1)
        def ai_append(self, text):
            self.ai_buf.insert(self.ai_buf.get_end_iter(), text)
            self.ai_view.scroll_mark_onscreen(self.ai_buf.get_insert())
            return False

        def ai_ask(self, question, shown=None):
            model = self.ai_combo.get_active_text()
            if self.ai_busy or not model:
                return
            if DEMO:
                self.ai_append("> %s\n(demo) IA désactivée.\n\n" % (shown or question)); return
            self.ai_busy = True
            self.ai_send_btn.set_sensitive(False)
            self.ai_threat_btn.set_sensitive(False)
            self.ai_append("> %s\n" % (shown or question))
            self.ai_hist.append({"role": "user", "content": question})
            msgs = [{"role": "system", "content": AI_SYSTEM}] + self.ai_hist[-6:]

            def work():
                reply = ""
                try:
                    req = urllib.request.Request(OLLAMA_URL + "/api/chat", method="POST",
                                                 headers={"Content-Type": "application/json"},
                                                 data=json.dumps({"model": model, "messages": msgs, "stream": True}).encode())
                    with NOPROXY.open(req, timeout=300) as r:
                        for line in r:
                            try:
                                j = json.loads(line)
                            except ValueError:
                                continue
                            tok = (j.get("message") or {}).get("content", "")
                            if tok:
                                reply += tok
                                GLib.idle_add(self.ai_append, tok)
                            if j.get("done") or len(reply) > 20000:
                                break
                except Exception as e:
                    GLib.idle_add(self.ai_append, "\n[erreur IA locale : %s]" % e)
                GLib.idle_add(self.ai_done, reply)

            threading.Thread(target=work, daemon=True).start()

        def ai_done(self, reply):
            if reply:
                self.ai_hist.append({"role": "assistant", "content": reply})
            self.ai_append("\n\n")
            self.ai_busy = False
            self.ai_send_btn.set_sensitive(True)
            self.ai_threat_btn.set_sensitive(True)
            return False

        def on_ai_send(self, _w):
            q = self.ai_entry.get_text().strip()
            if q:
                self.ai_entry.set_text("")
                self.ai_ask(q[:2000])

        def on_ai_threat(self, _b):
            d = self.last_d
            if not d or not d["threat"]["sensor"]:
                self.ai_append("(aucune donnée du capteur d'intrusion)\n\n"); return
            t = d["threat"]
            ctx = ("Niveau %s (score %d/100). Sondes entrantes : %d, sources : %d, échecs d'authentification : %d.\n"
                   "Sources de scan : %s\nTop sources :\n%s\nPorts exposés : %s\nMode réseau : %s\n"
                   "Explique ce qui se passe, évalue le risque, et dis-moi quoi faire (défensif uniquement)."
                   % (t["level"], t["score"], t["probes"], t["sources"], t["auth"], ", ".join(t["scans"]) or "aucune",
                      "\n".join(t["top"]) or "aucune", ", ".join(t["exposed"]) if isinstance(t["exposed"], list) else t["exposed"] or "aucun",
                      d["mode"]))
            self.ai_ask(ctx, shown="analyse de la situation (contexte du cadran)")

        def on_ai_terminal(self, _b):
            model = self.ai_combo.get_active_text() or ""
            term = shutil.which("konsole") or shutil.which("x-terminal-emulator") or shutil.which("xterm")
            if not term:
                self.log_action("aucun terminal trouvé : lancez `ollama run %s`" % model); return
            flag = "-e" if os.path.basename(term) != "gnome-terminal" else "--"
            subprocess.Popen([term, flag, "ollama", "run", model] if model else [term, flag, "ollama", "list"], start_new_session=True)

        def update_ai(self, d):
            models = d.get("ai_models", [])
            self.ai_panel.set_visible(not self.is_widget)
            self.ai_note.set_visible(not models)
            self.ai_box.set_visible(bool(models))
            if models != self.ai_models_cur:
                sel = self.ai_combo.get_active_text()
                self.ai_combo.remove_all()
                for m in models:
                    self.ai_combo.append_text(m)
                self.ai_combo.set_active(models.index(sel) if sel in models else (0 if models else -1))
                self.ai_models_cur = list(models)
            self.ai_note.set_text("Ollama installé mais aucun modèle : `ollama pull qwen2.5-coder:3b`" if d["ollama"] not in ("N/A",) else
                                  "Ollama non installé (facultatif) : relancez le déploiement avec SONAR_OLLAMA=yes")

        def rebuild_modules(self, mods):
            for r in self.mod_rows:
                self.mod_panel.remove(r)
            self.mod_rows, self.mod_cur = [], mods
            shown = [m for m in mods if m["state"] == "activé"] if self.is_widget else mods
            for m in shown:
                row = Gtk.Box(spacing=6)
                dot = {"activé": "● ", "disponible": "○ ", "indisponible": "· ", "invalide": "! "}.get(m["state"], "")
                lbl = Gtk.Label(label="%s%s" % (dot, m["name"].upper()), xalign=0)
                tip = m["title"] + ("\nmanque : " + ", ".join(m["missing"]) if m["missing"] and m["state"] == "indisponible" else "")
                self.set_cls(lbl, "ok" if m["state"] == "activé" else "dim")
                if m["state"] == "activé" and m.get("has_view", True):
                    eb = Gtk.EventBox()
                    eb.add(lbl)
                    eb.set_tooltip_text(tip + "\n(clic : santé et données du module)")
                    eb.connect("button-press-event", lambda _w, _e, mm=m: self.show_module(mm))
                    row.pack_start(eb, False, False, 0)
                else:
                    lbl.set_tooltip_text(tip)
                    row.pack_start(lbl, False, False, 0)
                st = Gtk.Label(label=m["status"] if m["state"] == "activé" else "", xalign=1)
                st.set_ellipsize(3)
                st.get_style_context().add_class("dim")
                row.pack_start(st, True, True, 0)
                if m["state"] == "activé" and m.get("has_view", True):
                    vb = Gtk.Button(label="VOIR")
                    vb.set_tooltip_text("Santé et données de ce module")
                    vb.connect("clicked", lambda _b, mm=m: self.show_module(mm))
                    row.pack_end(vb, False, False, 0)
                if not (self.is_widget and m["state"] == "activé"):      # widget compact : DÉSACTIVER est dans la fenêtre du module
                    act = "disable" if m["state"] == "activé" else "enable"
                    can = m["state"] in ("activé", "disponible") or (m["state"] == "indisponible" and bool(m["apt"]))
                    txt = "DÉSACTIVER" if act == "disable" else ("INSTALLER" if m["state"] == "indisponible" else "ACTIVER")
                    b = Gtk.Button(label=txt)
                    b.set_sensitive(can and self.mod_ok_caps)
                    b.set_tooltip_text(None if can else "dépendance manquante, aucun paquet apt connu : " + ", ".join(m["missing"]))
                    b.connect("clicked", self.on_module, m, act)
                    row.pack_end(b, False, False, 0)
                self.mod_panel.pack_start(row, False, False, 1)
                row.show_all()
                self.mod_rows.append(row)
            self.mod_empty.set_visible(not shown)

        # ---- fenêtre d'un module : santé (OK / ATTENTION / KO) + données
        def show_module(self, m):
            wins = self.__dict__.setdefault("mod_wins", {})
            if m["name"] in wins:
                wins[m["name"]]["win"].present()
                return
            w = Gtk.Window(title="MODULE // " + m["name"].upper(), transient_for=self)
            w.get_style_context().add_class("popup")
            w.set_keep_above(True)
            w.set_default_size(920, 640)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            box.set_border_width(10)
            head = Gtk.Label(xalign=0)
            head.set_use_markup(True)
            head.set_markup("<b>%s</b>" % GLib.markup_escape_text(m["title"]))
            box.pack_start(head, False, False, 0)
            summary = Gtk.Label(label="chargement…", xalign=0)
            box.pack_start(summary, False, False, 0)
            checks = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            box.pack_start(checks, False, False, 0)
            tv = Gtk.TextView()
            tv.set_editable(False)
            tv.set_cursor_visible(False)
            tv.set_monospace(True)
            tv.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            sw = Gtk.ScrolledWindow()
            sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            sw.add(tv)
            box.pack_start(sw, True, True, 0)
            bar = Gtk.Box(spacing=8)
            st = {"win": w, "checks": checks, "summary": summary, "buf": tv.get_buffer(), "busy": False, "m": m}
            refresh = Gtk.Button(label="RAFRAÎCHIR")
            refresh.connect("clicked", lambda _b: self.module_load(st))
            bar.pack_start(refresh, False, False, 0)
            st["btns"] = [refresh]
            if m.get("has_check"):
                cb = Gtk.Button(label=m.get("check_label") or "LANCER UN CONTRÔLE")
                cb.set_tooltip_text("Action à la demande (droits administrateur, peut durer plusieurs minutes)")
                cb.connect("clicked", lambda _b: self.module_check(st))
                bar.pack_start(cb, False, False, 0)
                st["btns"].append(cb)
            if m["state"] == "activé":
                dis = Gtk.Button(label="DÉSACTIVER")
                dis.set_sensitive(bool(self.mod_ok_caps))
                dis.set_tooltip_text("Désactiver ce module (authentification requise)")
                dis.connect("clicked", lambda _b: (w.destroy(), self.on_module(None, m, "disable")))
                bar.pack_start(dis, False, False, 0)
            hint = Gtk.Label(label="Échap : fermer", xalign=1)
            hint.get_style_context().add_class("dim")
            bar.pack_end(hint, True, True, 0)
            box.pack_start(bar, False, False, 0)
            w.add(box)
            w.connect("key-press-event", lambda _w, e: w.destroy() if e.keyval == Gdk.KEY_Escape else False)
            w.connect("destroy", lambda *_: wins.pop(m["name"], None))
            wins[m["name"]] = st
            w.show_all()
            self.module_load(st)

        def module_set_busy(self, st, busy):
            st["busy"] = busy
            for b in st["btns"]:
                b.set_sensitive(not busy)

        def module_load(self, st):
            if st["busy"]:
                return
            name = st["m"]["name"]
            self.module_set_busy(st, True)
            st["summary"].set_text("lecture en cours…")

            def work():
                if DEMO:
                    out, rc = DEMO_VIEW.get(name, "INFO données de démonstration"), 0
                else:
                    cmd = ["pkexec", VIEW_BIN, name] if shutil.which("pkexec") and os.path.exists(VIEW_BIN) else [MODULES_BIN, "view", name]
                    try:
                        p = subprocess.run(cmd, capture_output=True, text=True, timeout=70)
                        out, rc = p.stdout, p.returncode
                        if rc and not out:
                            out = p.stderr
                    except Exception as e:
                        out, rc = str(e), 1
                GLib.idle_add(self.module_render, st, out, rc)

            threading.Thread(target=work, daemon=True).start()

        def module_render(self, st, out, rc):
            if self.mod_wins.get(st["m"]["name"]) is not st:          # fenêtre fermée entre-temps
                return False
            for c in st["checks"].get_children():
                st["checks"].remove(c)
            levels, text = [], []
            for line in (out or "").splitlines():
                key, _, rest = line.partition(" ")
                if key in HEALTH and rest:
                    col, lab = HEALTH[key]
                    row = Gtk.Box(spacing=8)
                    chip = Gtk.Label()
                    chip.set_use_markup(True)
                    chip.set_markup('<span foreground="%s" weight="bold">[%s]</span>' % (col, lab))
                    msg = Gtk.Label(label=rest, xalign=0)
                    msg.set_line_wrap(True)
                    msg.set_selectable(True)
                    row.pack_start(chip, False, False, 0)
                    row.pack_start(msg, True, True, 0)
                    st["checks"].pack_start(row, False, False, 0)
                    levels.append(key)
                else:
                    text.append(line)
            st["checks"].show_all()
            if rc in (126, 127) and not levels:
                verdict, col = "authentification annulée ou refusée", "#ffb000"
            elif "KO" in levels:
                verdict, col = "PROBLÈME DÉTECTÉ", "#ff453a"
            elif "WARN" in levels:
                verdict, col = "À SURVEILLER", "#ffb000"
            elif levels:
                verdict, col = "EN BONNE SANTÉ", "#39ff14"
            else:
                verdict, col = "aucune information", "#4dd0e1"
            st["summary"].set_use_markup(True)
            st["summary"].set_markup('<span foreground="%s" weight="bold">● %s</span>' % (col, verdict))
            st["buf"].set_text("\n".join(text).strip() or ("(aucune donnée)" if not (rc in (126, 127)) else out.strip()))
            self.module_set_busy(st, False)
            return False

        def module_check(self, st):
            if st["busy"]:
                return
            m = st["m"]
            if not self.confirm("%s ?\n\nCette action s'exécute avec les droits administrateur et peut durer plusieurs minutes. "
                                "Le résultat s'affiche ici." % (m.get("check_label") or "Lancer le contrôle")):
                return
            self.module_set_busy(st, True)
            st["summary"].set_text("contrôle en cours… (ne fermez pas la fenêtre)")
            st["buf"].set_text("")

            def put(line):
                if self.mod_wins.get(m["name"]) is st:
                    st["buf"].insert(st["buf"].get_end_iter(), line)
                return False

            def work():
                rc = 1
                if DEMO:
                    GLib.idle_add(put, "(démo) contrôle simulé : rien n'est exécuté.\n")
                    rc = 0
                else:
                    try:
                        p = subprocess.Popen(["pkexec", MODULES_BIN, "check", m["name"]], stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT, text=True, errors="replace")
                        for line in p.stdout:
                            GLib.idle_add(put, line)
                        rc = p.wait()
                    except Exception as e:
                        GLib.idle_add(put, "erreur : %s\n" % e)
                    if rc in (126, 127):
                        GLib.idle_add(put, "authentification annulée ou refusée\n")
                GLib.idle_add(self.module_check_done, st)

            threading.Thread(target=work, daemon=True).start()

        def module_check_done(self, st):
            if self.mod_wins.get(st["m"]["name"]) is st:
                self.module_set_busy(st, False)
                self.module_load(st)
            return False

        def update_shield(self, d):
            lvl, title, sub, checks = secure_status(d)
            col = {"ok": "#39ff14", "warn": "#ffb000", "crit": "#ff453a"}[lvl]
            icon = {"ok": "■", "warn": "▲", "crit": "✖"}[lvl]          # forme + libellé en plus de la couleur
            size = "large" if self.is_widget else "x-large"
            self.shield_title.set_markup('<span foreground="%s" weight="bold" size="%s">%s %s</span>' % (col, size, icon, GLib.markup_escape_text(title)))
            self.shield_sub.set_text(sub)
            key = (lvl, title, tuple(checks))
            if key == getattr(self, "_shield_key", None) or self.is_widget:
                self._shield_key = key
                return
            self._shield_key = key
            for c in self.shield_checks.get_children():
                self.shield_checks.remove(c)
            for k, txt in checks:
                row = Gtk.Box(spacing=8)
                chip = Gtk.Label()
                chip.set_use_markup(True)
                chip.set_markup('<span foreground="%s" weight="bold">[%s]</span>' % HEALTH[k])
                row.pack_start(chip, False, False, 0)
                row.pack_start(Gtk.Label(label=txt, xalign=0), True, True, 0)
                self.shield_checks.pack_start(row, False, False, 0)
            self.shield_checks.show_all()

        def on_module(self, _b, m, act):
            if self.busy:
                return
            info = sh([MODULES_BIN, "info", m["name"]], timeout=10) or m["title"]
            verb = {"enable": "Activer", "disable": "Désactiver"}[act]
            extra = ("\n\nInstallera aussi (apt) : " + " ".join(m["apt"])) if act == "enable" and m["state"] == "indisponible" else ""
            if not self.confirm("%s le module « %s » ?\n\n%s%s" % (verb, m["name"], info[:900], extra)):
                return
            args = [act, m["name"], "-y"] + (["--install"] if act == "enable" and m["state"] == "indisponible" else [])
            self.run_action(args, "module %s %s" % (act, m["name"]), helper=MODULES_BIN)

        def confirm(self, text):
            dlg = Gtk.MessageDialog(transient_for=self, flags=0, message_type=Gtk.MessageType.WARNING,
                                    buttons=Gtk.ButtonsType.OK_CANCEL, text=text)
            dlg.get_style_context().add_class("popup")
            dlg.set_keep_above(True)
            ok = dlg.run() == Gtk.ResponseType.OK
            dlg.destroy()
            return ok

        def on_mode(self, _b, mode):
            if self.busy:
                return
            if mode == "direct":
                if not self.confirm("Passer en DIRECT coupe le VPN, Tor et le kill-switch.\nTon IP réelle sera exposée. Continuer ?"):
                    return
                self.run_action(["direct"], "bascule -> DIRECT")
            elif mode == "vpn":
                prof = self.combo.get_active_text()
                if not prof:
                    self.log_action("aucun profil WireGuard disponible (voir ~/wg-profiles + kvpn import)")
                    return
                self.run_action(["vpn", prof], "bascule -> VPN (%s)" % prof)
            else:
                self.run_action(["tor"], "bascule -> TOR (anonsurf)")

        def on_incident(self, _b, act):
            ip = self.ir_combo.get_active_text()
            if self.busy or not ip:
                self.log_action("aucune source sélectionnée" if not ip else "action en cours…")
                return
            if act == "block" and not self.confirm("Bloquer l'entrant depuis %s pendant 1 h ?\n(temporaire, non persistant ; une adresse peut être usurpée)" % ip):
                return
            args = {"block": ["block", ip, "--ttl", "1h", "--reason", "console"],
                    "capture": ["capture", ip, "--seconds", "60"], "report": ["report", ip]}[act]
            self.run_action(args, "incident %s %s" % (act, ip), helper=INCIDENT)

        def on_newid(self, _b):
            if not self.busy and self.cur_mode == "TOR":
                self.run_action(["newid"], "nouvelle identité Tor")

        def run_action(self, args, label, helper=MODE_HELPER):
            if DEMO:
                self.log_action("(demo) action ignorée : " + label)
                return
            if helper == MODE_HELPER and args and args[0] in ("vpn", "profiles") and os.path.exists(MODE_ARM_HELPER):
                helper = MODE_ARM_HELPER        # seules les actions qui arment la protection bénéficient de la fenêtre d'authentification
            self.set_busy(True, "WORKING: " + label)
            self.log_action("> " + label)

            def work():
                try:
                    p = subprocess.run(["pkexec", helper] + args, capture_output=True, text=True, timeout=240)
                    out, rc = (p.stdout + p.stderr).strip(), p.returncode
                except subprocess.TimeoutExpired:
                    out, rc = "délai dépassé (240 s)", 124
                except Exception as e:
                    out, rc = str(e), 1
                GLib.idle_add(self.action_done, out, rc)

            threading.Thread(target=work, daemon=True).start()

        def action_done(self, out, rc):
            for line in (out or "(aucune sortie)").splitlines()[-12:]:
                self.log_action("  " + line)
            if rc in (126, 127):
                self.log_action("authentification annulée ou refusée")
            self.log_action("terminé (rc=%d)" % rc if rc else "terminé : OK")
            self.set_busy(False, "READY" if rc == 0 else "LAST ACTION FAILED (rc=%d)" % rc)
            self.collector.force()
            return False

        # ---- mise à jour de l'affichage
        def apply(self, d):
            if "error" in d:
                self.log_action("télémétrie : " + d["error"])
                return False
            self.cur_mode = d["mode"]
            self.last_d = d
            self.update_ai(d)
            if self.is_widget:
                self.threat_sw.set_visible(bool(d["threat"]["top"]))          # liste des sources : seulement s'il y en a
                GLib.idle_add(self.relayout_if_needed)     # après la mise à jour des libellés : la hauteur a pu changer
            if self.is_widget and not getattr(self, "_shrunk", False):   # les panneaux masqués libèrent de la place : on recompacte
                self._shrunk = True
                for delay in (900, 2500, 5000):                     # répété : le gestionnaire de fenêtres peut ignorer le premier essai
                    GLib.timeout_add(delay, self.fit_widget)
            self.apply_caps(d["caps"])
            self.mod_ok_caps = d["caps"]["polkit"]
            if d["modules"] != self.mod_cur:
                self.rebuild_modules(d["modules"])
            self.ir_box.set_visible(d["caps"].get("incident", False) and d["threat"]["sensor"])
            if d["service_list"] != self.svc_cur:
                self.rebuild_services(d["service_list"])
            for key, b in self.mode_btns.items():
                ctx = b.get_style_context()
                (ctx.add_class if d["mode"].lower() == key else ctx.remove_class)("active")
            self.newid_btn.set_sensitive(not self.busy and d["mode"] == "TOR")
            if d["profiles"] != self.profiles:
                self.profiles = d["profiles"]
                self.combo.remove_all()
                for n in self.profiles:
                    self.combo.append_text(n)
                if self.profiles:
                    self.combo.set_active(0)
            if d["wg_iface"] and d["wg_iface"] in self.profiles and not self.busy:
                self.combo.set_active(self.profiles.index(d["wg_iface"]))

            self.v_mode.set_text(d["mode"])
            self.set_cls(self.v_mode, {"TOR": "ok", "VPN": "ok", "LOCKDOWN": "warn"}.get(d["mode"], "crit"))
            self.v_ip.set_text(d["ip"])
            self.set_cls(self.v_ip, "crit" if d["ip"] == "OFFLINE" else "ok")
            tor_txt = {True: "YES (exit Tor)", False: "NO", None: "UNKNOWN"}[d["is_tor"]]
            self.v_tor.set_text(tor_txt)
            self.set_cls(self.v_tor, "ok" if d["is_tor"] else "dim")
            self.v_iface.set_text(d["iface"])
            self.v_wg.set_text(d["wg"])
            self.set_cls(self.v_wg, "ok" if d["wg_up"] else "dim")
            self.v_mesh.set_text(d["mesh"] or "—")
            self.set_cls(self.v_mesh, "ok" if d["mesh"] else "dim")
            self.v_fw.set_text("KILL-SWITCH: ARMED" if d["fw_up"] else "KILL-SWITCH: OPEN")
            self.set_cls(self.v_fw, "ok" if d["fw_up"] else "warn")
            self.v_dns.set_text("%s (%s)" % (d["dns"], d["dns_state"]))
            self.update_shield(d)
            self.v_ai.set_text("OLLAMA: " + d["ollama"])
            self.set_cls(self.v_ai, "crit" if d["ollama"] == "DOWN" else "dim" if d["ollama"] == "N/A" else "ok")
            for unit, lbl in self.svc.items():
                st = d["services"].get(unit, "unknown")
                lbl.set_text(("● " if st == "active" else "○ ") + st.upper())
                self.set_cls(lbl, "ok" if st == "active" else "crit" if st == "failed" else "dim")

            self.m_cpu[0].set_text("%.0f%%" % d["cpu"]); self.m_cpu[1].set_pct(d["cpu"])
            lp = min(100.0, d["load1"] / d["cores"] * 100)
            self.m_load[0].set_text("%.2f / %d cores" % (d["load1"], d["cores"])); self.m_load[1].set_pct(lp)
            self.m_ram[0].set_text("%.1f%% (%.1fG)" % (d["mem_pct"], d["mem_gb"])); self.m_ram[1].set_pct(d["mem_pct"])
            self.m_disk[0].set_text("%.0f%%" % d["disk_pct"]); self.m_disk[1].set_pct(d["disk_pct"])
            if d["temp"] is None:
                self.m_temp[0].set_text("N/A"); self.m_temp[1].set_pct(0)
            else:
                self.m_temp[0].set_text("%.0f°C" % d["temp"]); self.m_temp[1].set_pct(d["temp"])
            self.net_lbl.set_text("NET  rx %s / tx %s" % (fmt_rate(d["rx"]), fmt_rate(d["tx"])))
            self.spark.push(d["rx"], d["tx"])
            self.sys_lbl.set_text("UP %s | swap %.0f%%" % (fmt_up(d["uptime"]), d["swap_pct"]))

            self.sock_buf.set_text("\n".join(d["conns"]) or "[NO ACTIVE SOCKETS]")
            self.log_buf.set_text("\n".join(d["logs"]))
            t = d["threat"]
            if not t["sensor"]:
                self.dial.set_state(0, "NO SENSOR", "sudo gui/install.sh")
                self.threat_buf.set_text("capteur d'intrusion absent (service sonar-events)")
            else:
                self.dial.set_state(t["score"], t["level"], "PROBES %d | SRC %d | AUTH %d | SCAN %d" % (
                    t["probes"], t["sources"], t["auth"], len(t["scans"])))
                self.threat_buf.set_text("\n".join(t["top"]) or "[AUCUNE SONDE ENTRANTE - 5 min]")
                if t["ips"] != self.ir_ips:
                    sel = self.ir_combo.get_active_text()
                    self.ir_combo.remove_all()
                    for ip in t["ips"]:
                        self.ir_combo.append_text(ip)
                    self.ir_combo.set_active(t["ips"].index(sel) if sel in t["ips"] else (0 if t["ips"] else -1))
                    self.ir_ips = list(t["ips"])
                for ip in t["scans"]:
                    if ip not in self.scans_seen:
                        self.scans_seen.add(ip)
                        self.log_action("!! SCAN DE PORTS depuis %s" % ip)
                self.scans_seen &= set(t["scans"])
            ex = t["exposed"]
            self.exposed_lbl.set_text("PORTS EXPOSÉS : " + (" ".join(ex[:10]) or "aucun") + (" +%d" % (len(ex) - 10) if len(ex) > 10 else ""))
            self.set_cls(self.exposed_lbl, "warn" if any(x.startswith("tcp/") for x in ex) else "ok")
            self.radar.set_blips(d["blips"])
            self.refresh_radar_list(d["blips"])
            for sec in d["drops"]:
                self.radar.flash(sec)
            n = {"sec": 0, "lan": 0, "exp": 0, "leak": 0}
            for b in d["blips"]:
                if b["leak"]:
                    n["leak"] += 1
                    if b["key"] not in self.leaks_seen:
                        self.leaks_seen.add(b["key"])
                        self.log_action("!! FUITE : %s -> %s (hors tunnel, via %s)" % (b["proc"] or "?", b["peer"], b["iface"]))
                if b["cls"] in ("TUNNEL", "MESH", "TOR"):
                    n["sec"] += 1
                elif b["cls"] in ("LAN", "LOCAL"):
                    n["lan"] += 1
                else:
                    n["exp"] += 1
            self.leaks_seen &= {b["key"] for b in d["blips"] if b["leak"]}
            self.radar_lbl.set_text("SECURE %d | LAN %d | EXPOSED %d | FUITES %d" % (n["sec"], n["lan"], n["exp"], n["leak"]))
            self.set_cls(self.radar_lbl, "crit" if n["leak"] else "ok")
            return False

    widget = "--widget" in sys.argv
    win = Deck(widget=widget)
    win.show_all()
    if not widget:
        win.console_btn.hide()
        win.console_btn.set_no_show_all(True)
        win.cfg_btn.hide()
        win.cfg_btn.set_no_show_all(True)
    if "--screenshot" in sys.argv:                  # rendu direct de la fenêtre (docs), indépendant du focus
        out = sys.argv[sys.argv.index("--screenshot") + 1]

        def shot():
            w, h = win.get_allocated_width(), win.get_allocated_height()
            surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, w, h)
            win.draw(cairo.Context(surf))
            surf.write_to_png(out)
            Gtk.main_quit()
            return False
        GLib.timeout_add(7000, shot)
        if "--screenshot-module" in sys.argv:
            mi = sys.argv.index("--screenshot-module")
            mname, mout = sys.argv[mi + 1], sys.argv[mi + 2]

            def shot_mod():
                mm = next(x for x in win.last_d["modules"] if x["name"] == mname)
                win.show_module(mm)
                mw = win.mod_wins[mname]["win"]
                mw.resize(900, 520)

                def grab_m():
                    w2, h2 = mw.get_allocated_width(), mw.get_allocated_height()
                    s2 = cairo.ImageSurface(cairo.FORMAT_ARGB32, w2, h2)
                    mw.draw(cairo.Context(s2))
                    s2.write_to_png(mout)
                    return False
                GLib.timeout_add(1200, grab_m)
                return False
            GLib.timeout_add(3500, shot_mod)
        if "--screenshot-settings" in sys.argv:
            sout = sys.argv[sys.argv.index("--screenshot-settings") + 1]

            def shot_set():
                win.show_widget_settings()
                sw_ = win.settings_win

                def grab_s():
                    w2, h2 = sw_.get_allocated_width(), sw_.get_allocated_height()
                    s2 = cairo.ImageSurface(cairo.FORMAT_ARGB32, w2, h2)
                    sw_.draw(cairo.Context(s2))
                    s2.write_to_png(sout)
                    return False
                GLib.timeout_add(1000, grab_s)
                return False
            GLib.timeout_add(3500, shot_set)
        if "--screenshot-list" in sys.argv:
            lout = sys.argv[sys.argv.index("--screenshot-list") + 1]

            def shot_list():
                win.show_radar_list()
                rw = win.radar_win
                rw.resize(1000, 480)

                def grab():
                    w2, h2 = rw.get_allocated_width(), rw.get_allocated_height()
                    s2 = cairo.ImageSurface(cairo.FORMAT_ARGB32, w2, h2)
                    rw.draw(cairo.Context(s2))
                    s2.write_to_png(lout)
                    return False
                GLib.timeout_add(800, grab)
                return False
            GLib.timeout_add(6000, shot_list)
    if widget:
        win.mode_panel.get_parent().remove(win.mode_panel)        # le sélecteur de mode passe sous le radar
        win.left_col.pack_start(win.mode_panel, False, False, 0)
        win.mode_panel.show_all()
        for part in (win.right_col, win.log_panel, win.ai_panel, win.threat_sw):   # masqués dès le départ : la fenêtre naît compacte
            part.hide()
        win.resize(800, 10)
        GLib.timeout_add(600, win.place_widget)
    Gtk.main()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        c = Collector(lambda d: None)
        c.collect()
        time.sleep(1)
        out = c.collect()
        time.sleep(7)
        out = c.collect()
        print(json.dumps(out, indent=1, ensure_ascii=False))
    else:
        main()
