<p align="center">
  <img src="docs/assets/banner.svg" alt="SONAR DECK // WIREFRAME — retro-wireframe security deck" width="100%">
</p>

<p align="center">
  <a href="README.md">Français</a> · <b>English</b>
</p>

# SONAR DECK // WIREFRAME

**Turn a Linux workstation into a bunker: armored doors (VPN kill-switch, exclusive network modes) and security cameras (connection radar, intrusion dial, desktop widget), all in a retro wireframe / CRT terminal look.**

> **In one sentence:** SONAR DECK is the **security dashboard of a Linux desktop** (Debian, Ubuntu, Parrot…). It does not replace specialised tools: it **gathers and drives them** in one view so non-experts can protect themselves quickly. See the [honest comparison](docs/comparison.md) (French) for what we do and what others do better. It is not an antivirus, an application firewall, a SIEM or a VPN provider.

SONAR DECK is a set of scripts and a desktop UI for **Debian, Ubuntu and derivatives (including Parrot OS)** that:

- drives your **WireGuard** profiles behind an **nftables kill-switch** (nothing leaves outside the tunnel);
- switches with one click between three **mutually exclusive** modes: `DIRECT`, `VPN`, `TOR` (through [anonsurf](https://gitlab.com/parrotsec/anonsurf));
- shows a **radar** that places every connection by protection level and flags **leaks** outside the tunnel;
- watches for **intrusion attempts** (probes, port scans, authentication failures) on an **analog dial**;
- runs as a **transparent desktop widget**, conky / BGInfo style;
- **works with or without** [NetBird](https://netbird.io), [Wazuh](https://wazuh.com), [Ollama](https://ollama.com), [anonsurf](https://gitlab.com/parrotsec/anonsurf) or a VPN: **no third-party tool is required**. Whatever is installed is detected and shown; whatever is missing is simply hidden or greyed out.

> **Status: beta.** Tested on Parrot OS 7.4 (Debian 13 base), KDE Plasma 6 / Wayland only. TOR mode alongside NetBird is not validated yet — see [Known limitations](#known-limitations). Test reports are very welcome.

<p align="center">
  <img src="docs/assets/console.png" alt="SONAR DECK console (demo data)" width="860">
  <br><sub>Console in <code>--demo</code> mode: every value shown is synthetic (documentation-reserved addresses).</sub>
</p>

## Features

| Area | What it does |
|---|---|
| **VPN kill-switch** | Dedicated nftables table `sonar_fw`, output policy `drop`. Only the `wg*` tunnel, the LAN, DHCP and the exact WireGuard `Endpoint` IP:port pass. DNS (53/853) is blocked outside the tunnel — no DNS leak. |
| **`kvpn` CLI** | `list`, `import`, `up`, `down`, `status`, `fw on/off/status`, `check`. Imports `.conf` files, normalizes interface names, extracts endpoint ports automatically. |
| **Exclusive modes** | `DIRECT` / `VPN` / `TOR`: enabling one cleanly stops the others. Privilege elevation through `pkexec` (polkit) with strictly validated arguments. |
| **Connection radar** | Radius = protection level (`LAN` / `SECURE` / `EXPOSED`), angle = service type. Connections leaving **outside the tunnel** while the VPN is up are flagged red (leak). |
| **Intrusion dial** | 0–100 score: `CALM` / `PROBED` / `HOSTILE`. Detects inbound probes, port scans, authentication failures; lists sources and **exposed listening ports**. |
| **Desktop widget** | Transparent, borderless, below all windows, **interactive on its buttons only** (`CONSOLE` opens the full window, modes, incident response, modules, radar list); clicks elsewhere are meant to pass through to the desktop (compositor-dependent, verify on yours), started at login. |
| **Web dashboard** | `http://127.0.0.1:8787` (loopback only), same look, zero dependencies. |
| **Local AI** | [Ollama](https://ollama.com) bound to `127.0.0.1:11434`, model sized to RAM (`qwen2.5-coder:7b` or `:3b`). |
| **Reliable deployment** | Verified steps, detailed log, backups, retry / skip / abort prompts, final report. |

## Modules and dependencies

Every third-party piece is detected at runtime; its absence disables *only* the matching feature, with an explanation — never a blocking error.

| Component | Required? | Without it |
|---|---|---|
| Python 3 + GTK3 | for the console / widget | the web dashboard (stdlib only) still works |
| `systemd` | yes | unsupported |
| `nftables` | for the intrusion sensor and kill-switch | no inbound-probe detection (auth failures still tracked) |
| **WireGuard VPN**: *any* provider (Proton, Mullvad, IVPN, your own server…) | only for `VPN` mode and the kill-switch | `VPN` button greyed out; radar, dial and widget work the same |
| [anonsurf](https://gitlab.com/parrotsec/anonsurf) (Parrot OS) | only for `TOR` mode | `TOR` button greyed out |
| `polkit` / `pkexec` | for mode switches | **read-only** console |
| NetBird | no | auto-detected; no rule added if absent |
| Wazuh | no | its service row only appears if installed |
| Ollama | no | install is offered, never forced; shown as `N/A` |
| Internet access for the exit IP | no | `SONAR_NO_EXTIP=1`; two services are tried in turn |
| `apt` (Debian/Ubuntu/Parrot) | for `deploy/` only | `gui/install.sh` does not use `apt`; install `nftables` and `wireguard-tools` by hand |

**Your own services:** list them in `~/.config/sonar-deck/services.conf` (one `unit LABEL` per line, e.g. `suricata SURICATA`) to show them in the *Services* panel.

## Module library

The [`modules/`](modules/) folder holds **optional modules**. Each one wraps a proven security tool and declares exactly what it reads, writes and contacts in a TOML manifest. Nothing is enabled without a confirmation that shows this.

```bash
sonar-modules list                          # unavailable / available / enabled
sonar-modules info crowdsec                 # manifest, risk, what is touched
sudo sonar-modules enable lynis             # shows what will be touched, asks to confirm
sudo sonar-modules enable fail2ban --install   # also installs the apt package
sudo sonar-modules disable lynis
```

**Risk levels:** `passive` = read-only · `local` = changes this machine (firewall rules, a service, files) · `audit` = sends packets, only to this machine. The install menu also ranks each module **RECOMMENDED**, **USEFUL** or **ADVANCED**.

| Module | Level | Risk | What it does |
|---|---|---|---|
| `crowdsec` | RECOMMENDED | local | Detects brute-force and scans, **blocks automatically** through nftables, applies a community threat list ([CrowdSec](https://www.crowdsec.net)). Shares signal metadata with CrowdSec: explicit consent is asked, opt-out documented (`sonar-modules info crowdsec`). |
| `fail2ban` | USEFUL | local | Temporarily bans IPs that fail to authenticate. Redundant with CrowdSec, which does more. |
| `ufw` | RECOMMENDED | passive | Shows the UFW firewall state. |
| `suricata` | ADVANCED | passive | Shows the IDS state; its alerts feed the dial. Suricata itself needs its own setup (rules, interface). |
| `auditd` · `arpwatch` | USEFUL | passive | Audit daemon state; new IP/MAC devices on the LAN. |
| `incident` | RECOMMENDED | local | BLOCK / CAPTURE / REPORT buttons: temporary block with safeguards, source-limited capture, passive identification (reverse DNS, whois), JSON/MD/HTML report with MITRE ATT&CK. **No hack-back.** |
| `opencanary` | USEFUL | local | **Decoys** ([OpenCanary](https://github.com/thinkst/opencanary)): fake SSH (2222), Telnet (2323), FTP (2121). Nobody legitimate touches them, so any hit is a reliable intrusion signal. Isolated Python env, unprivileged service. |
| `opensnitch` | USEFUL | local | **Application firewall**: allow or deny outgoing connections per program ([OpenSnitch](https://github.com/evilsocket/opensnitch)). No binary is downloaded automatically. |
| `lynis` · `nmap-self` | USEFUL · ADVANCED | passive · audit | Hardening score; open ports of **this** machine only. |
| `apparmor` | RECOMMENDED | passive | Confinement state. |
| `rkhunter` · `chkrootkit` · `clamav` · `aide` | USEFUL / ADVANCED | passive | Last rootkit check, tool presence, antivirus and signature state, integrity database presence. |

Each module has a **health** window (OK / WARNING / FAIL with the cause) in the console and the widget. To write your own, copy [`modules/_template`](modules/_template); CI validates the manifest.

## Install

| Your need | Commands |
|---|---|
| **Monitoring only** (radar, intrusion dial, widget) — no VPN, nothing else | `sudo ./gui/install.sh` |
| **VPN + kill-switch**, no AI, no web dashboard | `SONAR_OLLAMA=no SONAR_WEB=no sudo -E ./deploy/sonar-deck-deploy.sh` then `sudo ./gui/install.sh` |
| **Web dashboard** without a VPN | `SONAR_VPN=no sudo -E ./deploy/sonar-deck-deploy.sh` |
| **Everything** | `SONAR_OLLAMA=yes sudo -E ./deploy/sonar-deck-deploy.sh` then `sudo ./gui/install.sh` |

Step by step, full install:

```bash
git clone https://github.com/philogone/sonardeck.git
cd sonardeck

# 1. (for VPN mode) put your WireGuard profiles in ~/wg-profiles/ — any provider
mkdir -p ~/wg-profiles && chmod 700 ~/wg-profiles
cp ~/Downloads/*.conf ~/wg-profiles/

# 2. System deployment, WITHOUT arming the kill-switch (recommended first run)
SONAR_ARM_FW=no sudo -E ./deploy/sonar-deck-deploy.sh

# 3. Desktop UI + intrusion sensors + widget at login
sudo ./gui/install.sh        # NO_AUTOSTART=1 to skip the login widget
```

Then arm the kill-switch **after** the VPN is up (no lockout):

```bash
sudo kvpn up <profile>
sudo kvpn fw on
sudo kvpn check
```

**Strictly required:** systemd, and `python3-gi gir1.2-gtk-3.0 python3-gi-cairo` for the desktop UI. Everything else is optional — see [Modules and dependencies](#modules-and-dependencies). The transparent widget needs a compositor (on Wayland it runs through XWayland).

## Usage

```text
kvpn list | import [dir] | up <profile> | down | status | fw on|off|status|render | check
python3 ~/.local/bin/sonar-deck-gui.py [--widget | --demo | --selftest | --screenshot FILE.png]
```

Shortcuts: `Ctrl+P` green/amber phosphor, `Ctrl+N` new Tor identity, `Ctrl+Q` quit.

| Mode | Effect | Kill-switch |
|---|---|---|
| **DIRECT** | Stops VPN and Tor. **No protection.** Asks for confirmation. | disarmed |
| **VPN** | Stops Tor, brings up the chosen WireGuard profile, arms the kill-switch. | **armed** |
| **TOR** | Stops the VPN, pauses the kill-switch, runs `anonsurf start`. | paused |

### Radar and dial

- **Radar:** the class of a connection comes from the interface that owns its *local address*. In VPN mode, an `EXPOSED` connection is a pulsing red diamond (**leak**). NetBird's underlay traffic is shown in amber and is not counted as a leak. A ring marks each new connection; a red flash on the rim marks a blocked packet or an inbound probe.
- **Dial:** `score = min(100, 2.5 × Σ weight(probes) + 35 if scan + min(30, 10 × auth failures))` over a 5-minute window. Weights: TCP closed port 3.0, TCP listening 1.5, UDP closed 2.0, UDP listening 0.3, ICMP 1.0. A *scan* is one source hitting ≥ 6 distinct ports within 60 s. Levels: `CALM` < 15 ≤ `PROBED` < 45 ≤ `HOSTILE`.
- **Sensors:** `sonar_watch` (passive nftables table logging new inbound connections) and `sonar-events` (root service exporting only security events to `/run/sonar-deck/events.log`, so your user does not need access to the whole journal).

<p align="center"><img src="docs/assets/dial.png" alt="CALM / PROBED / HOSTILE dial" width="380"></p>

## Kill-switch and NetBird

The firewall lives in its **own table** (`inet sonar_fw`) and never runs `flush ruleset`, so NetBird, Docker and `wg-quick` rules are untouched. When NetBird is detected, the firewall allows the mesh interface (`wt0`), NetBird's WireGuard listen port, STUN `3478/udp`, and the management hosts found in `/etc/netbird/config.json` or `/etc/sonar-deck/netbird-hosts`. See [`docs/kill-switch.md`](docs/kill-switch.md).

## Security and privacy

- Web dashboard and Ollama bind to `127.0.0.1` only; the dashboard checks the `Host` header and sends a strict CSP.
- **No telemetry.** The only external request is exit-IP detection (`check.torproject.org` for the console, `api.ipify.org` for the web dashboard); disable it with `SONAR_NO_EXTIP=1`.
- The console runs unprivileged; only mode switches go through `pkexec` → `sonar-mode`, which validates its arguments.
- `/run/sonar-deck/events.log` is **world-readable** and may contain source addresses and authentication-failure lines (including user names). Restrict it on multi-user machines.
- WireGuard profiles hold private keys (installed `root:root 600`). `PostUp`/`PreUp` hooks run as **root** through `wg-quick`; the deploy script warns about them.

Report vulnerabilities as described in [`SECURITY.md`](SECURITY.md).

## Known limitations

- **TOR mode + NetBird / Wazuh** (only if you use them) is unvalidated; the mesh may drop while in TOR mode. `DIRECT` restores the normal state.
- **Hostname endpoints:** with the kill-switch armed and the VPN down, DNS is blocked; resolve before arming (Proton profiles use IPs).
- The intrusion sensor only sees *inbound connections to this host*; it is an indicator, not an IDS. It is rate-limited and may be noisy on hostile networks.
- Leak detection is not possible in TOR mode (transparent redirection).
- Widget tested on KDE Plasma only (the taskbar position is read over D-Bus; on other desktops the widget ignores the panel and may overlap it). IPv6 is handled but less tested than IPv4.

## Roadmap

- **Incident-response modules** (`incident`, `opencanary`) — shipped as beta: temporary block with safeguards (never gateway, DNS, Wazuh, NetBird, VPN endpoints), packet capture, decoy services via the established [OpenCanary](https://github.com/thinkst/opencanary) (instead of a home-made honeypot), passive identification (reverse DNS, whois) and a JSON/Markdown/HTML report with MITRE ATT&CK mapping; see `sonar-incident --help` and `sonar-modules info incident`. *Out of scope by design:* any offensive action against a third party ("hack back").
- **Security audit of the code:** passes 1 (gui, deployment) and 2 (`opencanary` and `crowdsec` modules), internal reviews, **done**, see [`docs/security-audit.md`](docs/security-audit.md) (13 findings fixed, residual risks listed, in French); guard-rail tests run in CI. Next: an **independent reviewer** before any stable release.
- **`identity` module** (planned): random MAC and no DHCP hostname via NetworkManager (reversible), plus an "identity" check in the console (MAC, hostname, timezone/locale vs exit IP, IPv6, DNS). Explicit limit: it does not hide accounts or the browser fingerprint.
- Validate TOR mode alongside a NetBird mesh; more desktop environments for the widget.

## Uninstall

```bash
sudo ./uninstall.sh            # services, rules, binaries, user files
sudo ./uninstall.sh --purge    # also logs and state
```

WireGuard profiles, Ollama and its models, installed packages, anonsurf and NetBird are left untouched.

## Documentation

[`docs/security-audit.md`](docs/security-audit.md) · [`docs/architecture.md`](docs/architecture.md) · [`docs/kill-switch.md`](docs/kill-switch.md) · [`docs/threat-monitor.md`](docs/threat-monitor.md) · [`docs/troubleshooting.md`](docs/troubleshooting.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md)

## License

MIT — see [`LICENSE`](LICENSE). SONAR DECK is **not affiliated** with WireGuard, Parrot OS, Tor, NetBird, Wazuh, Ollama or any VPN provider; trademarks belong to their owners.

> **Disclaimer.** Provided **without warranty**. A software kill-switch can have gaps; verify leaks yourself (`sudo kvpn check`) before relying on it for sensitive use.
