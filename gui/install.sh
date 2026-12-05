#!/usr/bin/env bash
# Installe SONAR DECK : console GTK + widget bureau + helper root sonar-mode
# + capteur d'intrusion (sonar-events, sonar-watch) + politique polkit.
# Usage : sudo ./install.sh            (autostart du widget inclus)
#         sudo NO_AUTOSTART=1 ./install.sh
set -euo pipefail

[ "$EUID" -eq 0 ] || { echo "Lance avec sudo : sudo $0" >&2; exit 1; }
U="${SONAR_USER:-${SUDO_USER:-}}"
[ -n "$U" ] && [ "$U" != root ] || { echo "Lance via sudo depuis ton compte (ou SONAR_USER=<compte>)." >&2; exit 1; }
G="$(id -gn "$U")"
HOME_DIR="$(getent passwd "$U" | cut -d: -f6)"
SRC="$(cd "$(dirname "$0")" && pwd)"

for f in sonar-mode sonar-events sonar-deck-gui.py watch.nft local.sonardeck.mode.policy; do
    [ -f "$SRC/$f" ] || { echo "Fichier manquant : $SRC/$f" >&2; exit 1; }
done
for c in /usr/local/bin/kvpn /usr/bin/anonsurf /usr/bin/jq /usr/bin/pkexec; do
    [ -x "$c" ] || { echo "Prérequis manquant : $c (déploiement terminé ?)" >&2; exit 1; }
done
NFT="$(command -v nft)" || { echo "nft introuvable." >&2; exit 1; }
python3 -c "import gi; gi.require_version('Gtk','3.0'); from gi.repository import Gtk" 2>/dev/null \
    || { echo "GTK3 pour Python absent : apt install python3-gi gir1.2-gtk-3.0 python3-gi-cairo" >&2; exit 1; }

# --- validations avant toute installation
bash -n "$SRC/sonar-mode"
python3 -I -m py_compile "$SRC/sonar-deck-gui.py" "$SRC/sonar-events"; rm -rf "$SRC/__pycache__"
"$NFT" -c -f "$SRC/watch.nft" || { echo "watch.nft invalide." >&2; exit 1; }

# --- helper root + polkit
install -m 755 -o root -g root "$SRC/sonar-mode" /usr/local/bin/sonar-mode
install -m 755 -o root -g root "$SRC/sonar-events" /usr/local/bin/sonar-events
install -m 644 -o root -g root "$SRC/local.sonardeck.mode.policy" /usr/share/polkit-1/actions/local.sonardeck.mode.policy

# --- capteur d'intrusion : table nft passive + extracteur d'événements
install -d -m 755 -o root -g root /etc/sonar-deck
install -m 644 -o root -g root "$SRC/watch.nft" /etc/sonar-deck/watch.nft

cat > /etc/systemd/system/sonar-watch.service <<UNIT
[Unit]
Description=SONAR DECK sonde d'intrusion passive (nftables, table inet sonar_watch)
DefaultDependencies=no
Wants=network-pre.target
After=nftables.service
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NFT -f /etc/sonar-deck/watch.nft
ExecReload=$NFT -f /etc/sonar-deck/watch.nft
ExecStop=-$NFT delete table inet sonar_watch

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/sonar-events.service <<UNIT
[Unit]
Description=SONAR DECK extracteur d'événements de sécurité (journal -> /run/sonar-deck/events.log)
After=systemd-journald.service

[Service]
ExecStart=/usr/bin/python3 -I /usr/local/bin/sonar-events
Restart=always
RestartSec=3
RuntimeDirectory=sonar-deck
RuntimeDirectoryMode=0755
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/run/sonar-deck

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable sonar-watch.service sonar-events.service >/dev/null 2>&1
systemctl restart sonar-watch.service sonar-events.service

# --- console + widget (fichiers utilisateur)
BIN="$HOME_DIR/.local/bin"; APPS="$HOME_DIR/.local/share/applications"; AUTO="$HOME_DIR/.config/autostart"
runuser -u "$U" -- mkdir -p "$BIN" "$APPS" "$AUTO"
install -m 755 -o "$U" -g "$G" "$SRC/sonar-deck-gui.py" "$BIN/sonar-deck-gui.py"

cat > "$APPS/sonar-deck.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=SONAR DECK
Comment=SONAR DECK // WIREFRAME — console (VPN / Tor / kill-switch / intrusions)
Exec=/usr/bin/python3 $BIN/sonar-deck-gui.py
Icon=network-vpn
Terminal=false
Categories=Network;System;Security;
DESK

cat > "$APPS/sonar-deck-widget.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=SONAR DECK (widget bureau)
Comment=Widget transparent en fond de bureau
Exec=/usr/bin/python3 $BIN/sonar-deck-gui.py --widget
Icon=network-vpn
Terminal=false
Categories=Network;System;Security;
DESK
chown "$U:$G" "$APPS/sonar-deck.desktop" "$APPS/sonar-deck-widget.desktop"
chmod 644 "$APPS/sonar-deck.desktop" "$APPS/sonar-deck-widget.desktop"

if [ "${NO_AUTOSTART:-0}" != "1" ]; then
    cat > "$AUTO/sonar-deck-widget.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=SONAR DECK widget
Exec=sh -c 'sleep 8; exec /usr/bin/python3 $BIN/sonar-deck-gui.py --widget'
Terminal=false
X-GNOME-Autostart-enabled=true
DESK
    chown "$U:$G" "$AUTO/sonar-deck-widget.desktop"
    chmod 644 "$AUTO/sonar-deck-widget.desktop"
    echo "Autostart : widget lancé à l'ouverture de session (retrait : rm $AUTO/sonar-deck-widget.desktop)"
fi

/usr/local/bin/sonar-mode profiles
sleep 1
echo
echo "Capteurs      : sonar-watch=$(systemctl is-active sonar-watch) sonar-events=$(systemctl is-active sonar-events)"
echo "Profils       : $(paste -sd' ' /etc/sonar-deck/profiles.list 2>/dev/null)"
echo "Console       : menu -> SONAR DECK, ou python3 $BIN/sonar-deck-gui.py"
echo "Widget bureau : python3 $BIN/sonar-deck-gui.py --widget   (arrêt : pkill -f 'sonar-deck-gui.py --widget')"
