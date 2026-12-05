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

for f in sonar-mode sonar-events sonar-module-view sonar-deck-gui.py watch.nft local.sonardeck.mode.policy; do
    [ -f "$SRC/$f" ] || { echo "Fichier manquant : $SRC/$f" >&2; exit 1; }
done
# --- composants OPTIONNELS : leur absence réduit les fonctions, jamais l'installation
HAVE_KVPN=0; HAVE_TOR=0; HAVE_NFT=0; HAVE_POLKIT=0
[ -x /usr/local/bin/kvpn ] && HAVE_KVPN=1
command -v anonsurf >/dev/null 2>&1 && HAVE_TOR=1
NFT="$(command -v nft || true)"; [ -n "$NFT" ] && HAVE_NFT=1
command -v pkexec >/dev/null 2>&1 && HAVE_POLKIT=1
echo "Composants détectés :"
echo "  module VPN / kill-switch (kvpn) : $([ $HAVE_KVPN = 1 ] && echo oui || echo "non  -> bouton VPN désactivé (installez deploy/sonar-deck-deploy.sh pour l'activer)")"
echo "  anonsurf (mode TOR)             : $([ $HAVE_TOR = 1 ] && echo oui || echo "non  -> bouton TOR désactivé (propre à Parrot OS ; facultatif)")"
echo "  nftables (sonde d'intrusion)    : $([ $HAVE_NFT = 1 ] && echo oui || echo "non  -> pas de détection de sondes entrantes (échecs d'authentification toujours suivis)")"
echo "  polkit / pkexec (bascules)      : $([ $HAVE_POLKIT = 1 ] && echo oui || echo "non  -> console en lecture seule (les bascules exigent pkexec)")"
echo "  (Wazuh, NetBird, Ollama, Proton... : détectés à l'exécution, jamais requis)"
echo
python3 -c "import gi; gi.require_version('Gtk','3.0'); from gi.repository import Gtk" 2>/dev/null \
    || { echo "GTK3 pour Python absent : apt install python3-gi gir1.2-gtk-3.0 python3-gi-cairo" >&2; exit 1; }

# --- validations avant toute installation
bash -n "$SRC/sonar-mode"; bash -n "$SRC/sonar-mode-arm"
python3 -I -m py_compile "$SRC/sonar-deck-gui.py" "$SRC/sonar-events"; rm -rf "$SRC/__pycache__"
if [ "$HAVE_NFT" = 1 ]; then "$NFT" -c -f "$SRC/watch.nft" || { echo "watch.nft invalide." >&2; exit 1; }; fi

# --- helper root + polkit
install -m 755 -o root -g root "$SRC/sonar-mode" /usr/local/bin/sonar-mode
install -m 755 -o root -g root "$SRC/sonar-mode-arm" /usr/local/bin/sonar-mode-arm
install -m 755 -o root -g root "$SRC/sonar-events" /usr/local/bin/sonar-events
if [ "$HAVE_POLKIT" = 1 ]; then
    install -d -m 755 /usr/share/polkit-1/actions
    install -m 644 -o root -g root "$SRC/local.sonardeck.mode.policy" /usr/share/polkit-1/actions/local.sonardeck.mode.policy
fi

# --- capteur d'intrusion : table nft passive + extracteur d'événements
# --- bibliothèque de modules activables (sonar-modules)
install -m 755 -o root -g root "$SRC/sonar-modules" /usr/local/bin/sonar-modules
install -m 755 -o root -g root "$SRC/sonar-module-view" /usr/local/bin/sonar-module-view
install -m 755 -o root -g root "$SRC/sonar-incident" /usr/local/bin/sonar-incident
rm -rf /usr/local/share/sonar-deck/modules
install -d -m 755 -o root -g root /usr/local/share/sonar-deck
cp -a "$SRC/../modules" /usr/local/share/sonar-deck/modules
chown -R root:root /usr/local/share/sonar-deck
chmod -R go-w /usr/local/share/sonar-deck   # le contrôle de confiance refuse tout ce qui est inscriptible par le groupe (umask 002 du dépôt)
find /usr/local/share/sonar-deck -type d -exec chmod 755 {} +
install -d -m 755 -o root -g root /etc/sonar-deck/modules.d
install -d -m 755 -o root -g root /etc/sonar-deck
if [ "$HAVE_NFT" = 1 ]; then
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
fi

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
systemctl enable sonar-events.service >/dev/null 2>&1
systemctl restart sonar-events.service
if [ "$HAVE_NFT" = 1 ]; then
    systemctl enable sonar-watch.service >/dev/null 2>&1
    systemctl restart sonar-watch.service
fi

# --- console + widget (fichiers utilisateur)
BIN="$HOME_DIR/.local/bin"; APPS="$HOME_DIR/.local/share/applications"; AUTO="$HOME_DIR/.config/autostart"
runuser -u "$U" -- mkdir -p "$BIN" "$APPS" "$AUTO"
install -m 755 -o "$U" -g "$G" "$SRC/sonar-deck-gui.py" "$BIN/sonar-deck-gui.py"

# Exec= d'un fichier .desktop : un argument contenant espace, apostrophe, $, ` ou \ doit être entre guillemets
# doubles avec ces caractères échappés (spéc. freedesktop), puis % doublé. Sinon un $HOME exotique casse le lanceur.
desk_quote() { local a=$1; a=${a//\\/\\\\\\\\}; a=${a//\"/\\\\\"}; a=${a//\`/\\\\\`}; a=${a//\$/\\\\\$}; a=${a//%/%%}; printf '"%s"' "$a"; }
GUI_Q="$(desk_quote "$BIN/sonar-deck-gui.py")"
START_Q="$(desk_quote "$BIN/sonar-deck-widget-start")"

cat > "$APPS/sonar-deck.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=SONAR DECK
Comment=SONAR DECK // WIREFRAME — console (VPN / Tor / kill-switch / intrusions)
Exec=/usr/bin/python3 $GUI_Q
Icon=network-vpn
Terminal=false
Categories=Network;System;Security;
DESK

cat > "$APPS/sonar-deck-widget.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=SONAR DECK (widget bureau)
Comment=Widget transparent en fond de bureau
Exec=/usr/bin/python3 $GUI_Q --widget
Icon=network-vpn
Terminal=false
Categories=Network;System;Security;
DESK
chown "$U:$G" "$APPS/sonar-deck.desktop" "$APPS/sonar-deck-widget.desktop"
chmod 644 "$APPS/sonar-deck.desktop" "$APPS/sonar-deck-widget.desktop"

if [ "${NO_AUTOSTART:-0}" != "1" ]; then
    # lanceur sans chemin en dur : aucun échappement de $HOME nécessaire côté shell
    cat > "$BIN/sonar-deck-widget-start" <<'LAUNCH'
#!/bin/sh
sleep 8
exec /usr/bin/python3 "$(dirname "$0")/sonar-deck-gui.py" --widget
LAUNCH
    chown "$U:$G" "$BIN/sonar-deck-widget-start"; chmod 755 "$BIN/sonar-deck-widget-start"
    cat > "$AUTO/sonar-deck-widget.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=SONAR DECK widget
Exec=$START_Q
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
# --- choix des modules facultatifs (menu interactif, ou SONAR_MODULES=a,b ; SONAR_MODULES=none pour passer)
if [ -x /usr/local/bin/sonar-modules ]; then
    if [ -n "${SONAR_MODULES:-}" ]; then
        [ "$SONAR_MODULES" = none ] || /usr/local/bin/sonar-modules wizard --select "$SONAR_MODULES" || true
    elif [ -t 0 ] && [ -t 1 ]; then
        echo; echo "=== Modules facultatifs ==="
        /usr/local/bin/sonar-modules wizard || true
    else
        echo "Modules facultatifs : non interactif — voir « sonar-modules wizard » ou SONAR_MODULES=a,b"
    fi
fi
echo "Capteurs      : sonar-watch=$(systemctl is-active sonar-watch 2>/dev/null || true) sonar-events=$(systemctl is-active sonar-events 2>/dev/null || true)"
echo "Profils       : $(paste -sd' ' /etc/sonar-deck/profiles.list 2>/dev/null)"
echo "Console       : menu -> SONAR DECK, ou python3 $BIN/sonar-deck-gui.py"
echo "Widget bureau : python3 $BIN/sonar-deck-gui.py --widget   (arrêt : pkill -f 'sonar-deck-gui.py --widget')"
