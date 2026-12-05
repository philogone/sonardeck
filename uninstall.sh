#!/usr/bin/env bash
# Désinstalle SONAR DECK : services, règles nftables, binaires, fichiers utilisateur.
# Usage : sudo ./uninstall.sh [--purge]
#   --purge : supprime aussi l'état utilisateur (~/.local/state/sonar-deck : journaux de déploiement)
# NE TOUCHE PAS : /etc/wireguard (vos profils), Ollama et ses modèles, les paquets, anonsurf, NetBird.
set -u

[ "${EUID:-$(id -u)}" -eq 0 ] || { echo "Lance avec sudo : sudo $0" >&2; exit 1; }
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

U="${SONAR_USER:-${SUDO_USER:-}}"
HOME_DIR=""
if [ -n "$U" ] && [ "$U" != root ] && id "$U" >/dev/null 2>&1; then
    HOME_DIR="$(getent passwd "$U" | cut -d: -f6)"
fi

say() { printf '[uninstall] %s\n' "$*"; }

say "arrêt et désactivation des services..."
for unit in sonar-opencanary sonar-honeypot sonar-deck sonar-events sonar-watch sonar-fw; do
    systemctl disable --now "$unit.service" >/dev/null 2>&1 || true
done

say "suppression des tables nftables (sonar_fw, sonar_watch)..."
nft delete table inet sonar_fw 2>/dev/null || true
nft delete table inet sonar_watch 2>/dev/null || true
nft delete table inet sonar_ir 2>/dev/null || true

say "suppression des unités et binaires..."
rm -f /etc/systemd/system/sonar-fw.service /etc/systemd/system/sonar-watch.service \
      /etc/systemd/system/sonar-events.service /etc/systemd/system/sonar-deck.service \
      /etc/systemd/system/sonar-honeypot.service /etc/systemd/system/sonar-opencanary.service
rm -f /usr/local/bin/kvpn /usr/local/bin/sonar-mode /usr/local/bin/sonar-mode-arm /usr/local/bin/sonar-events /usr/local/bin/sonar-modules /usr/local/bin/sonar-module-view \
      /usr/local/bin/sonar-incident /usr/local/bin/sonar-honeypot
rm -rf /usr/local/share/sonar-deck /opt/sonar-deck /etc/opencanaryd
rm -f /usr/share/polkit-1/actions/local.sonardeck.mode.policy
rm -rf /etc/sonar-deck /run/sonar-deck /run/sonar-mode.lock
systemctl daemon-reload

if [ -n "$HOME_DIR" ]; then
    say "suppression des fichiers utilisateur ($U)..."
    pkill -u "$U" -f 'sonar-deck-gui.py' 2>/dev/null || true
    rm -f "$HOME_DIR/.local/bin/sonar-deck.py" "$HOME_DIR/.local/bin/sonar-deck-gui.py"
    rm -f "$HOME_DIR/.local/share/applications/sonar-deck.desktop" \
          "$HOME_DIR/.local/share/applications/sonar-deck-widget.desktop" \
          "$HOME_DIR/.config/autostart/sonar-deck-widget.desktop"
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$HOME_DIR/.local/state/sonar-deck"
        say "état utilisateur supprimé (--purge)."
    fi
else
    say "utilisateur non déterminé : fichiers du home non traités (SONAR_USER=<compte> pour les cibler)."
fi

say "conservés : /etc/wireguard, Ollama (service et modèles), paquets, anonsurf, NetBird, /var/backups/sonar-deck."
say "l'override Ollama /etc/systemd/system/ollama.service.d/override.conf est conservé (retirez-le à la main si besoin)."
say "terminé."
