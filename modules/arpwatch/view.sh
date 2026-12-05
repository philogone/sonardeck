#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet arpwatch.service && ok "service actif" || { ko "service arrêté"; why arpwatch; }
N="$(cat /var/lib/arpwatch/*.dat 2>/dev/null | wc -l)"
[ "$N" -gt 0 ] && ok "$N appareil(s) connu(s) sur le réseau" || warn "aucun appareil enregistré pour l'instant (ou base illisible)"
echo; echo "== Derniers évènements"; journalctl -u arpwatch -n 15 --no-pager -o cat 2>/dev/null | cut -c1-180
echo; echo "== Appareils (MAC · IP)"; cat /var/lib/arpwatch/*.dat 2>/dev/null | awk '{print $1, $2}' | head -20
