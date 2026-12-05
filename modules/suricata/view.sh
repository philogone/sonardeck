#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

if systemctl is-active --quiet suricata.service; then ok "service actif"; else ko "service arrêté (voir la cause ci-dessous ; si « règles » : bouton METTRE À JOUR LES RÈGLES)"; DOWN=suricata; fi
R=/var/lib/suricata/rules/suricata.rules
if [ -s "$R" ]; then ok "$(grep -c '^alert' "$R") règles chargées"; else
    if command -v suricata-update >/dev/null 2>&1; then ko "aucune règle : sudo suricata-update (ou le bouton METTRE À JOUR LES RÈGLES)"; else ko "aucune règle, et « suricata-update » n'est pas installé : sudo apt install suricata-update"; fi
fi
IF="$(sed -n '/^af-packet:/,/^[a-z]/{s/.*interface: *//p}' /etc/suricata/suricata.yaml 2>/dev/null | head -1)"
if [ -n "$IF" ]; then
    if ip link show "$IF" >/dev/null 2>&1; then ok "interface écoutée : $IF"; else ko "interface « $IF » introuvable sur cette machine : corrigez af-packet dans /etc/suricata/suricata.yaml, par ex. interface : $(ip -o route show default 2>/dev/null | sed -n "s/.* dev \\([^ ]*\\).*/\\1/p" | head -1) (interfaces présentes : $(ls /sys/class/net | tr "\n" " "))"; fi
fi
S=/var/log/suricata/stats.log
if [ -r "$S" ]; then
    P="$(grep 'capture.kernel_packets' "$S" | tail -1 | awk '{print $NF}')"
    if [ -n "$P" ] && [ "$P" -gt 0 ] 2>/dev/null; then ok "$P paquets analysés"; else warn "aucun paquet analysé pour l'instant (attendre 1 min, ou vérifier l'interface)"; fi
else warn "journal de statistiques illisible ou absent"; fi
F=/var/log/suricata/fast.log
if [ -r "$F" ]; then
    N="$(wc -l < "$F")"; [ "$N" -gt 0 ] && info "$N alerte(s) au total" || ok "aucune alerte"
    echo; echo "== Signatures les plus fréquentes"
    sed -E 's/.*\[\*\*\] \[[0-9:]+\] (.*) \[\*\*\].*/\1/' "$F" | sort | uniq -c | sort -rn | head -8
    echo; echo "== 15 dernières alertes"; tail -15 "$F" | cut -c1-200
fi
[ -n "${DOWN:-}" ] && why "$DOWN"
