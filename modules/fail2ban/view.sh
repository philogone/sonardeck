#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet fail2ban.service && ok "service actif" || { ko "service arrêté"; why fail2ban; exit 0; }
if fail2ban-client status >/dev/null 2>&1; then
    J="$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ',')"
    [ -n "$J" ] && ok "prisons actives : $J" || warn "aucune prison active"
    for j in $J; do echo; echo "== $j"; fail2ban-client status "$j" 2>/dev/null | sed 's/^[|` -]*//'; done
else info "détails réservés à root"; fi
