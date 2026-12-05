#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet auditd.service && ok "service actif" || { ko "service arrêté"; why auditd; }
O="$(auditctl -s 2>/dev/null)"
if [ -z "$O" ]; then info "détails réservés à root"; exit 0; fi
echo "$O" | grep -q "enabled 1" && ok "audit activé" || warn "audit désactivé ou verrouillé"
echo; echo "$O" | head -10
echo; echo "== Résumé des évènements"; aureport --summary 2>/dev/null | head -14
