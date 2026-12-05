#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

O="$(ufw status verbose 2>/dev/null)"
if [ -z "$O" ]; then info "état réservé à root (ufw status)"; systemctl is-active --quiet ufw.service && ok "service actif" || warn "service inactif"; exit 0; fi
echo "$O" | grep -q "Status: active" && ok "pare-feu actif" || ko "pare-feu INACTIF : sudo ufw enable"
echo "$O" | grep -qi "deny (incoming)" && ok "entrant refusé par défaut" || warn "politique entrante non restrictive"
echo; echo "$O"
