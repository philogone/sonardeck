#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet apparmor.service && ok "service actif" || warn "service inactif"
O="$(aa-status 2>/dev/null)"
if ! echo "$O" | grep -q "profiles are loaded"; then info "détails réservés à root (aa-status)"; exit 0; fi
E="$(echo "$O" | sed -n 's/^\([0-9]*\) profiles are in enforce mode.*/\1/p')"
C="$(echo "$O" | sed -n 's/^\([0-9]*\) profiles are in complain mode.*/\1/p')"
[ "${E:-0}" -gt 0 ] && ok "$E profils appliqués (enforce)" || warn "aucun profil appliqué"
[ "${C:-0}" -gt 0 ] && info "$C profils en mode observation (complain)"
echo; echo "$O" | head -14
