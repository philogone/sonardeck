#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

L=/var/log/rkhunter.log
if [ ! -e "$L" ]; then warn "aucun contrôle effectué : cliquez sur LANCER UN CONTRÔLE"; exit 0; fi
if [ ! -r "$L" ]; then warn "journal illisible sans privilèges"; exit 0; fi
A=$(age "$L"); info "dernier contrôle il y a $((A/60)) h"
[ "$A" -gt 10080 ] && warn "contrôle ancien (plus de 7 jours)" || ok "contrôle récent"
W="$(grep -c 'Warning:' "$L")"
[ "$W" -eq 0 ] && ok "aucun avertissement" || warn "$W avertissement(s) : à examiner (certains sont de faux positifs courants)"
echo; echo "== Avertissements"; grep 'Warning:' "$L" | tail -25 | cut -c1-200
