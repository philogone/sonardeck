#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

L=/var/log/sonar-chkrootkit.log
if [ ! -e "$L" ]; then warn "aucun contrôle effectué : cliquez sur LANCER UN CONTRÔLE"; exit 0; fi
info "dernier contrôle il y a $(( $(age "$L") / 60 )) h"
I="$(grep -c 'INFECTED' "$L")"
[ "$I" -eq 0 ] && ok "rien d'infecté signalé" || ko "$I élément(s) signalé(s) INFECTED (vérifier : faux positifs possibles)"
echo; echo "== Éléments signalés"; grep -E 'INFECTED|Warning' "$L" | head -25 | cut -c1-200
