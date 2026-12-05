#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

R=/var/log/lynis-report.dat
if [ ! -r "$R" ]; then warn "aucun rapport lisible : cliquez sur LANCER UN CONTRÔLE (ou sudo lynis audit system)"; exit 0; fi
S="$(sed -n 's/^hardening_index=//p' "$R" | tail -1)"
if [ -n "$S" ]; then
    if [ "$S" -ge 75 ]; then ok "indice de durcissement : $S/100"; elif [ "$S" -ge 60 ]; then warn "indice de durcissement : $S/100 (améliorable)"; else ko "indice de durcissement : $S/100 (faible)"; fi
fi
info "dernier audit : $(sed -n 's/^report_datetime_end=//p' "$R" | tail -1)"
W="$(grep -c '^warning\[\]=' "$R")"; [ "$W" -eq 0 ] && ok "aucun avertissement" || warn "$W avertissement(s)"
echo; echo "== Avertissements"; sed -n 's/^warning\[\]=//p' "$R" | cut -d'|' -f1,2 | head -15
echo; echo "== Suggestions (10 premières)"; sed -n 's/^suggestion\[\]=//p' "$R" | cut -d'|' -f1,2 | head -10
