#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

if command -v sonar-incident >/dev/null 2>&1; then ok "outil de réponse à incident installé"; else ko "sonar-incident absent"; fi
B="$(sonar-incident blocked 2>/dev/null)"
[ -n "$B" ] && info "sources actuellement bloquées" || ok "aucune source bloquée"
echo; echo "$B" | head -20
