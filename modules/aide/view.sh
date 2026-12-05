#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

[ -s /var/lib/aide/aide.db ] && ok "base de référence présente" || ko "base absente : sudo aideinit (puis valider la base)"
L=/var/log/sonar-aide.log
if [ -r "$L" ]; then
    info "dernière vérification il y a $(( $(age "$L") / 60 )) h"
    grep -qi "found differences" "$L" && warn "des fichiers ont changé depuis la référence" || ok "aucune différence signalée"
    echo; echo "== Résumé"; tail -15 "$L"
else warn "aucune vérification faite : cliquez sur LANCER UN CONTRÔLE (peut durer plusieurs minutes)"; fi
