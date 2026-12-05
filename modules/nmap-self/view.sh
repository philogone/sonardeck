#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

O="$(ss -H -tuln 2>/dev/null)"
E="$(echo "$O" | awk '{print $5}' | grep -Ev '^(127\.|\[::1\]|::1)' | sort -u)"
if [ -z "$E" ]; then ok "aucun port à l'écoute hors loopback"; else warn "$(echo "$E" | wc -l) adresse(s):port à l'écoute hors loopback"; fi
echo; echo "== À l'écoute (protocole · adresse)"; echo "$O" | awk '{print $1, $5}' | sort -u | head -30
echo; echo "Pour un scan réel de vos ports : nmap -sT 127.0.0.1 (cette machine uniquement)."
