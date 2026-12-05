#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet opensnitch.service && ok "daemon actif" || { ko "daemon arrêté"; why opensnitch; }
pgrep -f opensnitch-ui >/dev/null 2>&1 && ok "interface (opensnitch-ui) lancée" || warn "interface non lancée : sans elle, l'action par défaut s'applique (peut couper des connexions)"
echo; echo "Règles : $(ls /etc/opensnitchd/rules 2>/dev/null | wc -l) fichier(s)"
echo; echo "== Journal"; tail -10 /var/log/opensnitchd.log 2>/dev/null | cut -c1-170
