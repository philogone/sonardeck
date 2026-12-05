#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

if systemctl is-active --quiet clamav-daemon.service; then ok "démon clamd actif"; else info "démon clamd inactif (facultatif : analyse à la demande possible)"; fi
D=$(ls -t /var/lib/clamav/*.cvd /var/lib/clamav/*.cld 2>/dev/null | head -1)
if [ -n "$D" ]; then A=$(age "$D"); [ "$A" -gt 10080 ] && warn "signatures anciennes ($((A/1440)) j) : sudo freshclam" || ok "signatures à jour ($((A/1440)) j)"; else ko "aucune base de signatures : sudo freshclam"; fi
systemctl is-active --quiet clamav-freshclam.service && ok "mise à jour automatique active" || warn "mise à jour automatique inactive"
echo; echo "== Journal de mise à jour"; tail -8 /var/log/clamav/freshclam.log 2>/dev/null | cut -c1-160
L=/var/log/sonar-clamscan.log
[ -r "$L" ] && { echo; echo "== Dernière analyse à la demande"; tail -12 "$L"; }
