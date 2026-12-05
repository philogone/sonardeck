#!/bin/sh
r=/var/log/lynis-report.dat
[ -r "$r" ] || { echo "aucun rapport lisible : sudo lynis audit system"; exit 0; }
idx=$(sed -n 's/^hardening_index=//p' "$r" | head -n1)
echo "indice de durcissement : ${idx:-?}/100"
