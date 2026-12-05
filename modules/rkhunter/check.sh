#!/bin/sh
[ -s /var/lib/rkhunter/db/rkhunter.dat ] || rkhunter --propupd >/dev/null 2>&1
rkhunter --check --skip-keypress --report-warnings-only --no-mail-on-warning; echo "Terminé (code $?). Rouvrez la vue pour voir le résultat."
