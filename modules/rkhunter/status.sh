#!/bin/sh
[ -r /var/log/rkhunter.log ] && echo "dernier contrôle : $(stat -c %y /var/log/rkhunter.log | cut -d. -f1)" || echo "aucun journal lisible : sudo rkhunter --check"
