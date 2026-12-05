#!/bin/sh
systemctl is-active --quiet suricata.service && echo "actif — $(wc -l < /var/log/suricata/fast.log 2>/dev/null || echo ?) alertes" || echo "inactif"
