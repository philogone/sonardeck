#!/bin/sh
systemctl is-active --quiet sonar-opencanary.service || { echo "inactif"; exit 0; }
n=$(grep -c '"src_host": "[0-9a-fA-F:.]\{3,\}"' /var/log/opencanary/opencanary.log 2>/dev/null || true)
echo "actif — ${n:-0} contact(s) avec les leurres"
