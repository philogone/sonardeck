#!/bin/sh
systemctl is-active --quiet sonar-honeypot.service || { echo "inactif"; exit 0; }
n=$(wc -l < /var/log/sonar-deck/honeypot.jsonl 2>/dev/null || echo 0)
echo "actif — $n évènement(s) journalisé(s)"
