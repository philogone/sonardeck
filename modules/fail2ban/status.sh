#!/bin/sh
systemctl is-active --quiet fail2ban.service && echo "actif" || echo "inactif"
