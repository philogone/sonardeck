#!/bin/sh
systemctl is-active --quiet ufw.service && echo "actif" || echo "inactif"
