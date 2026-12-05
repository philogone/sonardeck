#!/bin/sh
systemctl is-active --quiet arpwatch.service && echo "actif" || echo "inactif"
