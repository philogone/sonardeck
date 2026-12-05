#!/bin/sh
systemctl is-active --quiet opensnitch.service && echo "actif" || echo "inactif"
