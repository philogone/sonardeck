#!/bin/sh
systemctl is-active --quiet apparmor.service && echo "actif" || echo "inactif"
