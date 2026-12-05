#!/bin/sh
systemctl is-active --quiet auditd.service && echo "actif" || echo "inactif"
