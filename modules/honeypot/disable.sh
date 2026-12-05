#!/bin/sh
systemctl disable --now sonar-honeypot.service 2>/dev/null || true
rm -f /etc/systemd/system/sonar-honeypot.service
systemctl daemon-reload
