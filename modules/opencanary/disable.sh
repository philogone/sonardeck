#!/bin/sh
systemctl disable --now sonar-opencanary.service 2>/dev/null || true
rm -f /etc/systemd/system/sonar-opencanary.service
systemctl daemon-reload
