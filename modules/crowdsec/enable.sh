#!/bin/sh
set -eu
systemctl enable --now crowdsec.service
systemctl enable --now crowdsec-firewall-bouncer.service 2>/dev/null || true
