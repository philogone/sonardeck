#!/bin/sh
systemctl disable --now crowdsec-firewall-bouncer.service 2>/dev/null || true
systemctl disable --now crowdsec.service 2>/dev/null || true
