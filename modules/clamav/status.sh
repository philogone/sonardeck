#!/bin/sh
systemctl is-active --quiet clamav-daemon.service && echo "démon actif" || echo "démon inactif (clamscan manuel possible)"
