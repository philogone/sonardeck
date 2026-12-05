#!/bin/sh
e=inactif; b=inactif
systemctl is-active --quiet crowdsec.service && e=actif
systemctl is-active --quiet crowdsec-firewall-bouncer.service && b=actif
echo "moteur $e · blocage pare-feu $b"
