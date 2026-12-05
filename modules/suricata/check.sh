#!/bin/sh
suricata-update 2>&1 | tail -15
systemctl restart suricata.service && echo "Suricata redémarré." || echo "Redémarrage échoué : ouvrez la vue pour voir la cause."
