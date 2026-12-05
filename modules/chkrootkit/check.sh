#!/bin/sh
chkrootkit > /var/log/sonar-chkrootkit.log 2>&1; chmod 644 /var/log/sonar-chkrootkit.log; echo "Terminé. $(grep -c INFECTED /var/log/sonar-chkrootkit.log) élément(s) INFECTED signalé(s)."
