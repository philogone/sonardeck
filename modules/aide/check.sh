#!/bin/sh
timeout 1700 aide --config /etc/aide/aide.conf --check > /var/log/sonar-aide.log 2>&1; chmod 644 /var/log/sonar-aide.log; tail -15 /var/log/sonar-aide.log
