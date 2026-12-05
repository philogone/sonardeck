#!/bin/sh
timeout 1700 clamscan -r -i --max-filesize=50M /home 2>&1 | tee /var/log/sonar-clamscan.log | tail -20; chmod 644 /var/log/sonar-clamscan.log
