#!/bin/sh
n=$(ls -d /var/lib/sonar-deck/incidents/*/ 2>/dev/null | wc -l)
echo "$n source(s) documentée(s)"
