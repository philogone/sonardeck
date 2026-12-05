#!/bin/sh
n=$(ss -H -ltn 2>/dev/null | wc -l)
echo "$n écouteur(s) TCP ; audit complet : nmap -p- 127.0.0.1"
