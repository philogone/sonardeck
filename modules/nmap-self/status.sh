#!/bin/sh
n=$(nmap -Pn -p- --min-rate 2000 -oG - 127.0.0.1 2>/dev/null | grep -o '[0-9]*/open' | wc -l)
echo "$n port(s) TCP ouvert(s) sur 127.0.0.1"
