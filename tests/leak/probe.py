#!/usr/bin/env python3
"""probe.py tcp|udp HOTE PORT : tcp -> code 0 si la connexion aboutit ; udp -> envoie un datagramme (code 0)."""
import socket
import sys

kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
try:
    s = socket.socket(fam, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(2)
    if kind == "tcp":
        s.connect((host, port))
    else:
        s.sendto(b"x", (host, port))
    s.close()
except OSError:
    sys.exit(1)
