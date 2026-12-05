#!/usr/bin/env python3
"""Faux « Internet » pour les tests de fuite : écoute des ports TCP/UDP et note ce qui ARRIVE.
Usage : peer.py <fichier-journal>   (lancé dans un espace réseau isolé)"""
import socket
import sys
import threading

LOG = sys.argv[1]
lock = threading.Lock()


def note(s):
    with lock, open(LOG, "a") as f:
        f.write(s + "\n")


def tcp(host, port, fam):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(8)
    while True:
        c, _ = s.accept(); note(f"tcp {host} {port}"); c.close()


def udp(host, port, fam):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((host, port))
    while True:
        s.recvfrom(512); note(f"udp {host} {port}")


for host, port, kind, fam in (
    ("198.51.100.9", 443, tcp, socket.AF_INET), ("198.51.100.9", 53, udp, socket.AF_INET),
    ("203.0.113.1", 51820, udp, socket.AF_INET), ("203.0.113.1", 9999, udp, socket.AF_INET),
    ("192.168.77.9", 80, tcp, socket.AF_INET), ("192.168.77.9", 53, udp, socket.AF_INET),
    ("2001:db8:2::9", 443, tcp, socket.AF_INET6), ("2001:db8:2::9", 53, udp, socket.AF_INET6),
):
    threading.Thread(target=kind, args=(host, port, fam), daemon=True).start()
note("ready")
threading.Event().wait()
