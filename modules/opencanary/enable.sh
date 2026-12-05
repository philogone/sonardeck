#!/bin/sh
# Installe OpenCanary (version et dépendances figées par constraints.txt) et l'exécute sans privilèges.
set -eu
DIR=/opt/sonar-deck/opencanary
HERE="$(cd "$(dirname "$0")" && pwd)"

# migration : l'ancien leurre maison est remplacé par OpenCanary
systemctl disable --now sonar-honeypot.service 2>/dev/null || true
rm -f /etc/systemd/system/sonar-honeypot.service

install -d -m 755 /opt/sonar-deck
if [ ! -x "$DIR/venv/bin/twistd" ]; then
    python3 -m venv "$DIR/venv"
    if ! "$DIR/venv/bin/pip" install --disable-pip-version-check --quiet -c "$HERE/constraints.txt" opencanary; then
        # versions figées introuvables pour cette version de Python : repli explicite sur la seule version d'OpenCanary
        echo "AVERTISSEMENT : dépendances figées non installables ici ; repli sur opencanary==0.9.10 seul." >&2
        "$DIR/venv/bin/pip" install --disable-pip-version-check --quiet "opencanary==0.9.10"
    fi
fi
chown -R root:root "$DIR"

install -d -m 755 /etc/opencanaryd
cat > /etc/opencanaryd/opencanary.conf <<'CONF'
{
  "device.node_id": "sonar-deck",
  "ip.ignorelist": [],
  "ssh.enabled": true,    "ssh.port": 2222, "ssh.version": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
  "telnet.enabled": true, "telnet.port": 2323, "telnet.banner": "", "telnet.max_connections": 64, "telnet.timeout": 120,
  "ftp.enabled": true,    "ftp.port": 2121, "ftp.banner": "FTP server ready",
  "http.enabled": false, "https.enabled": false, "httpproxy.enabled": false, "git.enabled": false,
  "mysql.enabled": false, "mssql.enabled": false, "redis.enabled": false, "rdp.enabled": false, "vnc.enabled": false,
  "sip.enabled": false, "snmp.enabled": false, "ntp.enabled": false, "tftp.enabled": false, "smb.enabled": false,
  "portscan.enabled": false, "tcpbanner.enabled": false,
  "logger": {
    "class": "PyLogger",
    "kwargs": {
      "formatters": { "plain": { "format": "%(message)s" } },
      "handlers": { "file": { "class": "logging.handlers.RotatingFileHandler", "filename": "/var/log/opencanary/opencanary.log", "maxBytes": 5242880, "backupCount": 3 } }
    }
  }
}
CONF
chmod 644 /etc/opencanaryd/opencanary.conf

cat > /etc/systemd/system/sonar-opencanary.service <<UNIT
[Unit]
Description=SONAR DECK - OpenCanary (pieges reseau)
After=network.target

[Service]
ExecStart=$DIR/venv/bin/twistd -noy $DIR/venv/bin/opencanary.tac --pidfile %t/sonar-opencanary/oc.pid
DynamicUser=yes
RuntimeDirectory=sonar-opencanary
WorkingDirectory=/run/sonar-opencanary
LogsDirectory=opencanary
LogsDirectoryMode=0755
UMask=0022
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
MemoryMax=256M
TasksMax=128
LimitNOFILE=1024
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now sonar-opencanary.service
