#!/bin/sh
cat > /etc/systemd/system/sonar-honeypot.service <<'UNIT'
[Unit]
Description=SONAR DECK honeypot (leurre a faible interaction)
After=network.target

[Service]
ExecStart=/usr/local/bin/sonar-honeypot --ports 2222,2323,8081
DynamicUser=yes
LogsDirectory=sonar-deck
LogsDirectoryMode=0755
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
MemoryMax=128M
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now sonar-honeypot.service
