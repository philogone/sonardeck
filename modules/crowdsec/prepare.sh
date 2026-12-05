#!/bin/sh
# Ajoute le dépôt apt OFFICIEL de CrowdSec (procédure manuelle de leur documentation), sauf s'il est déjà utilisable.
set -eu
if apt-cache policy crowdsec 2>/dev/null | grep -q 'Candidate: [0-9]'; then
    exit 0
fi
echo "Le paquet crowdsec n'est pas dans vos dépôts : ajout du dépôt officiel (packagecloud.io/crowdsec)."
apt-get install -y --no-install-recommends curl gnupg ca-certificates apt-transport-https
if [ -r /etc/debian_version ] && ! grep -qi ubuntu /etc/os-release; then
    apt-get install -y --no-install-recommends debian-archive-keyring
fi
install -d -m 755 /etc/apt/keyrings
curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey | gpg --dearmor --yes -o /etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
cat > /etc/apt/sources.list.d/crowdsec_crowdsec.list <<'LIST'
deb [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/any any main
LIST
apt-get update
