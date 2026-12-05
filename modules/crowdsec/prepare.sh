#!/bin/sh
# Ajoute le dépôt apt OFFICIEL de CrowdSec (procédure manuelle de leur documentation), sauf s'il est déjà utilisable.
set -eu
umask 022      # la clé et la source apt ne doivent jamais être inscriptibles par le groupe (umask 002 hérité de sudo)
# LC_ALL=C : la sortie d'apt-cache est traduite (« Candidat : » en français) et la détection échouait
if LC_ALL=C apt-cache policy crowdsec 2>/dev/null | grep -q 'Candidate: [0-9]'; then
    exit 0
fi
echo "Le paquet crowdsec n'est pas dans vos dépôts : ajout du dépôt officiel (packagecloud.io/crowdsec)."
apt-get install -y --no-install-recommends curl gnupg ca-certificates apt-transport-https
if [ -r /etc/debian_version ] && ! grep -qi ubuntu /etc/os-release; then
    apt-get install -y --no-install-recommends debian-archive-keyring
fi
install -d -m 755 /etc/apt/keyrings
KEYRING=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
TMPKEY="$(mktemp)"; trap 'rm -f "$TMPKEY"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey -o "$TMPKEY"
# la clé doit être une vraie clé OpenPGP ; son empreinte est affichée (et journalisée) pour pouvoir la comparer à celle de la documentation CrowdSec
gpg --show-keys --with-colons "$TMPKEY" | grep -q '^fpr:' || { echo "Clé téléchargée invalide : abandon." >&2; exit 1; }
echo "Empreinte(s) de la clé du dépôt CrowdSec :"; gpg --show-keys --with-colons "$TMPKEY" | sed -n 's/^fpr:::::::::\([0-9A-F]*\):.*/  \1/p'
gpg --dearmor --yes -o "$KEYRING" < "$TMPKEY"
chmod 644 "$KEYRING"
cat > /etc/apt/sources.list.d/crowdsec_crowdsec.list <<'LIST'
deb [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/any any main
LIST
chmod 644 /etc/apt/sources.list.d/crowdsec_crowdsec.list
apt-get update
