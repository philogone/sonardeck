#!/usr/bin/env bash
# Construit sonar-deck_<version>_all.deb (aucun droit root requis).
# Usage : packaging/build-deb.sh [version]      ex. packaging/build-deb.sh 0.2.0
set -euo pipefail
cd "$(dirname "$0")/.."
VER="${1:-0.2.0~$(date +%Y%m%d)}"
OUT="${OUT:-dist}"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
P="$W/pkg"
SHARE="$P/usr/share/sonar-deck"

install -d "$SHARE" "$P/usr/bin" "$P/DEBIAN" "$P/usr/share/doc/sonar-deck"
cp -a gui modules deploy "$SHARE/"
install -m 755 uninstall.sh "$SHARE/uninstall.sh"
rm -rf "$SHARE"/gui/__pycache__
cp README.md README.en.md LICENSE CHANGELOG.md SECURITY.md "$P/usr/share/doc/sonar-deck/"
cp -a docs "$P/usr/share/doc/sonar-deck/"

wrap() {   # wrap <commande> <script>
    cat > "$P/usr/bin/$1" <<WRAP
#!/bin/sh
# Lance le script fourni par le paquet sonar-deck (les droits root sont requis : sudo).
exec /bin/bash /usr/share/sonar-deck/$2 "\$@"
WRAP
    chmod 755 "$P/usr/bin/$1"
}
wrap sonar-deck-setup     gui/install.sh
wrap sonar-deck-deploy    deploy/sonar-deck-deploy.sh
wrap sonar-deck-uninstall uninstall.sh

cat > "$P/DEBIAN/control" <<CTL
Package: sonar-deck
Version: $VER
Section: utils
Priority: optional
Architecture: all
Depends: python3, python3-gi, gir1.2-gtk-3.0, python3-gi-cairo
Recommends: nftables, pkexec | policykit-1, wireguard-tools, jq, curl
Suggests: tor, fail2ban, lynis, nmap
Maintainer: philogone <50438844+philogone@users.noreply.github.com>
Homepage: https://github.com/philogone/sonardeck
Description: security dashboard for a Linux desktop (kill-switch, radar, intrusion dial)
 SONAR DECK gathers and drives proven security tools in one desktop view:
 WireGuard kill-switch (nftables), connection radar with leak detection,
 intrusion dial, transparent desktop widget and an optional module library
 (CrowdSec, OpenCanary, OpenSnitch, fail2ban, Lynis...).
 .
 Installing the package copies files only. Run "sudo sonar-deck-setup" to
 activate it for your account; nothing else is changed automatically.
CTL
cat > "$P/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    echo "SONAR DECK : fichiers installés. Pour l'activer : sudo sonar-deck-setup"
    echo "              (kill-switch VPN, optionnel : sudo sonar-deck-deploy)"
fi
exit 0
POST
chmod 755 "$P/DEBIAN/postinst"

chmod -R go-w "$P"          # indispensable : sonar-modules refuse les dossiers modifiables par le groupe
mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$P" "$OUT/sonar-deck_${VER}_all.deb" >/dev/null
echo "$OUT/sonar-deck_${VER}_all.deb"
