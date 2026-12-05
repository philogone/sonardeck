#!/bin/sh
set -eu
systemctl enable --now crowdsec.service
systemctl enable --now crowdsec-firewall-bouncer.service 2>/dev/null || true

# Le bouncer jette les paquets dont la SOURCE figure dans une décision. Si la passerelle, le DNS, un endpoint WireGuard ou un
# hôte NetBird apparaissait dans la liste communautaire, leurs réponses seraient détruites (VPN coupé, DNS muet).
# Les « allowlists » de CrowdSec (>= 1.6.8) l'empêchent ; sur une version plus ancienne on le signale (la vue le vérifie aussi).
if cscli allowlists list >/dev/null 2>&1; then
    cscli allowlists create sonar-deck -d "SONAR DECK : adresses dont dépend la connexion (passerelle, DNS, VPN, NetBird)" >/dev/null 2>&1 || true
    /usr/local/bin/sonar-incident protected 2>/dev/null | while IFS="$(printf '\t')" read -r ip why; do
        case "$why" in "adresse de cette machine") continue ;; esac
        cscli allowlists add sonar-deck "$ip" -d "$why" >/dev/null 2>&1 || true
    done
    echo "Allowlist « sonar-deck » à jour (passerelle, DNS, endpoints VPN, NetBird)."
else
    echo "AVERTISSEMENT : cette version de CrowdSec (< 1.6.8) n'a pas d'allowlists : la liste communautaire pourrait contenir" >&2
    echo "l'adresse de votre passerelle, de votre DNS ou de votre endpoint VPN. La vue du module le vérifie (sudo sonar-modules view crowdsec)." >&2
fi
