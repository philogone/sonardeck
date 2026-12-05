#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet crowdsec.service && ok "moteur actif" || { ko "moteur arrêté"; why crowdsec; }
systemctl is-active --quiet crowdsec-firewall-bouncer.service && ok "blocage pare-feu actif" || { warn "bouncer pare-feu inactif : les décisions ne sont pas appliquées"; why crowdsec-firewall-bouncer; }
if [ "$(id -u)" != 0 ]; then info "détails (alertes, décisions, bouncers) réservés à root"
elif command -v cscli >/dev/null 2>&1; then
    if cscli lapi status >/dev/null 2>&1; then ok "API locale joignable"; else warn "API locale injoignable (droits root requis ?)"; fi
    echo; echo "== Bouncers"; cscli bouncers list 2>&1 | head -8
    echo; echo "== Décisions en cours (10)"; cscli decisions list -l 10 2>&1 | head -16
    echo; echo "== Dernières alertes (10)"; cscli alerts list -l 10 2>&1 | head -16
fi
if [ "$(id -u)" = 0 ] && command -v cscli >/dev/null 2>&1 && [ -x /usr/local/bin/sonar-incident ]; then
    # une adresse dont dépend la connexion ne doit JAMAIS être dans les décisions (le bouncer jette ses paquets)
    BAD=""
    for ip in $(/usr/local/bin/sonar-incident protected 2>/dev/null | cut -f1); do
        d="$(cscli decisions list --ip "$ip" -o json 2>/dev/null)"
        case "$d" in ""|null|"[]") ;; *) BAD="$BAD $ip" ;; esac
    done
    if [ -n "$BAD" ]; then ko "adresse(s) vitale(s) bloquée(s) par CrowdSec :$BAD (passerelle, DNS, VPN ou NetBird : connexion à risque ; sudo cscli decisions delete --ip <adresse> et mettre à jour CrowdSec >= 1.6.8 pour les allowlists)"
    else ok "aucune adresse vitale (passerelle, DNS, VPN, NetBird) dans les décisions"; fi
fi
nft list tables 2>/dev/null | grep -qi crowdsec && ok "règles nftables du bouncer chargées" || info "règles nftables non visibles (root requis)"
