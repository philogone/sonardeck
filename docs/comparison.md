# SONAR DECK face à l'existant

Cette page dit franchement **ce que SONAR DECK fait, ce qu'il ne fait pas, et où d'autres outils sont meilleurs**. Notre principe : ne pas réinventer ce qui existe et fonctionne ; l'**intégrer** quand c'est possible.

## Notre positionnement

SONAR DECK est une **couche de visibilité et de pilotage** pour un poste Linux de bureau (Debian, Ubuntu et dérivés). Un seul endroit pour voir où vont vos connexions, si votre VPN fuit, si quelqu'un sonde votre machine, et pour activer des protections éprouvées sans être spécialiste.

Ce n'est **pas** : un antivirus, un pare-feu applicatif, un SIEM, un fournisseur de VPN.

## Où nous nous appuyons sur l'existant

| Besoin | Outil intégré | Module |
|---|---|---|
| Honeypot / pièges réseau | [OpenCanary](https://github.com/thinkst/opencanary) (Thinkst) | `opencanary` |
| Blocage automatique, listes de menaces | [CrowdSec](https://www.crowdsec.net) (+ bouncer nftables) | `crowdsec` |
| Bannissement local | fail2ban | `fail2ban` |
| Audit de durcissement | Lynis | `lynis` |
| Pare-feu applicatif | [OpenSnitch](https://github.com/evilsocket/opensnitch) | `opensnitch` |
| VPN | tout fournisseur WireGuard ; **Proton VPN recommandé** (offre gratuite, vérifiez les conditions actuelles) | `kvpn` |

## Face aux autres catégories

| Catégorie | Exemples | Ce qu'ils font mieux | Ce que SONAR DECK apporte en plus |
|---|---|---|---|
| Pare-feu applicatif | OpenSnitch, Portmaster, Little Snitch pour Linux | Autoriser / refuser **par application**, règles fines | Vue unifiée avec le VPN et la détection d'intrusion ; OpenSnitch s'active via le module `opensnitch` |
| Applications VPN | Mullvad, Proton | Kill-switch éprouvé, client officiel | Fonctionne avec n'importe quel fournisseur WireGuard, détection de fuite, modes DIRECT / VPN / TOR exclusifs |
| Prévention d'intrusion | fail2ban, CrowdSec | Détection et blocage | Nous les **pilotons** et affichons leur état |
| Honeypots | Cowrie, OpenCanary, T-Pot | Émulation riche | Nous intégrons OpenCanary |
| Supervision | Wazuh, Netdata | Centralisation, alertes, conformité | Vue locale de bureau qui complète Wazuh |

## Ce qui est propre à SONAR DECK

- le **radar** qui classe chaque connexion par niveau de protection (tunnel, LAN, exposé, fuite) ;
- le **cadran d'intrusion** qui traduit des sondes brutes en un niveau lisible (CALM / PROBED / HOSTILE) ;
- le **widget** de bureau toujours visible, avec boutons d'action ;
- un **assistant d'installation** qui explique chaque module et son importance ;
- des **rapports d'incident** exploitables (chronologie, MITRE ATT&CK, recommandations) ; aucune contre-attaque.

## Niveau de validation (soyons clairs)

| Fonction | État |
|---|---|
| Console, radar, cadran, widget | testés sur Parrot OS 7.4 / KDE Plasma ; **autres bureaux non validés** |
| Kill-switch nftables | testé sur une machine **et par un test de fuite automatisé en CI** (règles réelles dans des espaces réseau jetables : IPv4/IPv6, DNS, endpoint exact, entrant). Ne couvre pas le tunnel WireGuard réel ni NetBird/TOR |
| Modes VPN / TOR | VPN utilisable ; TOR avec NetBird/Wazuh **non validé** |
| Modules `crowdsec`, `opencanary`, `opensnitch` | écrits d'après la documentation officielle ; installation réelle non encore rejouée sur Debian et Ubuntu vierges |
| Paquet `.deb` | construit et inspecté en CI ; installation réelle sur Debian/Ubuntu vierges à rejouer |
| Audit de code | revue interne uniquement ([`security-audit.md`](security-audit.md)) ; **pas d'audit indépendant** |

Le projet est jeune et maintenu par une personne. Les retours de test et relectures sont précieux.

## Transparence sur les données

SONAR DECK n'envoie rien de lui-même. Le seul module qui partage des données avec un tiers est `crowdsec` (métadonnées de signal vers l'API de CrowdSec) ; il l'indique avant activation, avec la façon de refuser.
