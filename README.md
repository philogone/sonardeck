<p align="center">
  <img src="docs/assets/banner.svg" alt="SONAR DECK // WIREFRAME — retro-wireframe security deck" width="100%">
</p>

<p align="center">
  <a href="https://github.com/philogone/sonardeck/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/philogone/sonardeck/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-39ff14?style=flat-square&labelColor=050a05">
  <img alt="Debian / Ubuntu / Parrot OS" src="https://img.shields.io/badge/Debian%20%C2%B7%20Ubuntu%20%C2%B7%20Parrot-39ff14?style=flat-square&labelColor=050a05">
  <img alt="nftables" src="https://img.shields.io/badge/pare--feu-nftables-39ff14?style=flat-square&labelColor=050a05">
  <img alt="WireGuard" src="https://img.shields.io/badge/VPN-WireGuard-39ff14?style=flat-square&labelColor=050a05">
  <img alt="GTK3" src="https://img.shields.io/badge/UI-GTK3-ffb000?style=flat-square&labelColor=050a05">
</p>

<p align="center">
  <b>Français</b> · <a href="README.en.md">English</a>
</p>

# SONAR DECK // WIREFRAME

**Un poste de travail Linux transformé en bunker : des portes blindées (kill-switch VPN, modes réseau exclusifs) et des caméras de surveillance (radar de connexions, cadran d'intrusion, widget de bureau), le tout dans une esthétique rétro-filaire façon terminal CRT.**

> **En une phrase** : SONAR DECK est le **tableau de bord de sécurité d'un poste Linux de bureau** (Debian, Ubuntu, Parrot…). Il ne remplace pas les outils spécialisés : il **les rassemble et les pilote** dans une seule vue, pour qu'un utilisateur qui n'est pas spécialiste puisse se protéger rapidement. Voir le [**comparatif honnête**](docs/comparison.md) (ce que nous faisons, ce que d'autres font mieux).
>
> **Pour qui ?** Les utilisateurs de Debian, Ubuntu et dérivés qui veulent un poste sécurisé sans devenir administrateurs réseau. **Ce que ce n'est pas** : un antivirus, un pare-feu applicatif (voir OpenSnitch, Portmaster), un SIEM, ni un VPN (vous apportez le vôtre).

SONAR DECK est un ensemble de scripts et d'une interface de bureau pour **Debian, Ubuntu et dérivés (dont Parrot OS)** qui :

- pilote vos profils **WireGuard** avec un **kill-switch nftables** (rien ne sort hors du tunnel) ;
- bascule en un clic entre trois modes **exclusifs** : `DIRECT`, `VPN`, `TOR` (via [anonsurf](https://gitlab.com/parrotsec/anonsurf)) ;
- affiche un **radar** où chaque connexion est placée selon son niveau de protection et détecte les **fuites** hors tunnel ;
- surveille les **tentatives d'intrusion** (sondes, scans de ports, échecs d'authentification) avec un **cadran** à aiguille ;
- s'installe en **widget transparent** en fond de bureau, à la manière de conky ;
- **fonctionne avec ou sans** [NetBird](https://netbird.io), [Wazuh](https://wazuh.com), [Ollama](https://ollama.com), [anonsurf](https://gitlab.com/parrotsec/anonsurf) ou un VPN : **aucun outil tiers n'est requis**. Ce qui est installé est détecté et affiché ; ce qui manque est simplement masqué ou grisé (voir [Modules et dépendances](#modules-et-dépendances)).

> **Statut : bêta.** Testé sur Parrot OS 7.4 (base Debian 13), KDE Plasma 6 / Wayland. Le comportement du mode TOR en présence de NetBird n'est pas encore validé, voir [Limites connues](#limites-connues). Les contributions et retours de test sont les bienvenus.

<p align="center">
  <img src="docs/assets/console.png" alt="Console SONAR DECK (données de démonstration)" width="860">
  <br><sub>Console en mode <code>--demo</code> : toutes les données affichées sont synthétiques (adresses réservées à la documentation).</sub>
</p>

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Architecture](#architecture)
- [Prérequis](#prérequis)
- [Modules et dépendances](#modules-et-dépendances)
- [Bibliothèque de modules](#bibliothèque-de-modules) : [détection](#détection-et-blocage) · [incident](#réponse-à-incident-et-leurres) · [réseau](#réseau) · [audit](#audit-et-intégrité)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Les trois modes réseau](#les-trois-modes-réseau)
- [Le radar](#le-radar)
- [Le cadran d'intrusion](#le-cadran-dintrusion)
- [Le widget de bureau](#le-widget-de-bureau)
- [Kill-switch et NetBird](#kill-switch-et-netbird)
- [Configuration](#configuration)
- [Vérifier son installation](#vérifier-son-installation)
- [Sécurité et vie privée](#sécurité-et-vie-privée)
- [Limites connues](#limites-connues)
- [Feuille de route](#feuille-de-route)
- [Désinstallation](#désinstallation)
- [Documentation détaillée](#documentation-détaillée)
- [Contribuer](#contribuer)
- [Licence et remerciements](#licence-et-remerciements)

## Fonctionnalités

| Domaine | Ce que ça fait |
|---|---|
| **Kill-switch VPN** | Table nftables dédiée `sonar_fw`, politique `drop` en sortie. Seuls passent : le tunnel `wg*`, le LAN, DHCP, et les `Endpoint` WireGuard (IP + port exacts). Le DNS (53/853) est bloqué hors tunnel : pas de fuite DNS. |
| **`kvpn`** | Assistant en ligne de commande : `list`, `import`, `up`, `down`, `status`, `fw on/off/status`, `check`. Import des `.conf`, normalisation des noms d'interface, extraction automatique des ports d'`Endpoint`. |
| **Modes exclusifs** | `DIRECT` / `VPN` / `TOR` : activer l'un coupe proprement les autres (aucune règle contradictoire). Élévation via `pkexec` (polkit), arguments validés strictement ; **retirer** la protection (`DIRECT`, `TOR`) exige une authentification à chaque fois, l'armer (`VPN`) non. |
| **Radar de connexions** | Rayon = niveau de protection (`LAN` / `SECURE` / `EXPOSED`), angle = type de service. Les connexions qui sortent **hors tunnel** alors que le VPN est actif sont signalées en rouge (fuite). |
| **Cadran d'intrusion** | Score 0–100 : `CALM` / `PROBED` / `HOSTILE`. Détecte sondes entrantes, scans de ports, échecs d'authentification. Liste des sources et des **ports exposés**. |
| **Widget de bureau** | Fenêtre transparente, sans bordure, derrière les autres fenêtres, **interactive sur ses boutons uniquement** (le reste laisse passer les clics), lancée à l'ouverture de session. |
| **Tableau de bord web** | `http://127.0.0.1:8787` (loopback uniquement), même esthétique, sans dépendance. |
| **IA locale** | [Ollama](https://ollama.com) lié à `127.0.0.1:11434`, modèle dimensionné selon la RAM (`qwen2.5-coder:7b` ou `:3b`). |
| **Déploiement fiable** | Étapes vérifiées, journal détaillé, sauvegardes, reprise (`r`éessayer / `s`kipper / `a`rrêter), bilan final. |
| **Compatibilité mesh** | Interface NetBird exclue du décompte des VPN, trafic du mesh préservé par le pare-feu. |

## Architecture

```
                         ┌────────────────────────────────────────────┐
   utilisateur           │  sonar-deck-gui.py  (GTK3)                 │
   (sans privilèges)     │  console · widget bureau · --demo          │
                         └───────┬──────────────────────┬─────────────┘
                                 │ pkexec (polkit)      │ lecture seule
                                 ▼                      ▼
                         ┌──────────────┐      /run/sonar-deck/events.log
   root                  │ sonar-mode   │              ▲
                         │ direct|vpn|  │              │ extrait du journal
                         │ tor|newid    │      ┌───────┴────────┐
                         └──┬────────┬──┘      │ sonar-events   │ (service)
                            │        │         └───────▲────────┘
                  ┌─────────▼──┐  ┌──▼───────┐         │ journald
                  │ kvpn       │  │ anonsurf │   ┌─────┴──────────┐
                  │ wg-quick   │  │ (Tor)    │   │ nftables       │
                  │ + sonar_fw │  └──────────┘   │ sonar_fw  (kill-switch, drop)
                  └────────────┘                 │ sonar_watch (sonde passive)
                                                 └────────────────┘
```

Deux jeux de composants, installables séparément :

| Dossier | Contenu | Rôle |
|---|---|---|
| [`deploy/`](deploy/) | `sonar-deck-deploy.sh` | Déploiement système : `kvpn`, import WireGuard, paquets, Ollama, kill-switch, tableau de bord web. |
| [`gui/`](gui/) | console GTK, `sonar-mode`, `sonar-events`, `watch.nft`, politique polkit, `install.sh` | Interface de bureau, bascule des modes, capteur d'intrusion. |

Plus de détails dans [`docs/architecture.md`](docs/architecture.md).

## Prérequis

- **Système** : Parrot OS (ou Debian / dérivé) avec `systemd`. Testé uniquement sur Parrot OS 7.4 (base Debian 13) avec nftables 1.1.3, Python 3.13 et wireguard-tools 1.0.20210914 ; les autres environnements sont à valider.
- **Strictement requis** : `systemd` et, pour la console de bureau, `python3-gi`, `gir1.2-gtk-3.0`, `python3-gi-cairo`. **Tout le reste est facultatif** : voir le tableau ci-dessous.
- **Widget transparent** : un compositeur (KWin, Mutter…). Sous Wayland, le widget passe par XWayland (`GDK_BACKEND=x11`) pour pouvoir se positionner et rester en arrière-plan.

## Modules et dépendances

SONAR DECK est **modulaire**. Chaque brique tierce est détectée à l'exécution ; son absence désactive *uniquement* la fonction concernée, avec une explication (infobulle ou message), jamais une erreur bloquante.

| Composant | Requis ? | Sans lui |
|---|---|---|
| Python 3 + GTK3 (`python3-gi`, cairo) | pour la console / le widget | le tableau de bord web (bibliothèque standard) reste disponible |
| `systemd` | oui | non pris en charge |
| `nftables` | pour la sonde d'intrusion et le kill-switch | pas de détection des sondes entrantes (les échecs d'authentification restent suivis) |
| **VPN WireGuard** : *n'importe quel* fournisseur (Proton, Mullvad, IVPN, votre propre serveur…) | seulement pour le mode `VPN` et le kill-switch | bouton `VPN` grisé ; radar, cadran et widget fonctionnent pareil |
| [anonsurf](https://gitlab.com/parrotsec/anonsurf) (Parrot OS) | seulement pour le mode `TOR` | bouton `TOR` grisé |
| `polkit` / `pkexec` | pour les bascules de mode | console en **lecture seule** |
| [NetBird](https://netbird.io) | non | détecté automatiquement ; aucune règle ajoutée s'il est absent |
| [Wazuh](https://wazuh.com) | non | la ligne de service n'apparaît que s'il est installé |
| [Ollama](https://ollama.com) | non | installation proposée (jamais imposée) ; affiché `N/A` |
| Accès Internet pour l'IP de sortie | non | `SONAR_NO_EXTIP=1` ; deux services sont essayés tour à tour |
| `apt` (Debian/Ubuntu/Parrot) | pour `deploy/` seulement | `gui/install.sh` n'utilise pas `apt` ; installez à la main `nftables` et `wireguard-tools` |

**Vos propres services** : listez-les dans `~/.config/sonar-deck/services.conf` (une ligne `unité ÉTIQUETTE`, ex. `suricata SURICATA`, `fail2ban FAIL2BAN`) pour les voir dans le panneau *Services*.

## Bibliothèque de modules

Le dossier [`modules/`](modules/) contient des **modules activables** : chacun s'appuie sur un outil de sécurité que vous avez (ou non) et déclare précisément ce qu'il lit, écrit et contacte.

```bash
sonar-modules list                 # état : indisponible / disponible / activé
sonar-modules info nmap-self       # manifeste, risque, ce qui est touché
sudo sonar-modules enable lynis    # affiche ce qui sera touché, demande confirmation
sudo sonar-modules enable fail2ban --install   # installe aussi le paquet apt
sudo sonar-modules disable lynis
```

Trois niveaux de **risque** (déclarés dans chaque manifeste, affichés avant activation) :
`passif` = lecture seule, rien n'est modifié · `local` = modifie cette machine (règles de pare-feu, service, fichiers) · `audit` = envoie des paquets, uniquement vers cette machine.
Le menu d'installation classe aussi chaque module : **RECOMMANDÉ** (à activer pour tout poste), **UTILE**, **AVANCÉ** (pour qui sait l'exploiter).

### Détection et blocage

| Module | Niveau | Risque | Ce qu'il fait | Ce qu'il touche |
|---|---|---|---|---|
| `crowdsec` | RECOMMANDÉ | local | Détecte brute-force et scans, **bloque automatiquement** via nftables et applique une liste de menaces communautaire ([CrowdSec](https://www.crowdsec.net)). | Ajoute le dépôt apt officiel (après confirmation), `/etc/crowdsec`, règles nftables du bouncer. **Partage des métadonnées de signal** (IP attaquante, scénario, heure) : consentement explicite demandé, refus possible (`sonar-modules info crowdsec`). |
| `fail2ban` | UTILE | local | Bannit temporairement les IP qui échouent à s'authentifier (SSH…). | Règles de pare-feu dynamiques. Redondant avec CrowdSec, qui en fait plus. |
| `ufw` | RECOMMANDÉ | passif | Affiche l'état du pare-feu UFW. | Rien (lecture). |
| `suricata` | AVANCÉ | passif | Affiche l'état du moteur IDS ; ses alertes alimentent le cadran. | Lit `/var/log/suricata/fast.log`. Suricata doit être configuré à part (règles, interface). |
| `auditd` | UTILE | passif | État du démon d'audit Linux. | Rien (lecture). |
| `arpwatch` | UTILE | passif | Signale les nouveaux appareils (IP/MAC) sur le réseau local. | Rien (lecture du service). |

### Réponse à incident et leurres

| Module | Niveau | Risque | Ce qu'il fait | Ce qu'il touche |
|---|---|---|---|---|
| `incident` | RECOMMANDÉ | local | Boutons BLOQUER / CAPTURE / RAPPORT : blocage temporaire avec garde-fous, capture limitée à la source, identification passive (DNS inverse, whois), rapport JSON/MD/HTML avec MITRE ATT&CK. **Aucune contre-attaque.** | Table nftables temporaire `sonar_ir`, `/var/lib/sonar-deck/incidents/`. |
| `opencanary` | UTILE | local | **Pièges réseau** ([OpenCanary](https://github.com/thinkst/opencanary)) : faux SSH (2222), Telnet (2323), FTP (2121). Personne de légitime n'y touche : toute connexion est un signal d'intrusion fiable. | Environnement Python isolé `/opt/sonar-deck/opencanary`, service sans privilèges, journal `/var/log/opencanary/`. |

### Réseau

| Module | Niveau | Risque | Ce qu'il fait | Ce qu'il touche |
|---|---|---|---|---|
| `opensnitch` | UTILE | local | **Pare-feu applicatif** : demande, programme par programme, d'autoriser ou refuser les connexions sortantes ([OpenSnitch](https://github.com/evilsocket/opensnitch)). Complète le radar, qui voit les connexions mais ne filtre pas par programme. | Table nftables dédiée, `/etc/opensnitchd`. Aucun binaire téléchargé automatiquement. |

### Audit et intégrité

| Module | Niveau | Risque | Ce qu'il fait |
|---|---|---|---|
| `lynis` | UTILE | passif | Affiche l'indice de durcissement du dernier audit Lynis (aucun audit lancé automatiquement). |
| `nmap-self` | AVANCÉ | audit | Ports ouverts de **cette** machine uniquement (127.0.0.1 et ses propres adresses). |
| `apparmor` | RECOMMANDÉ | passif | État du confinement AppArmor. |
| `rkhunter` | UTILE | passif | Date et résultat du dernier contrôle de rootkits. |
| `chkrootkit` | AVANCÉ | passif | Présence de l'outil (contrôle ponctuel, à lancer vous-même). |
| `clamav` | UTILE | passif | État du démon antivirus et des signatures. |
| `aide` | AVANCÉ | passif | Présence de la base d'intégrité des fichiers. |

Chaque module a sa fenêtre de **santé** (OK / ATTENTION / KO, avec la cause d'un échec) dans la console et le widget. Pour écrire le vôtre : copiez [`modules/_template`](modules/_template) (manifeste TOML + scripts `status.sh` / `view.sh` / `enable.sh`) ; la CI valide le manifeste.

### Indicateur de connexion sécurisée

En haut de la console **et du widget**, un verdict en clair dit si votre connexion est protégée **à cet instant** : `CONNEXION SÉCURISÉE` (VPN actif, kill-switch armé, aucune connexion hors tunnel), `CONNEXION ANONYMISÉE` (Tor actif et sortie Tor confirmée), `PROTÉGÉ, MAIS PAS VERROUILLÉ`, `FUITE DÉTECTÉE`, `HORS LIGNE — VERROUILLÉ` ou `NON PROTÉGÉ`. Chaque verdict s'accompagne d'une forme (■ ▲ ✖) et de la liste des contrôles `[ OK ]` / `[ KO ]` qui l'ont produit (la couleur n'est jamais seule).

**Limites, par honnêteté** : le verdict repose sur l'état *local* observé (tunnel, kill-switch, connexions vues, confirmation de sortie Tor). Il ne prouve pas l'anonymat absolu. Un VPN **sécurise** (chiffre, masque votre IP aux sites) mais votre fournisseur voit votre trafic : seul **Tor** anonymise, et encore pas contre un adversaire global. Il ne voit pas non plus ce que fait un programme qui contourne le système réseau.

### Voir un module : santé et données

Dans le panneau **MODULES**, cliquez sur le nom d'un module (ou **VOIR**) : une fenêtre affiche ses **contrôles de santé** (`[ OK ]` / `[ATTENTION]` / `[ KO ]`, avec la cause quand un service est en échec : dernières lignes du journal) puis **ses données** (alertes Suricata, avertissements rkhunter, indice Lynis, décisions CrowdSec, contacts OpenCanary, ports à l'écoute…). Les modules qui ont une action à la demande ajoutent un bouton (`METTRE À JOUR LES RÈGLES`, `LANCER UN CONTRÔLE`, `LANCER UN AUDIT`…), exécuté avec authentification. En ligne de commande : `sudo sonar-modules view suricata` / `sudo sonar-modules check rkhunter`. La lecture passe par un lanceur dédié (`sonar-module-view`, action polkit mémorisée, lecture seule). Votre propre module : ajoutez `view.sh` (lignes `OK|WARN|KO|INFO texte` puis données) et, si utile, `check.sh`.

### Liste du sonar (clic sur le radar)

Cliquez sur le **radar** (ou sur « LISTE DES CONNEXIONS ») : une fenêtre affiche toutes les connexions, **triées et colorées par zone du cadran**, et mise à jour en direct. La couleur s'accompagne toujours d'un libellé.

| Zone | Couleur | Signification |
|---|---|---|
| **FUITE** | rouge | hors tunnel alors que le VPN est actif |
| **EXPOSED** | ambre | directement vers Internet (dont la sous-couche NetBird) |
| **SECURE** | vert | via tunnel VPN, mesh NetBird ou Tor |
| **LAN** | cyan | réseau local et boucle locale |

<p align="center"><img src="docs/assets/radar-list.png" alt="Liste du sonar par zone" width="760"></p>

La fenêtre de la console s'adapte à la taille de l'écran (4 colonnes, défilement si besoin) ; `Échap` ferme la liste.

### Gérer les modules et l'IA locale depuis la console

- Le panneau **MODULES** liste chaque module avec son état (`●` activé, `○` disponible, `·` outil manquant) et un bouton **ACTIVER / DÉSACTIVER / INSTALLER** (confirmation affichant ce que le module touche, puis authentification polkit). Les modules activés remontent leur état en une ligne.
- Le panneau **IA LOCALE** parle à [Ollama](https://ollama.com) sur `127.0.0.1` uniquement : question libre, bouton **ANALYSER LA MENACE** (envoie à l'IA locale le contexte du cadran : sources, scans, ports exposés — rien ne quitte la machine) et **TERMINAL** (`ollama run`). Il n'apparaît utilisable que si Ollama et un modèle sont présents.
- Le **widget** transparent est **interactif sur ses boutons** : `CONSOLE` (ouvre la fenêtre complète), `P1 / P3`, sélecteur de mode, `BLOQUER / CAPTURE / RAPPORT`, liste des connexions (clic sur le radar) et boutons des modules activés. Seules ces zones captent la souris ; le reste du widget laisse passer les clics vers le bureau.

### Réponse à incident (modules `incident` + `opencanary`)

Depuis le cadran d'intrusion, choisissez une source puis **BLOQUER 1h**, **CAPTURE 60s** ou **RAPPORT** (authentification polkit à chaque action). En ligne de commande :

```bash
sudo sonar-incident block 203.0.113.77 --ttl 24h   # bloque l'entrant (temporaire, non persistant)
sudo sonar-incident capture 203.0.113.77 --seconds 120
sudo sonar-incident identify 203.0.113.77          # DNS inverse + whois publics (passif)
sudo sonar-incident report 203.0.113.77            # JSON + Markdown + HTML, copie dans ~/sonar-incident-reports/
```

- **Garde-fous** : la passerelle, les résolveurs DNS, le serveur Wazuh, les hôtes NetBird, les endpoints WireGuard, les adresses de la machine, loopback, multicast et link-local ne sont **jamais** bloqués.
- **Rapport** : chronologie, ports visés, identification passive, indicateurs de compromission, correspondance MITRE ATT&CK, recommandations (signalement à l'opérateur via le contact *abuse*, CERT, plainte).
- **Honeypot** : nous n'en réécrivons pas un, nous intégrons [OpenCanary](https://github.com/thinkst/opencanary) (faux SSH 2222, Telnet 2323, FTP 2121, service sans privilèges). Ses contacts alimentent les rapports d'incident.
- **Volontairement exclu : toute contre-attaque.** Une adresse source est souvent usurpée ou appartient à une victime compromise ; riposter est illégal dans la plupart des juridictions. Le projet documente et bloque, il n'attaque pas.

Niveaux de risque : `passive` (lecture seule), `local` (modifie cette machine), `audit` (sonde le réseau, machine locale par défaut). Les scripts des modules viennent du dépôt et sont relus en PR. Deux modules installent un composant tiers, **uniquement après votre confirmation** : `crowdsec` (dépôt apt officiel signé) et `opencanary` (paquet PyPI dans un environnement isolé, versions figées). Écrire le vôtre : [`CONTRIBUTING.md`](CONTRIBUTING.md#écrire-un-module).

## Installation

### Le plus simple : le paquet `.deb`

Téléchargez `sonar-deck_*_all.deb` et `SHA256SUMS` depuis la page [Releases](https://github.com/philogone/sonardeck/releases) (à partir de la première version publiée), vérifiez l'empreinte, puis :

```bash
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./sonar-deck_*_all.deb     # copie les fichiers, ne modifie rien d'autre
sudo sonar-deck-setup                       # active pour votre compte, puis menu des modules
sudo sonar-deck-deploy                      # facultatif : VPN + kill-switch (Proton recommandé, tout WireGuard accepté)
```

Vous pouvez aussi le construire vous-même : `packaging/build-deb.sh` (résultat dans `dist/`).

### Depuis les sources — choisissez la vôtre

| Votre besoin | Commandes |
|---|---|
| **Surveillance seule** : radar, cadran d'intrusion, widget — sans VPN ni rien d'autre | `sudo ./gui/install.sh` |
| **VPN + kill-switch**, sans IA ni tableau de bord web | `SONAR_OLLAMA=no SONAR_WEB=no sudo -E ./deploy/sonar-deck-deploy.sh` puis `sudo ./gui/install.sh` |
| **Tableau de bord web** sans VPN | `SONAR_VPN=no sudo -E ./deploy/sonar-deck-deploy.sh` |
| **Tout** (VPN, IA locale, web, interface) | `SONAR_OLLAMA=yes sudo -E ./deploy/sonar-deck-deploy.sh` puis `sudo ./gui/install.sh` |

Le détail pas à pas, pour l'installation complète :

```bash
git clone https://github.com/philogone/sonardeck.git
cd sonardeck

# 1. (si vous voulez le mode VPN) déposez vos profils WireGuard dans ~/wg-profiles/ — n'importe quel fournisseur
mkdir -p ~/wg-profiles && chmod 700 ~/wg-profiles
cp ~/Téléchargements/*.conf ~/wg-profiles/

# 2. Déploiement système, SANS armer le kill-switch (recommandé pour un premier essai)
SONAR_ARM_FW=no sudo -E ./deploy/sonar-deck-deploy.sh

# 3. Interface de bureau + capteur d'intrusion + widget au démarrage
sudo ./gui/install.sh
```

Le script de déploiement ne coupe **jamais** votre accès réseau avant d'avoir téléchargé les paquets et le modèle : le kill-switch n'est écrit et armé qu'à l'étape 5.

**Armer le kill-switch après avoir monté le VPN** (aucune coupure) :

```bash
sudo kvpn up <profil>     # ex. us-free-137
sudo kvpn fw on
sudo kvpn check           # contrôle automatique (services, pare-feu, IP, DNS, IPv6)
```

Pour ne pas lancer le widget à l'ouverture de session : `sudo NO_AUTOSTART=1 ./gui/install.sh`.

### Étapes du déploiement

| # | Étape | Détail |
|---|---|---|
| 1 | `KVPN` | *(module VPN)* Installe `/usr/local/bin/kvpn` |
| 2 | `WG` | *(module VPN)* Importe `~/wg-profiles/*.conf` vers `/etc/wireguard/` (root, `600`) |
| 3 | `PKGS` | Paquets système et réseau (+ `openresolv` si `resolvconf` manque) |
| 4 | `OLLAMA` | *(facultatif)* Ollama lié à `127.0.0.1`, modèle selon la RAM |
| 5 | `FW` | *(module VPN)* Écrit et (optionnellement) arme le kill-switch |
| 6 | `DECK` | *(facultatif)* Tableau de bord web sur `127.0.0.1:8787` |

Les étapes non demandées sont marquées `SKIP` dans le bilan. Chaque étape exécutée est **vérifiée** ; en cas d'échec : `r` (réessayer), `s` (passer), `a` (arrêter). Journal : `~/.local/state/sonar-deck/deploy.log`. Sauvegardes : `/var/backups/sonar-deck/`.

## Utilisation

### Ligne de commande : `kvpn`

```text
kvpn list                    profils disponibles
kvpn import [dossier]        importe des .conf (défaut : ~/wg-profiles)
sudo kvpn up <profil>        coupe le VPN actif, monte <profil>
sudo kvpn down               coupe les VPN WireGuard (hors mesh NetBird)
kvpn status                  WG_UP <iface> | WG_DOWN  (+ MESH_UP wt0)
sudo kvpn fw on|off|status|render
sudo kvpn check              contrôles post-déploiement
```

### Console de bureau

Lancez **SONAR DECK** depuis le menu des applications, ou :

```bash
python3 ~/.local/bin/sonar-deck-gui.py
```

| Option | Effet |
|---|---|
| *(aucune)* | Console complète et interactive |
| `--widget` | Widget transparent de bureau |
| `--demo` | Données synthétiques, aucune requête réseau (démonstration, captures) |
| `--screenshot FICHIER.png` | Écrit un rendu de la fenêtre puis quitte (documentation) |
| `--selftest` | Imprime la télémétrie collectée en JSON |

Raccourcis : `Ctrl+P` phosphore vert/ambre, `Ctrl+N` nouvelle identité Tor, `Ctrl+Q` quitter.

### Tableau de bord web

`http://127.0.0.1:8787`, service `sonar-deck.service`, utilisateur non privilégié. Désactiver la requête d'IP externe : `SONAR_NO_EXTIP=1`.

## Les trois modes réseau

| Mode | Ce qui se passe | Kill-switch |
|---|---|---|
| **DIRECT** | Coupe VPN et Tor. **Aucune protection.** Confirmation demandée. | désarmé |
| **VPN** | Coupe Tor, monte le profil WireGuard choisi, puis arme le kill-switch. | **armé** |
| **TOR** | Coupe le VPN, met le kill-switch en pause, lance `anonsurf start`. | en pause |

Un mode `LOCKDOWN` est affiché quand le kill-switch est armé sans VPN actif : le trafic est coupé (hors LAN) par conception.

## Le radar

```
 angle  = type de service   WEB · DNS · MAIL · SSH · VPN · SYS · OTHER
 rayon  = niveau de protection
          anneau interne   LAN       réseau local, loopback
          anneau du milieu SECURE    tunnel WireGuard, mesh NetBird, Tor
          anneau externe   EXPOSED   sortie directe par l'interface physique
```

- La classe d'une connexion vient de l'**interface propriétaire de son adresse locale** (un socket lié à l'IP du tunnel sort par le tunnel).
- En mode VPN, une connexion `EXPOSED` apparaît en **losange rouge pulsant** : c'est une **fuite**, signalée aussi dans le journal d'actions. Le trafic « sous-couche » de NetBird est signalé en orange mais pas compté comme fuite.
- Un anneau d'impact marque chaque **nouvelle connexion** ; un flash rouge sur le bord marque un paquet **bloqué** ou une **sonde entrante** (secteur selon le port).
- Survolez un point : processus, destination, interface, classe.

## Le cadran d'intrusion

<p align="center"><img src="docs/assets/dial.png" alt="Cadran CALM / PROBED / HOSTILE" width="380"></p>

Le capteur repose sur deux briques, toutes deux **passives** :

- `sonar_watch` : table nftables en `policy accept` qui journalise (débit limité) les **nouvelles connexions entrantes** destinées à la machine, même quand le kill-switch n'est pas armé ;
- `sonar-events` : service root qui extrait du journal *uniquement* les événements utiles vers `/run/sonar-deck/events.log`. Votre compte n'a donc **pas besoin** d'accéder au journal complet.

**Score** (fenêtre glissante de 5 minutes) :

```
score = min(100,  2,5 × Σ poids(sondes)  +  35 si scan  +  min(30, 10 × échecs d'authentification))
poids : TCP port fermé 3,0 · TCP service à l'écoute 1,5 · UDP port fermé 2,0 · UDP à l'écoute 0,3 · ICMP 1,0
scan  : une même source touche ≥ 6 ports distincts en 60 s
niveau: CALM < 15 ≤ PROBED < 45 ≤ HOSTILE
```

Le panneau liste aussi les **ports exposés** (sockets en écoute hors loopback). Voir [`docs/threat-monitor.md`](docs/threat-monitor.md).

> Ce n'est pas un IDS. C'est un indicateur de situation, complémentaire d'un outil comme Wazuh.

## Le widget de bureau

**Réglages** : le bouton `RÉGLAGES` du widget ouvre un menu de cases à cocher (verdict, radar, métriques système, cadran d'intrusion, mode réseau, routage, services, modules) ; le choix est mémorisé dans `~/.config/sonar-deck/widget.json`. Par défaut les métriques et les services sont masqués (ils prennent de la place). Si ce que vous avez coché dépasse la hauteur de l'écran, les panneaux les moins importants sont **masqués automatiquement** (services, modules, métriques, routage, radar, dans cet ordre) et le menu vous indique lesquels ; le calcul est refait à chaque changement de contenu.

`sonar-deck-gui.py --widget` affiche radar, cadran, jauges, routage et services dans une fenêtre :

- transparente (fonds à ~55 % d'opacité, texte avec halo pour rester lisible sur un fond d'écran) ;
- sans bordure, hors barre des tâches, **derrière toutes les fenêtres**, visible sur tous les bureaux ;
- **interactive sur ses seuls boutons** (`CONSOLE`, `P1 / P3`, modes, réponse à incident, modules, radar) ; ailleurs les clics sont censés traverser vers le bureau (comportement dépendant du compositeur : à vérifier sur votre bureau) ;
- placée en haut à droite de l'écran principal.

Arrêt : `pkill -f 'sonar-deck-gui.py --widget'`. Démarrage automatique : `~/.config/autostart/sonar-deck-widget.desktop`.

## Kill-switch et NetBird

Le pare-feu vit dans **sa propre table** (`inet sonar_fw`) : il ne fait **jamais** de `flush ruleset`, donc ne casse ni les règles de NetBird, ni celles de Docker, ni celles de `wg-quick`.

Si NetBird est détecté (`netbird`, `/etc/netbird`, ou l'interface `wt0`), le pare-feu autorise :

- l'interface du mesh (`wt0`) en entrée et sortie ;
- le port d'écoute WireGuard de NetBird (lu via `wg show`) et le port STUN `3478/udp` ;
- les adresses IP de votre serveur de management, lues dans `/etc/netbird/config.json`, ou listées dans `/etc/sonar-deck/netbird-hosts` (un hôte par ligne).

Détails, schéma des règles et limites dans [`docs/kill-switch.md`](docs/kill-switch.md).

## Configuration

**Variables d'environnement du déploiement**

| Variable | Valeurs | Effet |
|---|---|---|
| `SONAR_USER` | compte | Utilisateur cible si `sudo` ne le fournit pas |
| `SONAR_VPN` | `yes` (défaut) · `no` | Module VPN + kill-switch (étapes 1, 2, 5) |
| `SONAR_OLLAMA` | `ask` (défaut) · `yes` · `no` | IA locale : proposée, jamais imposée (non interactif = non) |
| `SONAR_WEB` | `yes` (défaut) · `no` | Tableau de bord web `127.0.0.1:8787` |
| `SONAR_ARM_FW` | `yes` · `no` · `ask` · `auto` | Armer le kill-switch à l'étape 5 (défaut : armé si des profils existent) |
| `SONAR_NETBIRD` | `auto` · `on` · `off` | Gestion de NetBird |
| `NB_IFACE` | `wt0` | Nom de l'interface NetBird |
| `SONAR_NO_EXTIP` | `1` | Aucune requête d'IP externe (console et tableau de bord web) |

**Fichiers**

| Fichier | Rôle |
|---|---|
| `/etc/sonar-deck/kvpn.conf` | `NB_IFACE`, `SONAR_NETBIRD`, `SONAR_LAN_IN` |
| `/etc/sonar-deck/firewall.nft` | Règles générées par `kvpn fw render` (ne pas éditer) |
| `/etc/sonar-deck/netbird-hosts` | Hôtes NetBird à autoriser hors VPN |
| `/etc/sonar-deck/watch.nft` | Sonde d'intrusion passive |
| `/etc/sonar-deck/profiles.list` | Noms des profils (pour la console) |
| `/run/sonar-deck/events.log` | Événements de sécurité (créé par `sonar-events`) |

Par défaut, le trafic **entrant** depuis le LAN est refusé ; `SONAR_LAN_IN="yes"` dans `kvpn.conf` le rétablit.

## Vérifier son installation

```bash
sudo kvpn check
```

Contrôles manuels :

| Élément | Commande | Attendu |
|---|---|---|
| Pare-feu | `sudo kvpn fw status` · `sudo nft list table inet sonar_fw` | `ARMED`, `policy drop` |
| Sans VPN | `curl -m5 https://api.ipify.org` | échoue (kill-switch armé) |
| IP | `sudo kvpn up <profil>` puis `curl https://api.ipify.org` | IP du VPN, pas celle du FAI |
| DNS | `dig +short TXT o-o.myaddr.l.google.com` | résolveur du VPN |
| IPv6 | `curl -6 -m6 https://api64.ipify.org` | échec, ou adresse du VPN |
| Ollama | `ss -ltn 'sport = :11434'` | uniquement `127.0.0.1:11434` |
| Capteurs | `systemctl is-active sonar-watch sonar-events` | `active` |
| Sonde | `nmap -p 1-100 <votre IP>` depuis un autre appareil du LAN | l'aiguille monte |
| Urgence | `sudo kvpn fw off` | tout est rétabli |

## Sécurité et vie privée

- **Rien n'écoute hors loopback** côté SONAR DECK : tableau de bord web et Ollama sont liés à `127.0.0.1` ; le tableau de bord vérifie l'en-tête `Host` (anti DNS-rebinding) et envoie une CSP stricte.
- **Aucune télémétrie.** La seule requête externe est la détection de l'IP de sortie (`check.torproject.org` pour la console, `api.ipify.org` pour le tableau de bord web). Désactivable avec `SONAR_NO_EXTIP=1`.
- **Élévation de privilèges minimale** : la console tourne sans privilèges ; seules les bascules passent par `pkexec` vers `sonar-mode`, qui valide strictement ses arguments (mode, nom de profil).
- **`/run/sonar-deck/events.log` est lisible par tous les utilisateurs locaux.** Il contient des extraits du journal : adresses des sondes et des lignes d'échec d'authentification (noms d'utilisateur compris). Sur une machine multi-utilisateurs, restreignez ses droits dans l'unité `sonar-events.service`.
- **Les profils WireGuard contiennent des clés privées.** Ils sont copiés en `root:root 600`. Un profil contenant `PostUp`/`PreUp` exécute ces commandes **en root** via `wg-quick` : le script vous avertit.
- Le déploiement télécharge l'installateur d'Ollama depuis `ollama.com` et l'exécute en root (comportement standard d'Ollama). Lisez-le au préalable si vous le souhaitez.

Signalement de vulnérabilité : voir [`SECURITY.md`](SECURITY.md).

## Limites connues

- **Mode TOR + NetBird / Wazuh** (uniquement si vous utilisez ces outils) : le comportement d'anonsurf vis-à-vis de l'interface `wt0` et du LAN n'est pas validé. Le mesh peut tomber le temps du mode TOR. Le bouton `DIRECT` rétablit l'état normal.
- **`Endpoint` en nom d'hôte** : kill-switch armé et VPN coupé, le DNS est bloqué ; l'hôte doit être résolu *avant* l'armement (les profils Proton utilisent des IP).
- **Capteur d'intrusion** : il ne voit que les connexions *entrantes vers la machine* (pas le trafic transitant, ni les attaques internes à l'hôte). Il est limité en débit et peut être bruyant sur un réseau hostile.
- **Détection de fuite** : en mode TOR, la classification « hors tunnel » n'est pas possible (la redirection est transparente) ; toutes les connexions y sont classées `TOR`.
- **Widget** : testé sur KDE Plasma (KWin, XWayland). GNOME/Mutter ne respecte pas toujours « en arrière-plan » ; non testé. La position de la barre des tâches est lue via D-Bus sous Plasma ; ailleurs le widget l'ignore et peut la recouvrir.
- **`ss -p`** : un utilisateur non privilégié ne voit que les noms de ses propres processus.
- IPv6 : géré (ICMPv6/NDP, endpoints IPv6) mais moins testé qu'IPv4.

## Feuille de route

- **S'appuyer sur l'existant** : honeypot = OpenCanary, blocage et listes de menaces = CrowdSec, pare-feu applicatif = OpenSnitch, installation par paquet `.deb` (livrés en bêta) ; à venir : redirection de ports vers les leurres, export STIX, intégration Wazuh.
- **Confiance** : le **test de fuite du kill-switch tourne en CI** (voir [`tests/leak`](tests/leak)) ; à venir : tests des garde-fous d'incident, relecture de sécurité indépendante, niveau de validation de chaque fonction indiqué dans [`docs/comparison.md`](docs/comparison.md).
  *Hors périmètre, par principe :* toute action offensive envers un tiers (« hack back »).
- **Audit de sécurité du code** : passes n°1 (gui, déploiement) et n°2 (modules `opencanary` et `crowdsec`) — revues internes **réalisées**, résultats dans [`docs/security-audit.md`](docs/security-audit.md) (13 constats corrigés, risques résiduels listés) ; les tests des garde-fous tournent en CI. À venir : recherche d'un **relecteur indépendant** avant toute version stable.
- **Module `identity`** (envisagé) : MAC aléatoire et nom d'hôte non envoyé en DHCP via NetworkManager (réversible), et contrôle « identité » dans la console (MAC, nom d'hôte, fuseau horaire/langue face à l'IP de sortie, IPv6, DNS). Limite assumée : il ne masque ni les comptes ni l'empreinte du navigateur.
- Validation du mode TOR avec un mesh NetBird.
- Autres environnements de bureau pour le widget.

## Désinstallation

```bash
sudo ./uninstall.sh            # retire services, règles, binaires et fichiers utilisateur
sudo ./uninstall.sh --purge    # retire aussi journaux et état (~/.local/state/sonar-deck)
```

Ne sont **pas** touchés : les profils WireGuard (`/etc/wireguard`), Ollama et ses modèles, les paquets installés, anonsurf et NetBird.

## Documentation détaillée

| Document | Contenu |
|---|---|
| [`docs/security-audit.md`](docs/security-audit.md) | Audit de sécurité interne : constats corrigés, risques résiduels |
| [`docs/architecture.md`](docs/architecture.md) | Composants, flux de données, services systemd, fichiers |
| [`docs/kill-switch.md`](docs/kill-switch.md) | Règles nftables ligne par ligne, NetBird, DNS, IPv6, cas limites |
| [`docs/threat-monitor.md`](docs/threat-monitor.md) | Capteurs, modèle de score, réglages, faux positifs |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | Pannes courantes et remèdes |
| [`CHANGELOG.md`](CHANGELOG.md) | Historique des versions |

## Contribuer

Les issues et pull requests sont les bienvenues, en particulier :

- des **retours de test** (autres distributions, GNOME/XFCE, Wayland natif) ;
- la validation du **mode TOR avec NetBird** ;
- de nouveaux **capteurs** (ex. alertes Wazuh locales) ou thèmes.

Voir [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence et remerciements

Distribué sous licence **MIT** (voir [`LICENSE`](LICENSE)).

Ce projet s'appuie sur des logiciels tiers, dont il n'est **pas affilié** : [WireGuard](https://www.wireguard.com), [nftables](https://netfilter.org/projects/nftables/), [anonsurf](https://gitlab.com/parrotsec/anonsurf) et [Parrot OS](https://parrotsec.org), [Tor](https://www.torproject.org), [NetBird](https://netbird.io), [Wazuh](https://wazuh.com), [Ollama](https://ollama.com). Les noms de marques appartiennent à leurs propriétaires. Les profils WireGuard peuvent provenir de n'importe quel fournisseur ; les noms cités (Proton VPN, Mullvad, IVPN…) ne sont que des exemples.

> **Avertissement.** SONAR DECK est un outil de durcissement et de supervision fourni **sans garantie**. Un kill-switch logiciel peut présenter des failles ; vérifiez vous-même l'absence de fuites (`sudo kvpn check`) avant de vous y fier pour un usage sensible.
