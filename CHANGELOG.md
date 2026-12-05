# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Le projet est en bêta : les versions `0.x` peuvent contenir des changements incompatibles.

## [Non publié]

_Rien pour l'instant._

## [0.2.0] — 2026-12-05

### Corrigé
- **Suricata** : `suricata-update` est un paquet séparé sous Debian/Ubuntu/Parrot et n'était pas installé par le module (aucune règle, service en échec). Le module l'installe, la vue indique la cause exacte et propose l'interface réseau réelle quand `af-packet` pointe vers une interface inexistante (`eth0` par défaut), et le bouton « METTRE À JOUR LES RÈGLES » explique ce qui manque.

### Sécurité
- **Audit, passe n°2 : modules `opencanary` et `crowdsec`** (F-10 à F-13). CrowdSec ne peut plus couper le VPN ou le DNS en bloquant la passerelle ou l'endpoint (allowlist `sonar-deck`, ou alerte KO dans la vue sur les versions < 1.6.8) ; détection du paquet corrigée sur les systèmes francisés (le dépôt tiers était ajouté à tort) ; clé et source apt en `0644` avec validation de la clé et empreinte affichée ; OpenCanary : journal avec rotation, limites de tâches et de descripteurs, durcissement systemd. Nouvelle commande `sonar-incident protected`.
- **Polkit : retirer la protection exige une authentification à chaque fois** (F-08). Nouveau helper `sonar-mode-arm` (`vpn`, `profiles`, authentification mémorisée) ; `direct`, `tor` et `newid` passent par `sonar-mode`, action `auth_admin`. Auparavant une authentification valide ~5 min permettait de désarmer le kill-switch sans invite.
- Lanceurs `.desktop` : chemin du `$HOME` correctement échappé (F-09) ; l'autostart du widget passe par `sonar-deck-widget-start`.
- **CI durcie** (R-08) : action `checkout` épinglée par empreinte de commit, jeton en lecture seule sur la CI, Dependabot pour les mises à jour des actions.
- **Tests des garde-fous de `sonar-incident` en CI** (`tests/incident/`, 17 tests) : adresses protégées jamais bloquées (y compris sous forme IPv6 mappée), bornes de durée, environnement ignoré par un vrai root, livraison de rapport sans suivi de lien symbolique.

### Documentation
- README (FR et EN) : section **Bibliothèque de modules** réécrite par catégorie, avec niveau d'importance, risque, ce que chaque module lit/écrit et le partage de données ; la version anglaise n'avait pas cette section.

### Ajouté (widget)
- **Réglages du widget** (`RÉGLAGES`) : choix des panneaux affichés, mémorisé ; **ajustement automatique** à la hauteur de l'écran, recalculé à chaque changement (le widget ne sort plus par le bas) ; lignes de modules compactes (`VOIR` seul, `DÉSACTIVER` dans la fenêtre du module).
- **Image d'aperçu de lien** (`docs/assets/social-preview.png`, 1280×640) et bannière mise à jour (Debian · Ubuntu · Parrot OS).

### Corrigé
- Les fenêtres secondaires ouvertes depuis le widget (liste des connexions, module, réglages, confirmations) héritaient du fond transparent et du flou : elles sont désormais opaques et lisibles.

### Ajouté (visibilité)
- **Indicateur de connexion sécurisée** (console et widget) : verdict en clair (sécurisée / anonymisée / pas verrouillée / fuite / hors ligne / non protégée) avec la liste des contrôles ; limites documentées (un VPN sécurise, seul Tor anonymise).
- **Fenêtre par module** : clic sur un module (ou `VOIR`) pour sa santé (OK / ATTENTION / KO, avec la cause d'un échec) et ses données ; `sonar-modules view|check`, hooks `view.sh` / `check.sh`, lanceur `sonar-module-view` avec action polkit `local.sonardeck.modules.view` (lecture seule, mémorisée). Vues écrites pour les 16 modules ; actions à la demande pour Suricata (règles), rkhunter, chkrootkit, Lynis, ClamAV, AIDE. L'essai sur un poste réel a déjà révélé un Suricata en échec (règles absentes, interface inexistante).

### Ajouté
- **Test de fuite du kill-switch** (`tests/leak/`) : les règles réelles de `kvpn fw render` sont chargées dans des espaces réseau jetables face à un faux Internet ; vérifie IPv4/IPv6, DNS (y compris vers le LAN), port exact de l'Endpoint, trafic entrant et retour à la normale. Exécuté en CI ; un sabotage volontaire est bien détecté.
- **Paquet `.deb`** (`packaging/build-deb.sh`, workflow `release` sur tag `v*`) : copie les fichiers dans `/usr/share/sonar-deck` et fournit `sonar-deck-setup` / `sonar-deck-deploy` / `sonar-deck-uninstall` ; rien n'est activé automatiquement.
- Module **`opensnitch`** (pare-feu applicatif) : paquets apt si disponibles, sinon instructions vers les `.deb` officiels (aucun binaire téléchargé automatiquement).

### Corrigé
- `install.sh` copiait les modules avec des droits `775` (umask 002) : `sonar-modules` les refusait comme « non fiables ». Droits ramenés à `755`/`644`.
- Le menu des modules **présélectionne désormais les modules recommandés installables** (CrowdSec n'était pas proposé tant qu'il n'était pas installé) et demande un **consentement explicite** pour tout module qui partage des données (CrowdSec). `fail2ban` passe en « utile » (CrowdSec fait de même en plus complet).

### Modifié (s'appuyer sur l'existant)
- **Honeypot : [OpenCanary](https://github.com/thinkst/opencanary)** remplace notre leurre maison (`sonar-honeypot` supprimé). Module `opencanary` : environnement Python isolé, versions figées (`constraints.txt`), service sans privilèges, faux SSH/Telnet/FTP sur ports non privilégiés ; les rapports d'incident lisent son journal JSON.
- **Blocage et listes de menaces : [CrowdSec](https://www.crowdsec.net)** (nouveau module `crowdsec`) : dépôt apt officiel signé ajouté après confirmation (`prepare.sh`), moteur + bouncer nftables. Les manifestes déclarent désormais un champ `data_sharing` affiché avant activation (CrowdSec partage des métadonnées de signal).
- **VPN** : l'installation recommande Proton VPN (compte à créer, offre gratuite à vérifier) et guide pas à pas l'import du fichier WireGuard ; tout fournisseur reste accepté.
- **Positionnement** : README recentré (tableau de bord de sécurité Debian/Ubuntu qui pilote des outils éprouvés) et nouvelle page [`docs/comparison.md`](docs/comparison.md) (comparatif honnête, niveau de validation).

### Ajouté (console)
- **Liste du sonar** : un clic sur le radar ouvre une fenêtre listant les connexions par zone (FUITE / EXPOSED / SECURE / LAN) avec code couleur et libellé, mise à jour en direct.

### Modifié (widget)
- Le widget est **interactif sur ses boutons** : `CONSOLE` (ouvre la fenêtre complète), `P1 / P3`, sélecteur de mode, BLOQUER / CAPTURE / RAPPORT, liste des connexions (clic sur le radar) et boutons des modules ; les clics ailleurs sont destinés à traverser vers le bureau (non vérifié sur tous les compositeurs).

### Corrigé
- Widget : les cadres du bas des deux colonnes sont **alignés** (le dernier panneau de la colonne centrale absorbe l'espace libre).
- Widget : sous KDE, KWin pouvait **maximiser verticalement** la fenêtre à l'ouverture (hauteur supérieure à la zone utile) et la remonter sur la barre ; elle est démaximisée, recompactée et repositionnée sous la barre des tâches.
- La console dépassait la hauteur de l'écran : mise en page en 4 colonnes, taille calée sur la zone de travail de l'écran, défilement si nécessaire.
- Journal du honeypot illisible par la console.
- Widget : hauteur recompactée (804 px au lieu de 1185), style plus dense, zones vides masquées, panneaux secondaires masqués automatiquement si l'écran est trop petit.
- Widget : **tient compte de la barre des tâches** (KDE Plasma : position et épaisseur lues via D-Bus, haut/bas/gauche/droite) ; GTK sous XWayland ne la voit pas. Ailleurs : aucune marge.

### Sécurité
- **Audit de code, passe n°1** ([`docs/security-audit.md`](docs/security-audit.md)) : garde-fous de `sonar-incident` (IPv6 mappée, zones), livraison de rapport sans suivi de lien symbolique, un vrai root ignore l'environnement, vérification de propriété des modules avant exécution des hooks, plafonds du honeypot.

### Ajouté
- **Menu de choix des modules** à l'installation (`sonar-modules wizard`) : explication de chaque module, indicateur d'importance (RECOMMANDÉ / UTILE / AVANCÉ), détails `?N`, installation apt à la demande ; non interactif : `SONAR_MODULES=a,b` ou `none`.

### Ajouté
- **Bibliothèque de modules activables** (`modules/`) et CLI `sonar-modules` (`list`, `info`, `enable`, `disable`, `status`, `doctor`) : manifestes TOML déclaratifs (risque, lectures, écritures, réseau), confirmation avant activation, installation apt optionnelle, gabarit `_template`, validation en CI. Modules : `fail2ban`, `lynis`, `nmap-self`, `ufw`, `arpwatch`, `apparmor`, `auditd`, `suricata`, `rkhunter`, `chkrootkit`, `clamav`, `aide`, `incident`, `honeypot`.
- **Réponse à incident** : `sonar-incident` (blocage temporaire avec garde-fous, capture limitée à la source, identification passive, rapport JSON/MD/HTML avec MITRE ATT&CK), `sonar-honeypot` (leurre à faible interaction + tarpit), boutons BLOQUER / CAPTURE / RAPPORT dans le cadran, action polkit dédiée. Aucune contre-attaque.
- Feuille de route : audit de sécurité du code.
- Console : panneau **MODULES** (activer / désactiver / installer via polkit) et panneau **IA LOCALE** (Ollama sur 127.0.0.1 : questions, analyse du contexte du cadran, terminal). Le widget affiche les modules activés.

### Modifié
- **Aucun outil tiers n'est plus requis.** `gui/install.sh` ne s'arrête qu'à GTK ; kvpn, anonsurf, nftables et polkit sont détectés (bilan à l'installation).
- `sonar-mode` : chaque mode n'exige que ses propres composants (DIRECT fonctionne sans kvpn ni anonsurf).
- Console : boutons `VPN` / `TOR` grisés avec infobulle explicative si le module manque ; mode « surveillance seule » ; panneau *Services* dynamique (uniquement ce qui est installé) + `~/.config/sonar-deck/services.conf` pour ajouter les siens ; Ollama absent = `N/A` ; IP de sortie avec service de repli.
- Déploiement : `SONAR_VPN`, `SONAR_OLLAMA` (proposé, jamais imposé), `SONAR_WEB` ; étapes ignorées marquées `SKIP` ; `kvpn check` ne contrôle que les services installés ; gabarit de profil sans fournisseur.

## [0.1.0] — 2026-12-05

Première publication.

### Ajouté

**Déploiement système (`deploy/`)**
- Script de déploiement en six étapes vérifiées (`kvpn`, import WireGuard, paquets, Ollama, kill-switch, tableau de bord web), avec journal, sauvegardes, reprise `r`/`s`/`a` et bilan final.
- `kvpn` : `list`, `import`, `up`, `down`, `status`, `fw on|off|status|render`, `check`.
- Kill-switch nftables dans une table dédiée `inet sonar_fw` (jamais de `flush ruleset`), politique `drop`, blocage du DNS hors tunnel, autorisation exacte des `Endpoint` WireGuard (IP + port), DHCP et IPv6 (NDP) gérés, service `sonar-fw.service`.
- Compatibilité **NetBird** auto-hébergé : interface `wt0` exclue des VPN, règles du mesh, hôtes de management détectés ou fournis via `/etc/sonar-deck/netbird-hosts`.
- Ollama lié à `127.0.0.1:11434` (`KEEP_ALIVE=5m`, `MAX_LOADED_MODELS=1`), modèle selon la RAM.
- Tableau de bord web `127.0.0.1:8787` : esthétique rétro-filaire, radar animé, barres, sockets, logs ; vérification de l'en-tête `Host`, CSP stricte.
- `openresolv` installé si `resolvconf` manque (requis par `wg-quick` pour `DNS=`).

**Interface de bureau (`gui/`)**
- Console GTK3 : radar, jauges, sparkline réseau, services (Wazuh, Ollama, NetBird, Tor, kill-switch), sockets, journal d'actions.
- Modes **exclusifs** `DIRECT` / `VPN` / `TOR` (anonsurf) via `pkexec` + `sonar-mode`, nouvelle identité Tor.
- Radar à signification : rayon = niveau de protection (`LAN` / `SECURE` / `EXPOSED`), angle = type de service, **détection de fuite** hors tunnel, anneau d'impact sur les nouvelles connexions, infobulle.
- **Cadran d'intrusion** (`CALM` / `PROBED` / `HOSTILE`) : sondes entrantes, détection de scan de ports, échecs d'authentification, tableau des sources, ports exposés.
- Capteurs `sonar-watch` (table nftables passive) et `sonar-events` (extraction d'événements, sans donner accès au journal complet).
- **Widget de bureau** transparent (`--widget`) : sans bordure, derrière les fenêtres, insensible aux clics, lancé à l'ouverture de session.
- Options `--demo` (données synthétiques), `--selftest`, `--screenshot`.
- `install.sh` et `uninstall.sh`.

**Projet**
- Documentation (README FR/EN, architecture, kill-switch, moniteur de menaces, dépannage), licence MIT, CI (`bash -n`, `shellcheck`, compilation Python, validation nftables, rendu hors écran).

### Connu / non validé

- Mode TOR en présence de NetBird / Wazuh (voir README, *Limites connues*).
- Widget testé uniquement sur KDE Plasma (KWin, XWayland).
