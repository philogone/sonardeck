# Architecture

SONAR DECK se compose de **deux sous-ensembles indépendants** qui partagent le même nom d'identité visuelle :

| Sous-ensemble | Dossier | S'installe avec | Dépend de |
|---|---|---|---|
| Déploiement système | `deploy/` | `sudo ./deploy/sonar-deck-deploy.sh` | rien |
| Interface de bureau et capteurs | `gui/` | `sudo ./gui/install.sh` | `kvpn` et le kill-switch du déploiement, `anonsurf` |

La console GTK a besoin de `kvpn` (état WireGuard) et de `sonar-mode` (bascules). Le tableau de bord web fonctionne seul.

## Vue d'ensemble

```
┌──────────────────────── session utilisateur (sans privilèges) ─────────────────────────┐
│  sonar-deck-gui.py  (GTK3, thread de télémétrie toutes les 3 s)                        │
│    console │ --widget │ --demo │ --selftest │ --screenshot                              │
│  sonar-deck.py      (serveur web 127.0.0.1:8787, service systemd utilisateur non-root) │
└───────┬─────────────────────────────┬───────────────────────────────┬──────────────────┘
        │ pkexec                      │ lecture                       │ lecture
        ▼                             ▼                               ▼
┌──────────────────┐     /run/sonar-deck/events.log        kvpn status · anonsurf status --json
│ sonar-mode (root)│               ▲                        ss · ip · systemctl is-active
└──┬───────────┬───┘               │
   │           │            ┌──────┴──────────┐        ┌───────────────────────────────┐
   ▼           ▼            │ sonar-events    │◄───────┤ journald (noyau, authentif.)  │
 kvpn      anonsurf         │ (service root)  │        └───────────────▲───────────────┘
   │                        └─────────────────┘                        │ logs nftables
   ▼                                                                   │
 wg-quick ──► interface wg*          ┌─────────────────────────────────┴─────────────┐
 nftables ──► table inet sonar_fw    │ nftables : sonar_fw (kill-switch, policy drop)│
                                     │            sonar_watch (sonde, policy accept) │
                                     └───────────────────────────────────────────────┘
```

## Composants

### `deploy/sonar-deck-deploy.sh`

Script unique, en six étapes vérifiées (voir le README). Il **embarque** les fichiers qu'il installe :

| Fichier installé | Origine dans le script | Rôle |
|---|---|---|
| `/usr/local/bin/kvpn` | `write_kvpn()` | Assistant WireGuard / kill-switch / contrôles |
| `/etc/sonar-deck/kvpn.conf` | étape 1 | Réglages (`NB_IFACE`, `SONAR_NETBIRD`, `SONAR_LAN_IN`) |
| `/etc/systemd/system/sonar-fw.service` | étape 5 | Charge/décharge la table `sonar_fw` |
| `/etc/systemd/system/ollama.service.d/override.conf` | étape 4 | Ollama sur `127.0.0.1`, `KEEP_ALIVE=5m`, `MAX_LOADED_MODELS=1` |
| `~/.local/bin/sonar-deck.py` | `write_deck_py()` | Tableau de bord web |
| `/etc/systemd/system/sonar-deck.service` | étape 6 | Service du tableau de bord, durci (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`) |

Garde-fous : refus de s'exécuter hors `sudo`, vérification de l'espace disque (≥ 5 Go) et des commandes requises, sauvegarde (`/var/backups/sonar-deck/<horodatage>/`) des fichiers remplacés, journal `~/.local/state/sonar-deck/deploy.log`, désarmement temporaire d'un kill-switch déjà actif pendant le déploiement (puis ré-armement).

### `gui/sonar-deck-gui.py`

Un seul fichier Python/GTK3 :

- **`Collector`** (thread) : toutes les 3 s, interroge `kvpn status`, `anonsurf status --json`, `systemctl is-active`, `ss`, `ip`, `/proc`, `/sys`, le fichier d'événements ; l'IP de sortie est récupérée dans un **thread séparé** (cache 60 s, invalidé si le mode ou l'interface change). Résultat : un dictionnaire poussé dans le thread GTK via `GLib.idle_add`.
- **`DemoCollector`** : même interface, données synthétiques.
- **Widgets de dessin** (cairo) : `WireBar`, `Spark`, `Radar`, `ThreatDial`.
- **`Deck`** : la fenêtre ; construit les panneaux, applique le thème P1 (vert) / P3 (ambre) par CSS (`@define-color`), lance les actions privilégiées dans un thread (`pkexec`), met à jour l'affichage.
- **Mode widget** : `GDK_BACKEND=x11` (avant l'import de GTK), visuel RGBA, `set_keep_below`, `stick`, `input_shape_combine_region` vide (clics traversants), position calculée sur l'écran principal.

### `gui/sonar-mode` (root, via `pkexec`)

Bascule **exclusive**, sérialisée par un verrou (`flock /run/sonar-mode.lock`) :

| Commande | Séquence |
|---|---|
| `direct` | `anonsurf stop` (si actif) → `kvpn down` → `kvpn fw off` |
| `vpn <profil>` | `anonsurf stop` (si actif) → `kvpn up <profil>` → `kvpn fw on` → vérifie l'interface |
| `tor` | `kvpn down` → `kvpn fw off` → `anonsurf start` → vérifie qu'il est actif |
| `newid` | `anonsurf changeid` (si Tor actif) |
| `profiles` | rafraîchit `/etc/sonar-deck/profiles.list` |

Le nom de profil est validé (`^[a-zA-Z0-9_=+.-]{1,15}$`) **et** doit correspondre à un fichier de `/etc/wireguard`. Politique polkit en **deux actions** : `local.sonardeck.mode.arm` (`auth_admin_keep`, mémorisée quelques minutes) limitée à `/usr/local/bin/sonar-mode-arm`, qui n'accepte que `vpn <profil>` et `profiles` (donc des actions qui *arment* la protection) ; et `local.sonardeck.mode` (`auth_admin`, **à chaque fois**) limitée à `/usr/local/bin/sonar-mode`, pour `direct`, `tor` et `newid`, c'est-à-dire tout ce qui retire le kill-switch. Un processus qui profiterait d'une authentification mémorisée ne peut donc pas désarmer la protection.

### `gui/sonar-events` et `gui/watch.nft`

Voir [`threat-monitor.md`](threat-monitor.md).

## Services systemd

| Unité | Type | Rôle | Activée par |
|---|---|---|---|
| `sonar-fw.service` | oneshot, `RemainAfterExit` | Kill-switch | `kvpn fw on` / déploiement |
| `sonar-watch.service` | oneshot, `RemainAfterExit` | Sonde d'intrusion passive | `gui/install.sh` |
| `sonar-events.service` | simple, `Restart=always` | Extraction des événements | `gui/install.sh` |
| `sonar-deck.service` | simple, utilisateur | Tableau de bord web | déploiement |
| `ollama.service` | simple (fourni par Ollama) | IA locale | déploiement |

## Fichiers et emplacements

| Chemin | Propriétaire | Contenu |
|---|---|---|
| `/etc/wireguard/*.conf` | root, `600` | Profils WireGuard (clés privées) |
| `/etc/sonar-deck/` | root, `755` | `kvpn.conf`, `firewall.nft`, `watch.nft`, `netbird-hosts`, `profiles.list` |
| `/run/sonar-deck/events.log` | root, `644`, éphémère | Événements de sécurité |
| `/usr/local/bin/` | root | `kvpn`, `sonar-mode`, `sonar-events` |
| `/usr/share/polkit-1/actions/local.sonardeck.mode.policy` | root | Action polkit |
| `~/.local/bin/` | utilisateur | `sonar-deck.py`, `sonar-deck-gui.py` |
| `~/.local/share/applications/` | utilisateur | Entrées « SONAR DECK » et « SONAR DECK (widget bureau) » |
| `~/.config/autostart/sonar-deck-widget.desktop` | utilisateur | Lancement du widget à la connexion |
| `~/.local/state/sonar-deck/deploy.log` | utilisateur, `600` | Journal du déploiement |
| `/var/backups/sonar-deck/` | root, `700` | Sauvegardes des fichiers remplacés |

## Choix de conception

- **Une table nftables par fonction** (`sonar_fw`, `sonar_watch`) plutôt qu'un fichier unique : chacune se charge, se recharge et se supprime seule, sans toucher aux autres pare-feux de la machine.
- **Modes exclusifs** plutôt que des interrupteurs indépendants : Tor (via anonsurf, qui manipule iptables) et un kill-switch `drop` en sortie se contrediraient ; la bascule garantit un état cohérent.
- **Séparation des privilèges** : l'interface ne tourne jamais en root ; les opérations sensibles sont isolées dans un petit script validant ses entrées, derrière polkit.
- **Dépendances minimales** : Python standard + GTK3/cairo pour l'interface ; le tableau de bord web n'utilise que la bibliothèque standard.
- **Télémétrie locale uniquement** : aucune donnée n'est envoyée hors de la machine, hormis la requête de détection d'IP de sortie.
