# Moniteur de menaces

Le cadran d'intrusion de la console et du widget indique si quelqu'un **essaie d'entrer** sur la machine. Il repose sur des capteurs passifs et un modèle de score volontairement simple et lisible.

## Chaîne de capteurs

```
  paquet entrant ─► table nftables  sonar_watch  ─► journal noyau (« SONAR_PROBE: … »)
  échec ssh/sudo/login ───────────────────────────► journal système
                                                         │
                                         sonar-events (service root)
                                         filtre par motifs, écrit :
                                                         ▼
                                         /run/sonar-deck/events.log  (0644)
                                                         │ lecture seule
                                                         ▼
                                  console / widget  →  score, cadran, radar
```

### `sonar_watch` (`/etc/sonar-deck/watch.nft`)

Table nftables **passive** : `policy accept`, `priority -50` (avant le kill-switch), elle ne bloque jamais rien. Elle journalise, avec limitation de débit, les **nouvelles connexions entrantes destinées à l'hôte** :

| Trafic | Règle | Limite |
|---|---|---|
| TCP | `ct state new` avec drapeaux `SYN` sans `ACK` | 20/s, rafale 40 |
| UDP | `ct state new`, hors ports de bruit `67 68 137 138 546 547 1900 5353 5355` | 20/s, rafale 40 |
| ICMP / ICMPv6 | `echo-request` | 10/s, rafale 20 |

Exclus d'office : `lo`, les interfaces `wg*` et `wt0` (trafic déjà dans un tunnel), et tout paquet dont la destination n'est pas une adresse locale unicast (`fib daddr type != local`, donc ni broadcast ni multicast).

Elle fonctionne **kill-switch armé ou non** : c'est pourquoi les sondes sont visibles même en mode `DIRECT`.

### `sonar-events` (`/usr/local/bin/sonar-events`)

Service root minimal qui suit `journalctl -f` et ne retient que :

- les lignes noyau `SONAR_PROBE`, `SONAR_IN_DROP`, `SONAR_OUT_BLOCK`, `SONAR_DNS_BLOCK` ;
- les échecs d'authentification : `Failed password`, `Failed publickey`, `Invalid user`, `authentication failure`, `FAILED LOGIN`, `maximum authentication attempts`, `not in the sudoers`, `incorrect password attempt`.

Pourquoi un service dédié ? Un compte non privilégié n'a pas accès au journal (groupes `adm` / `systemd-journal`). Plutôt que d'élargir ses droits à *tout* le journal, on lui expose uniquement ce fichier filtré. Le fichier est tronqué (400 Ko → 200 dernières lignes) et recréé à chaque démarrage du service ; `RuntimeDirectory=sonar-deck` le fait disparaître à l'arrêt, et la console affiche alors `NO SENSOR`.

## Modèle de score

Fenêtre glissante de **5 minutes**.

Chaque sonde entrante a un **poids** qui dépend de ce qui est visé :

| Protocole | Port **fermé** (aucun service n'écoute) | Port **à l'écoute** |
|---|---|---|
| TCP | 3,0 | 1,5 |
| UDP | 2,0 | 0,3 |
| ICMP | 1,0 | — |

Un port fermé pèse plus : c'est la signature d'un balayage. Un port à l'écoute pèse moins : ce peut être un client légitime (c'est pourquoi les pairs UDP de NetBird n'affolent pas l'aiguille).

```
score  = min(100,  2,5 × Σ poids
                 + 35  si au moins une source fait un « scan »
                 + min(30, 10 × nombre d'échecs d'authentification))

scan   = une même source touche ≥ 6 ports de destination distincts en 60 s
niveau = CALM (< 15)  ·  PROBED (15–44)  ·  HOSTILE (≥ 45)
```

Exemples : 5 sondes TCP sur ports fermés ≈ 37 (`PROBED`) ; un scan de 9 ports ≈ 100 (`HOSTILE`) ; 2 échecs `sudo` ≈ 20 (`PROBED`).

L'aiguille est **amortie** (elle rejoint sa cible en une seconde environ) ; en `HOSTILE` le cadre du cadran clignote.

## Autres informations affichées

- **Tableau des sources** : jusqu'à 6 adresses, triées par poids, avec nombre de coups, nombre de ports distincts, ancienneté, et la mention `SCAN`.
- **Ports exposés** : sockets en écoute (`ss -ltnu`) hors loopback et hors plage CGNAT du mesh (`100.64.0.0/10`), en orange si un port TCP est ouvert. Typiquement utile pour repérer un service oublié.
- **Radar** : chaque sonde ou paquet bloqué fait flasher le secteur du port visé sur le bord ; au premier cycle, l'historique existant n'est pas rejoué.
- **Journal du périmètre** : les 8 derniers événements, en clair.
- **Alerte** : la console écrit `!! SCAN DE PORTS depuis <ip>` dans son journal d'actions à la première détection.

## Réglages et personnalisation

| Besoin | Où |
|---|---|
| Changer les seuils de niveau, les poids, la fenêtre | `Collector.events()` dans `gui/sonar-deck-gui.py` |
| Ajouter des motifs d'authentification | `PAT` dans `gui/sonar-events` |
| Exclure d'autres ports de bruit UDP, ou une interface | `gui/watch.nft`, puis `sudo systemctl reload sonar-watch` |
| Changer l'emplacement du fichier d'événements (tests) | variable `SONAR_EVENTS` côté console, `SONAR_EVENTS_DIR` côté `sonar-events` |

Pour tester sans attaquer personne, lancez la console avec des événements factices :

```bash
SONAR_EVENTS=/chemin/events.fake python3 gui/sonar-deck-gui.py
```

où chaque ligne suit le format `journalctl -o short-unix`, par exemple :
`1796457844.1 hote kernel: SONAR_PROBE: IN=eth0 SRC=203.0.113.9 DST=192.0.2.1 PROTO=TCP SPT=4444 DPT=22 SYN`.

## Faux positifs fréquents

- **Routeur, imprimante, appareils domestiques** qui sondent le LAN (SSDP, découverte, ping) : ajoutez leurs ports de bruit à `watch.nft`.
- **Vos propres échecs `sudo`** comptent comme échecs d'authentification.
- **Pairs NetBird directs** : ils arrivent sur le port WireGuard du mesh, qui est à l'écoute (poids UDP 0,3) ; leur effet est négligeable.

## Limites

- Seules les connexions **entrantes vers l'hôte** sont vues : pas le trafic transitant, pas une compromission locale, pas un attaquant déjà établi (`established` n'est pas journalisé).
- Les paquets abandonnés avant `sonar_watch` (par une règle de priorité inférieure à -50) ne sont pas vus.
- Un attaquant lent (moins de 6 ports par minute) ne déclenche pas la détection de *scan*, seulement le poids des sondes.
- Ce n'est **pas un IDS** : pas d'analyse de contenu, pas de signatures. Combinez-le avec Wazuh, Suricata ou équivalent pour une détection sérieuse.
