# Contribuer à SONAR DECK

Merci de votre intérêt ! Les issues, retours de test et pull requests sont les bienvenus.

## Ce qui aide le plus

1. **Retours de test** sur d'autres environnements (Debian, Ubuntu, GNOME, XFCE, Wayland natif, autres VPN). Une issue « ça marche sur … » est précieuse.
2. **Validation du mode TOR avec NetBird / Wazuh** (voir *Limites connues*).
3. **Corrections et durcissement** : fuites, cas limites nftables, robustesse du déploiement.
4. **Nouveaux capteurs** et sources d'événements pour le cadran d'intrusion.
5. **Documentation** et traductions.

## Feuille de route

- **Module de réponse à incident** (à l'étude) : blocage temporaire d'une source (avec garde-fous : passerelle, DNS, serveur Wazuh et hôtes NetBird jamais bloqués), capture des paquets de l'incident, honeypot via **OpenCanary** (intégré, pas réécrit), identification **passive** de la source (whois / ASN / DNS inverse), et **rapport d'incident** exploitable (chronologie, indicateurs de compromission, correspondance MITRE ATT&CK).
  *Hors périmètre, par principe :* toute action offensive envers un tiers (« hack back »). Elle est illégale dans la plupart des juridictions et frappe souvent des machines innocentes (adresses usurpées, hôtes compromis).
- **Audit de sécurité du code** : passe n°1 interne faite ([`docs/security-audit.md`](docs/security-audit.md)) ; un **relecteur indépendant** est recherché avant toute version stable. Les relecteurs sécurité sont particulièrement bienvenus.
- Test et validation du mode TOR avec un mesh NetBird.
- Autres environnements de bureau pour le widget.

## Mise en place

```bash
git clone https://github.com/philogone/sonardeck.git && cd sonardeck
```

Aucune étape de compilation. Les scripts ne s'installent qu'avec `sudo` ; pour développer l'interface **sans rien installer** :

```bash
python3 gui/sonar-deck-gui.py --demo                 # données synthétiques
python3 gui/sonar-deck-gui.py --selftest             # télémétrie réelle en JSON
python3 gui/sonar-deck-gui.py --demo --screenshot /tmp/console.png
SONAR_EVENTS=/tmp/events.fake python3 gui/sonar-deck-gui.py   # injecter des événements factices
```

Pour valider des règles nftables sans privilèges : `unshare -rn nft -c -f gui/watch.nft`.

## Avant de proposer une modification

La CI (`.github/workflows/ci.yml`) exécute ces contrôles ; lancez-les localement :

```bash
for f in deploy/sonar-deck-deploy.sh gui/install.sh gui/sonar-mode uninstall.sh; do bash -n "$f"; done
shellcheck -S warning deploy/sonar-deck-deploy.sh gui/install.sh gui/sonar-mode uninstall.sh
python3 -I -m py_compile gui/sonar-deck-gui.py gui/sonar-events gui/sonar-modules
SONAR_MODULES_DIR=modules python3 gui/sonar-modules doctor    # valide tous les manifestes
shellcheck -S warning modules/*/*.sh
```

## Écrire un module

`cp -r modules/_template modules/mon-module`, remplissez `module.toml` (déclarez **tout** ce que le module lit, écrit et contacte), ajoutez un `README.md` et, si utile, `status.sh` (une ligne, sans privilèges), `enable.sh` / `disable.sh`. Règles : pas de téléchargement à l'exécution, cibles réseau limitées à **cette machine** par défaut, aucune action offensive envers un tiers. `sonar-modules doctor` doit passer.

Le script `kvpn` et le tableau de bord web sont **embarqués** dans `deploy/sonar-deck-deploy.sh` (blocs `KVPN_EOF` et `PY_EOF`) ; la CI les extrait et les vérifie. Modifiez-les à cet endroit.

## Conventions

- **Bash** : `shellcheck` sans avertissement ; variables entre guillemets ; pas de `flush ruleset` ; toute règle nftables passe par `nft -c` avant d'être appliquée.
- **Python** : bibliothèque standard + GTK3/cairo uniquement (pas de dépendance pip) ; aucun appel externe hors la détection d'IP de sortie, qui doit rester désactivable.
- **Aucun outil tiers n'est requis** : tout composant externe (VPN, Wazuh, NetBird, Ollama, anonsurf, nftables, polkit…) doit être **détecté** et son absence dégrader *uniquement* la fonction concernée, avec un message clair (infobulle, ligne `N/A`), jamais une erreur bloquante. Aucun fournisseur ni outil n'est codé en dur : le projet sert des besoins différents du vôtre.
- **Sécurité d'abord** : tout composant privilégié valide ses entrées ; l'interface reste sans privilèges ; ne journalisez jamais de secrets.
- **Données de test** : utilisez des adresses de documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), **jamais** de vraies adresses, clés ou captures contenant des données personnelles. Vérifiez vos captures d'écran avant de les publier (préférez `--demo`).
- **Langue** : documentation en français (avec un résumé anglais dans `README.en.md`) ; commentaires de code en français ou en anglais.
- **Commits** : messages courts à l'impératif (« Corrige… », « Ajoute… »), un sujet par commit.

## Pull requests

- Décrivez le problème résolu et comment vous l'avez testé (distribution, bureau, VPN).
- Mettez à jour la documentation et le `CHANGELOG.md`.
- Une PR par sujet, de petite taille quand c'est possible.

## Code de conduite

Soyez courtois et constructif. Les discussions portent sur le code et les idées, pas sur les personnes. Les comportements abusifs ou harcelants ne sont pas tolérés.

## Licence

En contribuant, vous acceptez que votre contribution soit distribuée sous la licence MIT du projet.
