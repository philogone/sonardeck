# Audit de sécurité du code — passes n°1 et n°2

> **Nature de cet audit.** Il s'agit d'une **revue interne** réalisée par le mainteneur avec ses outils (lecture du code, `shellcheck`, `bandit`, tests ciblés). Ce n'est **pas** un audit indépendant : il réduit le risque, il ne le supprime pas. Un audit externe reste souhaitable avant toute version stable — voir [`SECURITY.md`](../SECURITY.md).

- **Périmètre :** `gui/sonar-mode`, `gui/sonar-incident`, `gui/sonar-modules`, `gui/sonar-events`, `gui/sonar-honeypot`, `gui/sonar-deck-gui.py`, `gui/install.sh`, `uninstall.sh`, `deploy/sonar-deck-deploy.sh` (dont `kvpn` et le tableau de bord web embarqués), politique polkit, manifestes et scripts de `modules/`.
- **Méthode :** modèle de menaces (utilisateur local non privilégié → root ; source réseau hostile → machine ; contenu de journaux contrôlé par un attaquant), lecture ligne à ligne des composants privilégiés, outils automatiques, tests de non-régression.
- **Date :** 2026-12-05 · **Commit audité :** voir l'historique git.

## Modèle de menaces

| Frontière | Acteur | Ce qu'il peut contrôler |
|---|---|---|
| Console → root | utilisateur local (ou malware tournant sous son compte) | arguments des helpers `pkexec`, variables d'environnement, fichiers de son `$HOME` |
| Réseau → machine | source hostile | adresses, ports, contenu des paquets, noms d'utilisateur dans les journaux SSH |
| Journaux → affichage / IA / rapports | source hostile | texte libre des lignes de journal |
| Dépôt → machine | contributeur / relecteur | scripts de modules exécutés en root à l'activation |

## Constats corrigés

| ID | Gravité | Composant | Constat | Correctif |
|---|---|---|---|---|
| F-01 | Moyenne | `sonar-incident` | Une adresse IPv4 écrite sous forme IPv6 mappée (`::ffff:a.b.c.d`) **contournait les garde-fous** (passerelle, DNS, etc.). | L'adresse est ramenée à l'IPv4 réelle avant toute vérification. |
| F-02 | Moyenne | `sonar-incident` (livraison du rapport) | Root écrivait dans `~utilisateur/sonar-incident-reports/` en suivant des chemins contrôlables par l'utilisateur : un lien symbolique (ou une course TOCTOU) pouvait rediriger une écriture root. | Parcours par descripteurs de répertoire (`dir_fd`), `O_NOFOLLOW`, `O_EXCL`, vérification du propriétaire. Testé avec un lien piégé : refusé. |
| F-03 | Moyenne | `sonar-incident`, `sonar-modules`, `sonar-events` | Les chemins (`SONAR_IR_DIR`, `SONAR_MODULES_DIR`, `SONAR_EVENTS`…) venaient de l'environnement : sous `sudo -E` ou une règle `env_keep`, un utilisateur pouvait rediriger du code root. | Un **vrai root** ignore ces variables (elles ne servent qu'aux tests, en espace de noms utilisateur) ; `PATH` est remis à une valeur sûre. |
| F-04 | Moyenne | `sonar-modules` | Les hooks `enable.sh` / `disable.sh` s'exécutaient en root sans vérifier la propriété des fichiers. | Pour root : le dossier des modules, chaque module et chaque hook doivent appartenir à root et ne pas être inscriptibles par d'autres. |
| F-05 | Basse | `sonar-incident` | Une adresse IPv6 avec zone (`fe80::1%eth0`) était acceptée. | Refusée. |
| F-06 | Basse | `sonar-honeypot` | Journal non borné ; une seule source pouvait occuper toutes les connexions. | Rotation à 20 Mo ; 5 connexions simultanées max par source. |
| F-08 | Moyenne | Polkit (modes réseau) | `auth_admin_keep` s'appliquait à *toutes* les bascules : pendant ~5 min après une authentification, un processus de la session pouvait passer en `direct` (retirer le kill-switch) sans nouvelle invite. | Séparation en deux actions : `sonar-mode-arm` (`vpn`, `profiles`, authentification mémorisée) et `sonar-mode` (`direct`, `tor`, `newid`, authentification **à chaque fois**). |
| F-09 | Basse | `gui/install.sh` | La ligne `Exec` des lanceurs `.desktop` était bâtie avec le chemin du `$HOME` sans échappement : espace, apostrophe ou `$` la cassait. | Citation conforme à la spécification freedesktop et lanceur d'autostart sans chemin en dur ; vérifié par relecture GLib avec un `$HOME` piégé. |
| F-10 | Moyenne | `modules/crowdsec` | Le bouncer nftables jette les paquets dont la **source** est dans une décision. Si la passerelle, le DNS, l'endpoint WireGuard ou un hôte NetBird figurait dans la liste communautaire, leurs réponses étaient détruites (VPN ou DNS coupé), sans que rien ne le signale. | À l'activation : allowlist `sonar-deck` alimentée par `sonar-incident protected` (CrowdSec >= 1.6.8). Sur une version plus ancienne (cas de Debian 13, 1.4.6) : avertissement, et la vue du module passe en **KO** si une adresse vitale est bloquée. |
| F-11 | Moyenne | `modules/crowdsec`, `modules/opensnitch` (`prepare.sh`) | La détection « paquet déjà disponible » lisait `Candidate:` dans la sortie d'`apt-cache` ; sur un système francisé (« Candidat : ») elle échouait toujours et le dépôt tiers packagecloud était ajouté alors que la distribution fournit déjà CrowdSec. | `LC_ALL=C`. |
| F-12 | Basse | `modules/crowdsec/prepare.sh` | Clé de signature et source apt créées avec l'`umask` hérité : sous `umask 002`, une clé inscriptible par le groupe permettrait à un membre du groupe de substituer la clé de confiance apt (exécution de code en root). Clé téléchargée sans validation. | `umask 022` et `chmod 644` explicites ; TLS 1.2 minimum ; la clé doit être une clé OpenPGP valide, son empreinte est affichée et journalisée. |
| F-13 | Basse | `modules/opencanary` | Journal sans rotation : une source pouvait le faire grossir indéfiniment (disque plein). Service sans limites de tâches ni de descripteurs, durcissement systemd partiel. | `RotatingFileHandler` (5 Mo × 3), `TasksMax`, `LimitNOFILE`, et directives de durcissement supplémentaires (noyau, horloge, espaces de noms, `LockPersonality`…) ; exposition systemd mesurée à 2,8 (« OK »). |
| F-07 | Info | divers | MD5 utilisé pour une couleur (non sécuritaire) ; `journalctl` sans chemin absolu dans un service root. | `usedforsecurity=False` ; chemin absolu. |

## Examiné, sans constat

- **Tableau de bord web :** routes fixes (aucun chemin de fichier), contrôle de l'en-tête `Host` (anti DNS-rebinding), écoute `127.0.0.1`, rendu uniquement via `textContent` (pas d'`innerHTML`) → pas d'XSS par des données de journal ou de socket.
- **`sonar-mode` :** mode et profil validés (`^[A-Za-z0-9_=+.-]{1,15}$`, aucun `/` possible), verrou `flock`, `PATH` fixé.
- **`kvpn` :** noms de profil normalisés, `Endpoint` analysés par expressions anchrées, valeurs numériques bornées, règles nftables construites à partir de valeurs validées et vérifiées par `nft -c` avant application, jamais de `flush ruleset`.
- **`sonar-incident` :** adresse validée par `ipaddress`, durée entière bornée (10 s – 7 j), chaînes nft sans texte libre, `reason` journalisé via `repr`.
- **Console :** aucun `shell=True` ; arguments passés en liste ; le contexte envoyé à l'IA locale ne contient que des adresses, ports et compteurs (pas de texte libre contrôlé par l'attaquant) → pas d'injection de prompt via les journaux. Réponse de l'IA plafonnée.
- **Rapports :** HTML produit après `html.escape`.
- **Outils :** `shellcheck -S warning` propre sur tous les scripts ; `bandit` : aucun constat Moyen/Haut hors liaison volontaire sur toutes les interfaces du honeypot et `chmod 755` voulu de `/run/sonar-deck`.

## Risques résiduels (connus et documentés)

| ID | Sujet | Détail / atténuation |
|---|---|---|
| R-01 | Hooks WireGuard | `PostUp`/`PreUp` d'un profil s'exécutent en **root** via `wg-quick`. Un avertissement est affiché à l'import ; n'importez que des profils de confiance. |
| R-02 | `events.log` lisible par tous | Peut contenir des adresses et des noms d'utilisateur. À restreindre sur une machine multi-utilisateurs. |
| R-03 | Installation d'Ollama | Le script officiel est téléchargé et exécuté en root (étape facultative). |
| R-06 | Kill-switch | Non vérifié formellement ; fuites possibles aux marges (voir *Limites connues*). Testez avec `sudo kvpn check`. |
| R-07 | Honeypot | Écoute sur toutes les interfaces (par conception), ports non privilégiés, sans privilèges, sans connexion sortante. |
| R-08 | Chaîne d'approvisionnement | Les actions GitHub de la CI sont désormais **épinglées par empreinte** (Dependabot propose les mises à jour) et la CI tourne en lecture seule ; il reste que les versions (`.deb`) ne sont pas signées (seulement une somme SHA-256). |
| R-10 | OpenCanary : installation PyPI | Les dépendances sont figées par version (`constraints.txt`, résolution vérifiée) mais **pas par empreinte** (`--require-hashes`) : un paquet PyPI compromis serait installé tel quel, en root, à l'activation. Atténué par l'exécution du service sans privilèges. |
| R-11 | OpenCanary : journal lisible par tous | `opencanary.log` (adresses et identifiants essayés par les attaquants) est en `0644` pour que `status.sh` fonctionne sans privilèges. À restreindre sur une machine multi-utilisateurs. |
| R-12 | CrowdSec : clé du dépôt | L'empreinte de la clé est affichée mais **non comparée** à une valeur attendue (nous n'en embarquons pas : une empreinte recopiée sans vérification serait une fausse garantie). Comparez-la à la page officielle de CrowdSec. |
| R-09 | Pas d'audit indépendant | Cette revue est interne. |

## Reproduire les contrôles

```bash
shellcheck -S warning deploy/sonar-deck-deploy.sh gui/install.sh gui/sonar-mode uninstall.sh modules/*/*.sh
pip install bandit && bandit -r gui/        # les constats « Low » sont attendus (subprocess)
SONAR_MODULES_DIR=modules python3 gui/sonar-modules doctor
```

## Suite

1. ~~Corriger R-04/R-05~~ **Fait** (F-08, F-09).
2. ~~Épingler les actions CI par empreinte~~ **Fait** ; reste à signer les versions.
3. ~~Tests automatisés des garde-fous de `sonar-incident` en CI.~~ **Fait** ([`tests/incident/`](../tests/incident/test_guardrails.py), 17 tests : adresses protégées — machine, passerelle, DNS, Wazuh, NetBird, endpoint WireGuard —, formes IPv6 mappée/zone, bornes de durée, `env` ignoré par un vrai root, livraison de rapport face à des liens symboliques). Un sabotage volontaire de chacun de ces garde-fous fait échouer les tests.
4. **Recherche d'un relecteur indépendant.** Les rapports sont reçus via [`SECURITY.md`](../SECURITY.md).

> **Note (postérieure à cette passe)** : `sonar-honeypot`, objet des constats F-06 et du risque R-07, a été supprimé au profit d'[OpenCanary](https://github.com/thinkst/opencanary) intégré par le module `opencanary`. Les modules `opencanary` et `crowdsec` ont fait l'objet de la **passe n°2** (constats F-10 à F-13, risques R-10 à R-12).
