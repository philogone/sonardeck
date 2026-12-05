# opencanary

Intègre [OpenCanary](https://github.com/thinkst/opencanary) (Thinkst) plutôt que de réinventer un honeypot.

- **Installation isolée** : environnement Python dans `/opt/sonar-deck/opencanary/venv`, versions de toutes les dépendances figées par [`constraints.txt`](constraints.txt) (pas de dérive silencieuse). Le téléchargement a lieu sur PyPI lors de l'activation (réseau).
- **Exécution sans privilèges** : service `sonar-opencanary` (utilisateur dynamique, système de fichiers en lecture seule, aucune capacité), `twistd` lancé directement (le script `opencanaryd` n'est pas utilisé : il appelle `sudo`).
- **Leurres** : SSH `2222`, Telnet `2323`, FTP `2121` (ports non privilégiés ; vos vrais services ne sont pas touchés). Le module HTTP d'OpenCanary est volontairement désactivé (erreur 500 constatée lors de nos essais).
- **Journal** : `/var/log/opencanary/opencanary.log` (JSON, lisible par tous : adresses sources et identifiants tentés sur les leurres). Il alimente `sonar-incident report`.
- **Exposition** : les leurres écoutent sur toutes les interfaces. Sur un réseau public, ils recevront du trafic hostile — c'est leur rôle.
- **Retrait** : `sudo sonar-modules disable opencanary` (arrête le service et supprime l'unité ; l'environnement `/opt/sonar-deck/opencanary` est conservé).
