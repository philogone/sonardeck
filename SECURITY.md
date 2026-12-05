# Politique de sécurité

SONAR DECK manipule le pare-feu, le routage, des clés VPN et des privilèges root. Les rapports de sécurité sont pris au sérieux.

## Signaler une vulnérabilité

**N'ouvrez pas d'issue publique** pour une faille exploitable.

Utilisez le **signalement privé de GitHub** : onglet *Security* du dépôt → *Report a vulnerability* ([`github.com/philogone/sonardeck/security/advisories/new`](https://github.com/philogone/sonardeck/security/advisories/new)).

Merci d'indiquer : la version ou le commit, la distribution, une description de l'impact, et des étapes de reproduction. Ne joignez **jamais** de clé privée WireGuard réelle.

Vous recevrez un accusé de réception, puis un suivi de la correction. Une divulgation coordonnée est appréciée.

## Périmètre

Sont considérés comme des vulnérabilités :

- toute élévation de privilèges via `sonar-mode`, `sonar-events`, `kvpn` ou la politique polkit (`local.sonardeck.mode`) ;
- une injection de commande ou de règle nftables via un nom de profil, un `Endpoint`, un nom d'hôte NetBird ou une ligne de journal ;
- une **fuite** que le kill-switch affirme empêcher (IP, DNS) ;
- l'exposition du tableau de bord web ou d'Ollama hors loopback ;
- l'écriture dans un emplacement privilégié par un composant non privilégié.

Hors périmètre : les failles des logiciels tiers (WireGuard, nftables, Tor, anonsurf, NetBird, Wazuh, Ollama) — signalez-les à leurs projets ; les limites déjà documentées dans la section *Limites connues* du README.

## Rappels de conception utiles aux relecteurs

- La console s'exécute **sans privilèges**. Seul `sonar-mode`, lancé via `pkexec`, est privilégié ; il valide strictement ses arguments (mode, nom de profil) et sérialise ses exécutions.
- `/run/sonar-deck/events.log` est lisible par tous les utilisateurs locaux (voir le README). Sur une machine multi-utilisateurs, restreignez-le.
- Un profil WireGuard peut contenir des hooks (`PostUp`…) exécutés en root par `wg-quick` : n'importez que des profils de confiance.
- L'installateur d'Ollama est téléchargé depuis `ollama.com` et exécuté en root.

## Audit

Une première revue interne est publiée dans [`docs/security-audit.md`](docs/security-audit.md) (constats corrigés, risques résiduels). Elle n'est pas indépendante.

## Versions prises en charge

Le projet est en **bêta** : seul le dernier commit de la branche `main` reçoit des correctifs.
