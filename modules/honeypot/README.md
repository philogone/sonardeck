# honeypot
Leurre **à faible interaction** : il n'exécute rien de ce qu'il reçoit, n'émule aucun service exploitable et n'ouvre aucune connexion sortante. Il enregistre l'IP source et les premiers octets envoyés, puis distille une bannière factice (1 octet / 3 s) pour faire perdre du temps au scanner.

Ports non privilégiés uniquement. Les ports standard (22…) restent ceux de vos vrais services : ne redirigez jamais votre propre SSH. Les journaux (`/var/log/sonar-deck/honeypot.jsonl`) alimentent `sonar-incident report`.
