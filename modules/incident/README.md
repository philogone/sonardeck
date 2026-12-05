# incident
Commandes : `sudo sonar-incident block|unblock|blocked|capture|identify|report <ip>` (voir `sonar-incident --help`).

- **Blocage** : table `inet sonar_ir`, éléments à durée limitée (10 s à 7 j), **non persistants** au redémarrage. Refus automatique pour la passerelle, les résolveurs DNS, le serveur Wazuh, les hôtes NetBird, les endpoints WireGuard, les adresses locales, loopback, multicast, link-local.
- **Capture** : tcpdump, filtre `host <ip>`, 600 s max, 256 octets par paquet.
- **Identification** : DNS inverse + whois public. *Une adresse n'identifie pas une personne.*
- **Rapport** : chronologie, ports, IOC, MITRE ATT&CK, recommandations (signalement à l'opérateur, CERT, plainte).
- **Hors périmètre, par principe** : toute connexion vers la source, tout « hack back ».
