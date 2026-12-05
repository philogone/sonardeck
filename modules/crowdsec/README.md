# crowdsec

Intègre [CrowdSec](https://www.crowdsec.net) (moteur de détection + « bouncer » pare-feu nftables) plutôt que de réimplémenter le blocage et les listes de menaces.

- **Dépôt officiel** : si `crowdsec` n'est pas dans vos dépôts, `prepare.sh` ajoute le dépôt apt de CrowdSec selon [leur procédure manuelle](https://docs.crowdsec.net/u/getting_started/installation/linux/) (clé GPG dans `/etc/apt/keyrings`, source signée). Aucun script distant n'est exécuté.
- **Paquets** : `crowdsec` et `crowdsec-firewall-bouncer-nftables` ; le bouncer applique les décisions via nftables (table propre à CrowdSec, indépendante de `sonar_fw`).
- **Partage de données** : voir le champ « données partagées » (`sonar-modules info crowdsec`). Par défaut des métadonnées de signal sont envoyées à CrowdSec ; refus documenté dans le manifeste. **C'est la seule fonction de SONAR DECK qui peut communiquer des informations à un tiers, et elle n'est activée que si vous activez ce module.**
- **Interaction avec SONAR DECK** : le blocage manuel (**BLOQUER**) reste celui de SONAR DECK (table `sonar_ir`, garde-fous propres) ; CrowdSec blinde en parallèle, de façon automatique. Les deux coexistent.
- **Retrait** : `sudo sonar-modules disable crowdsec`.
