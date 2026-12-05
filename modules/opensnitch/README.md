# opensnitch

Intègre [OpenSnitch](https://github.com/evilsocket/opensnitch), pare-feu applicatif pour Linux, plutôt que d'en réécrire un. SONAR DECK montre **où** vont les connexions ; OpenSnitch décide **quel programme** a le droit d'y aller.

- **Installation** : paquets apt `opensnitch` et `python3-opensnitch-ui` s'ils existent dans vos dépôts. Sinon `prepare.sh` explique comment installer les `.deb` officiels ; **aucun binaire n'est téléchargé automatiquement**.
- **Attention** : une fois actif, chaque nouveau programme qui se connecte déclenche une fenêtre de question. Lancez l'interface (`opensnitch-ui`) pour y répondre. Sans interface, l'action par défaut du daemon s'applique (voir `/etc/opensnitchd/default-config.json`) et peut couper des connexions.
- **Cohabitation** : OpenSnitch utilise ses propres règles nftables ; elles coexistent avec `sonar_fw` (kill-switch) mais l'ordre des règles n'est pas encore validé sur toutes les distributions.
- **Retrait** : `sudo sonar-modules disable opensnitch`.
