# Kill-switch nftables

Le kill-switch est généré par `kvpn fw render` à partir des profils de `/etc/wireguard/*.conf`, validé avec `nft -c` **avant** d'être écrit dans `/etc/sonar-deck/firewall.nft`, puis chargé par le service `sonar-fw.service`.

## Principes

1. **Table dédiée `inet sonar_fw`.** Le fichier commence par `table inet sonar_fw` puis `delete table inet sonar_fw` : c'est l'idiome nftables pour remplacer *atomiquement* une table. Aucun `flush ruleset` : les tables de NetBird, Docker, libvirt ou `wg-quick` ne sont pas touchées.
2. **Politique `drop`** en entrée et en sortie. Tout ce qui n'est pas explicitement autorisé est refusé.
3. **Pas de fenêtre ouverte au rechargement** : `nft -f` applique le fichier en une seule transaction ; `kvpn fw on` et `kvpn up` rechargent via `systemctl reload`.
4. **Ordre au démarrage** : `sonar-fw.service` est ordonné *après* `nftables.service` (dont la configuration Debian par défaut contient un `flush ruleset`) et *avant* `network-pre.target` : le kill-switch est en place avant que le réseau monte.

## Règles générées (exemple réel, un profil, NetBird absent)

```nft
table inet sonar_fw
delete table inet sonar_fw
table inet sonar_fw {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state invalid drop
        ct state established,related accept
        icmp type { echo-reply, destination-unreachable, time-exceeded, parameter-problem } accept
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-reply, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        udp sport 67 udp dport 68 accept
        limit rate 10/second burst 20 packets log prefix "SONAR_IN_DROP: " level info
        counter drop
    }

    chain output {
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        ct state invalid drop
        ct state established,related accept
        oifname "wg*" accept
        meta l4proto { tcp, udp } th dport { 53, 853 } limit rate 10/second burst 20 packets log prefix "SONAR_DNS_BLOCK: " level warn
        meta l4proto { tcp, udp } th dport { 53, 853 } counter drop
        udp sport 68 udp dport 67 accept
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept
        ip6 daddr { fe80::/10, fc00::/7, ff02::/16 } accept
        ip daddr . udp dport { 203.0.113.5 . 51820 } accept
        limit rate 10/second burst 20 packets log prefix "SONAR_OUT_BLOCK: " level warn
        counter drop
    }
}
```

(`203.0.113.5` est une adresse de documentation : dans votre fichier, ce sont les `Endpoint` de vos profils.)

## Lecture ligne par ligne

### Entrée

| Règle | Pourquoi |
|---|---|
| `iif "lo" accept` | Le loopback (Ollama, tableau de bord web, DNS local) |
| `ct state invalid drop` | Paquets hors suivi de connexion |
| `ct state established,related accept` | Réponses aux connexions sortantes |
| `icmp` / `icmpv6` (types listés) | Diagnostic et **découverte de voisins IPv6** (sans NDP, l'IPv6 meurt). L'`echo-request` entrant est volontairement absent : la machine ne répond pas au ping. |
| `udp sport 67 dport 68` | Réponses DHCP |
| `limit … log` puis `counter drop` | Journalise (débit limité) puis jette. Préfixe `SONAR_IN_DROP:` |

Le trafic **entrant depuis le LAN** est refusé par défaut. `SONAR_LAN_IN="yes"` dans `/etc/sonar-deck/kvpn.conf` ajoute `ip saddr { 10/8, 172.16/12, 192.168/16 } accept`.

### Sortie

| Règle | Pourquoi |
|---|---|
| `oifname "wg*" accept` | **Tout** le trafic qui passe par un tunnel WireGuard |
| DNS 53/853 : journaliser + `drop` | **Anti-fuite DNS** : placé *avant* l'autorisation du LAN, donc même le résolveur du routeur est refusé hors tunnel. Le préfixe `SONAR_DNS_BLOCK:` |
| `udp sport 68 dport 67` | Requêtes DHCP (sinon le bail expire) |
| `ip daddr { RFC1918, 169.254/16, 224/4, 255.255.255.255 }` | LAN, lien local, multicast, broadcast |
| `ip6 daddr { fe80::/10, fc00::/7, ff02::/16 }` | LAN IPv6 et NDP |
| `ip daddr . udp dport { IP . port }` | **Endpoints WireGuard exacts** (concaténation IP + port) : le handshake peut sortir, rien d'autre |
| `limit … log` puis `counter drop` | Journalise (`SONAR_OUT_BLOCK:`) puis jette |

Si un `Endpoint` est un **nom d'hôte** qui ne se résout pas au moment du rendu, la règle retombe sur le **port seul** (`udp dport { 51820 } accept`), moins stricte mais fonctionnelle. Si aucun endpoint n'est trouvé, le port par défaut `51820` est autorisé et un avertissement est affiché.

## NetBird (mesh auto-hébergé)

NetBird est détecté si le binaire `netbird`, le dossier `/etc/netbird` ou l'interface `wt0` existe (`SONAR_NETBIRD=on|off` pour forcer). Les règles suivantes sont alors ajoutées (valeurs d'exemple) :

```nft
# entrée
iifname "wt0" accept
udp dport 51820 accept                       # port d'écoute WireGuard de NetBird (lu via `wg show wt0 listen-port`)
# sortie, avant le blocage DNS
oifname "wt0" accept
udp sport 51820 accept                       # socket WireGuard du mesh : pairs directs, relais, STUN
udp dport 3478 accept                        # STUN
ip daddr { 198.51.100.7 } tcp dport { 80, 443, 33073, 33080, 10000 } accept   # serveur de management / signal
```

- Les **adresses du serveur de management** viennent de `ManagementURL` / `AdminURL` dans `/etc/netbird/config.json` (ou `default.json`), et du fichier optionnel `/etc/sonar-deck/netbird-hosts` (un hôte par ligne, `#` pour commenter).
- Si aucune adresse n'est trouvée, `kvpn` affiche un avertissement : hors VPN, le mesh ne pourra pas se reconnecter. Ajoutez vos hôtes puis `sudo kvpn fw on`.
- L'interface `wt0` est **exclue** de la liste des VPN WireGuard pour `kvpn status` et `kvpn down` : couper « le VPN » ne coupe pas le mesh. L'interface est configurable via `NB_IFACE`.
- Tant que le VPN est actif, le trafic de sous-couche de NetBird passe de toute façon dans le tunnel ; ces règles servent quand le VPN est coupé et le kill-switch armé.

## Commandes

```text
sudo kvpn fw render     génère et valide /etc/sonar-deck/firewall.nft (n'applique pas)
sudo kvpn fw on         rend, active au démarrage, charge (reload atomique si déjà actif)
sudo kvpn fw off        désactive au démarrage et supprime la table (kill-switch DISARMED)
kvpn fw status          ARMED / DISARMED (sans root : via systemd)
```

`sudo kvpn up <profil>` re-génère les règles (pour inclure l'endpoint du profil), recharge le pare-feu s'il est actif, coupe l'ancien VPN puis monte le nouveau.

## Cas limites connus

- **`ct state established` en tête** : une connexion ouverte *avant* l'armement (ou avant la coupure du VPN) continue de passer par l'interface physique jusqu'à sa fin. C'est le compromis habituel (nécessaire pour le LAN) ; la console le signale comme **fuite** (losange rouge) en mode VPN.
- **DNS d'un `Endpoint` en nom d'hôte** : impossible kill-switch armé et VPN coupé.
- **`wg-quick` et `DNS=`** exige `resolvconf` (ou compatible) : le déploiement installe `openresolv` s'il manque.
- **IPv6** : sans route IPv6 dans le tunnel, le trafic IPv6 non-LAN est simplement bloqué (aucune fuite). Avec `AllowedIPs = ::/0`, il passe par le tunnel.
- **Docker / libvirt** : leurs tables sont préservées (aucun `flush ruleset`). Le kill-switch ne filtre que le trafic *de l'hôte* (chaînes `input` / `output`) ; le trafic *routé* par l'hôte pour des conteneurs ou des machines virtuelles suit la chaîne `forward`, qui n'est pas gérée ici.
