# Dépannage

> **Sortie de secours** dans tous les cas où le réseau est coupé :
> ```bash
> sudo kvpn fw off          # supprime le kill-switch
> sudo sonar-mode direct    # coupe aussi VPN et Tor
> ```

## Réseau

### Plus d'Internet après avoir armé le kill-switch

C'est le comportement voulu **sans VPN** : seul le LAN passe (la console affiche `LOCKDOWN`). Montez un tunnel : `sudo kvpn up <profil>`. Si le tunnel ne monte pas, voir ci-dessous, ou `sudo kvpn fw off`.

### `sudo kvpn up <profil>` échoue

| Symptôme | Cause probable | Remède |
|---|---|---|
| `resolvconf: command not found` | `wg-quick` + ligne `DNS=` sans `resolvconf` | `sudo apt install openresolv` (ou retirez `DNS=` du profil) |
| `Profil introuvable` | profil non importé | `sudo kvpn import` puis `kvpn list` |
| `nom d'interface invalide` | nom > 15 caractères ou caractères spéciaux | l'import normalise les noms ; ré-importez |
| Le handshake n'aboutit pas | `Endpoint` non autorisé / serveur indisponible | `sudo kvpn fw render` puis `cat /etc/sonar-deck/firewall.nft` : l'IP et le port de l'`Endpoint` doivent y figurer. Testez un autre serveur. |
| `Endpoint` en nom d'hôte, DNS bloqué | résolution impossible kill-switch armé | `sudo kvpn fw off`, `sudo kvpn up`, puis `sudo kvpn fw on` ; ou utilisez une IP |

### Fuite d'IP ou de DNS

```bash
sudo kvpn check
```

Une connexion en losange rouge dans le radar signale un socket ouvert **avant** le VPN et resté sur l'interface physique : fermez l'application ou redémarrez-la.

### Le mesh NetBird tombe

1. `netbird status`
2. `cat /etc/sonar-deck/firewall.nft | grep -n wt0` : les règles `wt0` doivent exister.
3. Si le serveur de management n'est pas détecté, ajoutez son nom d'hôte dans `/etc/sonar-deck/netbird-hosts`, puis `sudo kvpn fw on`.
4. En **mode TOR**, la perte du mesh est un comportement connu et non résolu (voir *Limites connues* du README).

### Bail DHCP perdu / IPv6 cassé

Les règles autorisent DHCP et la découverte de voisins IPv6. Si vous avez modifié `firewall.nft` à la main, régénérez-le : `sudo kvpn fw render && sudo kvpn fw on`.

## Interface

### Le widget ne s'affiche pas ou apparaît au premier plan

- Vérifiez qu'il tourne : `pgrep -af 'sonar-deck-gui.py --widget'`.
- Il utilise XWayland. Si `GDK_BACKEND=x11` est ignoré, essayez de le lancer depuis un terminal pour voir l'erreur.
- Un compositeur est requis pour la transparence. Sans compositeur, le fond sera opaque.
- Sur un environnement autre que KDE, l'option « en arrière-plan » peut ne pas être respectée.

### Le widget ne réagit pas aux clics

Seuls ses **boutons** captent la souris (`CONSOLE`, `P1 / P3`, modes, réponse à incident, modules, radar) ; le reste est censé laisser passer les clics. Si un bouton ne répond pas, ouvrez la console complète (menu « SONAR DECK ») et signalez le cas dans une issue avec votre bureau et son compositeur. Pour arrêter le widget : `pkill -f 'sonar-deck-gui.py --widget'`.

### La fenêtre d'authentification ne s'affiche pas lors d'une bascule

Un agent polkit doit tourner dans votre session (`pgrep -af polkit`). KDE Plasma, GNOME et XFCE en fournissent un ; sur un gestionnaire de fenêtres minimal, installez par exemple `polkit-kde-agent-1` ou `lxpolkit` et lancez-le. Sans agent, `pkexec` bascule sur le terminal et la console semble bloquée.

### `NO SENSOR` sur le cadran

`/run/sonar-deck/events.log` est absent : le service `sonar-events` n'est pas actif.

```bash
systemctl status sonar-events sonar-watch
sudo systemctl restart sonar-events
sudo ./gui/install.sh            # réinstalle les capteurs
```

### Le cadran reste à zéro alors que je suis scanné

- `sonar-watch` actif ? `systemctl is-active sonar-watch` et `sudo nft list table inet sonar_watch`.
- Les sondes arrivent-elles dans le journal ? `sudo journalctl -k | grep SONAR_PROBE | tail`.
- Les paquets d'un autre hôte du LAN sont comptés ; le trafic reçu via `wg*` ou `wt0` est **volontairement exclu**.

### `ModuleNotFoundError: No module named 'gi'` ou erreur cairo

```bash
sudo apt install python3-gi gir1.2-gtk-3.0 python3-gi-cairo
```

### Tester l'interface sans rien exposer

```bash
python3 gui/sonar-deck-gui.py --demo     # données synthétiques, aucune requête réseau
python3 gui/sonar-deck-gui.py --selftest # télémétrie réelle en JSON, sans fenêtre
```

## Modes

### Le mode TOR ne démarre pas

```bash
anonsurf status --json
sudo anonsurf start       # message d'erreur direct
sudo systemctl status tor
```

Le script `sonar-mode` coupe **toujours** le VPN et le kill-switch avant `anonsurf start` ; en cas d'échec, vous êtes en `DIRECT`.

### Retour à un état connu

```bash
sudo sonar-mode direct
```

## Services et logs

| Quoi | Où |
|---|---|
| Journal du déploiement | `~/.local/state/sonar-deck/deploy.log` |
| Pare-feu | `sudo journalctl -k \| grep SONAR_` |
| Console / widget | lancer dans un terminal pour voir les erreurs Python |
| Tableau de bord web | `systemctl status sonar-deck` · `journalctl -u sonar-deck` |
| Ollama | `systemctl status ollama` · `journalctl -u ollama` |
| Sauvegardes du déploiement | `/var/backups/sonar-deck/` |

## Tableau de bord web inaccessible

```bash
systemctl status sonar-deck
ss -ltn 'sport = :8787'        # doit montrer 127.0.0.1:8787
curl -s http://127.0.0.1:8787/api/status | jq .
```

Un accès par un autre nom d'hôte (`http://mon-poste:8787`) est **refusé** par conception (protection DNS-rebinding) : utilisez `127.0.0.1` ou `localhost`.

## Signaler un problème

Ouvrez une issue avec : la version de la distribution, la sortie de `sudo kvpn check`, le résultat de `sudo nft list tables`, et les lignes pertinentes du journal. **Ne publiez jamais** le contenu d'un profil WireGuard (clé privée) ni vos adresses IP si vous préférez les garder privées.
