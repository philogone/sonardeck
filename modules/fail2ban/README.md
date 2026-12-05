# fail2ban
Active le service `fail2ban` (paquet `fail2ban`). Les prisons par défaut de la distribution s'appliquent ;
éditez `/etc/fail2ban/jail.local` pour ajuster. `sonar-modules disable fail2ban` n'arrête pas le service
(il reste utile) : retirez-le avec `systemctl disable --now fail2ban`.
