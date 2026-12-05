# mon-module

Ce que fait le module, ce qu'il touche, comment l'enlever.

Fichiers facultatifs (exécutables) : `enable.sh`, `disable.sh` (hooks root), `status.sh` (une ligne de
statut, **sans privilèges**, < 5 s). Tout le code est relu en PR ; aucun téléchargement à l'exécution.
Cibles réseau : **cette machine uniquement** par défaut.
