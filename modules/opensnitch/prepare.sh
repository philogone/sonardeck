#!/bin/sh
# OpenSnitch n'est pas dans tous les dépôts. Nous ne téléchargeons PAS de binaire à votre place :
# si le paquet manque, on explique comment l'obtenir depuis la page officielle des versions.
if LC_ALL=C apt-cache policy opensnitch 2>/dev/null | grep -q 'Candidate: [0-9]'; then
    exit 0
fi
cat >&2 <<'MSG'
Le paquet « opensnitch » n'est pas dans vos dépôts apt.
Téléchargez les deux fichiers .deb (opensnitch et python3-opensnitch-ui) depuis
https://github.com/evilsocket/opensnitch/releases, vérifiez-les, puis :
    sudo apt install ./opensnitch*.deb ./python3-opensnitch-ui*.deb
Ensuite : sudo sonar-modules enable opensnitch
MSG
exit 1
