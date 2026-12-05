#!/bin/sh
# Met à jour les règles puis redémarre Suricata ; explique ce qui manque au lieu d'échouer en silence.
if ! command -v suricata-update >/dev/null 2>&1; then
    echo "« suricata-update » n'est pas installé (paquet séparé sous Debian/Ubuntu/Parrot)."
    echo "Installez-le :  sudo apt install suricata-update   puis relancez ce bouton."
    exit 1
fi
suricata-update 2>&1 | tail -15
IF="$(sed -n '/^af-packet:/,/^[a-z]/{s/.*interface: *//p}' /etc/suricata/suricata.yaml 2>/dev/null | head -1)"
if [ -n "$IF" ] && ! ip link show "$IF" >/dev/null 2>&1; then
    DEF="$(ip -o route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
    echo "Attention : l'interface « $IF » de /etc/suricata/suricata.yaml n'existe pas ici."
    [ -n "$DEF" ] && echo "Corrigez avec :  sudo sed -i 's/interface: $IF/interface: $DEF/' /etc/suricata/suricata.yaml"
fi
systemctl restart suricata.service && echo "Suricata redémarré." || echo "Redémarrage échoué : ouvrez la vue pour voir la cause."
