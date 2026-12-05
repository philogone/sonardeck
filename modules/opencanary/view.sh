#!/bin/sh
# Vue détaillée : lignes « OK|WARN|KO|INFO texte » (santé), puis données libres. Lecture seule.
ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; ko() { echo "KO $*"; }; info() { echo "INFO $*"; }
why() { echo; echo "== Pourquoi : dernières lignes du journal de $1"; journalctl -u "$1" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-200 | grep . || echo "(journal illisible sans privilèges)"; }
age() { [ -e "$1" ] && echo $(( ( $(date +%s) - $(stat -c %Y "$1") ) / 60 )) || echo -1; }   # minutes

systemctl is-active --quiet sonar-opencanary.service && ok "service actif" || { ko "service arrêté"; why sonar-opencanary; }
for p in 2222 2323 2121; do ss -H -ltn "sport = :$p" 2>/dev/null | grep -q . && ok "leurre à l'écoute sur le port $p" || warn "port $p non à l'écoute"; done
L=/var/log/opencanary/opencanary.log
if [ -r "$L" ]; then
    python3 -I - "$L" <<'PY'
import json, sys
rows = []
for line in open(sys.argv[1], errors="replace"):
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if j.get("src_host") and j.get("logtype") != 1001:
        rows.append(j)
print("INFO %d contact(s) avec les leurres" % len(rows))
print("\n== 15 derniers contacts (heure UTC · port · source · détail)")
for j in rows[-15:]:
    print(j.get("utc_time", "")[:19], j.get("dst_port"), j.get("src_host"), json.dumps(j.get("logdata"))[:90])
PY
fi
