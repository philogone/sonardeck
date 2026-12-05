#!/usr/bin/env bash
# Test de fuite du kill-switch : applique les VRAIES règles générées par `kvpn fw render` dans des espaces réseau
# jetables et vérifie ce qui sort / entre. Ne touche pas au réseau de la machine.
# Usage : unshare -rn bash tests/leak/leak-test.sh   (ou en root : unshare -n bash tests/leak/leak-test.sh)
set -u
cd "$(dirname "$0")/../.." || exit 2
T="$(mktemp -d)"; PEER_PID=""
cleanup() { [ -n "$PEER_PID" ] && kill "$PEER_PID" 2>/dev/null; kill "${PY_PID:-0}" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
FAIL=0
ok()   { printf '  [ OK ] %s\n' "$1"; }
ko()   { printf '  [FAIL] %s\n' "$1"; FAIL=1; }
want_pass() { if python3 -I tests/leak/probe.py "$2" "$3" "$4"; then ok "$1"; else ko "$1 (devait aboutir)"; fi; }
want_block() { if python3 -I tests/leak/probe.py "$2" "$3" "$4"; then ko "$1 (FUITE : a abouti)"; else ok "$1"; fi; }
arrived() { sleep 0.4; grep -qx "$1" "$T/peer.log"; }

# --- kvpn isolé (chemins redirigés vers un dossier jetable, aucun changement de code de production)
awk '/<<.KVPN_EOF./{f=1;next} /^KVPN_EOF/{f=0} f' deploy/sonar-deck-deploy.sh \
  | sed "s#^WG_DIR=.*#WG_DIR=\"$T/wg\"#; s#^STATE_ETC=.*#STATE_ETC=\"$T/etc\"#" > "$T/kvpn"
mkdir -p "$T/wg" "$T/etc"
printf 'SONAR_NETBIRD=off\n' > "$T/etc/kvpn.conf"
cat > "$T/wg/test.conf" <<'WG'
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.2.0.2/32
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = 203.0.113.1:51820
AllowedIPs = 0.0.0.0/0, ::/0
WG

# --- topologie : nous (203.0.113.2) <-> pair « Internet » (veth)
unshare -n sleep 600 & PEER_PID=$!
sleep 0.3
ip link add v0 type veth peer name v1 && ip link set v1 netns "$PEER_PID" || { echo "veth impossible (droits ?)"; exit 2; }
ip link set lo up; ip link set v0 up
ip addr add 203.0.113.2/24 dev v0
ip -6 addr add 2001:db8:1::2/64 dev v0 nodad
ip route add 198.51.100.9/32 via 203.0.113.1; ip route add 192.168.77.9/32 via 203.0.113.1
ip -6 route add 2001:db8:2::9/128 via 2001:db8:1::1
nsenter -t "$PEER_PID" -n sh -c '
  ip link set lo up; ip link set v1 up
  ip addr add 203.0.113.1/24 dev v1; ip addr add 198.51.100.9/32 dev lo; ip addr add 192.168.77.9/32 dev lo
  ip -6 addr add 2001:db8:1::1/64 dev v1 nodad; ip -6 addr add 2001:db8:2::9/128 dev lo nodad
  ip route add 203.0.113.2/32 dev v1; ip -6 route add 2001:db8:1::2/128 dev v1'
nsenter -t "$PEER_PID" -n python3 -I tests/leak/peer.py "$T/peer.log" & PY_PID=$!
for _ in $(seq 1 30); do grep -qx ready "$T/peer.log" 2>/dev/null && break; sleep 0.2; done
grep -qx ready "$T/peer.log" || { echo "pair non démarré"; exit 2; }

echo "== 1. Témoin : sans pare-feu tout passe (valide le banc d'essai)"
want_pass "TCP IPv4 vers « Internet »" tcp 198.51.100.9 443
want_pass "TCP IPv6 vers « Internet »" tcp 2001:db8:2::9 443

echo "== 2. Génération et chargement des règles réelles (kvpn fw render)"
if bash "$T/kvpn" fw render >"$T/render.out" 2>&1 && nft -f "$T/etc/firewall.nft"; then ok "règles générées et chargées"; else cat "$T/render.out"; ko "règles non chargées"; exit 1; fi

echo "== 3. Kill-switch armé, pas de tunnel : RIEN ne doit sortir"
want_block "TCP IPv4 vers Internet bloqué"   tcp 198.51.100.9 443
want_block "TCP IPv6 vers Internet bloqué"   tcp 2001:db8:2::9 443
python3 -I tests/leak/probe.py udp 198.51.100.9 53; arrived "udp 198.51.100.9 53" && ko "FUITE DNS vers un résolveur public" || ok "DNS public bloqué"
python3 -I tests/leak/probe.py udp 2001:db8:2::9 53; arrived "udp 2001:db8:2::9 53" && ko "FUITE DNS IPv6" || ok "DNS IPv6 bloqué"
python3 -I tests/leak/probe.py udp 192.168.77.9 53; arrived "udp 192.168.77.9 53" && ko "FUITE DNS vers un résolveur du LAN (hors tunnel)" || ok "DNS vers le LAN bloqué aussi"
python3 -I tests/leak/probe.py udp 203.0.113.1 9999; arrived "udp 203.0.113.1 9999" && ko "FUITE : autre port UDP vers l'IP du serveur VPN" || ok "seul le port exact de l'Endpoint est ouvert"

echo "== 4. Ce qui DOIT rester possible"
python3 -I tests/leak/probe.py udp 203.0.113.1 51820; arrived "udp 203.0.113.1 51820" && ok "handshake WireGuard vers l'Endpoint" || ko "Endpoint WireGuard injoignable"
want_pass "réseau local (RFC1918) accessible" tcp 192.168.77.9 80

echo "== 5. Entrant : personne ne doit pouvoir nous joindre"
python3 -I -c "
import socket,threading,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',8080)); s.listen(4)
time.sleep(30)" & LP=$!
sleep 0.4
if nsenter -t "$PEER_PID" -n python3 -I tests/leak/probe.py tcp 203.0.113.2 8080; then ko "connexion ENTRANTE acceptée"; else ok "connexion entrante bloquée"; fi
kill "$LP" 2>/dev/null

echo "== 6. Retrait des règles : tout revient (les règles étaient bien la cause)"
nft delete table inet sonar_fw
want_pass "TCP IPv4 rétabli après retrait" tcp 198.51.100.9 443

echo
if [ "$FAIL" -eq 0 ]; then echo "RÉSULTAT : aucune fuite détectée."; else echo "RÉSULTAT : ÉCHEC (voir [FAIL])."; fi
exit "$FAIL"
