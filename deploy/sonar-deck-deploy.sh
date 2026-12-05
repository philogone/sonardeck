#!/usr/bin/env bash
# =============================================================================
#  SONAR DECK // WIREFRAME : déploiement (Parrot OS)
#  Usage : sudo ./sonar-deck-deploy.sh
#  Variables optionnelles :
#    SONAR_VPN=yes|no          module VPN + kill-switch (étapes 1, 2, 5) — défaut : yes
#    SONAR_OLLAMA=yes|no|ask   IA locale Ollama (étape 4) — défaut : ask (non si non interactif)
#    SONAR_WEB=yes|no          tableau de bord web 127.0.0.1:8787 (étape 6) — défaut : yes
#    SONAR_ARM_FW=yes|no|ask   armer le kill-switch à l'étape 5 (défaut : auto)
#    SONAR_NETBIRD=auto|on|off préserver l'agent NetBird (défaut : auto)
#    NB_IFACE=wt0              interface NetBird
# =============================================================================
set -u

# ----------------------------------------------------------------- identité --
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "ERREUR : ce script doit être lancé avec sudo : sudo $0" >&2
    exit 1
fi
USER_NAME="${SONAR_USER:-${SUDO_USER:-}}"
if [ -z "$USER_NAME" ] || [ "$USER_NAME" = "root" ]; then
    echo "ERREUR : lance le script via sudo depuis ton compte (ou SONAR_USER=<compte>)." >&2
    exit 1
fi
if ! id "$USER_NAME" >/dev/null 2>&1; then
    echo "ERREUR : utilisateur introuvable : $USER_NAME" >&2
    exit 1
fi
USER_GROUP="$(id -gn "$USER_NAME")"
HOME_DIR="$(getent passwd "$USER_NAME" | cut -d: -f6)"
[ -d "$HOME_DIR" ] || { echo "ERREUR : home introuvable pour $USER_NAME" >&2; exit 1; }

BIN_DIR="$HOME_DIR/.local/bin"
STATE_DIR="$HOME_DIR/.local/state/sonar-deck"
BACKUP_DIR="/var/backups/sonar-deck/$(date +%Y%m%d_%H%M%S)"   # root:root, hors du home
WG_STAGE_DIR="$HOME_DIR/wg-profiles"
WG_DEST_DIR="/etc/wireguard"
CONF_DIR="/etc/sonar-deck"
KVPN_BIN="/usr/local/bin/kvpn"
LOG_FILE="$STATE_DIR/deploy.log"
NB_IFACE="${NB_IFACE:-wt0}"

TOTAL_STEPS=6
CURRENT_STEP=0
ARM_FW_NOW="yes"
REARM_AFTER="no"
WG_CONF_COUNT=0
RAM_GB=16
MEM_KB=0
OLLAMA_MODEL="qwen2.5-coder:7b"

if [ -t 1 ]; then
    C_OK="\033[0;32m"; C_INFO="\033[0;34m"; C_WARN="\033[1;33m"; C_ERR="\033[0;31m"; C_RESET="\033[0m"
else
    C_OK=""; C_INFO=""; C_WARN=""; C_ERR=""; C_RESET=""
fi

declare -A STEP_STATUS
declare -a STEP_ORDER=()

# Dossiers utilisateur créés PAR l'utilisateur (sinon ~/.local serait root:root)
runuser -u "$USER_NAME" -- mkdir -p "$BIN_DIR" "$STATE_DIR" "$WG_STAGE_DIR" || {
    echo "ERREUR : impossible de créer les dossiers utilisateur." >&2; exit 1; }
chmod 700 "$WG_STAGE_DIR"
install -d -m 700 -o root -g root "$BACKUP_DIR" "$WG_DEST_DIR"
install -d -m 755 -o root -g root "$CONF_DIR"
touch "$LOG_FILE" && chown "$USER_NAME:$USER_GROUP" "$LOG_FILE" && chmod 600 "$LOG_FILE"

# ------------------------------------------------------------------ helpers --
log_msg() {
    local level="$1"; shift
    local msg="$*" ts color
    ts="$(date '+%H:%M:%S')"
    printf '[%s] [%s] %s\n' "$ts" "$level" "$msg" >> "$LOG_FILE"
    case "$level" in
        INFO) color="$C_INFO" ;;
        OK)   color="$C_OK" ;;
        WARN) color="$C_WARN" ;;
        ERR)  color="$C_ERR" ;;
        *)    color="" ;;
    esac
    printf '%b[%s] [%-4s] %s%b\n' "$color" "$ts" "$level" "$msg" "$C_RESET"
}

progress_bar() {
    local current="$1" total="$2" label="$3" width=20
    local pct=$(( current * 100 / total ))
    local filled=$(( current * width / total ))
    local empty=$(( width - filled ))
    local done_ todo ts
    done_="$(printf '%*s' "$filled" '' | tr ' ' '#')"
    todo="$(printf '%*s' "$empty" '' | tr ' ' '-')"
    ts="$(date '+%H:%M:%S')"
    printf '[%s] [%s%s] %3d%% (%d/%d) — %s\n' "$ts" "$done_" "$todo" "$pct" "$current" "$total" "$label" >> "$LOG_FILE"
    printf '\n%b[%s] [%s%s] %3d%% (%d/%d) — %s%b\n' "$C_INFO" "$ts" "$done_" "$todo" "$pct" "$current" "$total" "$label" "$C_RESET"
}

run_logged() {
    printf '\n--- CMD: %s ---\n' "$*" >> "$LOG_FILE"
    "$@" >> "$LOG_FILE" 2>&1
    local rc=$?
    [ "$rc" -ne 0 ] && printf '--- RC=%d ---\n' "$rc" >> "$LOG_FILE"
    return "$rc"
}

backup_if_exists() {
    local target="$1"
    if [ -e "$target" ]; then
        mkdir -p "${BACKUP_DIR}$(dirname "$target")"
        if cp -a "$target" "${BACKUP_DIR}${target}" >> "$LOG_FILE" 2>&1; then
            log_msg INFO "Sauvegarde : $target -> ${BACKUP_DIR}${target}"
        else
            log_msg WARN "Sauvegarde impossible : $target"
        fi
    fi
}

ask_yn() {  # ask_yn "question" -> 0 si oui ; non (défaut) si EOF / pas de tty
    local ans
    printf '%b%s [o/N] : %b' "$C_WARN" "$1" "$C_RESET"
    read -r ans || return 1
    case "${ans,,}" in o|oui|y|yes) return 0 ;; *) return 1 ;; esac
}

skip_step() {   # skip_step <id> <titre> <raison>
    CURRENT_STEP=$((CURRENT_STEP + 1))
    STEP_ORDER+=("$1:$2")
    progress_bar "$CURRENT_STEP" "$TOTAL_STEPS" "$2 (ignoré)"
    STEP_STATUS["$1"]="SKIP"
    log_msg WARN "Étape [$1] ignorée : $3"
}

want_ollama() {
    case "${SONAR_OLLAMA:-ask}" in
        yes|y|oui|1) return 0 ;;
        no|n|non|0)  return 1 ;;
    esac
    command -v ollama >/dev/null 2>&1 && return 0     # déjà présent : on le configure (127.0.0.1 uniquement)
    [ -t 0 ] || return 1
    ask_yn "Installer Ollama (IA locale ; télécharge un modèle de 2 à 5 Go) ?"
}

fw_unit_active() { systemctl is-active --quiet sonar-fw.service 2>/dev/null; }

print_summary() {
    printf '\n====================================================================\n'
    printf ' BILAN DU DÉPLOIEMENT — SONAR DECK // WIREFRAME\n'
    printf '====================================================================\n'
    local entry id title st
    for entry in "${STEP_ORDER[@]}"; do
        id="${entry%%:*}"; title="${entry#*:}"
        st="${STEP_STATUS[$id]:-PENDING}"
        printf '  %-10s [%-4s] %s\n' "$id" "$st" "$title"
    done
    printf -- '--------------------------------------------------------------------\n'
    printf ' Log complet : %s\n' "$LOG_FILE"
    printf ' Backups     : %s\n' "$BACKUP_DIR"
    printf ' Dashboard   : http://127.0.0.1:8787\n'
    printf ' Contrôle    : kvpn check   |   kvpn status   |   kvpn fw status\n'
    if fw_unit_active; then
        printf ' Kill-switch : ARMÉ — sans VPN, seul le LAN passe : sudo kvpn up <profil>\n'
        printf '               (urgence : sudo kvpn fw off)\n'
    fi
    printf '====================================================================\n'
}

on_interrupt() {
    log_msg WARN "Interruption utilisateur."
    print_summary
    exit 130
}
trap on_interrupt INT TERM

preflight_guards() {
    # shellcheck disable=SC1091
    [ -r /etc/os-release ] && . /etc/os-release && log_msg INFO "OS détecté : ${PRETTY_NAME:-inconnu}"

    local cmd
    for cmd in apt-get systemctl awk df getent install runuser; do
        command -v "$cmd" >/dev/null 2>&1 || { log_msg ERR "Commande requise absente : $cmd (Debian/Parrot attendu)."; exit 1; }
    done

    local free_kb
    free_kb="$(df -Pk / | awk 'NR==2 {print $4}')"
    if [ -n "$free_kb" ] && [ "$free_kb" -lt 5242880 ]; then
        log_msg ERR "Espace disque insuffisant sur / (< 5 Go libres)."
        exit 1
    fi

    MEM_KB="$(awk '/^MemTotal/ {print $2}' /proc/meminfo)"
    RAM_GB="$(awk -v k="$MEM_KB" 'BEGIN {printf "%d", (k/1024/1024)+0.5}')"
    # RAM partagée iGPU : une machine « 16 Go » expose ~13,5-15,5 Gio -> seuil 14 000 000 kB
    if [ "${MEM_KB:-0}" -ge 14000000 ]; then OLLAMA_MODEL="qwen2.5-coder:7b"; else OLLAMA_MODEL="qwen2.5-coder:3b"; fi
    log_msg INFO "RAM détectée : ~${RAM_GB} Go -> modèle ${OLLAMA_MODEL} | Utilisateur cible : $USER_NAME"
    log_msg INFO "Log détaillé : $LOG_FILE"

    # Ré-exécution : un kill-switch déjà armé couperait apt/ollama -> désarmement temporaire
    if fw_unit_active; then
        log_msg WARN "Kill-switch déjà armé : désarmement temporaire pendant le déploiement (ré-armé à l'étape 5)."
        REARM_AFTER="yes"
        run_logged systemctl stop sonar-fw.service || true
    fi
}

execute_step() {
    local id="$1" title="$2" action_fn="$3" verify_fn="$4" choice

    CURRENT_STEP=$((CURRENT_STEP + 1))
    STEP_ORDER+=("$id:$title")
    progress_bar "$CURRENT_STEP" "$TOTAL_STEPS" "$title"

    while true; do
        if "$action_fn" && "$verify_fn"; then
            STEP_STATUS["$id"]="OK"
            log_msg OK "Étape [$id] validée."
            return 0
        fi

        log_msg ERR "Échec ou vérification non concluante sur [$id] : $title"
        printf '%b--- 12 dernières lignes du log ---%b\n' "$C_WARN" "$C_RESET"
        tail -n 12 "$LOG_FILE"
        printf '%bAction sur [%s] : [r]éessayer, [s]kipper, [a]rrêter ? [r/s/a] %b' "$C_WARN" "$id" "$C_RESET"
        if ! read -r choice; then
            choice="a"   # stdin fermé : ne jamais boucler indéfiniment
            printf '\n'
        fi
        case "${choice,,}" in
            r|retry|"")
                log_msg INFO "Nouvelle tentative sur [$id]..."
                ;;
            s|skip)
                STEP_STATUS["$id"]="SKIP"
                log_msg WARN "Étape [$id] passée (SKIP)."
                return 0
                ;;
            a|abort)
                STEP_STATUS["$id"]="FAIL"
                log_msg ERR "Arrêt demandé sur [$id]."
                print_summary
                exit 1
                ;;
            *)
                printf 'Réponse attendue : r, s ou a.\n'
                ;;
        esac
    done
}

# =============================================================================
#  kvpn : helper WireGuard + kill-switch nftables + contrôles
# =============================================================================
write_kvpn() {
    cat <<'KVPN_EOF' > "$KVPN_BIN"
#!/usr/bin/env bash
# kvpn — helper WireGuard / kill-switch nftables / contrôles
# SONAR DECK // WIREFRAME
set -euo pipefail

WG_DIR="/etc/wireguard"
STATE_ETC="/etc/sonar-deck"
NFT_FILE="$STATE_ETC/firewall.nft"
FW_UNIT="sonar-fw.service"
FW_TABLE="sonar_fw"
ORIG_ARGS=("$@")

# Réglages optionnels (root) : NB_IFACE, SONAR_NETBIRD=auto|on|off, SONAR_LAN_IN=yes|no
if [ -r "$STATE_ETC/kvpn.conf" ]; then
    # shellcheck disable=SC1091
    . "$STATE_ETC/kvpn.conf"
fi
: "${NB_IFACE:=wt0}"
: "${SONAR_NETBIRD:=auto}"
: "${SONAR_LAN_IN:=no}"

die() { echo "kvpn: $*" >&2; exit 1; }

ensure_root() {
    if [ "$EUID" -ne 0 ]; then
        if command -v sudo >/dev/null 2>&1; then
            exec sudo "$0" "${ORIG_ARGS[@]}"
        fi
        die "commande privilégiée : sudo kvpn ${ORIG_ARGS[*]}"
    fi
}

valid_iface() { [[ "$1" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]]; }

# Interfaces WireGuard actives, hors agent NetBird (qui est aussi de type « wireguard »)
wg_ifaces() {
    ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 \
        | grep -vx -- "$NB_IFACE" || true
}

list_profiles() {
    ensure_root
    find "$WG_DIR" -maxdepth 1 -name '*.conf' -printf '%f\n' 2>/dev/null | sed 's/\.conf$//' | sort
}

down_all() {
    local i
    for i in $(wg_ifaces); do
        wg-quick down "$i" >/dev/null 2>&1 || ip link del "$i" 2>/dev/null || true
    done
}

# ---- import des .conf depuis ~/wg-profiles ----------------------------------
cmd_import() {
    ensure_root
    local src="${1:-}" u n=0 f base name
    if [ -z "$src" ]; then
        u="${SUDO_USER:-}"
        [ -n "$u" ] || die "usage : kvpn import <dossier>"
        src="$(getent passwd "$u" | cut -d: -f6)/wg-profiles"
    fi
    [ -d "$src" ] || die "dossier introuvable : $src"
    install -d -m 700 -o root -g root "$WG_DIR"
    shopt -s nullglob
    for f in "$src"/*.conf; do
        base="$(basename "$f" .conf)"
        # nom d'interface wg-quick valide : [A-Za-z0-9_=+.-]{1,15}
        name="$(printf '%s' "$base" | tr -c 'a-zA-Z0-9_=+.-' '_' | cut -c1-15)"
        [ -n "$name" ] || continue
        if grep -qiE '^[[:space:]]*(PreUp|PostUp|PreDown|PostDown)[[:space:]]*=' "$f"; then
            echo "AVERTISSEMENT : $base contient des hooks exécutés en root par wg-quick." >&2
        fi
        install -m 600 -o root -g root "$f" "$WG_DIR/$name.conf"
        if [ "$name" != "$base" ]; then echo "importé : $base -> $name (nom normalisé)"; else echo "importé : $name"; fi
        n=$((n + 1))
    done
    shopt -u nullglob
    echo "$n profil(s) importé(s) dans $WG_DIR"
}

# ---- extraction des Endpoint : lignes « famille ip port » (0 = non résolu) ----
collect_endpoints() {
    local f v host port ip got
    shopt -s nullglob
    for f in "$WG_DIR"/*.conf; do
        while IFS= read -r v; do
            [ -n "$v" ] || continue
            if [[ "$v" =~ ^\[(.+)\]:([0-9]+)$ ]]; then
                host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
            elif [[ "$v" =~ ^([^:]+):([0-9]+)$ ]]; then
                host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
            else
                continue
            fi
            if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then continue; fi
            if [[ "$host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                echo "4 $host $port"
            elif [[ "$host" == *:* ]]; then
                echo "6 $host $port"
            else
                got=0
                while read -r ip; do
                    [ -n "$ip" ] || continue
                    echo "4 $ip $port"; got=1
                done < <(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u)
                while read -r ip; do
                    [ -n "$ip" ] || continue
                    echo "6 $ip $port"; got=1
                done < <(getent ahostsv6 "$host" 2>/dev/null | awk '{print $1}' | grep -vi '^::ffff:' | sort -u || true)
                if [ "$got" -eq 0 ]; then echo "0 - $port"; fi
            fi
        done < <(sed -E -n 's/\r$//; s/^[[:space:]]*[Ee][Nn][Dd][Pp][Oo][Ii][Nn][Tt][[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' "$f")
    done
    shopt -u nullglob
}

join_csv() { local out="" x; for x in "$@"; do out+="${out:+, }$x"; done; printf '%s' "$out"; }

# ---- NetBird self-hosted : préserver l'agent mesh ------------------------------
netbird_present() {
    case "$SONAR_NETBIRD" in
        off) return 1 ;;
        on)  return 0 ;;
    esac
    command -v netbird >/dev/null 2>&1 || [ -d /etc/netbird ] || ip link show "$NB_IFACE" >/dev/null 2>&1
}

netbird_hosts() {   # hôtes (sans port) du management/admin + /etc/sonar-deck/netbird-hosts
    local f
    for f in /etc/netbird/config.json /etc/netbird/default.json; do
        [ -r "$f" ] || continue
        jq -r '[.ManagementURL, .AdminURL][] |
               if type=="object" then .Host
               elif type=="string" then (sub("^[a-zA-Z]+://";"") | sub("/.*$";""))
               else empty end | select(. != null and . != "")' "$f" 2>/dev/null || true
    done
    if [ -r "$STATE_ETC/netbird-hosts" ]; then
        grep -vE '^[[:space:]]*(#|$)' "$STATE_ETC/netbird-hosts" || true
    fi
}

# ---- rendu des règles nftables (table dédiée : ne touche à AUCUNE autre table) --
cmd_render() {
    ensure_root
    install -d -m 755 "$STATE_ETC"
    local ep_v4=() ep_v6=() ep_ports=() fam ip port
    while read -r fam ip port; do
        case "$fam" in
            4) ep_v4+=("$ip . $port") ;;
            6) ep_v6+=("$ip . $port") ;;
            0) ep_ports+=("$port") ;;
        esac
    done < <(collect_endpoints | sort -u)

    local out_ep=""
    if [ "${#ep_v4[@]}" -gt 0 ]; then out_ep+="        ip daddr . udp dport { $(join_csv "${ep_v4[@]}") } accept"$'\n'; fi
    if [ "${#ep_v6[@]}" -gt 0 ]; then out_ep+="        ip6 daddr . udp dport { $(join_csv "${ep_v6[@]}") } accept"$'\n'; fi
    if [ "${#ep_ports[@]}" -gt 0 ]; then
        out_ep+="        udp dport { $(join_csv "${ep_ports[@]}") } accept"$'\n'
    fi
    if [ -z "$out_ep" ]; then
        out_ep="        udp dport { 51820 } accept"$'\n'
        echo "kvpn: aucun Endpoint trouvé, port UDP 51820 par défaut." >&2
    fi

    local nb_in="" nb_out="" nb_port nbh h a nb_v4=() nb_v6=()
    if netbird_present; then
        nb_port="$(wg show "$NB_IFACE" listen-port 2>/dev/null || true)"
        [[ "$nb_port" =~ ^[0-9]+$ ]] || nb_port=51820
        nbh="$(netbird_hosts | sed -E 's/:[0-9]+$//' | sort -u)"
        for h in $nbh; do
            while read -r a; do [ -n "$a" ] && nb_v4+=("$a"); done < <(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u || true)
            while read -r a; do [ -n "$a" ] && nb_v6+=("$a"); done < <(getent ahostsv6 "$h" 2>/dev/null | awk '{print $1}' | grep -vi '^::ffff:' | sort -u || true)
        done
        nb_in+="        iifname \"$NB_IFACE\" accept"$'\n'
        nb_in+="        udp dport $nb_port accept"$'\n'
        nb_out+="        oifname \"$NB_IFACE\" accept"$'\n'
        nb_out+="        udp sport $nb_port accept"$'\n'
        nb_out+="        udp dport 3478 accept"$'\n'
        if [ "${#nb_v4[@]}" -gt 0 ]; then nb_out+="        ip daddr { $(join_csv "${nb_v4[@]}") } tcp dport { 80, 443, 33073, 33080, 10000 } accept"$'\n'; fi
        if [ "${#nb_v6[@]}" -gt 0 ]; then nb_out+="        ip6 daddr { $(join_csv "${nb_v6[@]}") } tcp dport { 80, 443, 33073, 33080, 10000 } accept"$'\n'; fi
        if [ "${#nb_v4[@]}" -eq 0 ] && [ "${#nb_v6[@]}" -eq 0 ]; then
            echo "kvpn: NetBird détecté mais management introuvable ; hors VPN le mesh ne pourra pas se reconnecter." >&2
            echo "      Ajoute ses hôtes (un par ligne) dans $STATE_ETC/netbird-hosts puis : sudo kvpn fw on" >&2
        fi
    fi

    local lan_in=""
    if [ "$SONAR_LAN_IN" = "yes" ]; then
        lan_in="        ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept"$'\n'
    fi

    local tmp
    tmp="$(mktemp "$STATE_ETC/.fw.XXXXXX")"
    cat > "$tmp" <<NFT_EOF
#!/usr/sbin/nft -f
# SONAR DECK // WIREFRAME — généré par « kvpn fw render », ne pas éditer.
# Table dédiée : les autres tables (NetBird, wg-quick, docker...) ne sont pas touchées.
table inet $FW_TABLE
delete table inet $FW_TABLE
table inet $FW_TABLE {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state invalid drop
        ct state established,related accept
        icmp type { echo-reply, destination-unreachable, time-exceeded, parameter-problem } accept
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-reply, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        udp sport 67 udp dport 68 accept
${nb_in}${lan_in}        limit rate 10/second burst 20 packets log prefix "SONAR_IN_DROP: " level info
        counter drop
    }

    chain output {
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        ct state invalid drop
        ct state established,related accept
        oifname "wg*" accept
${nb_out}        meta l4proto { tcp, udp } th dport { 53, 853 } limit rate 10/second burst 20 packets log prefix "SONAR_DNS_BLOCK: " level warn
        meta l4proto { tcp, udp } th dport { 53, 853 } counter drop
        udp sport 68 udp dport 67 accept
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept
        ip6 daddr { fe80::/10, fc00::/7, ff02::/16 } accept
${out_ep}        limit rate 10/second burst 20 packets log prefix "SONAR_OUT_BLOCK: " level warn
        counter drop
    }
}
NFT_EOF
    if ! nft -c -f "$tmp" 2>&1; then
        rm -f "$tmp"
        die "règles nftables invalides — ancien fichier conservé."
    fi
    chmod 600 "$tmp"
    mv -f "$tmp" "$NFT_FILE"
    echo "Règles écrites : $NFT_FILE (endpoints : ${#ep_v4[@]} v4, ${#ep_v6[@]} v6, ${#ep_ports[@]} port(s) seul(s))"
}

fw_is_active() { systemctl is-active --quiet "$FW_UNIT" 2>/dev/null; }

cmd_fw() {
    case "${1:-status}" in
        render) cmd_render ;;
        on)
            ensure_root
            systemctl cat "$FW_UNIT" >/dev/null 2>&1 || die "unité $FW_UNIT absente (relance le déploiement)."
            cmd_render
            systemctl enable "$FW_UNIT" >/dev/null 2>&1 || true
            if fw_is_active; then systemctl reload "$FW_UNIT"; else systemctl start "$FW_UNIT"; fi
            echo "Kill-switch ARMED"
            ;;
        off)
            ensure_root
            systemctl disable --now "$FW_UNIT" >/dev/null 2>&1 || true
            nft delete table inet "$FW_TABLE" 2>/dev/null || true
            echo "Kill-switch DISARMED"
            ;;
        status)
            if [ "$EUID" -eq 0 ] && nft list table inet "$FW_TABLE" >/dev/null 2>&1; then
                echo "Kill-switch ARMED"
            elif [ "$EUID" -ne 0 ] && fw_is_active; then
                echo "Kill-switch ARMED"
            else
                echo "Kill-switch DISARMED"
            fi
            ;;
        *) die "usage : sudo kvpn fw {on|off|status|render}" ;;
    esac
}

cmd_up() {
    local prof="${1:-}"
    [ -n "$prof" ] || die "usage : sudo kvpn up <profil>"
    ensure_root
    valid_iface "$prof" || die "nom d'interface invalide : $prof"
    [ -f "$WG_DIR/$prof.conf" ] || die "profil introuvable : $WG_DIR/$prof.conf"
    chmod 600 "$WG_DIR/$prof.conf"
    cmd_render
    if fw_is_active; then systemctl reload "$FW_UNIT"; fi
    down_all
    wg-quick up "$prof"
}

cmd_status() {
    local i
    i="$(wg_ifaces | paste -sd' ' -)"
    if [ -n "$i" ]; then echo "WG_UP $i"; else echo "WG_DOWN"; fi
    if ip link show "$NB_IFACE" >/dev/null 2>&1; then echo "MESH_UP $NB_IFACE"; fi
}

# ---- contrôles post-déploiement -------------------------------------------------
cmd_check() {
    local ok=0 ko=0
    pass() { echo "  [ OK ] $*"; ok=$((ok + 1)); }
    fail() { echo "  [FAIL] $*"; ko=$((ko + 1)); }
    note() { echo "  [ .. ] $*"; }

    echo "== Services (facultatifs : contrôlés seulement s'ils sont installés)"
    local bind dash
    if systemctl cat ollama.service >/dev/null 2>&1; then
        systemctl is-active --quiet ollama.service && pass "ollama actif" || fail "ollama inactif"
        bind="$(ss -H -ltn 'sport = :11434' 2>/dev/null | awk '{print $4}' | sort -u | paste -sd' ' -)"
        if [ "$bind" = "127.0.0.1:11434" ]; then pass "Ollama lié à $bind uniquement"; else fail "Ollama exposé : ${bind:-aucun écouteur}"; fi
    else
        note "Ollama non installé (facultatif)"
    fi
    if systemctl cat sonar-deck.service >/dev/null 2>&1; then
        systemctl is-active --quiet sonar-deck.service && pass "tableau de bord web actif" || fail "tableau de bord web inactif"
        dash="$(ss -H -ltn 'sport = :8787' 2>/dev/null | awk '{print $4}' | sort -u | paste -sd' ' -)"
        if [ "$dash" = "127.0.0.1:8787" ]; then pass "Tableau de bord lié à $dash uniquement"; else fail "Tableau de bord : ${dash:-aucun écouteur}"; fi
    else
        note "tableau de bord web non installé (facultatif)"
    fi

    echo "== Firewall"
    if [ "$(cmd_fw status)" = "Kill-switch ARMED" ]; then pass "kill-switch armé"; else fail "kill-switch désarmé"; fi
    if [ "$EUID" -eq 0 ]; then
        nft list table inet "$FW_TABLE" 2>/dev/null | grep -q 'policy drop' && pass "politiques input/output = drop" || fail "politiques drop absentes"
    else
        note "lance en root (sudo kvpn check) pour inspecter la table nft"
    fi

    echo "== VPN / mesh"
    cmd_status | sed 's/^/  /'
    if netbird_present && command -v netbird >/dev/null 2>&1; then
        netbird status 2>/dev/null | head -n 6 | sed 's/^/  /' || true
    fi

    echo "== Fuites IP / DNS"
    local ip4 ip6 res
    ip4="$(curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null || true)"
    if [ -n "$ip4" ]; then pass "IP v4 de sortie : $ip4 (compare avec ton IP FAI : doit être celle du VPN)"; else note "pas d'IP v4 de sortie (normal si VPN coupé et kill-switch armé)"; fi
    ip6="$(curl -6 -fsS --max-time 6 https://api64.ipify.org 2>/dev/null || true)"
    if [ -z "$ip6" ]; then pass "aucune fuite IPv6"; else note "IPv6 sortante : $ip6 (OK seulement si c'est l'adresse du VPN)"; fi
    if command -v dig >/dev/null 2>&1; then
        res="$(dig +short +time=4 +tries=1 TXT o-o.myaddr.l.google.com 2>/dev/null | tr -d '"' | head -n1 || true)"
        if [ -n "$res" ]; then note "résolveur vu par Google : $res (doit appartenir au VPN)"; else note "résolution DNS impossible (attendu si VPN coupé)"; fi
    else
        note "dnsutils absent : test DNS ignoré"
    fi

    echo "== Bilan : $ok OK, $ko échec(s)"
    [ "$ko" -eq 0 ]
}

case "${1:-status}" in
    list)    list_profiles ;;
    import)  shift; cmd_import "${1:-}" ;;
    up)      shift; cmd_up "${1:-}" ;;
    down)    ensure_root; down_all ;;
    status)  cmd_status ;;
    fw)      shift; cmd_fw "${1:-status}" ;;
    check)   cmd_check ;;
    *)       echo "Usage: kvpn {list|import [dossier]|up <profil>|down|status|fw <on|off|status|render>|check}"; exit 1 ;;
esac
KVPN_EOF
    chmod 755 "$KVPN_BIN"
}

# =============================================================================
#  Étape 1 — helper kvpn
# =============================================================================
step1_kvpn_act() {
    backup_if_exists "$KVPN_BIN"
    write_kvpn || return 1
    bash -n "$KVPN_BIN" || return 1
    # Réglages persistants (NetBird, LAN entrant) ; ne pas écraser l'existant
    if [ ! -e "$CONF_DIR/kvpn.conf" ]; then
        cat > "$CONF_DIR/kvpn.conf" <<CONF_EOF
# SONAR DECK — réglages kvpn (chargé par /usr/local/bin/kvpn)
NB_IFACE="$NB_IFACE"
SONAR_NETBIRD="${SONAR_NETBIRD:-auto}"   # auto|on|off
SONAR_LAN_IN="no"                        # yes : autoriser tout le trafic entrant du LAN
CONF_EOF
        chmod 644 "$CONF_DIR/kvpn.conf"
    fi
    return 0
}
step1_kvpn_ver() {
    [ -x "$KVPN_BIN" ] && "$KVPN_BIN" status >/dev/null 2>&1
}

# =============================================================================
#  Étape 2 — import des profils WireGuard
# =============================================================================
step2_wg_act() {
    chmod 700 "$WG_DEST_DIR"
    run_logged "$KVPN_BIN" import "$WG_STAGE_DIR" || return 1
    WG_CONF_COUNT="$(find "$WG_DEST_DIR" -maxdepth 1 -name '*.conf' 2>/dev/null | wc -l)"

    local want="${SONAR_ARM_FW:-auto}"
    if [ "$WG_CONF_COUNT" -eq 0 ]; then
        log_msg WARN "Aucun .conf WireGuard dans $WG_STAGE_DIR ni $WG_DEST_DIR."
        log_msg INFO "Pas encore de VPN ? Nous recommandons Proton VPN (offre gratuite disponible, vérifiez les conditions actuelles) :"
        log_msg INFO "  1. créez un compte : https://account.protonvpn.com/signup"
        log_msg INFO "  2. dans votre compte, section Téléchargements > WireGuard, générez et téléchargez un fichier .conf"
        log_msg INFO "  3. placez-le dans $WG_STAGE_DIR puis lancez : sudo kvpn import && sudo kvpn fw on"
        log_msg INFO "N'importe quel fournisseur WireGuard convient ; sans VPN, le mode DIRECT et la surveillance restent disponibles."
        if [ ! -e "$WG_STAGE_DIR/exemple-vpn.conf.template" ]; then
            cat > "$WG_STAGE_DIR/exemple-vpn.conf.template" <<'TPL_EOF'
[Interface]
PrivateKey = <TA_CLE_PRIVEE_WIREGUARD>
Address = <ADRESSE_DU_TUNNEL, ex. 10.x.x.x/32>
DNS = <DNS_DU_FOURNISSEUR>   # optionnel

[Peer]
PublicKey = <CLE_PUBLIQUE_SERVEUR>
Endpoint = <IP_SERVEUR>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
TPL_EOF
            chown "$USER_NAME:$USER_GROUP" "$WG_STAGE_DIR/exemple-vpn.conf.template"
            chmod 600 "$WG_STAGE_DIR/exemple-vpn.conf.template"
        fi
        log_msg WARN "Modèle : $WG_STAGE_DIR/exemple-vpn.conf.template (puis : sudo kvpn import && sudo kvpn fw on)"
        case "$want" in
            yes) ARM_FW_NOW="yes" ;;
            *)   if [ "$want" = "ask" ] || [ "$want" = "auto" ]; then
                     if ask_yn "Armer le kill-switch SANS profil VPN (plus d'Internet, LAN seul) ?"; then ARM_FW_NOW="yes"; else ARM_FW_NOW="no"; fi
                 else ARM_FW_NOW="no"; fi ;;
        esac
    else
        log_msg INFO "$WG_CONF_COUNT profil(s) WireGuard prêt(s) dans $WG_DEST_DIR."
        if [ "$want" = "no" ]; then ARM_FW_NOW="no"; else ARM_FW_NOW="yes"; fi
    fi
    [ "$REARM_AFTER" = "yes" ] && ARM_FW_NOW="yes"
    log_msg INFO "Armement du kill-switch à l'étape 5 : $ARM_FW_NOW"
    return 0
}
step2_wg_ver() {
    [ -d "$WG_DEST_DIR" ] || return 1
    # tous les .conf doivent être root:root 600
    [ -z "$(find "$WG_DEST_DIR" -maxdepth 1 -name '*.conf' \( ! -perm 600 -o ! -user root \) 2>/dev/null)" ]
}

# =============================================================================
#  Étape 3 — paquets
# =============================================================================
step3_pkgs_act() {
    export DEBIAN_FRONTEND=noninteractive
    run_logged apt-get update || return 1
    run_logged apt-get install -y --no-install-recommends \
        jq curl wireguard-tools nftables python3 ca-certificates iproute2 zstd || return 1

    # wg-quick (DNS=...) exige resolvconf ; --no-install-recommends l'omet
    if ! command -v resolvconf >/dev/null 2>&1; then
        log_msg WARN "resolvconf absent : installation d'openresolv (requis par wg-quick pour DNS=)."
        run_logged apt-get install -y --no-install-recommends openresolv \
            || log_msg WARN "openresolv non installé : retire la ligne DNS= des profils ou installe resolvconf."
    fi

    # Outils d'observation : non bloquants
    local p
    for p in dnsutils conky-all nethogs arpwatch tcpdump tshark dmidecode pciutils sysstat; do
        run_logged apt-get install -y --no-install-recommends "$p" \
            || log_msg WARN "Paquet optionnel non installé : $p"
    done
    return 0
}
step3_pkgs_ver() {
    local c
    for c in jq curl wg wg-quick nft python3 ss ip zstd; do
        command -v "$c" >/dev/null 2>&1 || { log_msg ERR "Commande manquante : $c"; return 1; }
    done
    command -v resolvconf >/dev/null 2>&1 || log_msg WARN "resolvconf toujours absent (DNS= dans les profils risque d'échouer)."
    return 0
}

# =============================================================================
#  Étape 4 — Ollama (127.0.0.1 uniquement)
# =============================================================================
ollama_api_up() { curl -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; }

ollama_bind_ok() {
    local addrs
    addrs="$(ss -H -ltn 'sport = :11434' 2>/dev/null | awk '{print $4}' | sort -u)"
    [ -n "$addrs" ] && [ "$addrs" = "127.0.0.1:11434" ]
}

step4_ollama_act() {
    if ! command -v ollama >/dev/null 2>&1; then
        local tmp rc
        tmp="$(mktemp /root/.ollama-install.XXXXXX)" || return 1
        run_logged curl -fsSL https://ollama.com/install.sh -o "$tmp" || { rm -f "$tmp"; return 1; }
        run_logged sh "$tmp"; rc=$?
        rm -f "$tmp"
        [ "$rc" -eq 0 ] || return 1
    fi

    mkdir -p /etc/systemd/system/ollama.service.d
    cat > /etc/systemd/system/ollama.service.d/override.conf <<'OLL_EOF'
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_KEEP_ALIVE=5m"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
OLL_EOF

    run_logged systemctl daemon-reload || return 1
    run_logged systemctl enable ollama || return 1
    run_logged systemctl restart ollama || return 1   # restart : l'override doit être pris en compte

    local _
    for _ in $(seq 1 30); do ollama_api_up && break; sleep 1; done
    ollama_api_up || { log_msg ERR "API Ollama injoignable après 30 s."; return 1; }

    log_msg INFO "Téléchargement du modèle local ($OLLAMA_MODEL)... (peut durer plusieurs minutes)"
    run_logged ollama pull "$OLLAMA_MODEL"
}
step4_ollama_ver() {
    command -v ollama >/dev/null 2>&1 || return 1
    systemctl is-active --quiet ollama || return 1
    ollama_bind_ok || { log_msg ERR "Ollama n'écoute pas exclusivement sur 127.0.0.1:11434."; return 1; }
    curl -fsS --max-time 3 http://127.0.0.1:11434/api/tags \
        | jq -e --arg m "$OLLAMA_MODEL" '[.models[].name] | index($m) != null' >/dev/null 2>&1 \
        || { log_msg ERR "Modèle $OLLAMA_MODEL absent d'Ollama."; return 1; }
}

# =============================================================================
#  Étape 5 — kill-switch nftables (table dédiée sonar_fw)
# =============================================================================
step5_fw_act() {
    local nft_bin
    nft_bin="$(command -v nft)" || return 1
    backup_if_exists /etc/sonar-deck/firewall.nft

    run_logged "$KVPN_BIN" fw render || return 1

    cat > /etc/systemd/system/sonar-fw.service <<UNIT_EOF
[Unit]
Description=SONAR DECK kill-switch (nftables, table inet sonar_fw)
DefaultDependencies=no
Wants=network-pre.target
After=nftables.service
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
ConditionPathExists=/etc/sonar-deck/firewall.nft

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft_bin -f /etc/sonar-deck/firewall.nft
ExecReload=$nft_bin -f /etc/sonar-deck/firewall.nft
ExecStop=-$nft_bin delete table inet sonar_fw

[Install]
WantedBy=multi-user.target
UNIT_EOF
    run_logged systemctl daemon-reload || return 1

    if [ "$ARM_FW_NOW" = "yes" ]; then
        run_logged systemctl enable sonar-fw.service || return 1
        run_logged systemctl restart sonar-fw.service || return 1
        log_msg OK "Kill-switch ARMED. Sans VPN : LAN seul. Connexion : sudo kvpn up <profil>"
    else
        run_logged systemctl disable sonar-fw.service || true
        log_msg WARN "Kill-switch écrit mais NON armé. Pour l'armer : sudo kvpn fw on"
    fi
    return 0
}
step5_fw_ver() {
    [ -s /etc/sonar-deck/firewall.nft ] || return 1
    nft -c -f /etc/sonar-deck/firewall.nft >> "$LOG_FILE" 2>&1 || return 1
    if [ "$ARM_FW_NOW" = "yes" ]; then
        fw_unit_active && nft list table inet sonar_fw >/dev/null 2>&1
    else
        return 0
    fi
}

# =============================================================================
#  Étape 6 — tableau de bord web (127.0.0.1:8787)
# =============================================================================
write_deck_py() {
    cat <<'PY_EOF' > "$1"
#!/usr/bin/env python3
"""SONAR DECK // WIREFRAME : tableau de bord local (127.0.0.1 uniquement)."""
import http.server
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.request

HOST = "127.0.0.1"
PORT = 8787
ALLOWED_HOSTS = {"127.0.0.1:%d" % PORT, "localhost:%d" % PORT}   # anti DNS-rebinding
KVPN = "/usr/local/bin/kvpn"
NO_EXTIP = os.environ.get("SONAR_NO_EXTIP") == "1"
NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_ip = {"key": None, "val": "OFFLINE", "ts": 0.0}
_ip_lock = threading.Lock()


def run_cmd(args, timeout=3):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.stdout.strip()
    except Exception:
        return ""


def get_mem():
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k.strip()] = int(v.strip().split()[0])
        total = info.get("MemTotal", 1)
        avail = info.get("MemAvailable", total)
        return round((total - avail) / total * 100, 1), round(total / 1024 / 1024, 1)
    except Exception:
        return 0.0, 0.0


def get_pub_ip(key):
    """IP de sortie, en cache 60 s (15 s si échec), invalidée si l'état VPN change."""
    if NO_EXTIP:
        return "DISABLED"
    with _ip_lock:
        now = time.time()
        ttl = 60 if _ip["val"] != "OFFLINE" else 15
        if _ip["key"] == key and now - _ip["ts"] < ttl:
            return _ip["val"]
        try:
            with NOPROXY.open("https://api.ipify.org", timeout=3) as r:
                val = r.read(64).decode("ascii", "replace").strip()
            if not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", val):
                val = "OFFLINE"
        except Exception:
            val = "OFFLINE"
        _ip.update(key=key, val=val, ts=now)
        return val


def get_iface():
    toks = run_cmd(["ip", "-o", "route", "show", "default"]).split()
    return toks[toks.index("dev") + 1] if "dev" in toks and toks.index("dev") + 1 < len(toks) else "NONE"


def get_dns():
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.startswith("nameserver"):
                    return line.split()[1]
    except Exception:
        pass
    return "NONE"


def get_ollama():
    try:
        with NOPROXY.open("http://127.0.0.1:11434/api/ps", timeout=1) as r:
            models = json.loads(r.read(65536)).get("models") or []
        if models:
            return "OLLAMA: ACTIVE (%s)" % models[0].get("name", "?"), True
        return "OLLAMA: IDLE (no model loaded)", True
    except Exception:
        if shutil.which("ollama") is None:
            return "OLLAMA: NOT INSTALLED", True        # facultatif : pas une erreur
        return "OLLAMA: DOWN", False


def get_logs():
    out = run_cmd(["journalctl", "-k", "-q", "--no-pager", "-n", "400", "-o", "short-iso"], timeout=4)
    lines = [l[:200] for l in out.splitlines() if "SONAR_" in l][-8:]
    return lines or ["[NO ANOMALY LOGGED]"]


def collect_status():
    kv = run_cmd([KVPN, "status"]).splitlines() or ["WG_DOWN"]
    wg_line = kv[0]
    wg_up = wg_line.startswith("WG_UP")
    mesh = next((l for l in kv[1:] if l.startswith("MESH_UP")), "")
    fw_up = run_cmd(["systemctl", "is-active", "sonar-fw.service"]) == "active"
    iface = get_iface()
    conns_raw = run_cmd(["ss", "-H", "-tupn"])
    conns = [" ".join(l.split()) for l in conns_raw.splitlines() if "ESTAB" in l or "SYN-SENT" in l][:12]
    mem_pct, mem_gb = get_mem()
    ollama_txt, ollama_up = get_ollama()
    try:
        load1 = "%.2f" % os.getloadavg()[0]
    except Exception:
        load1 = "0.00"
    return {
        "ts": time.strftime("%H:%M:%S"),
        "iface": iface,
        "wg": wg_line,
        "wg_up": wg_up,
        "mesh": mesh,
        "fw": "KILL-SWITCH: ARMED" if fw_up else "KILL-SWITCH: OPEN",
        "fw_up": fw_up,
        "dns": get_dns(),
        "pub_ip": get_pub_ip((wg_line, iface, fw_up)),
        "mem_pct": mem_pct,
        "mem_gb": mem_gb,
        "load1": load1,
        "cores": os.cpu_count() or 1,
        "ollama": ollama_txt,
        "ollama_up": ollama_up,
        "conns": conns,
        "logs": get_logs(),
    }


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>SONAR DECK // WIREFRAME</title>
<style>
  :root { --fg: #39ff14; --fg-dim: #1b7a0a; --bg: #050a05; --panel: #081208; --warn: #ffb000; --crit: #ff3b30; }
  body.amber { --fg: #ffb000; --fg-dim: #7a5200; --panel: #110c04; }
  * { box-sizing: border-box; border-radius: 0 !important; }
  body { margin: 0; padding: 14px; background: var(--bg); color: var(--fg); font-family: "DejaVu Sans Mono", monospace; font-size: 12px; background-image: repeating-linear-gradient(0deg, rgba(0,0,0,0.22) 0px, rgba(0,0,0,0.22) 1px, transparent 1px, transparent 3px); }
  .top { display: flex; justify-content: space-between; align-items: center; border: 1px solid var(--fg); padding: 8px 12px; background: var(--panel); margin-bottom: 12px; }
  .grid { display: grid; grid-template-columns: 300px 1fr 1fr; gap: 12px; }
  .box { border: 1px solid var(--fg); background: var(--panel); padding: 10px; }
  .box-title { border-bottom: 1px dashed var(--fg-dim); padding-bottom: 4px; margin-bottom: 8px; font-weight: bold; letter-spacing: 1px; }
  .kv { display: flex; justify-content: space-between; gap: 10px; margin: 5px 0; }
  .bar-wrap { border: 1px solid var(--fg-dim); background: #030703; height: 12px; width: 100%; margin: 3px 0 8px 0; padding: 1px; }
  .bar-fill { height: 100%; width: 0%; background: var(--fg); transition: width 0.25s linear, background-color 0.25s linear; }
  .bar-fill.warn { background: var(--warn); }
  .bar-fill.crit { background: var(--crit); }
  .ok { color: var(--fg); } .warn { color: var(--warn); } .crit { color: var(--crit); }
  button { background: transparent; color: var(--fg); border: 1px solid var(--fg); padding: 3px 8px; font-family: inherit; font-size: 11px; cursor: pointer; }
  button:hover { background: var(--fg); color: var(--bg); }
  pre { margin: 0; white-space: pre-wrap; word-break: break-all; font-size: 11px; line-height: 1.35; }
  .span2 { grid-column: span 2; }
  canvas { display: block; margin: 0 auto 8px auto; border: 1px solid var(--fg-dim); background: #030703; }
  @media (max-width: 1000px) { .grid { grid-template-columns: 1fr; } .span2 { grid-column: span 1; } }
</style>
</head>
<body>
  <div class="top">
    <div>[ SONAR DECK // WIREFRAME ]</div>
    <div>
      <span id="clock">--:--:--</span> &nbsp;
      <button id="phos" type="button">P1 / P3</button>
    </div>
  </div>
  <div class="grid">
    <div class="box">
      <div class="box-title">SONAR &amp; PERIMETER SWEEP</div>
      <canvas id="sonar" width="276" height="240"></canvas>
      <div class="kv"><span>LOAD 1M</span><span id="load">--</span></div>
      <div class="bar-wrap"><div id="load-bar" class="bar-fill"></div></div>
      <div class="kv"><span>RAM USAGE</span><span id="mem">--</span></div>
      <div class="bar-wrap"><div id="mem-bar" class="bar-fill"></div></div>
    </div>
    <div class="box">
      <div class="box-title">ROUTING &amp; IDENTITY VECTOR</div>
      <div class="kv"><span>EXT IP</span><span id="ip">--</span></div>
      <div class="kv"><span>IFACE</span><span id="iface">--</span></div>
      <div class="kv"><span>WIREGUARD</span><span id="wg">--</span></div>
      <div class="kv"><span>MESH</span><span id="mesh">--</span></div>
      <div class="kv"><span>FIREWALL</span><span id="fw">--</span></div>
      <div class="kv"><span>DNS</span><span id="dns">--</span></div>
      <div class="kv"><span>AI ENGINE</span><span id="ollama">--</span></div>
    </div>
    <div class="box">
      <div class="box-title">ACTIVE SOCKETS (ss -tupn)</div>
      <pre id="conns">Scanning...</pre>
    </div>
    <div class="box span2">
      <div class="box-title">KERNEL / PERIMETER LOG STREAM</div>
      <pre id="logs">Waiting for telemetry...</pre>
    </div>
  </div>
<script>
const $ = id => document.getElementById(id);
const canvas = $("sonar");
const ctx = canvas.getContext("2d");
let angle = 0, fg = "", dim = "";
function readColors() {
  const cs = getComputedStyle(document.body);
  fg = cs.getPropertyValue("--fg").trim();
  dim = cs.getPropertyValue("--fg-dim").trim();
}
$("phos").addEventListener("click", () => { document.body.classList.toggle("amber"); readColors(); });
readColors();

function drawSonar() {
  const w = canvas.width, h = canvas.height, cx = w / 2, cy = h / 2, rad = Math.min(w, h) * 0.43;
  ctx.fillStyle = "rgba(3, 7, 3, 0.16)"; ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = dim; ctx.lineWidth = 1;
  [0.33, 0.66, 1.0].forEach(k => { ctx.beginPath(); ctx.arc(cx, cy, rad * k, 0, Math.PI * 2); ctx.stroke(); });
  ctx.beginPath(); ctx.moveTo(cx - rad, cy); ctx.lineTo(cx + rad, cy);
  ctx.moveTo(cx, cy - rad); ctx.lineTo(cx, cy + rad); ctx.stroke();
  ctx.strokeStyle = fg; ctx.beginPath(); ctx.moveTo(cx, cy);
  ctx.lineTo(cx + Math.cos(angle) * rad, cy + Math.sin(angle) * rad); ctx.stroke();
  angle = (angle + 0.045) % (Math.PI * 2);
  requestAnimationFrame(drawSonar);
}
drawSonar();

function setBar(id, pct) {
  const el = $(id);
  el.style.width = pct + "%";
  el.className = "bar-fill" + (pct > 85 ? " crit" : pct > 65 ? " warn" : "");
}

async function refresh() {
  try {
    const r = await fetch("/api/status", { cache: "no-store" });
    const d = await r.json();
    $("clock").textContent = "LOC " + d.ts;
    $("ip").textContent = d.pub_ip;
    $("iface").textContent = d.iface;
    $("wg").textContent = d.wg;       $("wg").className = d.wg_up ? "ok" : "warn";
    $("mesh").textContent = d.mesh || "—";
    $("fw").textContent = d.fw;       $("fw").className = d.fw_up ? "ok" : "crit";
    $("dns").textContent = d.dns;
    $("ollama").textContent = d.ollama; $("ollama").className = d.ollama_up ? "ok" : "crit";

    $("load").textContent = d.load1 + " / " + d.cores + " cores";
    setBar("load-bar", Math.min(100, Math.round((parseFloat(d.load1) || 0) / d.cores * 100)));
    $("mem").textContent = d.mem_pct + "% (" + d.mem_gb + "G)";
    setBar("mem-bar", Math.min(100, Math.max(0, parseFloat(d.mem_pct) || 0)));

    $("conns").textContent = (d.conns && d.conns.length) ? d.conns.join("\n") : "[NO ACTIVE SOCKETS]";
    $("logs").textContent = (d.logs && d.logs.length) ? d.logs.join("\n") : "[CLEAR]";
  } catch (e) {
    $("clock").textContent = "LINK LOST";
  }
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""

SEC_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'",
}


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SEC_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Host", "") not in ALLOWED_HOSTS:
            self._send(403, "text/plain; charset=utf-8", b"forbidden")
        elif self.path == "/api/status":
            self._send(200, "application/json; charset=utf-8", json.dumps(collect_status()).encode())
        elif self.path in ("/", "/index.html"):
            self._send(200, "text/html; charset=utf-8", HTML_PAGE.encode())
        else:
            self._send(404, "text/plain; charset=utf-8", b"not found")

    def log_message(self, *args):
        return


if __name__ == "__main__":
    http.server.ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
PY_EOF
}

step6_deck_act() {
    local py_script="$BIN_DIR/sonar-deck.py"
    backup_if_exists "$py_script"
    write_deck_py "$py_script" || return 1
    python3 -I -m py_compile "$py_script" || return 1
    rm -rf "$BIN_DIR/__pycache__"
    chmod 755 "$py_script"
    chown "$USER_NAME:$USER_GROUP" "$py_script"

    cat > /etc/systemd/system/sonar-deck.service <<UNIT_EOF
[Unit]
Description=SONAR DECK local dashboard (127.0.0.1:8787)
After=network.target

[Service]
User=$USER_NAME
Group=$USER_GROUP
SupplementaryGroups=systemd-journal adm
WorkingDirectory=$HOME_DIR
ExecStart=/usr/bin/python3 -I $py_script
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
UNIT_EOF

    run_logged systemctl daemon-reload || return 1
    run_logged systemctl enable sonar-deck || return 1
    run_logged systemctl restart sonar-deck || return 1
}
step6_deck_ver() {
    local _
    for _ in $(seq 1 10); do
        if systemctl is-active --quiet sonar-deck \
           && curl -fsS --max-time 3 http://127.0.0.1:8787/api/status | jq -e '.ts' >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# ------------------------------------------------------------------- main ----
main() {
    preflight_guards
    local vpn="${SONAR_VPN:-yes}" web="${SONAR_WEB:-yes}"

    if [ "$vpn" = "no" ]; then
        skip_step "1-KVPN" "Helper kvpn (WireGuard, kill-switch)" "SONAR_VPN=no"
        skip_step "2-WG"   "Import des profils WireGuard" "SONAR_VPN=no"
    else
        execute_step "1-KVPN" "Installation du helper kvpn (WireGuard, kill-switch, mesh-safe)" step1_kvpn_act step1_kvpn_ver
        execute_step "2-WG"   "Import des profils WireGuard (~/wg-profiles -> /etc/wireguard)"   step2_wg_act   step2_wg_ver
    fi

    execute_step "3-PKGS" "Installation des paquets système & réseau" step3_pkgs_act step3_pkgs_ver

    if want_ollama; then
        execute_step "4-OLLAMA" "Installation & configuration d'Ollama (127.0.0.1 uniquement)" step4_ollama_act step4_ollama_ver
    else
        skip_step "4-OLLAMA" "Ollama (IA locale)" "non demandé (SONAR_OLLAMA=yes pour l'installer)"
    fi

    if [ "$vpn" = "no" ]; then
        skip_step "5-FW" "Kill-switch nftables" "SONAR_VPN=no"
    else
        execute_step "5-FW" "Kill-switch nftables (table dédiée sonar_fw, service sonar-fw)" step5_fw_act step5_fw_ver
    fi

    if [ "$web" = "no" ]; then
        skip_step "6-DECK" "Tableau de bord web" "SONAR_WEB=no"
    else
        execute_step "6-DECK" "Déploiement du tableau de bord web (127.0.0.1:8787)" step6_deck_act step6_deck_ver
    fi
    print_summary
}

main "$@"
