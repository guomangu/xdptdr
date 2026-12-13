#!/bin/sh
set -eu

SENTINEL_HOME="${SENTINEL_HOME:-/root/.sentinelcli}"
SENTINEL_KEY_NAME="${SENTINEL_KEY_NAME:-osint-free-user}"
SENTINEL_KEY_PASSPHRASE="${SENTINEL_KEY_PASSPHRASE:-12345678}"
SENTINEL_WEB_PORT="${SENTINEL_WEB_PORT:-3845}"
KILLSWITCH_ENABLED="${KILLSWITCH_ENABLED:-true}"
# Keep these static host lists in sync with webui.py.
SENTINEL_RPC_HOSTS="sentinel-rpc.polkachu.com fullrpc-sentinel.busurnode.com rpc.sentinel.co"
VPNGATE_HOSTS="www.vpngate.net"
SENTINEL_LCD_HOSTS="lcd.sentinel.co api-sentinel.busurnode.com api.sentinel.validatus.com sentinel-rest.publicnode.com sentinel-api.polkachu.com api.sentineldao.com fullapi-sentinel.busurnode.com"

# Détection du binaire Sentinel CLI (dvpncli dans l'image officielle GHCR, ou sentinelcli)
if command -v dvpncli >/dev/null 2>&1; then
    CLI_BIN="dvpncli"
elif command -v sentinelcli >/dev/null 2>&1; then
    CLI_BIN="sentinelcli"
else
    echo "[!] Aucun binaire Sentinel CLI trouvé (dvpncli / sentinelcli)." >&2
    exit 1
fi

echo "[*] Initialisation de l'environnement Sentinel dVPN (binaire: ${CLI_BIN})..."
mkdir -p "${SENTINEL_HOME}"

# 1. Initialisation automatique de la configuration et d'un portefeuille local
# (aucun fonds requis pour les nœuds gratuits communautaires)
if [ ! -f "${SENTINEL_HOME}/config.toml" ]; then
    echo "[*] Création de la configuration Sentinel dans ${SENTINEL_HOME}..."
    "${CLI_BIN}" init --home "${SENTINEL_HOME}" 2>/dev/null \
        || "${CLI_BIN}" config init --home "${SENTINEL_HOME}" 2>/dev/null \
        || true

    echo "[*] Création du portefeuille local '${SENTINEL_KEY_NAME}'..."
    printf "%s\n%s\n" "${SENTINEL_KEY_PASSPHRASE}" "${SENTINEL_KEY_PASSPHRASE}" \
        | "${CLI_BIN}" keys add "${SENTINEL_KEY_NAME}" --home "${SENTINEL_HOME}" --keyring.backend file 2>/dev/null \
        || printf "%s\n%s\n" "${SENTINEL_KEY_PASSPHRASE}" "${SENTINEL_KEY_PASSPHRASE}" \
        | "${CLI_BIN}" keys add "${SENTINEL_KEY_NAME}" --home "${SENTINEL_HOME}" --keyring-backend file 2>/dev/null \
        || echo "[!] Portefeuille déjà existant ou création différée (gérable depuis la Web UI)."
fi

# 2. Mise en place du Kill Switch strict iptables
# Aucun trafic sortant vers Internet ne peut fuiter hors d'un tunnel VPN actif (wg+/awg+/tun+/hyst+)
iptables_checked() {
    if iptables "$@" >/dev/null 2>&1; then
        return 0
    fi
    echo "[!] Impossible d'appliquer le kill switch." >&2
    return 1
}

apply_killswitch() {
    echo "[*] Activation du Kill Switch strict (iptables)..."
    # One helper call enforces one three-second global DNS budget for every
    # class. Timeout/error/malformed output means no allowlist IPs; OUTPUT DROP
    # is still applied below before any allow rules are appended.
    DNS_RESULTS=""
    if DNS_RESULTS="$(python3 /opt/sentinel-webui/dns_resolver.py --resolve 443 128 \
        rpc "${SENTINEL_RPC_HOSTS}" \
        vpngate "${VPNGATE_HOSTS}" \
        lcd "${SENTINEL_LCD_HOSTS}" 2>/dev/null)"; then
        :
    else
        DNS_RESULTS=""
    fi

    RPC_IPS=""
    VPNGATE_IPS=""
    LCD_IPS=""
    RPC_SEEN=false
    VPNGATE_SEEN=false
    LCD_SEEN=false
    DNS_OUTPUT_VALID=true
    DNS_RESULT_COUNT=0

    is_ipv4_literal() {
        value="$1"
        case "${value}" in
            ''|.*|*..*|*.|*[!0-9.]*) return 1 ;;
        esac
        old_ifs="${IFS}"
        IFS=.
        # The value is restricted above to digits and dots before splitting.
        set -- ${value}
        IFS="${old_ifs}"
        [ "$#" -eq 4 ] || return 1
        for octet do
            case "${octet}" in
                0|[1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;;
                *) return 1 ;;
            esac
        done
        return 0
    }

    while IFS=' ' read -r group ip extra; do
        [ -n "${group}" ] || continue
        if [ -n "${extra:-}" ] || ! is_ipv4_literal "${ip}"; then
            DNS_OUTPUT_VALID=false
            break
        fi
        DNS_RESULT_COUNT=$((DNS_RESULT_COUNT + 1))
        if [ "${DNS_RESULT_COUNT}" -gt 128 ]; then
            DNS_OUTPUT_VALID=false
            break
        fi
        case "${group}" in
            rpc) RPC_SEEN=true; RPC_IPS="${RPC_IPS}${RPC_IPS:+ }${ip}" ;;
            vpngate) VPNGATE_SEEN=true; VPNGATE_IPS="${VPNGATE_IPS}${VPNGATE_IPS:+ }${ip}" ;;
            lcd) LCD_SEEN=true; LCD_IPS="${LCD_IPS}${LCD_IPS:+ }${ip}" ;;
            *) DNS_OUTPUT_VALID=false; break ;;
        esac
    done <<EOF
${DNS_RESULTS}
EOF

    if [ "${DNS_RESULT_COUNT}" -gt 0 ] && {
        [ "${RPC_SEEN}" != "true" ] ||
        [ "${VPNGATE_SEEN}" != "true" ] ||
        [ "${LCD_SEEN}" != "true" ];
    }; then
        DNS_OUTPUT_VALID=false
    fi

    if [ "${DNS_OUTPUT_VALID}" != "true" ]; then
        RPC_IPS=""
        VPNGATE_IPS=""
        LCD_IPS=""
    fi
    unset DNS_RESULTS

    # Apply DROP before touching any existing rules. Every critical operation
    # is checked explicitly because this function is invoked from an `if`.
    iptables_checked -P OUTPUT DROP || return 1
    iptables_checked -F OUTPUT || return 1

    # Boucle locale (communications internes Hub <-> Sentinel <-> SpiderFoot <-> SearXNG)
    iptables_checked -A OUTPUT -o lo -j ACCEPT || return 1

    # Réponses aux connexions entrantes (accès local aux Web UI)
    if ! iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT >/dev/null 2>&1; then
        if ! iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT >/dev/null 2>&1; then
            echo "[!] Impossible d'appliquer le kill switch." >&2
            return 1
        fi
    fi

    # Trafic chiffré uniquement via les interfaces tunnel VPN (WireGuard, AmneziaWG, OpenVPN/V2Ray, Hysteria2)
    iptables_checked -A OUTPUT -o wg+ -j ACCEPT || return 1
    iptables_checked -A OUTPUT -o awg+ -j ACCEPT || return 1
    iptables_checked -A OUTPUT -o tun+ -j ACCEPT || return 1
    iptables_checked -A OUTPUT -o hyst+ -j ACCEPT || return 1

    # Réseaux privés locaux (Podman / Docker bridge & DNS local conteneur)
    iptables_checked -A OUTPUT -d 10.0.0.0/8 -j ACCEPT || return 1
    iptables_checked -A OUTPUT -d 172.16.0.0/12 -j ACCEPT || return 1
    iptables_checked -A OUTPUT -d 192.168.0.0/16 -j ACCEPT || return 1

    # Accès RPC/gRPC seulement aux serveurs RPC Sentinel résolus.
    for ip in ${RPC_IPS}; do
        iptables_checked -A OUTPUT -d "${ip}" -p tcp --dport 26657 -j ACCEPT || return 1
        iptables_checked -A OUTPUT -d "${ip}" -p tcp --dport 9090 -j ACCEPT || return 1
        iptables_checked -A OUTPUT -d "${ip}" -p tcp --dport 443 -j ACCEPT || return 1
    done

    # VPN Gate est joignable uniquement en HTTPS pour son annuaire.
    for ip in ${VPNGATE_IPS}; do
        iptables_checked -A OUTPUT -d "${ip}" -p tcp --dport 443 -j ACCEPT || return 1
    done

    # Accès HTTPS aux seules adresses résolues des LCD Sentinel documentés.
    for ip in ${LCD_IPS}; do
        iptables_checked -A OUTPUT -d "${ip}" -p tcp --dport 443 -j ACCEPT || return 1
    done

    echo "[+] Kill Switch ACTIF : trafic hors tunnel bloqué; seuls les hôtes RPC, VPN Gate et LCD configurés ont des exceptions HTTPS/RPC."
}

if [ "${KILLSWITCH_ENABLED}" = "true" ]; then
    if ! apply_killswitch; then
        echo "[!] Kill Switch non appliqué; démarrage de l'interface annulé." >&2
        exit 1
    fi
else
    echo "[!] KILLSWITCH_ENABLED=false : Kill Switch désactivé par configuration."
fi

echo "[*] Démarrage de l'interface graphique Sentinel dVPN sur http://127.0.0.1:${SENTINEL_WEB_PORT}..."
export SENTINEL_CLI_BIN="${CLI_BIN}"
export SENTINEL_HOME
export SENTINEL_WEB_PORT

exec python3 /opt/sentinel-webui/webui.py
