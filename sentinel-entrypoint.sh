#!/bin/sh
set -eu

SENTINEL_HOME="${SENTINEL_HOME:-/root/.sentinelcli}"
SENTINEL_KEY_NAME="${SENTINEL_KEY_NAME:-osint-free-user}"
SENTINEL_KEY_PASSPHRASE="${SENTINEL_KEY_PASSPHRASE:-12345678}"
SENTINEL_WEB_PORT="${SENTINEL_WEB_PORT:-3845}"
KILLSWITCH_ENABLED="${KILLSWITCH_ENABLED:-true}"
# Keep this static list in sync with webui.py's SENTINEL_LCD_HOSTS.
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
apply_killswitch() {
    echo "[*] Activation du Kill Switch strict (iptables)..."
    # Résolution des IPs des serveurs RPC Sentinel + annuaire VPN Gate avant verrouillage OUTPUT DROP
    RPC_IPS="$(python3 -c '
import socket
hosts = ["rpc.sentinel.co", "fullrpc-sentinel.busurnode.com", "sentinel-rpc.polkachu.com", "www.vpngate.net"]
ips = set()
for h in hosts:
    try:
        for r in socket.getaddrinfo(h, 443, socket.AF_INET):
            ips.add(r[4][0])
    except Exception:
        pass
print(" ".join(sorted(ips)))
' 2>/dev/null || true)"

    # Résolution séparée des LCD Sentinel documentés + cible de redirection HTTPS, avant OUTPUT DROP.
    LCD_IPS="$(SENTINEL_LCD_HOSTS="${SENTINEL_LCD_HOSTS}" python3 -c '
import os, socket
hosts = os.environ.get("SENTINEL_LCD_HOSTS", "").split()
ips = set()
for host in hosts:
    try:
        for result in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM):
            ips.add(result[4][0])
    except Exception:
        pass
print(" ".join(sorted(ips)))
' 2>/dev/null || true)"

    iptables -F OUTPUT 2>/dev/null || true
    iptables -P OUTPUT DROP

    # Boucle locale (communications internes Hub <-> Sentinel <-> SpiderFoot <-> SearXNG)
    iptables -A OUTPUT -o lo -j ACCEPT

    # Réponses aux connexions entrantes (accès local aux Web UI)
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
        || iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
        || true

    # Trafic chiffré uniquement via les interfaces tunnel VPN (WireGuard, AmneziaWG, OpenVPN/V2Ray, Hysteria2)
    iptables -A OUTPUT -o wg+ -j ACCEPT
    iptables -A OUTPUT -o awg+ -j ACCEPT
    iptables -A OUTPUT -o tun+ -j ACCEPT
    iptables -A OUTPUT -o hyst+ -j ACCEPT

    # Réseaux privés locaux (Podman / Docker bridge & DNS local conteneur)
    iptables -A OUTPUT -d 10.0.0.0/8 -j ACCEPT
    iptables -A OUTPUT -d 172.16.0.0/12 -j ACCEPT
    iptables -A OUTPUT -d 192.168.0.0/16 -j ACCEPT

    # Accès minimal aux ports RPC/gRPC du réseau blockchain Sentinel pour lister les nœuds
    iptables -A OUTPUT -p tcp --dport 26657 -j ACCEPT
    iptables -A OUTPUT -p tcp --dport 9090 -j ACCEPT
    for ip in ${RPC_IPS}; do
        iptables -A OUTPUT -d "${ip}" -p tcp --dport 443 -j ACCEPT
    done

    # Accès HTTPS aux seules adresses résolues des LCD Sentinel documentés.
    for ip in ${LCD_IPS}; do
        iptables -A OUTPUT -d "${ip}" -p tcp --dport 443 -j ACCEPT
    done

    echo "[+] Kill Switch ACTIF : tout trafic hors tunnel VPN est bloqué (RPC Sentinel autorisé: ${RPC_IPS:-aucun})."
}

if [ "${KILLSWITCH_ENABLED}" = "true" ]; then
    if ! apply_killswitch; then
        echo "[!] Avertissement : impossible d'appliquer toutes les règles iptables (vérifiez cap_add: NET_ADMIN)." >&2
    fi
else
    echo "[!] KILLSWITCH_ENABLED=false : Kill Switch désactivé par configuration."
fi

echo "[*] Démarrage de l'interface graphique Sentinel dVPN sur http://127.0.0.1:${SENTINEL_WEB_PORT}..."
export SENTINEL_CLI_BIN="${CLI_BIN}"
export SENTINEL_HOME
export SENTINEL_WEB_PORT

exec python3 /opt/sentinel-webui/webui.py
