#!/usr/bin/env bash
# ==============================================================================
# osint-stack.sh — Script unique d'installation, de lancement et de portabilité
# Architecture : Sentinel dVPN (Kill Switch + Web UI) + SpiderFoot + Portainer
#
# Utilisation :
#   ./osint-stack.sh                # Installe tout (dépendances + conteneurs) et démarre la stack
#   ./osint-stack.sh stop           # Arrête les conteneurs (conserve toutes les données locales)
#   ./osint-stack.sh restart        # Redémarre la stack
#   ./osint-stack.sh status         # Affiche l'état des conteneurs et les URLs locales
#   ./osint-stack.sh logs [svc]     # Affiche les journaux en temps réel
#   ./osint-stack.sh update         # Met à jour et reconstruit les images puis relance
#
#   Après un `git pull` : relancez simplement ./osint-stack.sh — les images locales dont
#   les sources sont plus récentes que l'image sont reconstruites automatiquement, les
#   conteneurs concernés sont recréés sur la nouvelle image, et le front-end index.html
#   est monté en lecture seule dans le conteneur hub (servi en live à chaque GET /).
#   ./osint-stack.sh export-images  # Exporte les images conteneurs dans ./images/ (mode hors-ligne)
#   ./osint-stack.sh check-ip       # Teste l'IP sortante / Kill Switch depuis SpiderFoot
#   ./osint-stack.sh help           # Affiche cette aide
# ==============================================================================

set -euo pipefail

# Résolution dynamique du dossier du projet (100% portable par copier-coller)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

COMPOSE_FILE="${SCRIPT_DIR}/compose.yml"
ENV_FILE="${SCRIPT_DIR}/.env"
IMAGES_DIR="${SCRIPT_DIR}/images"

# This helper is sourceable in isolated shell tests and has no startup effects.
source "${SCRIPT_DIR}/compose_compat.sh"
source "${SCRIPT_DIR}/stack_readiness.sh"

IMG_SENTINEL="localhost/osint-sentinel-dvpn:local"
IMG_SPIDERFOOT="localhost/osint-spiderfoot:local"
IMG_HUB="localhost/osint-hub:local"
IMG_SOCMINT="localhost/osint-socmint:local"
IMG_RENDERER="localhost/osint-renderer:local"
IMG_FORENSICS="localhost/osint-forensics:local"
IMG_TOR="localhost/osint-tor:local"
IMG_DARKWEB="localhost/osint-darkweb:local"
IMG_NETRECON="localhost/osint-netrecon:local"
IMG_SEARXNG="docker.io/searxng/searxng:2026.12.12-24d2ed53d@sha256:2c7656ab9a5f6d50783c9345174d126c070de859ac784045b603b90db7effcd0"
IMG_ARCHIVEBOX="docker.io/archivebox/archivebox:0.9.77@sha256:f63170551ec48d7aa087c71e2d093156dbf4b4ed8680e2f97f22483e3bc71e55"
IMG_PORTAINER="docker.io/portainer/portainer-ce:2.45.5@sha256:5511b5ce4f5d40edc4cacb639e1e901cb13483caebbe921fd8b2818bfe556d6a"

# Couleurs terminal
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { printf "${BLUE}[*]${NC} %s\n" "$*"; }
ok()    { printf "${GREEN}[+]${NC} %s\n" "$*"; }
warn()  { printf "${YELLOW}[!]${NC} %s\n" "$*"; }
err()   { printf "${RED}[✗]${NC} %s\n" "$*" >&2; }

# ------------------------------------------------------------------------------
# 1. Détection et installation des dépendances système (Podman + Compose + curl)
# ------------------------------------------------------------------------------
install_host_dependencies() {
    local need_podman=0
    local need_compose=0
    local need_curl=0

    command -v podman >/dev/null 2>&1 || need_podman=1
    command -v curl >/dev/null 2>&1 || need_curl=1

    if ! command -v podman-compose >/dev/null 2>&1; then
        if ! (command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1); then
            need_compose=1
        fi
    fi

    if [ "${need_podman}" -eq 0 ] && [ "${need_compose}" -eq 0 ] && [ "${need_curl}" -eq 0 ]; then
        ok "Dépendances système déjà installées (podman, compose et curl)."
        return 0
    fi

    info "Installation des dépendances système manquantes..."
    if command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y podman podman-compose curl
    elif command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update
        sudo apt-get install -y podman podman-compose curl
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm podman podman-compose curl
    elif command -v zypper >/dev/null 2>&1; then
        sudo zypper install -y podman podman-compose curl
    else
        err "Gestionnaire de paquets non reconnu. Installez manuellement : podman, podman-compose, curl."
        exit 1
    fi

    ok "Dépendances système installées avec succès."
}

get_compose_cmd() {
    select_compose_cmd "${1:-false}" "${COMPOSE_FILE}" || { err "${COMPOSE_ERROR}"; exit 1; }
    prepare_searxng_secret || exit 1
}

# ------------------------------------------------------------------------------
# 2. Activation du socket Podman utilisateur & vérification /dev/net/tun
# ------------------------------------------------------------------------------
setup_podman_runtime() {
    info "Activation du socket Podman utilisateur (requis pour Portainer CE)..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user enable --now podman.socket >/dev/null 2>&1 || true
    fi

    local uid runtime_dir sock_path
    uid="$(id -u)"
    runtime_dir="${XDG_RUNTIME_DIR:-/run/user/${uid}}"
    sock_path="${runtime_dir}/podman/podman.sock"

    if [ ! -S "${sock_path}" ]; then
        warn "Socket ${sock_path} non trouvé via systemd, démarrage direct du service Podman..."
        mkdir -p "${runtime_dir}/podman"
        nohup podman system service --time=0 "unix://${sock_path}" >/dev/null 2>&1 &
        sleep 2
    fi

    if [ -S "${sock_path}" ]; then
        ok "Socket Podman actif : ${sock_path}"
    else
        warn "Socket Podman introuvable (${sock_path}). Portainer pourrait nécessiter 'systemctl --user enable --now podman.socket'."
    fi

    if [ ! -e /dev/net/tun ]; then
        warn "/dev/net/tun absent, tentative de chargement du module noyau 'tun'..."
        sudo modprobe tun 2>/dev/null || warn "Impossible de charger /dev/net/tun. Le tunnel VPN nécessite ce périphérique."
    fi
}

# ------------------------------------------------------------------------------
# 3. Préparation des répertoires locaux et génération dynamique de .env
# ------------------------------------------------------------------------------
prepare_searxng_secret() {
    local secrets_dir="${1:-${SCRIPT_DIR}/.secrets}"
    local secret_file="${secrets_dir}/searxng.env"
    if [ -L "${secrets_dir}" ]; then
        warn "Lien symbolique refusé pour le répertoire de secrets SearXNG."
        return 1
    fi
    if [ -e "${secrets_dir}" ] && [ ! -d "${secrets_dir}" ]; then
        warn "Le répertoire de secrets SearXNG n'est pas un dossier."
        return 1
    fi
    mkdir -p "${secrets_dir}" || { warn "Impossible de créer le répertoire de secrets SearXNG."; return 1; }
    if [ -L "${secrets_dir}" ] || [ -L "${secret_file}" ]; then
        warn "Lien symbolique refusé pour le secret SearXNG."
        return 1
    fi
    chmod 700 "${secrets_dir}" || { warn "Impossible de restreindre le répertoire de secrets à 0700."; return 1; }

    if [ -e "${secret_file}" ]; then
        if [ ! -f "${secret_file}" ]; then
            warn "Le fichier de secret SearXNG n'est pas un fichier régulier."
            return 1
        fi
        chmod 600 "${secret_file}" || { warn "Impossible de restreindre le secret SearXNG à 0600."; return 1; }
        local secret_size secret_line secret_key="" secret_lines=0
        secret_size="$(wc -c < "${secret_file}")"
        secret_size="${secret_size//[[:space:]]/}"
        if [ "${secret_size}" != "80" ]; then
            warn "Le fichier de secret SearXNG est corrompu; il est conservé sans modification."
            return 1
        fi
        while IFS= read -r secret_line || [ -n "${secret_line}" ]; do
            secret_lines=$((secret_lines + 1))
            if [ "${secret_lines}" -ne 1 ] || [[ "${secret_line}" != SEARXNG_SECRET=* ]]; then
                warn "Le fichier de secret SearXNG est corrompu; il est conservé sans modification."
                return 1
            fi
            secret_key="${secret_line#SEARXNG_SECRET=}"
        done < "${secret_file}"
        if [ "${secret_lines}" -ne 1 ] || [[ ! "${secret_key}" =~ ^[[:xdigit:]]{64}$ ]]; then
            warn "Le fichier de secret SearXNG est corrompu; il est conservé sans modification."
            return 1
        fi
        return 0
    fi

    local secret_key old_umask secret_tmp
    old_umask="$(umask)"
    umask 077
    secret_key="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')" || {
        umask "${old_umask}"
        warn "Impossible de générer le secret SearXNG."
        return 1
    }
    if [[ ! "${secret_key}" =~ ^[[:xdigit:]]{64}$ ]]; then
        umask "${old_umask}"
        warn "Le secret généré pour SearXNG a un format invalide."
        return 1
    fi
    secret_tmp="$(mktemp "${secrets_dir}/.searxng.env.XXXXXX")" || {
        umask "${old_umask}"
        warn "Impossible de créer le fichier temporaire du secret SearXNG."
        return 1
    }
    if ! printf 'SEARXNG_SECRET=%s\n' "${secret_key}" > "${secret_tmp}" || ! chmod 600 "${secret_tmp}" || ! mv -f -- "${secret_tmp}" "${secret_file}"; then
        rm -f -- "${secret_tmp}"
        umask "${old_umask}"
        warn "Impossible d'enregistrer atomiquement le secret SearXNG."
        return 1
    fi
    umask "${old_umask}"
    ok "Secret SearXNG créé dans .secrets/searxng.env."
    return 0
}

prepare_workspace() {
    local readiness_timeout_was_set="${HUB_READY_TIMEOUT_SECONDS+x}"
    local readiness_timeout_value="${HUB_READY_TIMEOUT_SECONDS-}"
    local readiness_interval_was_set="${HUB_READY_POLL_INTERVAL_SECONDS+x}"
    local readiness_interval_value="${HUB_READY_POLL_INTERVAL_SECONDS-}"

    info "Préparation des répertoires locaux portables dans ${SCRIPT_DIR}..."
    mkdir -p \
        "${SCRIPT_DIR}/sentinel-data" \
        "${SCRIPT_DIR}/spiderfoot-data" \
        "${SCRIPT_DIR}/searxng-data" \
        "${SCRIPT_DIR}/archivebox-data" \
        "${SCRIPT_DIR}/hub-data/archives" \
        "${SCRIPT_DIR}/hub-data/snapshots" \
        "${SCRIPT_DIR}/portainer-data" \
        "${IMAGES_DIR}"

    prepare_searxng_secret || return 1

    chmod +x "${SCRIPT_DIR}/sentinel-entrypoint.sh"

    # Détection dynamique de l'UID, du socket Podman et de SELinux (Fedora vs autres distros)
    local uid runtime_dir sock_path vol_label vol_label_comma
    uid="$(id -u)"
    runtime_dir="${XDG_RUNTIME_DIR:-/run/user/${uid}}"
    sock_path="${runtime_dir}/podman/podman.sock"

    vol_label=""
    vol_label_comma=""
    if command -v getenforce >/dev/null 2>&1; then
        if [ "$(getenforce 2>/dev/null || echo Disabled)" != "Disabled" ]; then
            vol_label=":Z"
            vol_label_comma=",Z"
        fi
    fi

    # Conserver les personnalisations existantes de .env si présent
    local hub_port=8090 sentinel_port=3845 spiderfoot_port=5001 searxng_port=8080 archivebox_port=8000 portainer_port=9000
    local key_name="osint-free-user" key_pass="12345678" ks_enabled="true" auto_vpn="true" stack_profile="light"

    if [ -f "${ENV_FILE}" ]; then
        # shellcheck disable=SC1090
        source "${ENV_FILE}" 2>/dev/null || true
        # These readiness controls are host environment overrides, not values
        # persisted by prepare_workspace in the generated Compose .env file.
        if [ "${readiness_timeout_was_set}" = "x" ]; then
            HUB_READY_TIMEOUT_SECONDS="${readiness_timeout_value}"
        else
            unset HUB_READY_TIMEOUT_SECONDS
        fi
        if [ "${readiness_interval_was_set}" = "x" ]; then
            HUB_READY_POLL_INTERVAL_SECONDS="${readiness_interval_value}"
        else
            unset HUB_READY_POLL_INTERVAL_SECONDS
        fi
        hub_port="${HUB_PORT:-8090}"
        sentinel_port="${SENTINEL_PORT:-3845}"
        spiderfoot_port="${SPIDERFOOT_PORT:-5001}"
        searxng_port="${SEARXNG_PORT:-8080}"
        archivebox_port="${ARCHIVEBOX_PORT:-8000}"
        portainer_port="${PORTAINER_PORT:-9000}"
        key_name="${SENTINEL_KEY_NAME:-osint-free-user}"
        key_pass="${SENTINEL_KEY_PASSPHRASE:-12345678}"
        ks_enabled="${KILLSWITCH_ENABLED:-true}"
        auto_vpn="${AUTO_CONNECT_VPN:-true}"
        stack_profile="${STACK_PROFILE:-light}"
    fi

    cat > "${ENV_FILE}" <<EOF
# Généré automatiquement par osint-stack.sh pour cet hôte (UID=${uid})
CONTAINER_SOCK=${sock_path}
VOLUME_LABEL=${vol_label}
VOLUME_LABEL_COMMA=${vol_label_comma}
HUB_PORT=${hub_port}
SENTINEL_PORT=${sentinel_port}
SPIDERFOOT_PORT=${spiderfoot_port}
SEARXNG_PORT=${searxng_port}
ARCHIVEBOX_PORT=${archivebox_port}
PORTAINER_PORT=${portainer_port}
SENTINEL_KEY_NAME=${key_name}
SENTINEL_KEY_PASSPHRASE=${key_pass}
KILLSWITCH_ENABLED=${ks_enabled}
AUTO_CONNECT_VPN=${auto_vpn}
STACK_PROFILE=${stack_profile}
EOF

    ok "Configuration locale synchronisée (.env mis à jour pour UID=${uid})."
}

# ------------------------------------------------------------------------------
# 4. Provisionnement des images conteneurs (import hors-ligne OU pull/build)
# ------------------------------------------------------------------------------
load_local_image_archives() {
    local loaded=0
    if [ -d "${IMAGES_DIR}" ]; then
        shopt -s nullglob
        for tarfile in "${IMAGES_DIR}"/*.tar; do
            info "Import d'image locale détectée : $(basename "${tarfile}")..."
            podman load -i "${tarfile}"
            loaded=1
        done
        shopt -u nullglob
    fi
    return "${loaded}"
}

# Stable content fingerprint for local build inputs. File mtimes can move backwards
# after checkout/copy. Include all paths (also .dockerignore and directories) rather
# than trying to reimplement Docker's context filtering; ignored inputs can cause a
# conservative extra rebuild but cannot leave a stale image behind.
build_context_fingerprint() {
    local ctx="$1"
    local path mode digest kind
    [ -d "${ctx}" ] || return 1
    (
        cd "${ctx}" || exit 1
        find . \( -type d -o -type f -o -type l \) -print0 | LC_ALL=C sort -z |
            while IFS= read -r -d '' path; do
                if [ -L "${path}" ]; then
                    printf '%s\0link\0%s\0' "${path}" "$(readlink -- "${path}")"
                else
                    mode="$(stat -c '%a' -- "${path}")" || exit 1
                    if [ -d "${path}" ]; then
                        kind="directory"
                        digest="-"
                    else
                        kind="file"
                        digest="$(sha256sum -- "${path}" | cut -d' ' -f1)" || exit 1
                    fi
                    printf '%s\0%s\0%s\0%s\0' "${path}" "${kind}" "${mode}" "${digest}"
                fi
            done
    ) | sha256sum | cut -d' ' -f1
}

# Décide s'il faut (re)construire une image locale (jamais en mode archives hors-ligne).
should_build_local() {
    local img="$1" ctx="$2" force="$3" offline="$4"
    BUILD_CONTEXT_FINGERPRINT="$(build_context_fingerprint "${ctx}")" || return 0
    if [ "${force}" = "true" ]; then return 0; fi
    if ! podman image exists "${img}"; then return 0; fi
    if [ "${offline}" = "true" ]; then return 1; fi
    local image_fingerprint
    image_fingerprint="$(podman image inspect "${img}" \
        --format '{{ index .Config.Labels "io.xdptdr.build-context-sha256" }}' 2>/dev/null || true)"
    [ "${image_fingerprint}" != "${BUILD_CONTEXT_FINGERPRINT}" ]
}

# Si le conteneur tourne encore sur une ancienne version de l'image, on le supprime :
# `compose up -d` le recrée aussitôt sur la nouvelle image (plus de suppression manuelle).
reconcile_container_image() {
    local cname="$1" img="$2"
    if ! podman container exists "${cname}" 2>/dev/null; then return 0; fi
    local running_img want_img
    running_img="$(podman inspect "${cname}" --format '{{.Image}}' 2>/dev/null || true)"
    want_img="$(podman image inspect "${img}" --format '{{.Id}}' 2>/dev/null || true)"
    if [ -n "${running_img}" ] && [ -n "${want_img}" ] && [ "${running_img}" != "${want_img}" ]; then
        info "Image ${img} reconstruite : recréation du conteneur ${cname} sur la nouvelle image..."
        podman rm -f "${cname}" >/dev/null 2>&1 || true
    fi
    return 0
}

provision_containers() {
    local force_rebuild="${1:-false}"

    # Si des archives .tar sont présentes dans ./images/ et qu'on ne force pas un rebuild, on les charge d'abord
    if [ "${force_rebuild}" = "false" ]; then
        load_local_image_archives || true
    fi

    # Mode hors-ligne : avec des archives .tar présentes, on ne tente jamais de rebuild
    # (pas de réseau) — on fait confiance aux images chargées depuis ./images/.
    local offline_archives="false"
    if [ -d "${IMAGES_DIR}" ]; then
        shopt -s nullglob
        local _tars=("${IMAGES_DIR}"/*.tar)
        shopt -u nullglob
        if [ "${#_tars[@]}" -gt 0 ]; then offline_archives="true"; fi
    fi

    # Profil de démarrage : "light" (par défaut, cœur ultra-léger) ou "full" (services lourds)
    local profile="${STACK_PROFILE:-light}"

    # 1. Portainer CE (profil "full" uniquement)
    if [ "${profile}" = "full" ]; then
        if [ "${force_rebuild}" = "true" ] || ! podman image exists "${IMG_PORTAINER}"; then
            info "Téléchargement de l'image Portainer CE (${IMG_PORTAINER})..."
            podman pull "${IMG_PORTAINER}"
        else
            ok "Image déjà présente : ${IMG_PORTAINER}"
        fi
    fi

    # 2. SearXNG (métamoteur OSINT avec API JSON pour SpiderFoot)
    if [ "${force_rebuild}" = "true" ] || ! podman image exists "${IMG_SEARXNG}"; then
        info "Téléchargement de l'image SearXNG (${IMG_SEARXNG})..."
        podman pull "${IMG_SEARXNG}"
    else
        ok "Image déjà présente : ${IMG_SEARXNG}"
    fi

    # 3. ArchiveBox (archivage web hors-ligne communautaire) — profil "full" uniquement
    if [ "${profile}" = "full" ]; then
        if [ "${force_rebuild}" = "true" ] || ! podman image exists "${IMG_ARCHIVEBOX}"; then
            info "Téléchargement de l'image ArchiveBox (${IMG_ARCHIVEBOX})..."
            podman pull "${IMG_ARCHIVEBOX}"
        else
            ok "Image déjà présente : ${IMG_ARCHIVEBOX}"
        fi
    fi

    # 2. Sentinel dVPN (ghcr.io/sentinel-official/sentinel-dvpncli:v5.0.0 épinglé + Web UI)
    if should_build_local "${IMG_SENTINEL}" "${SCRIPT_DIR}/containers/sentinel" "${force_rebuild}" "${offline_archives}"; then
        info "Construction de l'image Sentinel dVPN + Web UI (${IMG_SENTINEL})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_SENTINEL}" \
            -f "${SCRIPT_DIR}/containers/sentinel/Containerfile" \
            "${SCRIPT_DIR}/containers/sentinel"
    else
        ok "Image déjà présente : ${IMG_SENTINEL}"
    fi

    # 4. SpiderFoot OSINT (construit depuis le dépôt officiel smicallef/spiderfoot)
    if should_build_local "${IMG_SPIDERFOOT}" "${SCRIPT_DIR}/containers/spiderfoot" "${force_rebuild}" "${offline_archives}"; then
        info "Construction de l'image SpiderFoot OSINT (${IMG_SPIDERFOOT})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_SPIDERFOOT}" \
            -f "${SCRIPT_DIR}/containers/spiderfoot/Containerfile" \
            "${SCRIPT_DIR}/containers/spiderfoot"
    else
        ok "Image déjà présente : ${IMG_SPIDERFOOT}"
    fi

    # 5. Interface Centrale OSINT Hub (port 8090)
    if should_build_local "${IMG_HUB}" "${SCRIPT_DIR}/containers" "${force_rebuild}" "${offline_archives}"; then
        info "Construction de l'interface centrale OSINT Hub (${IMG_HUB})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_HUB}" \
            -f "${SCRIPT_DIR}/containers/hub/Containerfile" \
            "${SCRIPT_DIR}/containers"
    else
        ok "Image déjà présente : ${IMG_HUB}"
    fi

    # 6. Micro-conteneur SOCMINT (port interne 8091 — Maigret + Holehe)
    if should_build_local "${IMG_SOCMINT}" "${SCRIPT_DIR}/containers/socmint" "${force_rebuild}" "${offline_archives}"; then
        info "Construction du micro-conteneur SOCMINT (${IMG_SOCMINT})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_SOCMINT}" \
            -f "${SCRIPT_DIR}/containers/socmint/Containerfile" \
            "${SCRIPT_DIR}/containers/socmint"
    else
        ok "Image déjà présente : ${IMG_SOCMINT}"
    fi

    # 7. Micro-conteneur Headless Renderer (port interne 8092 — Chromium headless)
    if should_build_local "${IMG_RENDERER}" "${SCRIPT_DIR}/containers" "${force_rebuild}" "${offline_archives}"; then
        info "Construction du micro-conteneur Headless Renderer (${IMG_RENDERER})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_RENDERER}" \
            -f "${SCRIPT_DIR}/containers/renderer/Containerfile" \
            "${SCRIPT_DIR}/containers"
    else
        ok "Image déjà présente : ${IMG_RENDERER}"
    fi

    # 8. Micro-conteneur Document Forensics (port interne 8093 — ExifTool + Poppler + OCR)
    if should_build_local "${IMG_FORENSICS}" "${SCRIPT_DIR}/containers" "${force_rebuild}" "${offline_archives}"; then
        info "Construction du micro-conteneur Document Forensics (${IMG_FORENSICS})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_FORENSICS}" \
            -f "${SCRIPT_DIR}/containers/forensics/Containerfile" \
            "${SCRIPT_DIR}/containers"
    else
        ok "Image déjà présente : ${IMG_FORENSICS}"
    fi

    # 9. Micro-conteneur Tor-over-VPN (SOCKS5 interne 127.0.0.1:9050 + ControlPort 9051 — Dark Web .onion)
    if should_build_local "${IMG_TOR}" "${SCRIPT_DIR}/containers/tor" "${force_rebuild}" "${offline_archives}"; then
        info "Construction du micro-conteneur Tor-over-VPN (${IMG_TOR})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_TOR}" \
            -f "${SCRIPT_DIR}/containers/tor/Containerfile" \
            "${SCRIPT_DIR}/containers/tor"
    else
        ok "Image déjà présente : ${IMG_TOR}"
    fi

    # 10. Micro-conteneur Dark Web autonome (8094 interne — zéro clé API, moteurs .onion via Tor)
    if should_build_local "${IMG_DARKWEB}" "${SCRIPT_DIR}/containers/darkweb" "${force_rebuild}" "${offline_archives}"; then
        info "Construction du micro-conteneur Dark Web (${IMG_DARKWEB})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_DARKWEB}" \
            -f "${SCRIPT_DIR}/containers/darkweb/Containerfile" \
            "${SCRIPT_DIR}/containers/darkweb"
    else
        ok "Image déjà présente : ${IMG_DARKWEB}"
    fi

    # 11. Micro-conteneur NetRecon (8095 interne — subfinder + httpx, binaires Go statiques)
    if should_build_local "${IMG_NETRECON}" "${SCRIPT_DIR}/containers/netrecon" "${force_rebuild}" "${offline_archives}"; then
        info "Construction du micro-conteneur NetRecon (${IMG_NETRECON})..."
        local build_flags=()
        [ "${force_rebuild}" = "true" ] && build_flags+=(--pull --no-cache)
        podman build --format docker --timestamp 0 "${build_flags[@]}" \
            --label "io.xdptdr.build-context-sha256=${BUILD_CONTEXT_FINGERPRINT}" \
            -t "${IMG_NETRECON}" \
            -f "${SCRIPT_DIR}/containers/netrecon/Containerfile" \
            "${SCRIPT_DIR}/containers/netrecon"
    else
        ok "Image déjà présente : ${IMG_NETRECON}"
    fi

    # Recrée les conteneurs qui tournent encore sur une ancienne image (ex. après un
    # `git pull` + rebuild) : `compose up -d` les recrée aussitôt sur la nouvelle image.
    reconcile_container_image "sentinel-dvpn" "${IMG_SENTINEL}" || true
    reconcile_container_image "spiderfoot-osint" "${IMG_SPIDERFOOT}" || true
    reconcile_container_image "osint-hub" "${IMG_HUB}" || true
    reconcile_container_image "osint-socmint" "${IMG_SOCMINT}" || true
    reconcile_container_image "osint-renderer" "${IMG_RENDERER}" || true
    reconcile_container_image "osint-forensics" "${IMG_FORENSICS}" || true
    reconcile_container_image "osint-tor" "${IMG_TOR}" || true
    reconcile_container_image "osint-darkweb" "${IMG_DARKWEB}" || true
    reconcile_container_image "osint-netrecon" "${IMG_NETRECON}" || true

    ok "Toutes les images conteneurs sont prêtes (profil ${profile})."
}

# ------------------------------------------------------------------------------
# 5. Actions de la stack
# ------------------------------------------------------------------------------
print_urls() {
    # shellcheck disable=SC1090
    [ -f "${ENV_FILE}" ] && source "${ENV_FILE}" 2>/dev/null || true
    local h_port="${HUB_PORT:-8090}"
    local s_port="${SENTINEL_PORT:-3845}"
    local sf_port="${SPIDERFOOT_PORT:-5001}"
    local sx_port="${SEARXNG_PORT:-8080}"
    local ab_port="${ARCHIVEBOX_PORT:-8000}"
    local p_port="${PORTAINER_PORT:-9000}"

    printf "\n${BOLD}${CYAN}======================================================================${NC}\n"
    printf "${BOLD}${GREEN}  Stack OSINT Isolée opérationnelle (accès local 127.0.0.1 uniquement)${NC}\n"
    printf "${BOLD}${CYAN}======================================================================${NC}\n"
    printf "  🛰️  ${BOLD}INTERFACE CENTRALE (HUB)${NC} : ${BOLD}${GREEN}http://127.0.0.1:%s${NC}\n" "${h_port}"
    printf "${CYAN}----------------------------------------------------------------------${NC}\n"
    printf "  🛡️  Sentinel / Auto-VPN UI   : http://127.0.0.1:%s\n" "${s_port}"
    printf "  🕷️  SpiderFoot OSINT UI      : http://127.0.0.1:%s\n" "${sf_port}"
    printf "  🔍  SearXNG Métamoteur       : http://127.0.0.1:%s\n" "${sx_port}"
    printf "  📚  ArchiveBox Hors-Ligne    : http://127.0.0.1:%s\n" "${ab_port}"
    printf "  🐳  Portainer CE Admin       : http://127.0.0.1:%s\n" "${p_port}"
    printf "${CYAN}----------------------------------------------------------------------${NC}\n"
    printf "  👉 Ouvrez simplement ${BOLD}http://127.0.0.1:%s${NC} pour tout piloter :\n" "${h_port}"
    printf "     Auto-VPN (7 essais), SearXNG/Dorks, SpiderFoot, classement auto & archives hors-ligne.\n"
    printf "  📦 Dossier 100%% portable : copiez-collez ${BOLD}%s${NC}\n" "${SCRIPT_DIR}"
    printf "${BOLD}${CYAN}======================================================================${NC}\n\n"
}

configured_hub_port() {
    local port="${HUB_PORT:-8090}"
    local key value
    if [ -f "${ENV_FILE}" ]; then
        while IFS='=' read -r key value; do
            if [ "${key}" = "HUB_PORT" ]; then
                port="${value}"
                break
            fi
        done < "${ENV_FILE}"
    fi
    printf '%s' "${port}"
}

validate_stack_readiness_config() {
    validate_hub_ready_config "$(configured_hub_port)"
}

cmd_up() {
    validate_stack_readiness_config || return $?
    local profile="${1:-${STACK_PROFILE:-light}}"
    [ "${profile}" = "full" ] && export STACK_PROFILE=full || export STACK_PROFILE=light
    install_host_dependencies
    setup_podman_runtime
    prepare_workspace
    validate_stack_readiness_config || return $?
    get_compose_cmd true
    provision_containers "false"

    if [ "${STACK_PROFILE}" = "full" ]; then
        info "Démarrage des conteneurs (profil FULL : cœur léger + SpiderFoot + ArchiveBox + Portainer)..."
        "${COMPOSE_CMD[@]}" up -d --no-build --profile full
    else
        info "Démarrage du cœur léger (profil par défaut : Hub + Sentinel/Auto-VPN + SearXNG + SOCMINT + Renderer + Forensics + Tor + DarkWeb + NetRecon)..."
        "${COMPOSE_CMD[@]}" up -d --no-build
    fi
    wait_for_hub_ready "${HUB_PORT:-8090}"
    print_urls
}

cmd_down() {
    get_compose_cmd
    info "Arrêt de la stack OSINT..."
    "${COMPOSE_CMD[@]}" down || true
    ok "Stack arrêtée. Vos données restent intactes dans ${SCRIPT_DIR}."
}

cmd_restart() {
    validate_stack_readiness_config || return $?
    cmd_down
    cmd_up
}

cmd_status() {
    info "État des conteneurs OSINT :"
    podman ps -a --filter "name=^(osint-hub|sentinel-dvpn|spiderfoot-osint|searxng-osint|archivebox-osint|osint-socmint|osint-renderer|osint-forensics|osint-tor|osint-darkweb|osint-netrecon|osint-portainer)$" \
        --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}" || true
    print_urls
}

cmd_logs() {
    get_compose_cmd
    if [ -n "${1:-}" ]; then
        "${COMPOSE_CMD[@]}" logs -f "$1"
    else
        "${COMPOSE_CMD[@]}" logs -f
    fi
}

cmd_update() {
    validate_stack_readiness_config || return $?
    local profile="${1:-${STACK_PROFILE:-light}}"
    [ "${profile}" = "full" ] && export STACK_PROFILE=full || export STACK_PROFILE=light
    install_host_dependencies
    setup_podman_runtime
    prepare_workspace
    validate_stack_readiness_config || return $?
    get_compose_cmd true
    provision_containers "true"
    info "Recréation des conteneurs avec les nouvelles images (profil ${STACK_PROFILE})..."
    "${COMPOSE_CMD[@]}" down || true
    if [ "${STACK_PROFILE}" = "full" ]; then
        "${COMPOSE_CMD[@]}" up -d --no-build --profile full
    else
        "${COMPOSE_CMD[@]}" up -d --no-build
    fi
    wait_for_hub_ready "${HUB_PORT:-8090}"
    print_urls
}

cmd_export_images() {
    mkdir -p "${IMAGES_DIR}"
    info "Export des images conteneurs dans ${IMAGES_DIR}/ pour transfert hors-ligne..."
    for pair in \
        "osint-hub.tar|${IMG_HUB}" \
        "osint-socmint.tar|${IMG_SOCMINT}" \
        "osint-renderer.tar|${IMG_RENDERER}" \
        "osint-forensics.tar|${IMG_FORENSICS}" \
        "osint-tor.tar|${IMG_TOR}" \
        "osint-darkweb.tar|${IMG_DARKWEB}" \
        "osint-netrecon.tar|${IMG_NETRECON}" \
        "sentinel-dvpn.tar|${IMG_SENTINEL}" \
        "spiderfoot.tar|${IMG_SPIDERFOOT}" \
        "searxng.tar|${IMG_SEARXNG}" \
        "archivebox.tar|${IMG_ARCHIVEBOX}" \
        "portainer-ce.tar|${IMG_PORTAINER}"; do
        local fname="${pair%%|*}"
        local img="${pair##*|}"
        if podman image exists "${img}"; then
            info "Sauvegarde de ${img} -> images/${fname}..."
            podman save -o "${IMAGES_DIR}/${fname}" "${img}"
        else
            warn "Image absente localement (${img}). Lancez d'abord './osint-stack.sh' avant l'export."
        fi
    done
    ok "Export terminé. Copiez-collez tout le dossier '${SCRIPT_DIR}' sur une autre machine et lancez './osint-stack.sh'."
}

cmd_check_ip() {
    info "Test de sortie réseau depuis le conteneur SpiderFoot (partage le réseau de Sentinel)..."
    if podman exec spiderfoot-osint curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null; then
        printf "\n"
        ok "Trafic sortant actif (vérifiez que l'IP ci-dessus correspond bien à votre nœud Sentinel dVPN)."
    else
        ok "Trafic sortant BLOQUÉ par le Kill Switch (aucune fuite de votre IP réelle !)."
    fi
}

cmd_help() {
    cat <<EOF
${BOLD}Stack OSINT Isolée (Sentinel dVPN + SpiderFoot + Portainer CE)${NC}

Usage :
  ./osint-stack.sh [commande]

Commandes :
  (aucune) | up | install   Installe toutes les dépendances, construit/charge les conteneurs et démarre la stack
                            (profil léger par défaut ; « ./osint-stack.sh up full » ou STACK_PROFILE=full
                             ajoute SpiderFoot + ArchiveBox + Portainer)
  stop | down               Arrête et supprime les conteneurs (conserve toutes les données locales)
  restart                   Redémarre la stack
  status                    Affiche l'état des conteneurs et les URLs locales
  logs [service]            Affiche les journaux (osint-hub, sentinel-dvpn, spiderfoot, searxng, archivebox, socmint-worker, headless-renderer, doc-forensics, osint-tor, portainer)
  update                    Met à jour / reconstruit les images et recrée les conteneurs
  export-images             Sauvegarde les images en .tar dans ./images/ (copier-coller 100% hors-ligne)
  check-ip                  Vérifie l'IP sortante / le Kill Switch depuis SpiderFoot
  help                      Affiche cette aide
EOF
}

# ------------------------------------------------------------------------------
# Point d'entrée principal
# ------------------------------------------------------------------------------
ACTION="${1:-up}"
shift || true

case "${ACTION}" in
    up|start|install) cmd_up "${1:-}" ;;
    down|stop)        cmd_down ;;
    restart)          cmd_restart ;;
    status)           cmd_status ;;
    logs)             cmd_logs "${1:-}" ;;
    update)           cmd_update "${1:-}" ;;
    export-images)    cmd_export_images ;;
    check-ip)         cmd_check_ip ;;
    help|-h|--help)   cmd_help ;;
    *)
        err "Commande inconnue : ${ACTION}"
        cmd_help
        exit 1
        ;;
esac
