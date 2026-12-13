#!/usr/bin/env bash
# Sourceable Compose-provider compatibility checks. This file never starts a
# stack or reads project configuration by itself.

COMPOSE_CMD=()
COMPOSE_ERROR=""

version_at_least() {
    local current="$1" required="$2"
    local c_major c_minor c_patch r_major r_minor r_patch
    [[ "${current}" =~ ([0-9]+)\.([0-9]+)(\.([0-9]+))? ]] || return 1
    c_major="${BASH_REMATCH[1]}"; c_minor="${BASH_REMATCH[2]}"; c_patch="${BASH_REMATCH[4]:-0}"
    [[ "${required}" =~ ([0-9]+)\.([0-9]+)(\.([0-9]+))? ]] || return 1
    r_major="${BASH_REMATCH[1]}"; r_minor="${BASH_REMATCH[2]}"; r_patch="${BASH_REMATCH[4]:-0}"
    (( 10#${c_major} > 10#${r_major} )) && return 0
    (( 10#${c_major} < 10#${r_major} )) && return 1
    (( 10#${c_minor} > 10#${r_minor} )) && return 0
    (( 10#${c_minor} < 10#${r_minor} )) && return 1
    (( 10#${c_patch} >= 10#${r_patch} ))
}

# Select a provider into COMPOSE_CMD. The function only queries version
# commands; it never invokes `up`, builds images, or starts containers.
select_compose_cmd() {
    local require_health="${1:-false}" compose_file="$2"
    local podman_version provider_output selected="false"
    COMPOSE_CMD=()
    COMPOSE_ERROR=""

    podman_version="$(podman --version 2>&1 || true)"
    if [ "${require_health}" = "true" ] && ! version_at_least "${podman_version}" "4.6.0"; then
        COMPOSE_ERROR="Compose avec dépendances service_healthy requiert Podman >= 4.6.0 (version détectée : ${podman_version:-inconnue})."
        return 1
    fi

    if command -v podman-compose >/dev/null 2>&1; then
        provider_output="$(podman-compose --version 2>&1 || true)"
        if [[ "${provider_output,,}" == *"podman-compose version"* ]] && {
            [ "${require_health}" != "true" ] || version_at_least "${provider_output}" "1.3.0"
        }; then
            COMPOSE_CMD=(podman-compose -f "${compose_file}")
            selected="true"
        fi
    fi

    if [ "${selected}" != "true" ] && podman compose version >/dev/null 2>&1; then
        provider_output="$(podman compose version 2>&1 || true)"
        if [[ "${provider_output,,}" == *"docker compose version"* ]] && {
            [ "${require_health}" != "true" ] || version_at_least "${provider_output}" "2.0.0"
        }; then
            COMPOSE_CMD=(podman compose -f "${compose_file}")
            selected="true"
        elif [[ "${provider_output,,}" == *"podman-compose version"* ]] && {
            [ "${require_health}" != "true" ] || version_at_least "${provider_output}" "1.3.0"
        }; then
            COMPOSE_CMD=(podman compose -f "${compose_file}")
            selected="true"
        fi
    fi

    if [ "${selected}" != "true" ]; then
        if [ "${require_health}" = "true" ]; then
            COMPOSE_ERROR="Aucun provider Compose compatible : Podman >= 4.6.0 et podman-compose >= 1.3.0 ou Docker Compose >= 2.0.0 sont requis pour service_healthy."
        else
            COMPOSE_ERROR="Ni podman-compose ni provider podman compose disponible."
        fi
        return 1
    fi
}
