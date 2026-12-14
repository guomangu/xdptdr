#!/usr/bin/env bash
# Sourceable readiness helpers for the host-side OSINT Hub launcher.
# No commands run, network calls happen, or files are changed when sourced.

_stack_readiness_error() {
    printf '[!] %s\n' "$*" >&2
}

_stack_readiness_unsigned() {
    case "${1:-}" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

validate_hub_ready_config() {
    local port="${1:-${HUB_PORT:-8090}}"
    local timeout="${HUB_READY_TIMEOUT_SECONDS-120}"
    local interval="${HUB_READY_POLL_INTERVAL_SECONDS-2}"
    local port_number timeout_number interval_number

    if ! _stack_readiness_unsigned "$port" || [ "${#port}" -gt 5 ]; then
        _stack_readiness_error "HUB_PORT doit être un port numérique entre 1 et 65535."
        return 2
    fi
    port_number=$((10#$port))
    if [ "$port_number" -lt 1 ] || [ "$port_number" -gt 65535 ]; then
        _stack_readiness_error "HUB_PORT doit être un port numérique entre 1 et 65535."
        return 2
    fi

    if ! _stack_readiness_unsigned "$timeout" || [ "${#timeout}" -gt 3 ]; then
        _stack_readiness_error "HUB_READY_TIMEOUT_SECONDS doit être un entier de 1 à 900."
        return 2
    fi
    timeout_number=$((10#$timeout))
    if [ "$timeout_number" -lt 1 ] || [ "$timeout_number" -gt 900 ]; then
        _stack_readiness_error "HUB_READY_TIMEOUT_SECONDS doit être un entier de 1 à 900."
        return 2
    fi

    if ! _stack_readiness_unsigned "$interval" || [ "${#interval}" -gt 2 ]; then
        _stack_readiness_error "HUB_READY_POLL_INTERVAL_SECONDS doit être un entier de 1 à 10."
        return 2
    fi
    interval_number=$((10#$interval))
    if [ "$interval_number" -lt 1 ] || [ "$interval_number" -gt 10 ]; then
        _stack_readiness_error "HUB_READY_POLL_INTERVAL_SECONDS doit être un entier de 1 à 10."
        return 2
    fi
    return 0
}

wait_for_hub_ready() {
    local port="${1:-${HUB_PORT:-8090}}"
    local timeout="${HUB_READY_TIMEOUT_SECONDS-120}"
    local interval="${HUB_READY_POLL_INTERVAL_SECONDS-2}"
    local url start deadline remaining probe_timeout sleep_for http_code elapsed

    validate_hub_ready_config "$port" || return $?
    port=$((10#$port))
    timeout=$((10#$timeout))
    interval=$((10#$interval))
    if ! command -v curl >/dev/null 2>&1; then
        _stack_readiness_error "curl est nécessaire pour vérifier que le Hub répond. Installez curl puis relancez."
        return 1
    fi

    url="http://127.0.0.1:${port}/"
    start=$SECONDS
    deadline=$((start + timeout))
    printf '[*] Attente de la disponibilité HTTP du Hub sur http://127.0.0.1:%s/ (délai maximal %ss).\n' "$port" "$timeout" >&2

    while :; do
        remaining=$((deadline - SECONDS))
        if [ "$remaining" -le 0 ]; then
            break
        fi
        probe_timeout="$remaining"
        if [ "$probe_timeout" -gt 3 ]; then
            probe_timeout=3
        fi

        if http_code="$(curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' \
            --connect-timeout "$probe_timeout" --max-time "$probe_timeout" "$url" 2>/dev/null)"; then
            case "$http_code" in
                2[0-9][0-9])
                    elapsed=$((SECONDS - start))
                    printf '[+] Hub HTTP disponible sur http://127.0.0.1:%s/ après %ss.\n' "$port" "$elapsed" >&2
                    return 0
                    ;;
            esac
        fi

        remaining=$((deadline - SECONDS))
        if [ "$remaining" -le 0 ]; then
            break
        fi
        sleep_for="$interval"
        if [ "$sleep_for" -gt "$remaining" ]; then
            sleep_for="$remaining"
        fi
        sleep "$sleep_for"
    done

    elapsed=$((SECONDS - start))
    _stack_readiness_error "Le Hub n'a pas répondu en HTTP après ${elapsed}s sur ${url}. Les conteneurs restent démarrés. Diagnostic: ./osint-stack.sh status; ./osint-stack.sh logs osint-hub."
    return 1
}
