#!/usr/bin/env bash
# The Python side emits only validated identifiers, booleans and stack IDs.
VPSKIT_HOST_MODE=uninitialized
VPSKIT_HOST_PROFILE=""
VPSKIT_HOST_STACKS=""
declare -A VPSKIT_CAPS=()

_host_manifest() {
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/host_manifest.py" "$@"
}

vpskit_load_capabilities() {
    local lines k v mode="" profile="" stacks=""
    VPSKIT_GUARD_LAYOUT=none
    VPSKIT_HOST_MODE=invalid
    VPSKIT_HOST_PROFILE=""
    VPSKIT_HOST_STACKS=""
    VPSKIT_CAPS=()
    if (( $# )); then
        lines="$(_host_manifest plan "$@" --shell-env --root "${VPSKIT_HOST_ROOT:-/}")" || return 1
    else
        lines="$(_host_manifest shell-env --root "${VPSKIT_HOST_ROOT:-/}")" || return 1
    fi
    while IFS="=" read -r k v; do
        case "$k" in
            HOST_LAYOUT) VPSKIT_GUARD_LAYOUT="$v" ;;
            HOST_MODE) mode="$v" ;;
            HOST_PROFILE) profile="$v" ;;
            HOST_STACKS) stacks="$v" ;;
            CAP_bootstrap|CAP_ssh|CAP_firewall|CAP_fail2ban|CAP_docker|CAP_docker_firewall|CAP_host_guard|CAP_web_edge|CAP_geoip|CAP_shield|CAP_srv|CAP_komari_agent|CAP_komari_server)
                [[ "$v" == 0 || "$v" == 1 ]] || return 1
                VPSKIT_CAPS[${k#CAP_}]="$v" ;;
            *) return 1 ;;
        esac
    done <<< "$lines"
    case "$mode" in
        managed) [[ "$profile" =~ ^(full|no-panel|guard-only|bootstrap-only|proxy|custom)$ ]] || return 1 ;;
        legacy|uninitialized|orphaned-guard) [[ -z "$profile$stacks" ]] || return 1 ;;
        *) return 1 ;;
    esac
    [[ "${#VPSKIT_CAPS[@]}" == 13 && "$stacks" =~ ^[a-z0-9,-]*$ ]] || return 1
    VPSKIT_HOST_MODE="$mode"
    VPSKIT_HOST_PROFILE="$profile"
    VPSKIT_HOST_STACKS="$stacks"
    local base="${VPSKIT_HOST_ROOT:-/}"
    if [[ "$VPSKIT_GUARD_LAYOUT" == standalone || "$mode" == orphaned-guard ]]; then
        GUARD_CONFIG_DIR="${base%/}/etc/vpskit/guard"
        GUARD_RUNTIME_DIR="${base%/}/var/lib/vpskit/guard"
    else
        GUARD_CONFIG_DIR="${base%/}/srv/ops"
        GUARD_RUNTIME_DIR="$GUARD_CONFIG_DIR/edge-runtime"
    fi
}

host_mode() { printf '%s\n' "$VPSKIT_HOST_MODE"; }
host_profile() { printf '%s\n' "${VPSKIT_HOST_PROFILE:-$VPSKIT_HOST_MODE}"; }
host_is_legacy() { [[ "$VPSKIT_HOST_MODE" == legacy ]]; }
host_is_uninitialized() { [[ "$VPSKIT_HOST_MODE" == uninitialized ]]; }
host_is_managed_manifest() { [[ "$VPSKIT_HOST_MODE" == managed ]]; }

cap_enabled() {
    [[ "$1" =~ ^[a-z0-9_]+$ ]] || return 1
    [[ "${#VPSKIT_CAPS[@]}" == 0 || -n "${VPSKIT_CAPS[$1]+set}" ]] || return 1
    host_is_legacy || host_is_uninitialized ||
        { host_is_managed_manifest && [[ "${VPSKIT_CAPS[$1]:-0}" == 1 ]]; }
}

stack_enabled() {
    [[ "$1" =~ ^[0-9]{2}-[a-z0-9-]+$ ]] || return 1
    host_is_legacy || host_is_uninitialized ||
        { host_is_managed_manifest && [[ ",$VPSKIT_HOST_STACKS," == *",$1,"* ]]; }
}

host_manages_srv() {
    host_is_legacy || { host_is_managed_manifest && cap_enabled srv; }
}
