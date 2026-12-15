#!/usr/bin/env bash
# Phase 0 仅提供显式查询。加载本库时不探测环境，Legacy 入口仍使用 detect_os。

_os_read_release() {
    local file="${OS_RELEASE_FILE:-/etc/os-release}" line key value
    local IFS=$' \t'
    OS_ID=unknown
    OS_VERSION_ID=unknown
    OS_CODENAME=unknown
    OS_ID_LIKE=""
    [[ -f "$file" && -r "$file" ]] || return 0

    # 只接受这四个字段所需的字面量。绝不执行文件中的赋值、转义或命令。
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" == *=* ]] || continue
        read -r key <<< "${line%%=*}"
        case "$key" in
            ID|VERSION_ID|VERSION_CODENAME|ID_LIKE) ;;
            *) continue ;;
        esac
        line="${line%$'\r'}"
        read -r value <<< "${line#*=}"
        case "$value" in
            \"*\") value="${value:1:-1}" ;;
            \'*\') value="${value:1:-1}" ;;
        esac
        [[ -n "$value" && "$value" != *[!a-zA-Z0-9._\ -]* ]] || continue
        case "$key" in
            ID) OS_ID="${value,,}" ;;
            VERSION_ID) OS_VERSION_ID="$value" ;;
            VERSION_CODENAME) OS_CODENAME="$value" ;;
            ID_LIKE) OS_ID_LIKE="${value,,}" ;;
        esac
    done < "$file"
}

_os_find_python() {
    local candidate
    for candidate in "${VPSKIT_PYTHON:-}" /usr/bin/python3.12 /usr/bin/python3.11 python3; do
        [[ -n "$candidate" ]] || continue
        if [[ "$candidate" != */* ]]; then
            candidate="$(command -v -- "$candidate" 2>/dev/null)" || continue
        fi
        [[ -f "$candidate" && -x "$candidate" ]] || continue
        if [[ "$("$candidate" -I -S -c 'import sys; print(sys.version_info >= (3, 10))' 2>/dev/null)" == True ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    # 没有可用解释器也应能查询平台和不支持的原因。
    return 0
}

os_detect_platform() {
    local LC_ALL=C mode="${OS_SELINUX_OVERRIDE:-}"
    _os_read_release
    OS_MAJOR_VERSION="${OS_VERSION_ID%%.*}"
    case "$OS_VERSION_ID" in
        *[!0-9.]*|.*|*.|*..*) OS_MAJOR_VERSION=unknown ;;
    esac

    # ID_LIKE 仅作元数据，衍生发行版不能据此获得支持等级。
    OS_TIER=unsupported
    case "$OS_ID" in
        debian|ubuntu)
            OS_FAMILY=debian
            PKG_MANAGER=apt
            FIREWALL_BACKEND=ufw
            SSH_SERVICE=ssh.service
            SSH_SOCKET=ssh.socket
            NTP_SERVICE=systemd-timesyncd
            case "$OS_ID:$OS_VERSION_ID" in
                debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) OS_TIER=1 ;;
            esac
            ;;
        centos|rocky|almalinux)
            OS_FAMILY=rhel
            PKG_MANAGER=dnf
            FIREWALL_BACKEND=firewalld
            SSH_SERVICE=sshd.service
            SSH_SOCKET=sshd.socket
            NTP_SERVICE=chrony
            case "$OS_MAJOR_VERSION" in
                9|10) OS_TIER=2 ;;
            esac
            ;;
        *)
            OS_FAMILY=unknown
            PKG_MANAGER=unknown
            FIREWALL_BACKEND=unknown
            SSH_SERVICE=unknown
            SSH_SOCKET=unknown
            NTP_SERVICE=unknown
            ;;
    esac

    if [[ -z "$mode" ]] && command -v getenforce >/dev/null 2>&1; then
        mode="$(getenforce 2>/dev/null)" || mode=disabled
    fi
    case "${mode,,}" in
        enforcing|permissive) SELINUX_MODE="${mode,,}" ;;
        *) SELINUX_MODE=disabled ;;
    esac
    VPSKIT_PYTHON="$(_os_find_python)"

    export OS_ID OS_VERSION_ID OS_CODENAME OS_ID_LIKE OS_MAJOR_VERSION OS_FAMILY OS_TIER
    export PKG_MANAGER FIREWALL_BACKEND SSH_SERVICE SSH_SOCKET NTP_SERVICE SELINUX_MODE VPSKIT_PYTHON
}

os_tier_reason() {
    [[ "${OS_TIER:-unsupported}" == unsupported ]] || return 0
    if [[ "${OS_ID:-}" == centos && "${OS_MAJOR_VERSION:-}" == 7 ]]; then
        printf '%s\n' 'CentOS 7 已于 2024-06 EOL，内核 3.10、Python 3.6、OpenSSH 7.4 和 glibc 2.17 不满足现代安全要求。'
    else
        printf '暂不支持当前操作系统 %s %s。\n' "${OS_ID:-unknown}" "${OS_VERSION_ID:-unknown}"
    fi
    printf '%s\n' '建议升级至 Debian 12/13、Ubuntu 22/24/26 或 EL 9/10。'
}

os_profile_supported() {
    local profile="${1:-}"
    case "${OS_TIER:-unsupported}:$profile" in
        1:full|1:no-panel|[12]:bootstrap-only|[12]:guard-only|[12]:custom) return 0 ;;
        2:full|2:no-panel)
            printf '%s\n' 'EL 9/10 首轮仅开放开荒与独立防护，业务容器栈暂缓。' >&2 ;;
        unsupported:*) os_tier_reason >&2 ;;
        *) printf '不支持的部署方案：%s\n' "$profile" >&2 ;;
    esac
    return 1
}
