#!/usr/bin/env bash
# 加载时不探测环境。平台变量由 os_detect_platform 统一设置。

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
    for candidate in "${VPSKIT_PYTHON:-}" /usr/bin/python3 /usr/bin/python3.12 /usr/bin/python3.11 python3; do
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
        1:full|1:no-panel|1:proxy|[12]:bootstrap-only|[12]:guard-only|[12]:custom) return 0 ;;
        2:full|2:no-panel|2:proxy)
            printf '%s\n' 'EL 9/10 首轮仅开放开荒与独立防护，业务容器栈暂缓。' >&2 ;;
        unsupported:*) os_tier_reason >&2 ;;
        *) printf '不支持的部署方案：%s\n' "$profile" >&2 ;;
    esac
    return 1
}

# Docker and Tailscale publish separate Debian and Ubuntu repositories.
os_apt_suite() {
    case "${OS_ID:-}:${OS_VERSION_ID:-}" in
        debian:12) echo bookworm ;;
        debian:13) echo trixie ;;
        ubuntu:22.04) echo jammy ;;
        ubuntu:24.04) echo noble ;;
        ubuntu:26.04) echo resolute ;;
        ubuntu:*) echo "无法确定 Ubuntu 软件源代号" >&2; return 1 ;;
        *) echo trixie ;;
    esac
}

os_map_package() {
    case "${PKG_MANAGER:-apt}:$1" in
        dnf:bind9-dnsutils|dnf:dnsutils) echo bind-utils ;;
        dnf:iproute2) echo iproute ;;
        dnf:gnupg) echo gnupg2 ;;
        dnf:curl)
            if rpm -q curl-minimal >/dev/null 2>&1; then echo curl-minimal; else echo curl; fi ;;
        dnf:systemd-timesyncd) echo chrony ;;
        dnf:vim) echo vim-enhanced ;;
        dnf:ufw) echo firewalld ;;
        *) printf '%s\n' "$1" ;;
    esac
}

pkg_refresh() {
    if [[ "${PKG_MANAGER:-apt}" == dnf ]]; then
        dnf -y makecache --refresh
    else
        apt_update_safe
    fi
}

_pkg_change() {
    local action="$1" name
    shift
    local -a packages=()
    for name in "$@"; do
        packages+=("$(os_map_package "$name")")
    done
    case "${PKG_MANAGER:-apt}:$action" in
        dnf:install) dnf -y install "${packages[@]}" ;;
        dnf:remove|dnf:purge) dnf -y remove "${packages[@]}" ;;
        apt:install) apt_install_safe "${packages[@]}" ;;
        apt:remove) DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 remove -y "${packages[@]}" ;;
        apt:purge) apt_purge_safe "${packages[@]}" ;;
        *) return 1 ;;
    esac
}
pkg_install() { _pkg_change install "$@"; }
pkg_remove() { _pkg_change remove "$@"; }
pkg_purge() { _pkg_change purge "$@"; }

pkg_installed() {
    local name
    name="$(os_map_package "$1")"
    if [[ "${PKG_MANAGER:-apt}" == dnf ]]; then
        rpm -q "$name" >/dev/null 2>&1
    else
        dpkg-query -W -f='${Status}\n' "$name" 2>/dev/null | grep -Fx 'install ok installed' >/dev/null
    fi
}

pkg_cleanup() {
    if [[ "${PKG_MANAGER:-apt}" == dnf ]]; then
        dnf clean packages
    else
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 autoremove --purge -y &&
            apt-get clean
    fi
}

_os_valid_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )); }

os_selinux_restorecon() {
    [[ "${OS_FAMILY:-}" != debian && "${SELINUX_MODE:-disabled}" == enforcing ]] || return 0
    command -v restorecon >/dev/null || return 0
    restorecon -RF "$@"
}

_os_selinux_tcp_port_type() {
    local port="$1" inventory
    inventory="$(LC_ALL=C semanage port -l)" || return 1
    # Generic ranges are defaults, not service reservations. Never relabel a service.
    awk -v port="$port" '
        $2=="tcp" && $1 !~ /^(unreserved_port_t|reserved_port_t|port_t|ephemeral_port_t)$/ {
            for(i=3;i<=NF;i++) {
                gsub(/,/, "", $i)
                n=split($i,a,"-")
                if (a[1]+0<=port && port<=a[n]+0) {
                    if ($1!="ssh_port_t") {print $1; exit}
                    ssh=1
                }
            }
        }
        END {if (ssh) print "ssh_port_t"}
    ' <<< "$inventory"
}

os_selinux_check_ssh_port() {
    local port="$1" label
    _os_valid_port "$port" || return 1
    [[ "$port" != 22 ]] || return 0
    command -v semanage >/dev/null || return 1
    label="$(_os_selinux_tcp_port_type "$port")" || return 1
    [[ "$label" == ssh_port_t ]]
}

os_selinux_register_ssh_port() {
    local port="$1" label
    [[ "${SELINUX_MODE:-disabled}" == enforcing ]] || return 0
    _os_valid_port "$port" || return 1
    command -v semanage >/dev/null || pkg_install policycoreutils-python-utils || return 1
    label="$(_os_selinux_tcp_port_type "$port")" || return 1
    case "$label" in
        ssh_port_t) return 0 ;;
        "") ;;
        *) printf 'SELinux TCP %s 已被 %s 占用，拒绝覆盖。\n' "$port" "$label" >&2; return 1 ;;
    esac
    semanage port -a -t ssh_port_t -p tcp "$port" || return 1
    if [[ -n "${SSH_TX_DIR:-}" ]]; then
        printf '%s\n' "$port" > "$SSH_TX_DIR/selinux-added" || {
            os_selinux_remove_ssh_port "$port"
            return 1
        }
    fi
}

os_selinux_remove_ssh_port() {
    [[ "${SELINUX_MODE:-disabled}" == enforcing ]] || return 0
    _os_valid_port "$1" && semanage port -d -p tcp "$1"
}

os_firewall_backend() { printf '%s\n' "${FIREWALL_BACKEND:-ufw}"; }

os_firewall_is_active() {
    if [[ "$(os_firewall_backend)" == firewalld ]]; then
        firewall-cmd --state 2>/dev/null | grep -qx running
    else
        LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active$'
    fi
}

os_firewalld_wan_zones() {
    local cmd="${1:-firewall-cmd}" routes4 routes6 interfaces iface zone connection default_zone=""
    local -A seen=()
    routes4="$(ip -4 route show default)" || return 1
    routes6="$(ip -6 route show default)" || return 1
    interfaces="$(awk '{for (i=1; i<NF; ++i) if ($i=="dev" && !seen[$(i+1)]++) print $(i+1)}' <<< "$routes4"$'\n'"$routes6")"
    [[ -n "$interfaces" ]] || return 1
    while read -r iface; do
        if ! zone="$(LC_ALL=C "$cmd" "--get-zone-of-interface=$iface")" && [[ "$zone" != "no zone" ]] &&
            [[ "$cmd" != firewall-offline-cmd || -n "$zone" ]]; then
            return 1
        fi
        if [[ "$cmd" == firewall-offline-cmd && ( -z "$zone" || "$zone" == "no zone" ) ]] &&
            command -v nmcli >/dev/null 2>&1; then
            zone="$(nmcli -g connection.zone dev show "$iface" 2>/dev/null)" || zone=""
            if [[ -z "$zone" || "$zone" == "--" ]]; then
                zone=""
                connection="$(nmcli -g GENERAL.CONNECTION dev show "$iface" 2>/dev/null)" || connection=""
                if [[ -n "$connection" && "$connection" != "--" ]]; then
                    zone="$(nmcli -g connection.zone connection show "$connection" 2>/dev/null)" || zone=""
                    [[ "$zone" != "--" ]] || zone=""
                fi
            fi
        fi
        if [[ -z "$zone" || "$zone" == "no zone" ]]; then
            if [[ -z "$default_zone" ]]; then
                default_zone="$("$cmd" --get-default-zone)" || return 1
            fi
            zone="$default_zone"
        fi
        [[ "$zone" =~ ^[a-zA-Z0-9_-]+$ ]] || return 1
        if [[ ! -v seen[$zone] ]]; then
            seen[$zone]=1
            printf '%s\n' "$zone"
        fi
    done <<< "$interfaces"
}

# Track each WAN zone's runtime and permanent differences separately.
_os_firewalld_change() {
    local action="$1" rule="$2" zones zone scope rc inverse
    local -a args
    zones="$(os_firewalld_wan_zones)" || return 1
    for zone in $zones; do
        for scope in permanent runtime; do
            args=("--zone=$zone")
            [[ "$scope" != permanent ]] || args+=(--permanent)
            rc=0
            firewall-cmd "${args[@]}" "--query-$rule" >/dev/null || rc=$?
            case "$action:$rc" in
                add:0|remove:1) continue ;;
                add:1) inverse=remove ;;
                remove:0) inverse=add ;;
                *) return "$rc" ;;
            esac
            if [[ -n "${SSH_TX_DIR:-}" ]]; then
                printf '%s %s %s %s\n' "$scope" "$inverse" "$rule" "$zone" >> "$SSH_TX_DIR/firewalld-undo" || return 1
            fi
            firewall-cmd "${args[@]}" "--$action-$rule" || return 1
        done
    done
}

os_firewall_allow_tcp_port() {
    _os_valid_port "$1" || return 1
    if [[ "$(os_firewall_backend)" == firewalld ]]; then
        _os_firewalld_change add "port=$1/tcp"
    else
        ufw allow "$1/tcp"
    fi
}

os_firewall_remove_tcp_port() {
    _os_valid_port "$1" || return 1
    if [[ "$(os_firewall_backend)" == firewalld ]]; then
        _os_firewalld_change remove "port=$1/tcp"
    else
        ufw delete allow "$1/tcp"
    fi
}
