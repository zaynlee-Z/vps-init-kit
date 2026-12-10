#!/usr/bin/env bash
# ==============================================================================
# lib/detect.sh - 系统环境、虚拟化架构、网络连通性与 SSH 状态探测库
# ==============================================================================

[[ -n "${_VPSKIT_DETECT_LOADED:-}" ]] && return 0
readonly _VPSKIT_DETECT_LOADED=1

OS_ID=""
OS_VERSION_ID=""
OS_CODENAME=""
CPU_ARCH=""
VIRT_TYPE="unknown"
IS_CONTAINER="false"
IS_CN_NET="false"
PUBLIC_IPV4=""
PUBLIC_IPV6=""
CURRENT_SSH_PORT="22"
CURRENT_SSH_PORTS=(22)
SSH_LISTENING_PORTS=()
SSH_SOCKET_ACTIVE="false"
SSH_SOCKET_ENABLED=""

# 检测操作系统与 Debian 13 (Trixie) 兼容性
detect_os() {
    if [[ ! -r /etc/os-release ]]; then
        die "无法读取 /etc/os-release，不支持当前操作系统。"
    fi

    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VERSION_ID="${VERSION_ID:-unknown}"
    OS_CODENAME="${VERSION_CODENAME:-unknown}"
    CPU_ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"

    if [[ "$OS_ID" != "debian" ]]; then
        if [[ "${FORCE_OS:-false}" == "true" ]]; then
            log_warn "当前系统为 ${OS_ID} (${OS_CODENAME})，已通过 --force-os 强制继续。"
        else
            die "本工具专为 Debian 13 (trixie) 设计，当前系统为: ${OS_ID} ${OS_VERSION_ID}（如需强制运行请加 --force-os）。"
        fi
    elif [[ "$OS_CODENAME" != "trixie" && "$OS_VERSION_ID" != "13" ]]; then
        if [[ "${FORCE_OS:-false}" == "true" ]]; then
            log_warn "当前 Debian 版本为 ${OS_VERSION_ID} (${OS_CODENAME})，非 Debian 13 (trixie)，已强制继续。"
        else
            log_warn "检测到 Debian ${OS_VERSION_ID} (${OS_CODENAME})，非目标版本 Debian 13 (trixie)。"
            if ! prompt_confirm "是否仍在当前 Debian 版本上继续执行？" "n"; then
                exit 0
            fi
        fi
    fi
}

# 检测虚拟化架构（区分 KVM/独立机 与 LXC/OpenVZ 容器）
detect_virt() {
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        VIRT_TYPE="$(systemd-detect-virt 2>/dev/null || echo "none")"
        if systemd-detect-virt --container >/dev/null 2>&1; then
            IS_CONTAINER="true"
        fi
    elif [[ -f /proc/1/environ ]] && tr '\0' '\n' < /proc/1/environ 2>/dev/null | grep -qE '^container='; then
        VIRT_TYPE="container"
        IS_CONTAINER="true"
    fi
}

# 探测网络环境（判断是否为中国大陆受限网络环境，并获取公网 IP）
detect_network() {
    if ! command -v curl >/dev/null 2>&1; then
        return 0
    fi

    # 检测 Google 204 连通性判断国际网络环境
    if curl -fsSL --connect-timeout 3 --max-time 5 -o /dev/null "https://www.google.com/generate_204" 2>/dev/null; then
        IS_CN_NET="false"
    else
        IS_CN_NET="true"
    fi

    PUBLIC_IPV4="$(curl -4 -fsSL --connect-timeout 3 --max-time 5 "https://icanhazip.com" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -z "$PUBLIC_IPV4" ]]; then
        PUBLIC_IPV4="$(curl -4 -fsSL --connect-timeout 3 --max-time 5 "https://api.ipify.org" 2>/dev/null | tr -d '[:space:]' || true)"
    fi
    PUBLIC_IPV6="$(curl -6 -fsSL --connect-timeout 3 --max-time 5 "https://icanhazip.com" 2>/dev/null | tr -d '[:space:]' || true)"
}

# 检测当前 SSH 实际监听端口与 systemd ssh.socket 状态
detect_ssh_state() {
    SSH_SOCKET_ACTIVE=false
    SSH_SOCKET_ENABLED="$(systemctl is-enabled ssh.socket 2>/dev/null || true)"
    local socket_listen="" socket_ports="" live="" configured="" port
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        SSH_SOCKET_ACTIVE=true
        # Listen is the effective ListenStream list, including generated drop-ins.
        socket_listen="$(systemctl show -p Listen --value ssh.socket 2>/dev/null || true)"
        socket_ports="$(awk '{for (i=2; i<=NF; i++) if ($i == "(Stream)") {
            addr=$(i-1); sub(/^.*:/, "", addr); if (addr ~ /^[0-9]+$/) print addr
        }}' <<< "$socket_listen")"
        if [[ -z "$socket_ports" ]]; then
            socket_ports="$(systemctl cat ssh.socket 2>/dev/null | awk '
                /^[[:space:]]*ListenStream[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]*$/, "")
                    if (!$0) delete ports
                    else { sub(/^.*:/, ""); if (/^[0-9]+$/) ports[$0]=1 }
                }
                END {for (port in ports) print port}' || true)"
        fi
    fi
    if command -v ss >/dev/null 2>&1; then
        live="$(ss -tlnp 2>/dev/null | awk -v socket="$socket_ports" '
            BEGIN { n=split(socket, ports); for (i=1; i<=n; i++) ssh_socket[ports[i]]=1 }
            $1 == "LISTEN" {
                port=$4; sub(/^.*:/, "", port)
                if (port ~ /^[0-9]+$/ && ($0 ~ /"sshd(-session)?"/ ||
                    (port in ssh_socket && ($0 ~ /"systemd"/ || NF == 5)))) print port
            }' || true)"
    fi
    # An active socket also supplies listener information when ss hides process details.
    SSH_LISTENING_PORTS=()
    while IFS= read -r port; do
        [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && is_valid_port "$port" || continue
        SSH_LISTENING_PORTS+=("$port")
    done < <(printf '%s\n%s\n' "$live" "$socket_ports" | awk 'NF && !seen[$0]++')

    CURRENT_SSH_PORTS=("${SSH_LISTENING_PORTS[@]}")
    if (( ${#CURRENT_SSH_PORTS[@]} == 0 )); then
        configured="$(sshd -T 2>/dev/null | awk '$1 == "port" && !seen[$2]++ {print $2}' || true)"
        while IFS= read -r port; do
            [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && is_valid_port "$port" || continue
            CURRENT_SSH_PORTS+=("$port")
        done <<< "$configured"
    fi
    CURRENT_SSH_PORTS=("${CURRENT_SSH_PORTS[@]:-22}")
    CURRENT_SSH_PORT="${CURRENT_SSH_PORTS[0]}"
}

# 检测常见云厂商监控/遥测 Agent（仅探测汇报，保守模式下不强删）
detect_cloud_agents() {
    local found=()
    local candidates=(
        "aliyun-service:阿里云助手"
        "aegis:阿里云盾(安骑士)"
        "tat_agent:腾讯云自动化助手(TAT)"
        "barad_agent:腾讯云监控(Barad)"
        "sgagent:腾讯云安全(Stargate)"
        "oracle-cloud-agent:甲骨文云Agent"
        "hostguard:华为云主机安全"
    )
    local item proc_name label
    for item in "${candidates[@]}"; do
        proc_name="${item%%:*}"
        label="${item#*:}"
        if pgrep -f "$proc_name" >/dev/null 2>&1 || systemctl list-unit-files "${proc_name}*" 2>/dev/null | grep -q "$proc_name"; then
            found+=("${label}(${proc_name})")
        fi
    done
    printf '%s' "${found[*]:-}"
}

run_all_detections() {
    detect_os
    detect_virt
    detect_ssh_state
    detect_network
}
