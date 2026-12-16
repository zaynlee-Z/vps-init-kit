#!/usr/bin/env bash
# ==============================================================================
# modules/05-firewall.sh - UFW 防火墙、Docker 防绕过保护与 Fail2ban 联动模块
# 特性：
#   - 默认拒绝入站、放行出站，严格同步当前/目标 SSH 端口
#   - 向 /etc/ufw/after.rules 幂等注入 DOCKER-USER 链防护，彻底解决 Docker 绕过 UFW 暴露公网问题
#   - 部署基于 systemd 日志后端 + ufw 封禁动作的 Fail2ban（适配 Debian 13 无 auth.log 环境）
#   - 内置容器端口公网放行/撤销管理助手
# ==============================================================================

_firewall_setup_firewalld() {
    local port zones zone active=false cmd=firewall-cmd
    if ! command -v firewall-cmd >/dev/null; then
        pkg_install firewalld || return 1
    fi
    os_firewall_is_active && active=true
    [[ "$active" == true ]] || cmd=firewall-offline-cmd
    zones="$(os_firewalld_wan_zones "$cmd")" || return 1
    # Keep the permanent zones for later snapshot restores. The SSH watchdog
    # separately tracks runtime-only rules and the original service state.
    if [[ -n "${CURRENT_BACKUP_DIR:-}" ]]; then
        for zone in $zones; do
            [[ ! -L "/etc/firewalld/zones/$zone.xml" ]] || return 1
            backup_register_target "/etc/firewalld/zones/$zone.xml" || return 1
        done
    fi
    # Pre-open existing listeners before the first activation (including non-standard SSH).
    if [[ "$active" != true ]]; then
        for zone in $zones; do
            for port in "$@"; do
                _os_valid_port "$port" || return 1
                if firewall-offline-cmd "--zone=$zone" --query-port="$port/tcp" >/dev/null; then
                    continue
                else
                    [[ $? == 1 ]] || return 1
                    [[ -z "${SSH_TX_DIR:-}" ]] || printf '%s %s\n' "$port" "$zone" >> "$SSH_TX_DIR/offline-added" || return 1
                    firewall-offline-cmd "--zone=$zone" --add-port="$port/tcp" || return 1
                fi
            done
        done
        [[ -z "${SSH_TX_DIR:-}" ]] || touch "$SSH_TX_DIR/firewalld-started" || return 1
        systemctl start firewalld || return 1
    fi
    if ! systemctl is-enabled --quiet firewalld; then
        [[ -z "${SSH_TX_DIR:-}" ]] || touch "$SSH_TX_DIR/firewalld-enabled" || return 1
        systemctl enable firewalld || return 1
    fi
    for port in "$@"; do
        os_firewall_allow_tcp_port "$port" || return 1
    done
    for port in "${GUARD_BUSINESS_PORTS[@]}"; do
        _os_firewalld_change add "port=$port" || return 1
    done
    if declare -F cap_enabled >/dev/null && cap_enabled docker_firewall &&
        systemctl is-active --quiet docker; then
        _firewalld_docker_policy || return 1
    fi
    log_ok "firewalld 已放行 SSH 端口 $*。"
}

# Docker creates the docker zone and a permissive forwarding policy. Put the
# external-zone deny policy first. Keep administrator port exceptions on reruns.
_firewalld_docker_policy() {
    local zones zone file=/etc/firewalld/policies/vpskit-docker.xml
    zones="$(os_firewalld_wan_zones)" || return 1
    for zone in $zones; do
        [[ "$zone" != docker ]] || return 1
    done
    if ! firewall-cmd --permanent --get-zones | grep -qw docker; then
        _docker_restart_and_reload_ufw || return 1
        firewall-cmd --permanent --get-zones | grep -qw docker || return 1
    fi
    if [[ ! -e "$file" ]]; then
        [[ ! -L "$file" ]] || return 1
        {
            printf '%s\n' '<?xml version="1.0" encoding="utf-8"?>' '<policy target="DROP" priority="-500">'
            for zone in $zones; do
                printf '  <ingress-zone name="%s"/>\n' "$zone"
            done
            printf '%s\n' '  <egress-zone name="docker"/>' '</policy>'
        } | write_file_idempotent "$file" 0644 --ok-if-unchanged || return 1
        firewall-cmd --check-config || return 1
        firewall-cmd --reload || return 1
    fi
    for zone in $zones; do
        firewall-cmd --policy=vpskit-docker --query-ingress-zone="$zone" || return 1
    done
    firewall-cmd --policy=vpskit-docker --query-egress-zone=docker &&
        firewall-cmd --permanent --policy=vpskit-docker --get-target | grep -qx DROP
}

# 预配置 UFW（支持新旧 SSH 双端口平滑过渡）
firewall_setup_ufw() {
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        _firewall_setup_firewalld "$@" || return 1
        return 0
    fi
    local primary_ssh_port="$1"
    shift
    local transition_old_port

    if [[ "${IS_CONTAINER:-false}" == "true" ]]; then
        log_warn "检测到容器环境 (${VIRT_TYPE})，部分宿主机可能限制 netfilter/iptables 权限，若失败将自动提示。"
    fi

    if ! command -v ufw >/dev/null 2>&1; then
        log_info "正在安装 UFW 防火墙..."
        apt_install_safe ufw || return 1
    fi

    # 确保启用 IPv6 规则同步
    if [[ -f /etc/default/ufw ]] && grep -q '^IPV6=no' /etc/default/ufw; then
        backup_register_target "/etc/default/ufw" || return 1
        sed -i 's/^IPV6=no/IPV6=yes/' /etc/default/ufw || return 1
    fi

    if is_valid_port "$primary_ssh_port"; then
        ufw allow "${primary_ssh_port}/tcp" comment 'VPSKit SSH' >/dev/null || return 1
        log_ok "UFW 已放行 SSH 端口: ${primary_ssh_port}/tcp"
    fi

    for transition_old_port in "$@"; do
        if [[ "$transition_old_port" != "$primary_ssh_port" ]] && is_valid_port "$transition_old_port"; then
            ufw allow "${transition_old_port}/tcp" comment 'VPSKit SSH Transition' >/dev/null || return 1
            log_info "UFW 已临时保留过渡 SSH 端口: ${transition_old_port}/tcp"
        fi
    done
    local business_port
    for business_port in "${GUARD_BUSINESS_PORTS[@]}"; do
        ufw allow "$business_port" comment 'VPSKit retained service' || return 1
    done
    ufw default deny incoming >/dev/null || return 1
    ufw default allow outgoing >/dev/null || return 1

    if [[ "${ENABLE_UFW_DOCKER_PROTECTION:-true}" == "true" ]] &&
        { ! declare -F cap_enabled >/dev/null || cap_enabled docker_firewall; }; then
        _inject_ufw_docker_rules || return 1
        _inject_ufw_docker_ipv6_rules || return 1
    fi

    log_info "正在启用并重载 UFW 防火墙规则..."
    if ! ufw --force enable; then
        log_warn "UFW 启用或重载遇到限制（常见于受限 OpenVZ/LXC 容器），请检查内核 netfilter 支持。"
        return 1
    fi
    if ! ufw reload; then
        log_err "UFW 重载失败。请核查 IPv4/IPv6 的 DOCKER-USER 链，并运行 vpskit --audit 验证。"
        return 1
    fi
    log_ok "UFW 防火墙已激活。"
    return 0
}

# 移除旧 SSH 过渡端口规则
firewall_cleanup_old_ssh_port() {
    local old_port="$1"
    local active_port="$2"
    if [[ -z "$old_port" || "$old_port" == "$active_port" ]]; then
        return 0
    fi
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        os_firewall_is_active || return 0
        os_firewall_remove_tcp_port "$old_port" || return 1
        if [[ "$old_port" == 22 ]]; then
            _os_firewalld_change remove service=ssh || return 1
        fi
        return 0
    fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw delete allow "${old_port}/tcp" >/dev/null 2>&1 || true
        if [[ "$old_port" == 22 ]]; then
            ufw delete allow ssh >/dev/null 2>&1 || true
        fi
        log_ok "已从 UFW 移除旧 SSH 端口 (${old_port}/tcp) 放行规则。"
    fi
}

# 幂等注入 DOCKER-USER 链防绕过规则到 /etc/ufw/after.rules
_inject_ufw_docker_rules() {
    local after_rules="/etc/ufw/after.rules"
    if [[ ! -f "$after_rules" ]]; then
        log_warn "未找到 ${after_rules}，跳过 Docker 防绕过规则注入。"
        return 0
    fi

    if grep -q "# BEGIN UFW AND DOCKER" "$after_rules" 2>/dev/null; then
        log_info "检测到已安装第三方 ufw-docker 规则块，跳过重复注入。"
        return 0
    fi

    local marker_begin="# BEGIN VPSKIT UFW-DOCKER"
    local marker_end="# END VPSKIT UFW-DOCKER"
    local tmp_clean tmp_final
    tmp_clean="$(mktemp)"
    tmp_final="$(mktemp)"

    # 先剥离旧版 VPSKIT 规则块（实现幂等更新）
    awk -v b="$marker_begin" -v e="$marker_end" '
        $0 == b {skip=1; next}
        $0 == e {skip=0; next}
        !skip && $0 == "" {blank++; next}
        !skip {
            while (blank > 0) {print ""; blank--}
            print
        }
    ' "$after_rules" > "$tmp_clean"

    cat "$tmp_clean" > "$tmp_final"
    cat >> "$tmp_final" <<'EOF'

# BEGIN VPSKIT UFW-DOCKER
*filter
:ufw-user-forward - [0:0]
:ufw-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -j ufw-user-forward

-A DOCKER-USER -i docker0 -j RETURN
-A DOCKER-USER -i br-+ -j RETURN

-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -o docker0
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -o br-+
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 172.16.0.0/12
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -o docker0
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -o br-+
# Retain the existing low-port guard on routed private networks with custom bridge names.
-A DOCKER-USER -j ufw-docker-logging-deny -p udp --dport 0:32767 -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p udp --dport 0:32767 -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p udp --dport 0:32767 -d 172.16.0.0/12
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m conntrack --ctstate DNAT -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m conntrack --ctstate DNAT -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m conntrack --ctstate DNAT -d 172.16.0.0/12

-A DOCKER-USER -j RETURN

-A ufw-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw-docker-logging-deny -j DROP

COMMIT
# END VPSKIT UFW-DOCKER
EOF

    write_file_idempotent "$after_rules" 0640 --ok-if-unchanged < "$tmp_final" || { rm -f "$tmp_clean" "$tmp_final"; return 1; }
    rm -f "$tmp_clean" "$tmp_final"
}

# 幂等注入 IPv6 DOCKER-USER 链防绕过规则到 /etc/ufw/after6.rules（防止双栈机器上容器端口经 IPv6 裸奔）
_inject_ufw_docker_ipv6_rules() {
    local after6_rules="/etc/ufw/after6.rules"
    if [[ ! -f "$after6_rules" ]]; then
        log_warn "未找到 ${after6_rules}，跳过 IPv6 Docker 防绕过规则注入。"
        return 0
    fi

    if grep -q "# BEGIN UFW AND DOCKER" "$after6_rules" 2>/dev/null; then
        log_info "检测到 ${after6_rules} 已安装第三方 ufw-docker 规则块，跳过重复注入。"
        return 0
    fi

    local marker_begin="# BEGIN VPSKIT UFW6-DOCKER"
    local marker_end="# END VPSKIT UFW6-DOCKER"
    local tmp_clean tmp_final
    tmp_clean="$(mktemp)"
    tmp_final="$(mktemp)"

    awk -v b="$marker_begin" -v e="$marker_end" '
        $0 == b {skip=1; next}
        $0 == e {skip=0; next}
        !skip && $0 == "" {blank++; next}
        !skip {
            while (blank > 0) {print ""; blank--}
            print
        }
    ' "$after6_rules" > "$tmp_clean"

    cat "$tmp_clean" > "$tmp_final"
    cat >> "$tmp_final" <<'EOF'

# BEGIN VPSKIT UFW6-DOCKER
*filter
:ufw6-user-forward - [0:0]
:ufw6-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -j ufw6-user-forward

-A DOCKER-USER -i docker0 -j RETURN
-A DOCKER-USER -i br-+ -j RETURN

-A DOCKER-USER -p ipv6-icmp -j RETURN

-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d fc00::/7
-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -o docker0
-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -o br-+
# Retain the existing low-port guard on routed private networks with custom bridge names.
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp --dport 0:32767 -d fc00::/7
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -m conntrack --ctstate DNAT -d fc00::/7
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -o docker0
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -o br-+

-A DOCKER-USER -j RETURN

-A ufw6-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW6 DOCKER BLOCK] "
-A ufw6-docker-logging-deny -j DROP

COMMIT
# END VPSKIT UFW6-DOCKER
EOF

    write_file_idempotent "$after6_rules" 0640 --ok-if-unchanged < "$tmp_final" || { rm -f "$tmp_clean" "$tmp_final"; return 1; }
    log_ok "已向 ${after6_rules} 注入 IPv6 DOCKER-USER 防绕过保护。"
    rm -f "$tmp_clean" "$tmp_final"
}

# Read only active literals and fresh cached DDNS answers; never resolve DNS here.
_firewall_ssh_ignore_ips() {
    local source_file="${1:-/srv/ops/source-whitelist.conf}" cache="${2:-/srv/ops/edge-runtime/state/ddns.json}"
    local -a isolation=()
    if [[ "${VPSKIT_GUARD_LAYOUT:-}" == standalone ]]; then
        source_file="${1:-$GUARD_CONFIG_DIR/source-whitelist.conf}"
        cache="${2:-$GUARD_RUNTIME_DIR/state/ddns.json}"
        if ! cap_enabled web_edge; then isolation+=(--no-docker); fi
    elif declare -F host_manages_srv >/dev/null && ! host_manages_srv; then
        source_file="${1:-/etc/vpskit/source-whitelist.conf}"
        cache="${2:-/var/lib/vpskit/guard/state/ddns.json}"
    fi
    "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/ssh_whitelist.py" \
        "$source_file" "$cache" \
        --host "${isolation[@]}" "${@:3}"
}

# 配置并启动 Fail2ban（基于 Debian 13 systemd backend + ufw banaction）
firewall_setup_fail2ban() {
    local ssh_port="$1"
    log_info "正在安装并配置 Fail2ban (systemd + ${FIREWALL_BACKEND:-ufw})..."
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        pkg_installed epel-release || pkg_install epel-release || return 1
        pkg_install fail2ban-server fail2ban-firewalld python3-systemd || return 1
    else
        apt_install_safe fail2ban python3-systemd || return 1
    fi

    local ignore_ips
    ignore_ips="$(_firewall_ssh_ignore_ips "" "" "$ssh_port" "${CURRENT_SSH_PORTS[@]:-}")" ||
        die "无法核验 SSH 保护来源，未更改 Fail2ban 配置。"
    local ban_act="ufw"
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        ban_act=firewallcmd-rich-rules
    elif ! command -v ufw >/dev/null 2>&1 || ! ufw status 2>/dev/null | grep -q "Status: active"; then
        ban_act="nftables-multiport"
    fi

    write_file_idempotent "/etc/fail2ban/jail.d/00-vpskit-sshd.local" 0644 --ok-if-unchanged <<EOF || return 1
# Managed by vps-init-kit (Debian 13 Trixie systemd backend)
[sshd]
banaction = ${ban_act}
banaction_allports = ${ban_act}
enabled = true
port = ${ssh_port}
mode = aggressive
ignoreip = ${ignore_ips}
backend = systemd
maxretry = ${F2B_MAXRETRY:-5}
findtime = ${F2B_FINDTIME:-10m}
bantime = ${F2B_BANTIME:-1h}
bantime.increment = true
bantime.factor = 2
bantime.maxtime = ${F2B_BANTIME_MAX:-4w}
EOF
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        os_selinux_restorecon /etc/fail2ban/jail.d/00-vpskit-sshd.local || return 1
    fi

    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban || return 1
    if systemctl is-active --quiet fail2ban; then
        log_ok "Fail2ban 已启动并守护 SSH 端口: ${ssh_port} (banaction=${ban_act})"
    else
        log_warn "Fail2ban 服务未能正常启动，请通过 journalctl -u fail2ban 检查日志。"
        return 1
    fi
}

# 独立运行模块 05 入口
run_module_firewall() {
    if [[ "${VPSKIT_HOST_PROFILE:-}" == proxy ]] || { declare -F proxy_is_configured >/dev/null && proxy_is_configured; }; then
        log_info "代理模式使用持久化白名单同步双栈 UFW 与 Docker 防护。"
        if declare -F proxy_command >/dev/null; then
            proxy_command sync-firewall
            return $?
        fi
        die "代理模式请通过 vpskit --proxy sync-firewall 维护防火墙。"
    fi
    log_step "模块 [05/06]: ${FIREWALL_BACKEND:-ufw} 防火墙与 Fail2ban 部署"
    backup_init_session "firewall"

    detect_ssh_state
    local target_port="${ACTIVE_SSH_PORT:-$CURRENT_SSH_PORT}"

    if [[ "${ENABLE_UFW:-true}" == "true" ]]; then
        firewall_setup_ufw "$target_port" "${CURRENT_SSH_PORTS[@]:-$target_port}" || return 1
    fi

    if [[ "${ENABLE_FAIL2BAN:-true}" == "true" ]] && { ! declare -F cap_enabled >/dev/null || cap_enabled fail2ban; }; then
        firewall_setup_fail2ban "$target_port"
    fi
}

# 容器端口公网放行/撤销快捷函数 (封装 ufw route allow/delete)
# 输出规范的容器端口；未指定协议时与 CLI 保持一致，默认使用 TCP。
_firewall_docker_port_spec() {
    if [[ "$1" =~ ^0*([1-9][0-9]{0,4})(/(tcp|udp))?$ ]]; then
        local port="${BASH_REMATCH[1]}" proto="${BASH_REMATCH[3]:-tcp}"
        if is_valid_port "$port"; then
            printf '%s/%s' "$port" "$proto"
            return 0
        fi
    fi
    log_warn "无效的容器端口，请输入 1–65535，可附 /tcp 或 /udp。"
    return 1
}

firewall_allow_docker_port() {
    local spec
    spec="$(_firewall_docker_port_spec "$1")" || return 1
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        firewall-cmd --permanent --policy=vpskit-docker --add-port="$spec" || return 1
        firewall-cmd --policy=vpskit-docker --add-port="$spec" || return 1
    else
        ufw route allow proto "${spec#*/}" from any to any port "${spec%/*}" comment "VPSKit Docker ${spec}" || return 1
    fi
    log_ok "已放行 Docker 容器公网转发规则 ${spec}"
}

firewall_deny_docker_port() {
    local spec
    spec="$(_firewall_docker_port_spec "$1")" || return 1
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        firewall-cmd --permanent --policy=vpskit-docker --remove-port="$spec" || return 1
        firewall-cmd --policy=vpskit-docker --remove-port="$spec" || return 1
    else
        ufw route delete allow proto "${spec#*/}" from any to any port "${spec%/*}" || return 1
    fi
    log_ok "已撤销 Docker 容器公网转发规则 ${spec}"
}

firewall_manage_docker_ports_menu() {
    require_root
    local backend="${FIREWALL_BACKEND:-ufw}" docker_ports=true
    if declare -F cap_enabled >/dev/null && ! cap_enabled docker_firewall; then docker_ports=false; fi
    local sub_choice spec
    while true; do
        ui_screen_header "主菜单 > 端口放行与撤销" "管理 $backend 宿主机端口。"
        if [[ "$backend" == firewalld ]]; then
            firewall-cmd --list-all || { log_warn "无法读取 firewalld 状态。"; return 0; }
        else
            ufw status numbered || { log_warn "无法读取 UFW 状态。"; return 0; }
        fi
        if [[ "$docker_ports" == true ]]; then
            if command -v docker >/dev/null; then
                docker ps --format 'table {{.Names}}\t{{.Ports}}' || log_warn "无法读取运行中容器的端口映射。"
            fi
            echo "  [2] 放行 Docker 端口   [3] 撤销 Docker 放行（填写容器内端口）"
        fi
        echo "  [1] 放行宿主机端口    [4] 撤销宿主机放行"
        echo "  [0] 返回上级"
        echo ""
        prompt_input "请选择操作" "0" sub_choice
        case "$sub_choice" in
            1|4)
                prompt_input "宿主机端口及协议（如 443/tcp，留空取消）" "" spec
                [[ -n "$spec" ]] || continue
                [[ "$spec" =~ ^[1-9][0-9]{0,4}(/(tcp|udp))?$ ]] && is_valid_port "${spec%/*}" || { log_warn "无效端口"; continue; }
                [[ "$spec" == */* ]] || spec+=/tcp
                if [[ "$sub_choice" == 4 ]]; then
                    detect_ssh_state
                    if [[ "$spec" == */tcp && " ${CURRENT_SSH_PORTS[*]} " == *" ${spec%/*} "* ]]; then
                        log_warn "不能撤销当前 SSH 监听端口。"
                        continue
                    fi
                fi
                _confirm_interactive_system_action "修改 $backend 规则 $spec" || continue
                if [[ "$backend" == firewalld ]]; then
                    if [[ "$sub_choice" == 1 ]]; then
                        _os_firewalld_change add "port=$spec" || continue
                    else
                        _os_firewalld_change remove "port=$spec" || continue
                    fi
                elif [[ "$sub_choice" == "1" ]]; then
                    ufw allow "$spec" && log_ok "已添加宿主机放行规则 ${spec}"
                else
                    ufw delete allow "$spec" && log_ok "已撤销宿主机放行规则 ${spec}"
                fi
                ;;
            2|3)
                [[ "$docker_ports" == true ]] || { log_warn "当前模式未启用此功能。"; continue; }
                prompt_input "容器内目标端口（如 3478/udp，留空取消）" "" spec
                [[ -n "$spec" ]] || continue
                _confirm_interactive_system_action "修改容器转发规则 $spec" || continue
                if [[ "$sub_choice" == "2" ]]; then
                    firewall_allow_docker_port "$spec" || continue
                else
                    firewall_deny_docker_port "$spec" || continue
                fi
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效的端口操作" ;;
        esac
    done
}

# ==============================================================================
# 封禁雷达 (查看被封 IP、命中的具体网站与拦截原因) & 一键解封工具 (支持一键解自己)
# ==============================================================================

# 自动探测当前 SSH 会话客户端来源公网 IP
firewall_detect_caller_ip() {
    local raw=""
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        raw="${SSH_CONNECTION%% *}"
    elif [[ -n "${SSH_CLIENT:-}" ]]; then
        raw="${SSH_CLIENT%% *}"
    elif command -v ss >/dev/null 2>&1; then
        local pid=$$ parent comm stat rest peer sockets="" depth
        # /proc is optional: ps also permits recovery on hosts without procfs.
        for (( depth=0; depth<128; depth++ )); do
            [[ "$pid" =~ ^[1-9][0-9]*$ ]] || break
            parent="" comm=""
            if [[ -r "/proc/$pid/stat" ]] && IFS= read -r stat < "/proc/$pid/stat"; then
                comm="${stat#*\(}"; comm="${comm%)*}"
                rest="${stat##*) }"
                read -r _ parent _ <<< "$rest"
            elif command -v ps >/dev/null 2>&1; then
                read -r parent comm < <(ps -o ppid=,comm= -p "$pid" 2>/dev/null) || break
            else
                break
            fi
            if [[ "$comm" == sshd || "$comm" == sshd:* || "$comm" == sshd-session ]]; then
                sockets="$(ss -Htnp state established 2>/dev/null)" || sockets=""
                while IFS= read -r peer; do
                    [[ "$peer" == *:* ]] || continue
                    peer="${peer%:*}"
                    peer="${peer#\[}"; peer="${peer%\]}"
                    peer="${peer%%%*}"; peer="${peer#::ffff:}"
                    if _is_valid_ip_literal "$peer"; then
                        printf '%s' "$peer"
                        return 0
                    fi
                done < <(awk -v p="$pid" '$0 ~ ("pid=" p "([,)]|$)") {print ($1 == "ESTAB" ? $5 : $4)}' <<< "$sockets")
            fi
            [[ "$parent" =~ ^[1-9][0-9]*$ && "$parent" != "$pid" ]] || break
            pid="$parent"
        done
    fi
    raw="${raw#::ffff:}"
    printf '%s' "$raw"
    return 0
}

# 严格校验 IPv4 / IPv6 字面量格式（防止解封参数注入）
_is_valid_ip_literal() {
    local ip="$1"
    [[ -n "$ip" && ${#ip} -le 45 && "$ip" =~ ^[0-9a-fA-F.:]+$ ]] && [[ "$ip" == *.* || "$ip" == *:* ]]
}

# 全景展示当前所有被封锁 IP、触发网站与原因分析
firewall_show_bans() {
    if edge_managed; then
        edge_show_bans_pretty || true
        return 0
    fi
    require_root
    _EDGE_LAST_BANNED_IPS=()
    ui_screen_header "主菜单 > 封禁管理" \
        "展示 Fail2ban 当前封禁列表与拦截记录。" \
        "vpskit --bans  |  vpskit --unban [self|<IP>|all]"

    local caller_ip
    caller_ip="$(firewall_detect_caller_ip)"
    if [[ -n "$caller_ip" ]]; then
        printf '  %b当前你的 SSH 登录来源 IP%b : %b%s%b\n' "$C_BOLD" "$C_RESET" "$C_CYAN" "$caller_ip" "$C_RESET"
    else
        printf '  %b当前你的 SSH 登录来源 IP%b : (本地控制台或非 SSH 会话)\n' "$C_BOLD" "$C_RESET"
    fi

    if ! command -v fail2ban-client >/dev/null 2>&1 || ! systemctl is-active --quiet fail2ban 2>/dev/null; then
        log_warn "Fail2ban 当前未安装或未处于运行状态。"
        return 0
    fi

    local jails_raw jails=()
    jails_raw="$(fail2ban-client status 2>/dev/null | awk -F: '/Jail list/ {gsub(/[,]/, " ", $2); print $2}' || true)"
    read -r -a jails <<< "$jails_raw"

    local total_banned=0
    local caller_banned="false"
    local j
    for j in "${jails[@]:-}"; do
        [[ -z "$j" ]] && continue
        local status_out cur_failed tot_failed cur_banned banned_ips_raw banned_ips=()
        status_out="$(fail2ban-client status "$j" 2>/dev/null || true)"
        cur_failed="$(awk -F: '/Currently failed/ {gsub(/[[:space:]]/, "", $2); print $2}' <<< "$status_out")"
        tot_failed="$(awk -F: '/Total failed/ {gsub(/[[:space:]]/, "", $2); print $2}' <<< "$status_out")"
        cur_banned="$(awk -F: '/Currently banned/ {gsub(/[[:space:]]/, "", $2); print $2}' <<< "$status_out")"
        banned_ips_raw="$(awk -F: '/Banned IP list/ {sub(/^[^:]+:[[:space:]]*/, "", $0); print $0}' <<< "$status_out")"
        read -r -a banned_ips <<< "$banned_ips_raw"

        echo ""
        printf '%b┌── Jail: [%s] ── 当前封禁: %s | 当前观察中失败IP: %s | 历史累计拦截: %s%b\n' \
            "$C_CYAN" "$j" "${cur_banned:-0}" "${cur_failed:-0}" "${tot_failed:-0}" "$C_RESET"

        if [[ "${#banned_ips[@]}" -eq 0 ]]; then
            printf '  (当前无被封禁 IP)\n'
            continue
        fi

        local ip idx=0
        for ip in "${banned_ips[@]}"; do
            [[ -z "$ip" ]] && continue
            idx=$((idx + 1))
            total_banned=$((total_banned + 1))
            _EDGE_LAST_BANNED_IPS+=("$ip")
            local self_tag=""
            if [[ -n "$caller_ip" && "$ip" == "$caller_ip" ]]; then
                self_tag=" ${C_RED}${C_BOLD}<-- ⚠️ 这是你当前的本机 IP！${C_RESET}"
                caller_banned="true"
            fi
            printf '  %b[%d] %s%b%b\n' "$C_YELLOW" "$total_banned" "$ip" "$C_RESET" "$self_tag"

            if [[ "$j" == "npmplus-scan" ]]; then
                echo "      └─ 旧 Web jail 命中"
            elif [[ "$j" == "sshd" ]]; then
                local ssh_summary=""
                ssh_summary="$(journalctl -u "${SSH_SERVICE:-ssh.service}" -n 500 --no-pager 2>/dev/null | grep -F "$ip" | tail -n 1 || true)"
                if [[ -n "$ssh_summary" ]]; then
                    printf '      └─ 最近爆破记录: %s\n' "$ssh_summary"
                fi
            fi
        done
    done

    # 额外检查 UFW 中是否有历史残留的 REJECT 规则（例如旧版 ufw action 遗留）
    local ufw_rejects=""
    if command -v ufw >/dev/null 2>&1; then
        ufw_rejects="$(ufw status numbered 2>/dev/null | grep 'REJECT' || true)"
        if [[ -n "$ufw_rejects" ]]; then
            echo ""
            printf '%b┌── UFW 当前生效的 REJECT 拦截规则 ──%b\n' "$C_CYAN" "$C_RESET"
            sed 's/^/  /' <<< "$ufw_rejects"
        fi
    fi

    echo ""
    if [[ "$caller_banned" == "true" ]]; then
        log_warn "检测到你当前的 IP (${caller_ip}) 处于封禁列表中！可执行: sudo vpskit --unban self 一键解封自己。"
    elif (( total_banned == 0 )); then
        log_ok "当前没有任何 IP 处于 Fail2ban 封禁状态。"
    else
        log_info "共 ${total_banned} 个 IP 处于封禁中。解封命令: sudo vpskit --unban self (解自己) | sudo vpskit --unban <IP>"
    fi
}

# 一键解封指定目标: self (当前SSH客户端IP) | all (全部清空) | <具体IP>
firewall_unban_ip() {
    require_root
    local target="${1:-}"
    [[ -z "$target" ]] && die "请指定解封目标: self (解封自己当前IP) | all (解封全部) | <具体IP>"

    if [[ "$target" == "self" ]]; then
        target="$(firewall_detect_caller_ip)"
        if [[ -z "$target" ]]; then
            die "未能从当前会话环境变量 (SSH_CONNECTION) 识别出你的客户端 IP，请直接传入具体 IP: sudo vpskit --unban <你的IP>"
        fi
        log_info "已自动识别你当前的本机公网 IP: ${target}"
    fi

    if edge_managed; then
        if edge_cli --edge-unban "$target"; then
            log_ok "已完成边缘集合与 Fail2ban 解封: ${target}"
            return 0
        fi
        log_warn "边缘解封未成功: ${target}"
        return 1
    fi

    local jails_raw jails=()
    if command -v fail2ban-client >/dev/null 2>&1 && systemctl is-active --quiet fail2ban 2>/dev/null; then
        jails_raw="$(fail2ban-client status 2>/dev/null | awk -F: '/Jail list/ {gsub(/[,]/, " ", $2); print $2}' || true)"
        read -r -a jails <<< "$jails_raw"
    fi

    if [[ "$target" == "all" ]]; then
        if command -v fail2ban-client >/dev/null 2>&1; then
            fail2ban-client unban --all >/dev/null 2>&1 || true
        fi
        log_ok "已清空所有 Fail2ban Jail 中的封禁记录。"
        return 0
    fi

    if ! _is_valid_ip_literal "$target"; then
        die "无效的 IP 地址格式: '${target}'"
    fi

    local j unbanned_any="false"
    for j in "${jails[@]:-}"; do
        [[ -z "$j" ]] && continue
        if fail2ban-client set "$j" unbanip "$target" >/dev/null 2>&1; then
            log_ok "已从 Fail2ban [${j}] 解封 IP: ${target}"
            unbanned_any="true"
        fi
    done

    if [[ "$unbanned_any" == "true" ]]; then
        log_ok "IP ${target} 已彻底解除全部封锁！"
    else
        log_info "IP ${target} 当前未在任何封禁列表中，无需解封。"
    fi
}

# 交互式封禁管理子菜单（统一入口，支持按编号解封与升级为永久黑名单）
firewall_bans_interactive_menu() {
    require_root
    while true; do
        firewall_show_bans
        local caller_ip
        caller_ip="$(firewall_detect_caller_ip)"
        printf '  [1] 解封当前 SSH IP (%s)\n' "${caller_ip:-未检测到}"
        echo "  [2] 解封指定 IP（支持编号或 IP）"
        if ! declare -F cap_enabled >/dev/null || cap_enabled host_guard; then
            echo "  [3] 升级为永久黑名单（支持编号多选）"
        fi
        echo "  [4] 清空全部动态封禁 (需输入 YES)"
        echo "  [5] 刷新列表"
        echo "  [0] 返回上级"
        echo ""

        local b_choice="" target_ip="" pick=""
        prompt_input "请选择操作" "0" b_choice
        case "$b_choice" in
            1)
                if [[ -z "$caller_ip" ]]; then
                    log_warn "当前非 SSH 会话，请选择 [2] 手动输入你的 IP。"
                else
                    firewall_unban_ip "self"
                fi
                ;;
            2)
                prompt_input "输入上方编号或 IPv4/IPv6 地址（回车取消）" "" target_ip
                [[ -n "$target_ip" ]] || continue
                if [[ "$target_ip" =~ ^[0-9]+$ ]] && (( target_ip >= 1 && target_ip <= ${#_EDGE_LAST_BANNED_IPS[@]} )); then
                    target_ip="${_EDGE_LAST_BANNED_IPS[$((target_ip - 1))]}"
                fi
                firewall_unban_ip "$target_ip"
                ;;
            3)
                if ! edge_managed; then
                    log_warn "当前主机未启用 08-edge 边缘黑名单集合，无法升级永久黑名单。"
                    continue
                fi
                prompt_input "输入上方封禁编号（空格多选如 1 2）或 IP（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                local tok resolved_ip
                for tok in $pick; do
                    if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#_EDGE_LAST_BANNED_IPS[@]} )); then
                        resolved_ip="${_EDGE_LAST_BANNED_IPS[$((tok - 1))]}"
                    else
                        resolved_ip="$tok"
                    fi
                    _edge_run_ui --bl add "$resolved_ip" --note "promoted-from-ban" && log_ok "已将 ${resolved_ip} 升级为永久黑名单。"
                done
                ;;
            4)
                if prompt_confirm_yes "确认清空全部动态封禁记录"; then
                    firewall_unban_ip "all"
                else
                    log_info "已取消清空动态封禁。"
                fi
                ;;
            5)
                continue
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${b_choice}"
                ;;
        esac
    done
}

# Return canonical, non-empty management sources. Status 3 means the list is
# valid but would exclude the current SSH client. Loopback is allowed by UFW.
_firewall_ssh_sources() {
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" - "$1" "${2:-}" <<'PY'
import ipaddress
import re
import sys

try:
    entries = re.split(r"[,\s]+", sys.argv[1].strip())
    if any("%" in entry for entry in entries):
        raise ValueError
    nets = list(dict.fromkeys(ipaddress.ip_network(s, strict=False) for s in entries))
    for family in (4, 6):
        if any(not n.prefixlen for n in ipaddress.collapse_addresses(n for n in nets if n.version == family)):
            raise ValueError
    nets.extend(map(ipaddress.ip_network, ("100.64.0.0/10", "fd7a:115c:a1e0::/48")))
    if sys.argv[2]:
        caller = ipaddress.ip_address(sys.argv[2])
        if not caller.is_loopback and not any(caller in n for n in nets):
            sys.exit(3)
    print("\n".join(map(str, dict.fromkeys(nets))))
except ValueError:
    sys.exit("SSH 白名单或当前来源 IP 无效，请填写 IPv4/IPv6 地址或 CIDR。")
PY
}

_firewall_proxy_ipv6() {
    local conf="${VPSKIT_HOST_ROOT:-/}"
    conf="${conf%/}/etc/default/ufw"
    [[ -f "$conf" && ! -L "$conf" ]] || return 1
    if [[ "$(sed -n '/^[[:space:]]*IPV6=/p' "$conf")" != IPV6=yes ]]; then
        backup_register_target "$conf" || return 1
        sed -i '/^[[:space:]]*IPV6=/d' "$conf" && printf '\nIPV6=yes\n' >> "$conf" || return 1
    fi
}

_firewall_ufw_delete_numbers() {
    local n
    while IFS= read -r n; do
        [[ -n "$n" ]] || continue
        [[ "$n" =~ ^[1-9][0-9]*$ ]] || return 1
        ufw --force delete "$n" >/dev/null || return 1
    done
}

_firewall_ufw_delete_by_comment() {
    local prefix="${1:?}" status numbers
    status="$(LC_ALL=C ufw status numbered)" || return 1
    numbers="$(awk -v p="$prefix" '
        /^\[[ 0-9]+\]/ {
            i=index($0, "#"); if (!i) next
            tag=substr($0,i+1); sub(/^[[:space:]]*/, "", tag)
            if (index(tag,p)==1) {n=$0; sub(/^\[ */, "", n); sub(/\].*/, "", n); ids[++count]=n+0}
        }
        END {for (i=count;i>0;i--) print ids[i]}
    ' <<< "$status")" || return 1
    _firewall_ufw_delete_numbers <<< "$numbers"
}

# Compare normalized UFW status only after every desired grant exists. SSH-only
# tightening leaves the panel and forwarding grants under their own lifecycle.
_firewall_verify_docker_user() {
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${VPSKIT_ROOT}/lib" "${VPSKIT_PYTHON:-python3}" -c '
import docker_user_audit
docker_user_audit.main("4")
docker_user_audit.main("6")
'
}

_firewall_proxy_apply_rows() {
    local rows="$1" scope="$2" ssh_port="$3" chain port proto cidr tag status numbers
    local protected="${4:-}" rows_file rc=0
    local -a route
    [[ -n "$rows" ]] || return 1
    _firewall_proxy_ipv6 || return 1
    while IFS=$'\t' read -r chain port proto cidr tag; do
        route=()
        [[ "$chain" != ROUTE ]] || route=(route)
        ufw "${route[@]}" allow proto "$proto" from "$cidr" to any port "$port" comment "$tag" >/dev/null || return 1
    done <<< "$rows"

    ufw default deny incoming >/dev/null && ufw default allow outgoing >/dev/null || return 1
    if [[ "$scope" == all ]]; then
        _inject_ufw_docker_rules && _inject_ufw_docker_ipv6_rules || return 1
    fi
    ufw --force enable >/dev/null || return 1
    status="$(LC_ALL=C ufw status numbered)" || return 1
    numbers="$("${VPSKIT_PYTHON:-python3}" - "$scope" "$ssh_port" 3<<< "$rows" 4<<< "$status" <<'PY'
import ipaddress
import os
import re
import sys

scope, ssh_port = sys.argv[1:]
with os.fdopen(3) as stream:
    wanted = {tuple(s.rstrip("\n").split("\t")) for s in stream}
managed = {"VPSKit Proxy SSH"}
if scope == "all":
    managed.update(("VPSKit Proxy S-UI Panel", "VPSKit Proxy REALITY"))
found, remove = set(), []
with os.fdopen(4) as stream:
    for line in stream:
        match = re.match(r"^\[\s*(\d+)\]\s+(.*)", line)
        if not match:
            continue
        number = int(match[1])
        rule, _, comment = match[2].partition("#")
        tag = comment.strip()
        fields = re.fullmatch(r"(.+?)\s+(ALLOW|LIMIT)(?:\s+(IN|FWD|OUT))?\s+(.+)", rule.strip())
        if fields:
            target, action, direction, source = fields.groups()
            v6 = "(v6)" in rule
            target = target.replace(" (v6)", "")
            source = source.replace(" (v6)", "")
            if direction != "OUT":
                if (direction != "FWD" and source == "Anywhere" and
                    (target in (ssh_port, ssh_port + "/tcp") or
                     ssh_port == "22" and target in ("ssh", "OpenSSH", "ssh/tcp"))):
                    remove.append(number)
                    continue
                if source == "Anywhere":
                    source = "::/0" if v6 else "0.0.0.0/0"
                try:
                    source = str(ipaddress.ip_network(source, strict=False))
                except ValueError:
                    source = None
                port, _, proto = target.partition("/")
                key = ("ROUTE" if direction == "FWD" else "INPUT", port, proto, source, tag)
                if action == "ALLOW" and key in wanted:
                    found.add(key)
                    continue
        if tag in managed:
            remove.append(number)
if wanted - found:
    sys.exit("UFW 尚未显示完整的目标规则，已保留旧规则。")
print("\n".join(map(str, sorted(remove, reverse=True))))
PY
    )" || return 1
    _firewall_ufw_delete_numbers <<< "$numbers" || return 1
    ufw reload || return 1
    rows_file="$(mktemp)" || return 1
    chmod 0600 "$rows_file" && printf '%s\n' "$rows" > "$rows_file" || { rm -f -- "$rows_file"; return 1; }
    local -a checks=(check-ufw --root "${VPSKIT_HOST_ROOT:-/}" --rules-tsv "$rows_file")
    [[ -z "$protected" ]] || checks+=(--protected-ports "$protected")
    ( set -o pipefail
      LC_ALL=C ufw status verbose | PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" \
          "${VPSKIT_ROOT}/lib/proxy_runtime.py" "${checks[@]}"
    ) || rc=$?
    rm -f -- "$rows_file"
    if (( rc != 0 )); then
        log_err "UFW 规则生效校验失败（可能存在冲突的 DENY/REJECT/LIMIT 或按网卡限制的放行规则），已中止。"
        return 1
    fi
    if [[ "$scope" == all ]]; then _firewall_verify_docker_user || return 1; fi
    return 0
}

firewall_tighten_ssh_allowlist() {
    local port="$1" sources rows
    is_valid_port "$port" || return 1
    sources="$(_firewall_ssh_sources "$2")" || return 1
    rows="$(awk -v p="$port" '{printf "INPUT\t%s\ttcp\t%s\tVPSKit Proxy SSH\n",p,$0}' <<< "$sources")" || return 1
    _firewall_proxy_apply_rows "$rows" ssh "$port"
}

firewall_reconcile_proxy_rules() {
    local rows protected ssh_port=""
    protected="$("${VPSKIT_PYTHON:-python3}" - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    ports = [rule["port"] for rule in json.load(stream)["cloud_security_group"]["ingress"]]
if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
    sys.exit("无效的代理防火墙保护端口")
print(",".join(map(str, dict.fromkeys(ports))))
PY
    )" || return 1
    rows="$("${VPSKIT_PYTHON:-python3}" - "$1" <<'PY'
import ipaddress
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    rules = json.load(stream)["rules"]
for rule in rules:
    chain, port, proto, cidr, tag = (rule[k] for k in ("chain", "port", "protocol", "from", "tag"))
    net = ipaddress.ip_network(cidr)
    if (chain not in ("INPUT", "ROUTE") or type(port) is not int or not 1 <= port <= 65535 or
        proto != "tcp" or tag not in ("VPSKit Proxy SSH", "VPSKit Proxy S-UI Panel", "VPSKit Proxy REALITY") or
        not net.prefixlen and tag != "VPSKit Proxy REALITY" or
        tag == "VPSKit Proxy SSH" and (port != 22 or chain != "INPUT")):
        sys.exit("无效的代理防火墙规则")
    print(chain, port, proto, net, tag, sep="\t")
PY
    )" || return 1
    [[ "$rows" != *$'\tVPSKit Proxy SSH'* ]] || ssh_port=22
    _firewall_proxy_apply_rows "$rows" all "$ssh_port" "$protected"
}

firewall_remove_proxy_rules() {
    if [[ "${1:-true}" == true ]]; then
        _firewall_proxy_ipv6 || return 1
        ufw allow 22/tcp comment 'VPSKit SSH' || return 1
    fi
    local tag
    for tag in 'VPSKit Proxy SSH' 'VPSKit Proxy S-UI Panel' 'VPSKit Proxy REALITY'; do
        _firewall_ufw_delete_by_comment "$tag" || return 1
    done
    ufw reload
}
