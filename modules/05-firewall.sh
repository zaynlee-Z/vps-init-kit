#!/usr/bin/env bash
# ==============================================================================
# modules/05-firewall.sh - UFW 防火墙、Docker 防绕过保护与 Fail2ban 联动模块
# 特性：
#   - 默认拒绝入站、放行出站，严格同步当前/目标 SSH 端口
#   - 向 /etc/ufw/after.rules 幂等注入 DOCKER-USER 链防护，彻底解决 Docker 绕过 UFW 暴露公网问题
#   - 部署基于 systemd 日志后端 + ufw 封禁动作的 Fail2ban（适配 Debian 13 无 auth.log 环境）
#   - 内置容器端口公网放行/撤销管理助手
# ==============================================================================

# 预配置 UFW（支持新旧 SSH 双端口平滑过渡）
firewall_setup_ufw() {
    local primary_ssh_port="$1"
    local transition_old_port="${2:-}"

    if [[ "${IS_CONTAINER:-false}" == "true" ]]; then
        log_warn "检测到容器环境 (${VIRT_TYPE})，部分宿主机可能限制 netfilter/iptables 权限，若失败将自动提示。"
    fi

    if ! command -v ufw >/dev/null 2>&1; then
        log_info "正在安装 UFW 防火墙..."
        apt_install_safe ufw
    fi

    # 确保启用 IPv6 规则同步
    if [[ -f /etc/default/ufw ]] && grep -q '^IPV6=no' /etc/default/ufw; then
        backup_register_target "/etc/default/ufw"
        sed -i 's/^IPV6=no/IPV6=yes/' /etc/default/ufw
    fi

    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null

    if is_valid_port "$primary_ssh_port"; then
        ufw allow "${primary_ssh_port}/tcp" comment 'VPSKit SSH' >/dev/null
        log_ok "UFW 已放行 SSH 端口: ${primary_ssh_port}/tcp"
    fi

    if [[ -n "$transition_old_port" && "$transition_old_port" != "$primary_ssh_port" ]] && is_valid_port "$transition_old_port"; then
        ufw allow "${transition_old_port}/tcp" comment 'VPSKit SSH Transition' >/dev/null
        log_info "UFW 已临时保留过渡 SSH 端口: ${transition_old_port}/tcp（确认新端口可用后自动移除）"
    fi

    if [[ "${ENABLE_UFW_DOCKER_PROTECTION:-true}" == "true" ]]; then
        _inject_ufw_docker_rules
        _inject_ufw_docker_ipv6_rules
    fi

    log_info "正在启用并重载 UFW 防火墙规则..."
    if ! ufw --force enable >/dev/null 2>&1 || ! ufw reload >/dev/null 2>&1; then
        log_warn "UFW 启用或重载遇到限制（常见于受限 OpenVZ/LXC 容器），请检查内核 netfilter 支持。"
        return 1
    fi
    log_ok "UFW 防火墙及 Docker 防绕过保护已激活。"
    return 0
}

# 移除旧 SSH 过渡端口规则
firewall_cleanup_old_ssh_port() {
    local old_port="$1"
    local active_port="$2"
    if [[ -z "$old_port" || "$old_port" == "$active_port" ]]; then
        return 0
    fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw delete allow "${old_port}/tcp" >/dev/null 2>&1 || true
        ufw delete allow ssh >/dev/null 2>&1 || true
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
        !skip {print}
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

-A DOCKER-USER -j RETURN -s 10.0.0.0/8
-A DOCKER-USER -j RETURN -s 172.16.0.0/12
-A DOCKER-USER -j RETURN -s 192.168.0.0/16

-A DOCKER-USER -p udp -m udp --sport 53 --dport 1024:65535 -j RETURN

-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 172.16.0.0/12
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 172.16.0.0/12

-A DOCKER-USER -j RETURN

-A ufw-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw-docker-logging-deny -j DROP

COMMIT
# END VPSKIT UFW-DOCKER
EOF

    write_file_idempotent "$after_rules" 0640 < "$tmp_final" || true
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
        !skip {print}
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

-A DOCKER-USER -s ::1/128 -j RETURN
-A DOCKER-USER -s fe80::/10 -j RETURN
-A DOCKER-USER -s fc00::/7 -j RETURN
-A DOCKER-USER -i docker0 -j RETURN
-A DOCKER-USER -i br-+ -j RETURN

-A DOCKER-USER -p udp -m udp --sport 53 --dport 1024:65535 -j RETURN
-A DOCKER-USER -p ipv6-icmp -j RETURN

-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d fc00::/7
-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -o docker0
-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -o br-+
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -m udp --dport 0:32767 -d fc00::/7
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -m udp --dport 0:32767 -o docker0
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -m udp --dport 0:32767 -o br-+

-A DOCKER-USER -j RETURN

-A ufw6-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW6 DOCKER BLOCK] "
-A ufw6-docker-logging-deny -j DROP

COMMIT
# END VPSKIT UFW6-DOCKER
EOF

    if write_file_idempotent "$after6_rules" 0640 < "$tmp_final"; then
        log_ok "已向 ${after6_rules} 注入 IPv6 DOCKER-USER 防绕过保护。"
    fi
    rm -f "$tmp_clean" "$tmp_final"
}

# 配置并启动 Fail2ban（基于 Debian 13 systemd backend + ufw banaction）
firewall_setup_fail2ban() {
    local ssh_port="$1"
    log_info "正在安装并配置 Fail2ban (systemd 日志后端 + UFW 封禁联动)..."
    apt_install_safe fail2ban python3-systemd

    local ban_act="ufw"
    if ! command -v ufw >/dev/null 2>&1 || ! ufw status 2>/dev/null | grep -q "Status: active"; then
        ban_act="nftables-multiport"
    fi

    write_file_idempotent "/etc/fail2ban/jail.d/00-vpskit-sshd.local" 0644 <<EOF || true
# Managed by vps-init-kit (Debian 13 Trixie systemd backend)
[DEFAULT]
banaction = ${ban_act}
banaction_allports = ${ban_act}
backend = systemd

[sshd]
enabled = true
port = ${ssh_port}
mode = normal
backend = systemd
maxretry = ${F2B_MAXRETRY:-5}
findtime = ${F2B_FINDTIME:-10m}
bantime = ${F2B_BANTIME:-1h}
bantime.increment = true
bantime.factor = 2
bantime.maxtime = ${F2B_BANTIME_MAX:-4w}
EOF

    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban
    if systemctl is-active --quiet fail2ban; then
        log_ok "Fail2ban 已启动并守护 SSH 端口: ${ssh_port} (banaction=${ban_act})"
    else
        log_warn "Fail2ban 服务未能正常启动，请通过 journalctl -u fail2ban 检查日志。"
    fi
}

# 独立运行模块 05 入口
run_module_firewall() {
    log_step "模块 [05/06]: UFW 防火墙 (含 Docker 防绕过) 与 Fail2ban 部署"
    backup_init_session "firewall"

    detect_ssh_state
    local target_port="${ACTIVE_SSH_PORT:-$CURRENT_SSH_PORT}"

    if [[ "${ENABLE_UFW:-true}" == "true" ]]; then
        firewall_setup_ufw "$target_port" "" || true
    fi

    if [[ "${ENABLE_FAIL2BAN:-true}" == "true" ]]; then
        firewall_setup_fail2ban "$target_port"
    fi
}

# 容器端口公网放行/撤销快捷函数 (封装 ufw route allow/delete)
firewall_allow_docker_port() {
    local spec="$1" # 如 80 或 443/tcp 或 53/udp
    local port="${spec%/*}"
    local proto="${spec#*/}"
    [[ "$proto" == "$port" ]] && proto="tcp"

    if ! is_valid_port "$port" || [[ ! "$proto" =~ ^(tcp|udp)$ ]]; then
        die "端口格式无效: '${spec}'，示例: 80/tcp 或 443 或 51820/udp"
    fi

    ufw route allow proto "$proto" from any to any port "$port" comment "VPSKit Docker ${port}/${proto}"
    log_ok "已放行 Docker 容器端口公网转发访问: ${port}/${proto}"
}

firewall_deny_docker_port() {
    local spec="$1"
    local port="${spec%/*}"
    local proto="${spec#*/}"
    [[ "$proto" == "$port" ]] && proto="tcp"

    if ! is_valid_port "$port" || [[ ! "$proto" =~ ^(tcp|udp)$ ]]; then
        die "端口格式无效: '${spec}'，示例: 80/tcp 或 443"
    fi

    ufw route delete allow proto "$proto" from any to any port "$port"
    log_ok "已撤销 Docker 容器端口公网转发放行: ${port}/${proto}"
}

# 交互式容器端口管理子菜单
firewall_manage_docker_ports_menu() {
    require_root
    log_step "UFW + Docker 容器端口公网放行管理"
    printf '%s\n' "说明：开启 DOCKER-USER 防护后，docker run -p 8080:80 映射的【容器内部目标端口(如 80)】默认禁止外网直连。"
    printf '%s\n' "      推荐优先使用 -p 127.0.0.1:8080:80 配合宿主机反代；若需公网直连容器，可在此放行容器目标端口。"
    echo ""
    ufw status numbered 2>/dev/null || true
    echo ""
    printf '  [1] 放行宿主机自身端口 (ufw allow <port>/<proto>)\n'
    printf '  [2] 放行 Docker 容器内部端口公网访问 (ufw route allow ...)\n'
    printf '  [3] 撤销 Docker 容器内部端口公网访问 (ufw route delete allow ...)\n'
    printf '  [0] 返回主菜单\n'

    local sub_choice="" spec=""
    prompt_input "请选择操作" "0" sub_choice
    case "$sub_choice" in
        1)
            prompt_input "请输入宿主机端口 (如 80/tcp 或 443/tcp)" "443/tcp" spec
            ufw allow "$spec"
            log_ok "已放行宿主机端口: ${spec}"
            ;;
        2)
            prompt_input "请输入容器内部目标端口 (如映射 -p 8080:80 则填 80/tcp)" "80/tcp" spec
            firewall_allow_docker_port "$spec"
            ;;
        3)
            prompt_input "请输入要撤销放行的容器内部目标端口 (如 80/tcp)" "80/tcp" spec
            firewall_deny_docker_port "$spec"
            ;;
        *)
            return 0
            ;;
    esac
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
    fi
    raw="${raw#::ffff:}"
    printf '%s' "$raw"
}

# 严格校验 IPv4 / IPv6 字面量格式（防止解封参数注入）
_is_valid_ip_literal() {
    local ip="$1"
    [[ -n "$ip" && ${#ip} -le 45 && "$ip" =~ ^[0-9a-fA-F.:]+$ ]] && [[ "$ip" == *.* || "$ip" == *:* ]]
}

# 解析 NPMplus 日志，为指定被封 IP 输出命中的域名、状态码分布与可读原因归因
_explain_npmplus_ban_for_ip() {
    local target_ip="$1"
    local log_files=()
    local f
    shopt -s nullglob
    for f in /srv/logs/npmplus/*access.log; do
        [[ -s "$f" ]] && log_files+=("$f")
    done
    shopt -u nullglob

    if [[ "${#log_files[@]}" -eq 0 ]]; then
        printf '      └─ 日志详情: 暂无 /srv/logs/npmplus/*access.log 记录\n'
        return 0
    fi

    # NPMplus alog 标准列: $1=[dd/Mon/yyyy:HH:MM:SS $2=+zzzz] $3=host $4=remote_addr $5=req_time "$request" $status
    awk -v ip="$target_ip" '
    $4 == ip {
        # 提取双引号内的 request 与紧随其后的三位数 status
        if (match($0, /"[^"]*"[[:space:]]+[0-9]{3}/)) {
            seg = substr($0, RSTART, RLENGTH)
            sub(/^"/, "", seg)
            qpos = index(seg, "\"")
            req = substr(seg, 1, qpos - 1)
            st = substr(seg, qpos + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", st)

            # 仅统计异常/拦截状态码（429 正常限流与 499 主动断流已豁免不封禁）
            if (st ~ /^(40[0-8]|41[0-9]|42[0-8]|431|444|451)$/) {
                hit++
                last_ts = substr($1, 2) " " substr($2, 1, length($2)-1)
                host = $3
                hosts[host]++
                codes[st]++
                last_req = req
                last_host = host
                last_st = st

                if (st == "444" && host ~ /^ops-/) reasons["非白名单探测管理后台(444)"]++
                else if (st == "444" && host ~ /^sub\./) reasons["探测非订阅路径(444)"]++
                else if (st == "444") reasons["未匹配泛解析默认站/非法路径(444)"]++
                else if (st == "400") reasons["畸形请求或违规URL传Key(400)"]++
                else if (st == "401") reasons["缺少或错误API凭证头(401)"]++
                else if (st == "403") reasons["权限拒绝/WAF或地区拦截(403)"]++
                else if (st == "405") reasons["非法HTTP方法探测(405)"]++
                else if (st == "451") reasons["GeoIP地区访问限制(451)"]++
                else if (st == "404") reasons["高频目录/敏感文件扫描(404)"]++
                else reasons["异常4xx客户端探测(" st ")"]++
            }
        }
    }
    END {
        if (hit == 0) {
            printf "      └─ 日志详情: 当前日志轮转周期内未检索到该 IP 的 4xx/444 记录（可能来自更早日志或手动封禁）\n"
            exit 0
        }
        h_str = ""; for (h in hosts) h_str = (h_str ? h_str ", " : "") h "(" hosts[h] "次)"
        r_str = ""; for (r in reasons) r_str = (r_str ? r_str " + " : "") r
        printf "      ├─ 触发网站 : %s\n", h_str
        printf "      ├─ 封禁原因 : %s (累计异常命中 %d 次)\n", r_str, hit
        printf "      └─ 最后请求 : [%s] %s -> \"%s\" (HTTP %s)\n", last_ts, last_host, last_req, last_st
    }
    ' "${log_files[@]}"
}

# 全景展示当前所有被封锁 IP、触发网站与原因分析
firewall_show_bans() {
    require_root
    log_step "Fail2ban & UFW 封禁雷达（被封 IP / 触发站点 / 原因溯源）"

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
            local self_tag=""
            if [[ -n "$caller_ip" && "$ip" == "$caller_ip" ]]; then
                self_tag=" ${C_RED}${C_BOLD}<-- ⚠️ 这是你当前的本机 IP！${C_RESET}"
                caller_banned="true"
            fi
            printf '  %b[%d] %s%b%b\n' "$C_YELLOW" "$idx" "$ip" "$C_RESET" "$self_tag"

            if [[ "$j" == "npmplus-scan" ]]; then
                _explain_npmplus_ban_for_ip "$ip"
            elif [[ "$j" == "sshd" ]]; then
                local ssh_summary=""
                ssh_summary="$(journalctl -u ssh -n 500 --no-pager 2>/dev/null | grep -F "$ip" | tail -n 1 || true)"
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

    # 双保险：同步清理 UFW 转发链与宿主机入站链中可能残留的同 IP 拒绝规则
    if command -v ufw >/dev/null 2>&1; then
        ufw route delete reject proto tcp from "$target" to any port 443 >/dev/null 2>&1 && unbanned_any="true" || true
        ufw route delete reject proto udp from "$target" to any port 443 >/dev/null 2>&1 && unbanned_any="true" || true
        ufw route delete reject proto tcp from "$target" to any port 80 >/dev/null 2>&1 && unbanned_any="true" || true
        ufw delete reject from "$target" to any >/dev/null 2>&1 && unbanned_any="true" || true
    fi

    if [[ "$unbanned_any" == "true" ]]; then
        log_ok "IP ${target} 已彻底解除全部封锁！"
    else
        log_info "IP ${target} 当前未在任何封禁列表中，无需解封。"
    fi
}

# 交互式封禁雷达与解封子菜单
firewall_bans_interactive_menu() {
    require_root
    while true; do
        firewall_show_bans
        local caller_ip
        caller_ip="$(firewall_detect_caller_ip)"
        printf '  [1] 一键解封我自己的当前 IP (%s)\n' "${caller_ip:-未检测到SSH来源}"
        printf '  [2] 输入指定 IP 进行解封\n'
        printf '  [3] 清空解封所有被封 IP (all)\n'
        printf '  [4] 刷新封禁列表\n'
        printf '  [0] 返回主菜单\n'

        local b_choice="" target_ip=""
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
                prompt_input "请输入要解封的 IPv4 或 IPv6 地址" "" target_ip
                [[ -n "$target_ip" ]] && firewall_unban_ip "$target_ip"
                ;;
            3)
                if prompt_confirm "确定要清空当前所有被封禁的恶意 IP 吗？" "n"; then
                    firewall_unban_ip "all"
                fi
                ;;
            4)
                continue
                ;;
            *)
                return 0
                ;;
        esac
    done
}
