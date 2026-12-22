#!/usr/bin/env bash
# ==============================================================================
# modules/99-status.sh - VPS 开荒后全景体检与安全状态看板
# ==============================================================================

# Also allow loading this module on its own for legacy diagnostics.
_status_cap() { ! declare -F cap_enabled >/dev/null || cap_enabled "$1"; }
_status_srv() { ! declare -F host_manages_srv >/dev/null || host_manages_srv; }

run_module_status() {
    log_step "VPS 全景体检与安全状态看板"

    detect_os
    detect_virt
    detect_ssh_state
    detect_network

    local kernel_ver uptime_str mem_info disk_info swap_info bbr_status tz_str
    kernel_ver="$(uname -r)"
    uptime_str="$(uptime -p 2>/dev/null || echo "unknown")"
    tz_str="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo "unknown")"
    mem_info="$(free -h | awk '/^Mem:/ {printf "%s / %s (可用: %s)", $3, $2, $7}')"
    swap_info="$(free -h | awk '/^Swap:/ {printf "%s / %s", $3, $2}')"
    disk_info="$(df -h / | awk 'NR==2 {printf "%s / %s (%s)", $3, $2, $5}')"
    bbr_status="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")"

    local ssh_pw_auth ssh_root_login
    ssh_pw_auth="$(sshd -T 2>/dev/null | awk '/^passwordauthentication / {print $2; exit}' || echo "unknown")"
    ssh_root_login="$(sshd -T 2>/dev/null | awk '/^permitrootlogin / {print $2; exit}' || echo "unknown")"

    local disabled="未启用（按当前模式）" mode=Legacy
    if declare -F _host_label >/dev/null; then mode="$(_host_label)"; fi
    local docker_status="${C_YELLOW}未安装${C_RESET}"
    if ! _status_cap docker; then
        docker_status="$disabled"
    elif command -v docker >/dev/null 2>&1; then
        if systemctl is-active --quiet docker 2>/dev/null; then
            local running_cnt
            running_cnt="$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')"
            docker_status="${C_GREEN}运行中${C_RESET} ($(docker --version | awk '{print $3}' | tr -d ','), 容器运行数: ${running_cnt})"
        else
            docker_status="${C_RED}已停止${C_RESET}"
        fi
    fi

    local ufw_status="${C_YELLOW}未安装${C_RESET}"
    if ! _status_cap firewall; then
        ufw_status="$disabled"
    elif [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        if os_firewall_is_active; then
            local log_denied
            log_denied="$(firewall-cmd --get-log-denied 2>/dev/null)" || log_denied=未知
            ufw_status="已激活 (LogDenied=${log_denied})"
        else
            ufw_status=未激活
        fi
    elif command -v ufw >/dev/null 2>&1; then
        if ! LC_ALL=C ufw status 2>/dev/null | grep -q "Status: active"; then
            ufw_status="${C_RED}未激活${C_RESET}"
        elif _status_cap docker_firewall; then
            local v4_guard="无v4防护" v6_guard="无v6防护"
            grep -q "VPSKIT UFW-DOCKER\|BEGIN UFW AND DOCKER" /etc/ufw/after.rules 2>/dev/null && v4_guard="v4防绕过"
            grep -q "VPSKIT UFW6-DOCKER\|BEGIN UFW AND DOCKER" /etc/ufw/after6.rules 2>/dev/null && v6_guard="v6防绕过"
            ufw_status="${C_GREEN}已激活${C_RESET} (${v4_guard} + ${v6_guard})"
        else
            ufw_status="${C_GREEN}已激活${C_RESET}"
        fi
    fi

    local f2b_status="${C_YELLOW}未安装${C_RESET}"
    if ! _status_cap fail2ban; then
        f2b_status="$disabled"
    elif command -v fail2ban-client >/dev/null 2>&1; then
        if systemctl is-active --quiet fail2ban 2>/dev/null; then
            local jail count active_jails=0 total_banned=0 jail_summary=""
            local scan_backend="${FIREWALL_BACKEND:-ufw}"
            for jail in sshd sshd-intrusion npmplus-scan npmplus-guard npmplus-tls-scan npmplus-auth-scan \
                sui-reality-scan "${scan_backend}-trap-scan" "${scan_backend}-port-scan" "${scan_backend}-udp-scan" \
                npmplus-slow-scan vpskit-recidive; do
                if [[ "$jail" == sui-reality-scan ]] && declare -F stack_enabled >/dev/null && ! stack_enabled 02-s-ui; then continue; fi
                if ! _status_cap web_edge; then
                    if [[ "$jail" != sshd ]] && ! _status_cap host_guard; then continue; fi
                    [[ "$jail" != npmplus-* && "$jail" != sui-* ]] || continue
                fi
                if count="$(fail2ban-client status "$jail" 2>/dev/null | awk -F: '/Currently banned/ {gsub(/[[:space:]]/, "", $2); print $2}')" &&
                    [[ "$count" =~ ^[0-9]+$ ]]; then
                    active_jails=$((active_jails + 1))
                    total_banned=$((total_banned + count))
                    if (( count > 0 )); then
                        jail_summary+=" ${jail}=${count}"
                    fi
                fi
            done
            f2b_status="${C_GREEN}运行中${C_RESET} 总封禁=${total_banned} (${active_jails}个Jail在线)${jail_summary}"
        else
            f2b_status="${C_RED}已停止${C_RESET}"
        fi
    fi

    local edge_status
    if _status_cap host_guard; then edge_status="$(edge_status_summary_line)"; else edge_status="$disabled"; fi

    local komari_status="${C_YELLOW}未安装${C_RESET}"
    if ! _status_cap komari_agent; then
        komari_status="$disabled"
    elif systemctl is-active --quiet komari-agent.service 2>/dev/null; then
        local k_pid k_rss_kb k_mem=""
        k_pid="$(systemctl show -p MainPID --value komari-agent.service 2>/dev/null || echo 0)"
        k_rss_kb="$(ps -o rss= -p "$k_pid" 2>/dev/null | tr -d ' ' || true)"
        if [[ -n "$k_rss_kb" && "$k_rss_kb" =~ ^[0-9]+$ ]] && (( k_rss_kb > 0 )); then
            k_mem=" (RSS: $(awk -v k="$k_rss_kb" 'BEGIN {printf "%.2f MB", k/1024}'))"
        fi
        komari_status="${C_GREEN}运行中${C_RESET}${k_mem}"
    else
        local load_state
        load_state="$(systemctl show -p LoadState --value komari-agent.service 2>/dev/null || true)"
        if [[ "$load_state" == loaded ]]; then
            komari_status="${C_RED}已停止${C_RESET}"
        elif [[ -n "$load_state" && "$load_state" != not-found ]]; then
            komari_status="${C_RED}已停止 (${load_state})${C_RESET}"
        else
            komari_status="${C_YELLOW}未安装${C_RESET}"
        fi
    fi

    echo ""
    printf '%b┌────────────────────────────────────────────────────────────────────┐%b\n' "$C_CYAN" "$C_RESET"
    printf '%b│                   VPS 初始化与安全状态总览                         │%b\n' "$C_CYAN" "$C_RESET"
    printf '%b└────────────────────────────────────────────────────────────────────┘%b\n' "$C_CYAN" "$C_RESET"
    printf '  %-18s : %s\n' "主机模式" "$mode"
    printf '  %-18s : %s %s (%s) | %s | 虚拟化: %s\n' "操作系统" "$OS_ID" "$OS_VERSION_ID" "$OS_CODENAME" "$CPU_ARCH" "$VIRT_TYPE"
    printf '  %-18s : %s | 时区: %s\n' "内核与时区" "$kernel_ver" "$tz_str"
    printf '  %-18s : %s\n' "公网 IPv4 / IPv6" "${PUBLIC_IPV4:-无} / ${PUBLIC_IPV6:-无}"
    printf '  %-18s : %s\n' "运行时间" "$uptime_str"
    printf '  %-18s : %s | Swap: %s\n' "内存与虚拟内存" "$mem_info" "$swap_info"
    printf '  %-18s : %s\n' "根分区磁盘占用" "$disk_info"
    printf '  %-18s : %s\n' "TCP 拥塞控制" "$bbr_status"
    echo "  --------------------------------------------------------------------"
    printf '  %-18s : 端口=%b%s%b | 密码登录=%s | Root策略=%s\n' "SSH 安全策略" "$C_BOLD" "${CURRENT_SSH_PORTS[*]:-$CURRENT_SSH_PORT}" "$C_RESET" "$ssh_pw_auth" "$ssh_root_login"
    if declare -F _ssh_tx_pending >/dev/null && _ssh_tx_pending; then
        printf '  %-18s : %s\n' "SSH 加固事务" "待确认或回滚"
    fi
    _ssh_isolation_status
    printf '  %-18s : %b\n' "${FIREWALL_BACKEND:-ufw} 防火墙" "$ufw_status"
    printf '  %-18s : %b\n' "Fail2ban 防护" "$f2b_status"
    printf '  %-18s : %b\n' "边缘安全 (08-edge)" "$edge_status"
    if declare -F notify_status_summary_line >/dev/null; then
        printf '  %-18s : %s\n' "通知与告警" "$(notify_status_summary_line)"
    fi
    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]] && _status_cap srv; then
        printf '  %-18s : %s\n' "受管业务栈" "${VPSKIT_HOST_STACKS:-无}"
    fi
    printf '  %-18s : %b\n' "Docker 引擎" "$docker_status"
    printf '  %-18s : %b\n' "Komari 探针" "$komari_status"
    echo ""
}

# ==============================================================================
# 深度安全与 /srv 架构合规审计 (vpskit --audit)
# ==============================================================================
_audit_docker_user() {
    local family="$1" rules="$2" detail
    if grep -q "VPSKIT UFW.*-DOCKER\|BEGIN UFW AND DOCKER" "$rules" 2>/dev/null; then
        _audit_pass "IPv${family} Docker 防绕过配置标记已就位 ($rules)"
    else
        _audit_fail "缺失 IPv${family} Docker 防绕过规则 ($rules)"
    fi
    if detail="$("${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/docker_user_audit.py" "$family" 2>&1)"; then
        _audit_pass "IPv${family} 运行态 FORWARD → DOCKER-USER 与网桥拦截已核验"
    else
        _audit_fail "IPv${family} 运行态 DOCKER-USER 核验失败：${detail}"
    fi
}

run_module_security_audit() {
    require_root
    if [[ "${VPSKIT_HOST_PROFILE:-}" == guard-only && "${VPSKIT_HOST_ROOT:-/}" != / ]]; then
        edge_cli --edge-audit
        return
    fi
    log_step "VPS 深度安全与合规审计"
    if declare -F host_profile >/dev/null; then
        printf '  主机模式 %s | 防火墙 %s\n' "$(host_profile)" "${FIREWALL_BACKEND:-ufw}"
    fi

    detect_os
    detect_virt
    detect_ssh_state

    local pass_cnt=0 warn_cnt=0 fail_cnt=0
    _audit_pass() { pass_cnt=$((pass_cnt + 1)); printf '  %b[PASS]%b %s\n' "$C_GREEN" "$C_RESET" "$*"; }
    _audit_warn() { warn_cnt=$((warn_cnt + 1)); printf '  %b[WARN]%b %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
    _audit_fail() { fail_cnt=$((fail_cnt + 1)); printf '  %b[FAIL]%b %s\n' "$C_RED" "$C_RESET" "$*"; }

    _audit_skip() { printf '  [SKIP] %s\n' "$*"; }
    if [[ -f "${VPSKIT_HOST_ROOT:-/}/etc/vpskit/notify.json" ]] && declare -F _notify_py >/dev/null; then
        local notify_audit
        notify_audit="$(_notify_py audit --json 2>/dev/null || true)"
        if [[ -n "$notify_audit" ]]; then
            if grep -q '"config_mode_0600": true\|"config_mode_0600":true' <<<"$notify_audit"; then _audit_pass "通知配置权限已审计"; else _audit_fail "通知配置权限异常"; fi
            if grep -q '"patrol_timer_present": true\|"patrol_timer_present":true' <<<"$notify_audit" && grep -q '"patrol_timer_enabled": true\|"patrol_timer_enabled":true' <<<"$notify_audit"; then _audit_pass "通知巡检定时器已启用"; elif grep -q '"patrol_timer_present": true\|"patrol_timer_present":true' <<<"$notify_audit"; then _audit_warn "通知巡检定时器未启用"; else _audit_warn "通知巡检定时器未安装"; fi
            if grep -q '"pam_hook_present": true\|"pam_hook_present":true' <<<"$notify_audit"; then _audit_pass "SSH 登录提醒 PAM 钩子完整"; else _audit_warn "SSH 登录提醒 PAM 钩子未启用"; fi
            if grep -q '"cloudflare_downgraded": true\|"cloudflare_downgraded":true' <<<"$notify_audit"; then _audit_warn "Cloudflare DNS 当前处于降级状态"; fi
        fi
    fi
    if declare -F host_is_managed_manifest >/dev/null && host_is_managed_manifest; then
        _audit_pass "host.json 结构、依赖与权限已核验"
    fi

    # 1. SSH 安全基线审计
    local ssh_pw
    ssh_pw="$(sshd -T 2>/dev/null | awk '/^passwordauthentication / {print $2; exit}' || echo "unknown")"
    if [[ "$ssh_pw" == "no" ]]; then
        _audit_pass "SSH 密码登录已彻底关闭 (PasswordAuthentication=no)"
    else
        _audit_fail "SSH 密码登录未关闭 (当前=${ssh_pw})，存在暴力破解风险！"
    fi

    if [[ " ${CURRENT_SSH_PORTS[*]:-${CURRENT_SSH_PORT:-22}} " != *" 22 "* ]]; then
        _audit_pass "当前 SSH 端口为 ${CURRENT_SSH_PORTS[*]:-$CURRENT_SSH_PORT}/tcp"
    else
        _audit_warn "SSH 仍在使用默认 22 端口"
    fi

    if declare -F _ssh_tx_pending >/dev/null && _ssh_tx_pending; then
        _audit_warn "SSH 加固事务待确认或回滚，可执行 vpskit --ssh-rollback。"
    fi

    _audit_ssh_isolation
    _audit_directory_kernel_security

    # 2. UFW 与 IPv4/IPv6 DOCKER-USER 双栈防绕过审计
    local ufw_out="" active=false
    local wan_zones="" zone port scope
    if ! _status_cap firewall && [[ "${VPSKIT_HOST_MODE:-}" != orphaned-guard ]]; then
        _audit_skip "防火墙未纳管"
    elif [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        if os_firewall_is_active; then
            _audit_pass "firewalld 防火墙处于激活状态"
            active=true
            if wan_zones="$(os_firewalld_wan_zones)"; then
                local -a zone_args
                for zone in $wan_zones; do
                    for port in "${CURRENT_SSH_PORTS[@]:-${CURRENT_SSH_PORT:-22}}"; do
                        for scope in runtime permanent; do
                            zone_args=("--zone=$zone")
                            [[ "$scope" != permanent ]] || zone_args+=(--permanent)
                            if firewall-cmd "${zone_args[@]}" --query-port="$port/tcp" >/dev/null 2>&1 ||
                                { [[ "$port" == 22 ]] &&
                                  firewall-cmd "${zone_args[@]}" --query-service=ssh >/dev/null 2>&1; }; then
                                _audit_pass "firewalld $zone ($scope) 已放行 SSH $port/tcp"
                            else
                                _audit_fail "firewalld $zone ($scope) 缺少 SSH $port/tcp 放行规则"
                            fi
                        done
                    done
                done
            else
                _audit_fail "无法识别 firewalld 公网接口所属 zone"
            fi
            local denied
            denied="$(firewall-cmd --get-log-denied 2>/dev/null)" || denied=未知
            if [[ "$denied" == all || "$denied" == unicast ]]; then
                _audit_pass "firewalld LogDenied=${denied}"
            elif _status_cap host_guard; then
                _audit_fail "firewalld LogDenied=${denied}，Host-Guard 需要 unicast 或 all（可通过防护升级恢复）"
            fi
        else
            _audit_fail "firewalld 防火墙未启用！"
        fi
    elif command -v ufw >/dev/null && ufw_out="$(LC_ALL=C ufw status 2>/dev/null)" &&
        grep -q '^Status: active$' <<< "$ufw_out"; then
        _audit_pass "UFW 防火墙处于激活状态"
        active=true
    else
        _audit_fail "UFW 防火墙未启用！"
    fi
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        if [[ "${SELINUX_MODE:-disabled}" == enforcing ]]; then
            _audit_pass "SELinux Enforcing"
            for port in "${CURRENT_SSH_PORTS[@]:-${CURRENT_SSH_PORT:-22}}"; do
                [[ "$port" != 22 ]] || continue
                if os_selinux_check_ssh_port "$port"; then
                    _audit_pass "SELinux ssh_port_t 已覆盖 ${port}/tcp"
                else
                    _audit_fail "无法确认 SELinux ssh_port_t 已覆盖 ${port}/tcp（semanage port -l）"
                fi
            done
        else
            _audit_warn "SELinux 当前模式为 ${SELINUX_MODE:-disabled}"
        fi
    fi
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]] && ! _status_cap docker_firewall; then
        if systemctl is-active --quiet docker 2>/dev/null || pgrep -x dockerd >/dev/null 2>&1 ||
            { command -v docker >/dev/null && docker info >/dev/null 2>&1; }; then
            _audit_warn "检测到运行中的未纳管 Docker，请核验 firewalld + Docker 转发隔离与公网端口。"
        elif [[ "${VPSKIT_HOST_PROFILE:-}" != guard-only ]]; then
            _audit_skip "DOCKER-USER 未启用（按当前模式）"
        fi
    elif [[ "${VPSKIT_HOST_PROFILE:-}" == guard-only ]] && ! _status_cap docker_firewall; then
        _audit_skip "DOCKER-USER 未纳管"
    elif ! _status_cap docker_firewall; then
        if systemctl is-active --quiet docker 2>/dev/null || pgrep -x dockerd >/dev/null 2>&1 ||
            { command -v docker >/dev/null && docker info >/dev/null 2>&1; }; then
            _audit_warn "检测到运行中的未纳管 Docker，请核查公网端口及防火墙绕过风险。"
        else
            _audit_skip "DOCKER-USER 未启用（按当前模式）"
        fi
    elif [[ "$active" == true ]]; then
        if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
            local docker_zones_ok=true
            [[ -n "$wan_zones" ]] || docker_zones_ok=false
            for zone in $wan_zones; do
                if ! firewall-cmd --policy=vpskit-docker --query-ingress-zone="$zone" >/dev/null 2>&1; then
                    docker_zones_ok=false
                fi
            done
            if [[ "$docker_zones_ok" == true ]] &&
                firewall-cmd --policy=vpskit-docker --query-egress-zone=docker >/dev/null 2>&1 &&
                firewall-cmd --permanent --policy=vpskit-docker --get-target 2>/dev/null | grep -qx DROP; then
                _audit_pass "firewalld Docker 转发保护已激活"
            else
                _audit_fail "firewalld Docker 转发保护缺失"
            fi
        else
            _audit_docker_user 4 /etc/ufw/after.rules
            _audit_docker_user 6 /etc/ufw/after6.rules
        fi
    fi

    # 3. 野生非预期监听进程扫描（自动发现如 iperf3 *:5201 等遗留服务）
    if command -v ss >/dev/null 2>&1; then
        local stray_procs=""
        stray_procs="$(ss -tulnp 2>/dev/null | tail -n +2 | grep -vE '127\.0\.0\.|\[::1\]|%tailscale0|100\.' | \
            grep -vE '"(sshd|docker-proxy|tailscaled|systemd-resolve|chronyd|dhclient|NetworkManager)"' || true)"
        if [[ -z "$stray_procs" ]]; then
            _audit_pass "非回环公网监听进程纯净（无未知野生进程监听）"
        else
            _audit_warn "发现非标准后台进程监听非回环地址（如不用建议停用）："
            sed 's/^/         /' <<< "$stray_procs"
        fi
    fi

    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]] && _status_cap srv; then
        if _srv_state audit "$SRV_ROOT" "$VPSKIT_HOST_STACKS"; then
            _audit_pass "受管栈、端口与 stack-manifest.json 声明一致"
        else
            _audit_warn "业务栈清单缺失或不一致，请核查 --stacks list 和 --init-srv。"
        fi
        if stack_enabled 01-npmplus && ! stack_enabled 02-s-ui && ! edge_managed &&
            docker ps --format '{{.Names}}' 2>/dev/null | grep -qx npmplus; then
            PYTHONPATH="$VPSKIT_ROOT/lib" "${VPSKIT_PYTHON:-python3}" -B -c '
from pathlib import Path
from edge_runtime import Edge
import sys
try:
    Edge(Path(sys.argv[1])).audit_sui_trust()
except (OSError, RuntimeError, ValueError) as exc:
    sys.exit(str(exc))' "${VPSKIT_HOST_ROOT:-/}" || _audit_fail "请检查 NPMplus Proxy Host 的 Advanced 残留放行。"
        fi
    fi

    # 4. /srv 架构边界、后台管理口隐身与固定内网 IP 核查
    if _status_srv && [[ -f "/srv/ops/ports.env" ]]; then
        _srv_load_ports "/srv/ops/ports.env" || _audit_warn "无法安全读取 /srv 端口档案。"

        local leaked_admin=()
        local p
        for p in "${DOCKGE_PORT:-}" "${NPM_ADMIN_PORT:-}" "${SUI_PANEL_PORT:-}" "${CPA_ADMIN_PORT:-}" "${CPA_KEEPER_PORT:-}" "${FB_PORT:-}"; do
            [[ -z "$p" ]] && continue
            if grep -qE "(^|[[:space:]])${p}/tcp[[:space:]]+ALLOW" <<< "$ufw_out"; then
                leaked_admin+=("$p")
            fi
        done
        if [[ "${#leaked_admin[@]}" -eq 0 ]]; then
            _audit_pass "未发现显式 UFW 后台放行；仍需核对双栈 Docker 发布及 WAN 原始目的拦截"
        else
            _audit_fail "以下管理后台端口被误放行到公网 UFW: ${leaked_admin[*]}"
        fi

        # 检查运行中核心容器的固定内网 IP 与 08-warp 公网零暴露
        if command -v docker >/dev/null 2>&1; then
            local admin_bindings
            if admin_bindings="$("${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/srv_admin_bind.py" audit 2>&1)"; then
                if [[ -n "$admin_bindings" ]]; then
                    _audit_pass "$admin_bindings"
                fi
            else
                _audit_fail "管理栈端口绑定核验失败：${admin_bindings}"
            fi
            if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'warp'; then
                local warp_ports
                warp_ports="$(docker port warp 2>/dev/null || true)"
                if grep -q '0\.0\.0\.0:\|:::' <<< "$warp_ports"; then
                    _audit_fail "08-warp 代理端口被暴露到了公网 (${warp_ports})！"
                else
                    _audit_pass "08-warp 严格绑定本地回环与 net_core 内网，零公网暴露"
                fi
            fi

            if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa-session-collector'; then
                local col_ports col_nets
                col_ports="$(docker port cpa-session-collector 2>/dev/null || true)"
                col_nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' cpa-session-collector 2>/dev/null || true)"
                if [[ -n "$col_ports" ]] || grep -qw 'net_core' <<< "$col_nets"; then
                    _audit_fail "cpa-session-collector 突破了私有网桥隔离 (ports=${col_ports:-none}, nets=${col_nets})"
                else
                    _audit_pass "cpa-session-collector 严格限制于 net_cpa_internal 私有网桥且零端口暴露"
                fi
            fi

            if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'subboost'; then
                local sb_ports
                sb_ports="$(docker port subboost 2>/dev/null || true)"
                if grep -q '0\.0\.0\.0:\|:::' <<< "$sb_ports"; then
                    _audit_fail "09-subboost 容器端口被直接暴露到了公网 (${sb_ports})！"
                else
                    _audit_pass "09-subboost 严格绑定本地回环与 net_core 内网，由 NPMplus 统一承载 HTTPS"
                fi
            fi

            if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'smtp-relay'; then
                local smtp_ports smtp_nets
                smtp_ports="$(docker port smtp-relay 2>/dev/null || true)"
                smtp_nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' smtp-relay 2>/dev/null || true)"
                if grep -q '0\.0\.0\.0:\|:::' <<< "$smtp_ports" || ! grep -qw 'net_core' <<< "$smtp_nets"; then
                    _audit_fail "10-smtp-relay 端口或网络边界不安全 (ports=${smtp_ports:-none}, nets=${smtp_nets:-none})！"
                else
                    _audit_pass "10-smtp-relay 严格绑定本地回环并接入 net_core，零公网暴露"
                fi
            fi

            local sb_internal
            for sb_internal in subboost-db subboost-cron; do
                if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$sb_internal"; then
                    local sbi_ports sbi_nets
                    sbi_ports="$(docker port "$sb_internal" 2>/dev/null || true)"
                    sbi_nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$sb_internal" 2>/dev/null || true)"
                    if [[ -n "$sbi_ports" ]] || grep -qw 'net_core' <<< "$sbi_nets"; then
                        _audit_fail "${sb_internal} 突破了栈内私有网桥隔离 (ports=${sbi_ports:-none}, nets=${sbi_nets})"
                    else
                        _audit_pass "${sb_internal} 严格隔离于 net_subboost_internal 内部网桥且零端口暴露"
                    fi
                fi
            done

            local cname expected_ip actual_ip
            for item in "npmplus:${NPM_NET_IP:-}" "s-ui:${SUI_NET_IP:-}" "warp:${WARP_NET_IP:-}"; do
                cname="${item%%:*}"
                expected_ip="${item#*:}"
                [[ -z "$expected_ip" ]] && continue
                if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$cname"; then
                    actual_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$cname" 2>/dev/null || true)"
                    if [[ "$actual_ip" == "$expected_ip" ]]; then
                        _audit_pass "容器 ${cname} 固定内网 IP 校验一致 (${actual_ip})"
                    else
                        _audit_warn "容器 ${cname} 当前内网 IP (${actual_ip}) 与档案预期 (${expected_ip}) 不一致"
                    fi
                fi
            done
        fi

        # 5. 机密文件 0600 最小权限与 CPA 只读插件防篡改核查
        local bad_perms=() f mode
        shopt -s nullglob
        for f in /srv/ops/stack-manifest.json /srv/ops/ports.env /srv/README.md /srv/ops/source-whitelist.conf /srv/ops/source-blacklist.conf /srv/ops/geo-deny-countries.conf /srv/ops/edge.json /srv/ops/Country.mmdb /srv/ops/nginx-snippets/*.conf /srv/ops/s-ui-snippets/*.json /srv/stacks/*/.env /srv/data/cpa/config.yaml; do
            [[ ! -e "$f" ]] && continue
            mode="$(stat -c '%a' "$f" 2>/dev/null || echo "")"
            [[ "$mode" != "600" ]] && bad_perms+=("${f}(${mode})")
        done
        shopt -u nullglob
        if [[ "${#bad_perms[@]}" -eq 0 ]]; then
            _audit_pass "全部 /srv 机密配置、片段与 .env 权限严格锁定为 0600"
        else
            _audit_fail "发现非 0600 权限的敏感文件: ${bad_perms[*]}"
        fi

        if [[ -d "/srv/data/cpa/plugins" ]]; then
            local p_owner p_writable
            p_owner="$(stat -c '%u:%g' /srv/data/cpa/plugins 2>/dev/null || echo "")"
            p_writable="$(find /srv/data/cpa/plugins \( -not -user root -o -perm /022 \) -print -quit 2>/dev/null || true)"
            if [[ "$p_owner" == "0:20030" && -z "$p_writable" ]]; then
                _audit_pass "03-cpa 原生插件目录严格锁死 root:20030 只读防篡改边界"
            else
                _audit_fail "03-cpa 插件目录存在非 root 属主或组/全局写权限 (${p_owner}, 违规项: ${p_writable:-无})"
            fi

            local has_guard="" has_legacy_cfm=""
            has_guard="$(find /srv/data/cpa/plugins/linux -maxdepth 2 -type f -name 'codex-quota-guard*.so' -print -quit 2>/dev/null || true)"
            has_legacy_cfm="$(find /srv/data/cpa/plugins/linux -maxdepth 2 -type f -name 'codex-fleet-manager*.so' -print -quit 2>/dev/null || true)"
            if [[ -n "$has_guard" ]] && declare -F _srv_cpa_running_version >/dev/null; then
                local cpa_ver=""
                cpa_ver="$(_srv_cpa_running_version)"
                if [[ -n "$cpa_ver" ]]; then
                    if _srv_cpa_version_lt "$cpa_ver" "8.1.18"; then
                        _audit_warn "03-cpa 运行版本 (v${cpa_ver}) 低于 v8.1.18，codex-quota-guard (Schema 12) 将无法加载；请执行 sudo vpskit --cpa-plugins --pull"
                    else
                        _audit_pass "03-cpa 运行版本 (v${cpa_ver}) 满足 codex-quota-guard (Schema 12) 要求"
                    fi
                fi
            elif [[ -n "$has_legacy_cfm" ]]; then
                _audit_warn "03-cpa 仍在使用已退场的 codex-fleet-manager，建议执行 sudo vpskit --cpa-plugins --pull 升级为 codex-quota-guard 硬保护"
            fi
        fi
    fi

    if [[ "${VPSKIT_HOST_PROFILE:-}" == guard-only || "${VPSKIT_HOST_MODE:-}" == orphaned-guard ]]; then
        edge_cli --edge-audit && _audit_pass "独立 Guard 配置和防护检查" || _audit_fail "独立 Guard 审计失败"
    elif _status_cap web_edge && edge_managed; then
        edge_cli --edge-audit || _audit_fail "边缘运行态审计未通过"
        if systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
            _audit_pass "准实时双轨自动黑名单定时器 (vpskit-blacklist-auto.timer) 已启用"
        else
            _audit_warn "自动黑名单定时器 (vpskit-blacklist-auto.timer) 未启用，建议在访问控制菜单开启或执行 --edge-upgrade"
        fi
    fi

    # 6. Fail2ban 规则与转发链动作核查
    local host_root="${VPSKIT_HOST_ROOT:-/}"
    if _status_cap web_edge && [[ -f "${host_root%/}/etc/systemd/system/vpskit-shield.service" || -e "${host_root%/}/etc/vpskit-shield/proxy.env" ]]; then
        if _status_cap shield; then
            shield_cli audit && _audit_pass "VPSKit Shield 服务权限与审计链核验通过" \
                || _audit_fail "VPSKit Shield 服务权限或审计链异常"
        elif [[ "${VPSKIT_HOST_MODE:-}" == managed ]]; then
            _audit_warn "当前模式已禁用 Shield，检测到历史残留 proxy.env 或 vpskit-shield.service，请手工核查。"
        fi
    fi
    if ! _status_cap fail2ban && [[ "${VPSKIT_HOST_MODE:-}" != orphaned-guard ]]; then
        _audit_skip "Fail2ban 未纳管"
    elif command -v fail2ban-client >/dev/null 2>&1 && systemctl is-active --quiet fail2ban 2>/dev/null; then
        _audit_pass "Fail2ban 入侵防御守护进程运行正常"
        _audit_ssh_fail2ban_whitelist
        if _status_cap web_edge && ! edge_managed && [[ -f /etc/fail2ban/jail.d/10-vpskit-npmplus.local ]]; then
            if grep -q "banaction = vpskit-ufw-docker" /etc/fail2ban/jail.d/10-vpskit-npmplus.local 2>/dev/null; then
                _audit_pass "[npmplus-scan] 已采用转发链精准封禁动作 (vpskit-ufw-docker)，真封 443 且不误锁 SSH"
            else
                _audit_warn "[npmplus-scan] 仍在使用旧版 ufw 动作（请参照 docs/edge-manual-migration.md 盘点并迁移）"
            fi
        fi
    else
        _audit_warn "Fail2ban 未运行"
    fi

    _audit_ssh_port_consistency
    if systemctl is-active --quiet crowdsec 2>/dev/null || systemctl is-active --quiet crowdsec-firewall-bouncer 2>/dev/null ||
       (command -v nft >/dev/null 2>&1 && nft list tables 2>/dev/null | grep -qi crowdsec); then
        _audit_warn "检测到外部 CrowdSec 服务或 nft 表，可能与 VPSKit 封禁规则冲突"
    fi

    # 7. DNS 隔离、本机主机名映射与 WARP 内存上限
    _audit_dns_hostname_warp

    echo "  --------------------------------------------------------------------"
    printf '  审计汇总: %bPASS=%d%b | %bWARN=%d%b | %bFAIL=%d%b\n\n' \
        "$C_GREEN" "$pass_cnt" "$C_RESET" "$C_YELLOW" "$warn_cnt" "$C_RESET" "$C_RED" "$fail_cnt" "$C_RESET"
    if (( fail_cnt > 0 )); then
        return 1
    fi
}

_audit_ssh_port_consistency() {
    local duplicate unexpected effective active socket
    duplicate="$(awk 'tolower($1)=="port" && $0 !~ /^[[:space:]]*#/ {print FILENAME ":" FNR ":" $0}' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null |
        grep -v '/00-vpskit-hardening.conf:' | sort -u || true)"
    [[ -z "$duplicate" ]] && _audit_pass "SSH 主配置与非受管 drop-in 无重复活动 Port" || _audit_warn "检测到非受管 SSH 配置中的活动 Port 行: $duplicate"
    effective="$(sshd -T 2>/dev/null | awk '$1=="port" {print $2}' | sort -n -u | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)"
    active="$(ss -H -tlnp 2>/dev/null | awk '/sshd/ {sub(/.*:/, "", $4); print $4}' | sort -n -u | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)"
    [[ -z "$effective" || "$effective" == "$active" ]] && _audit_pass "sshd -T 端口集合与活动监听一致" || _audit_warn "sshd -T 端口=${effective:-unknown}，活动监听=${active:-unknown}"
    if systemctl is-active --quiet ssh.socket 2>/dev/null && systemctl is-active --quiet ssh.service 2>/dev/null; then
        _audit_warn "ssh.socket 与 ssh.service 同时运行，可能产生重复监听"
    fi
}

_audit_dns_hostname_warp() {
    local daemon_file="${DOCKER_DAEMON_JSON_FILE:-/etc/docker/daemon.json}"
    if [[ "${VPSKIT_HOST_PROFILE:-}" == guard-only ]]; then
        _audit_skip "容器网络未纳管"
    elif ! _status_cap docker && ! command -v docker >/dev/null; then
        _audit_skip "Docker 未安装，跳过 DNS 配置"
    elif ! command -v jq >/dev/null; then
        _audit_warn "未安装 jq，无法检查 ${daemon_file} 的 DNS 配置"
    elif jq -e '.dns | type == "array" and length > 0' "$daemon_file" >/dev/null 2>&1; then
        _audit_pass "Docker 已在 ${daemon_file} 配置 DNS 服务器"
    else
        _audit_warn "${daemon_file} 缺少有效的非空 dns 数组"
    fi

    local name hosts_file="${HOSTS_FILE:-/etc/hosts}"
    if name="$(_current_short_hostname)" && _hosts_maps_hostname "$hosts_file" "$name"; then
        _audit_pass "${hosts_file} 已映射本机短主机名 ${name}"
    else
        _audit_warn "${hosts_file} 缺少有效的本机短主机名映射（${name:-未知}）"
    fi

    _status_cap docker || return 0
    local timer=vpskit-warp-restart.timer
    local unit=/etc/systemd/system/vpskit-warp-restart
    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]] && ! stack_enabled 08-warp; then
        if [[ -e "$unit.timer" || -e "$unit.service" ]]; then _audit_warn "08-warp 已停用，仍存在维护单元。"; fi
    elif _status_srv && [[ ${WARP_RESTART_CALENDAR+x} && -z "$WARP_RESTART_CALENDAR" ]]; then
        if [[ -e "${unit}.timer" || -L "${unit}.timer" || -e "${unit}.service" || -L "${unit}.service" ]] ||
            systemctl is-enabled --quiet "$timer" 2>/dev/null || systemctl is-active --quiet "$timer" 2>/dev/null; then
            _audit_fail "WARP_RESTART_CALENDAR 为空，但 WARP 维护单元仍存在或正在运行，请重新应用 srv 配置"
        else
            _audit_pass "WARP 维护定时器已按配置停用"
        fi
    fi

    local corp_dns running container resolv_path warp_running=false
    local affected=() unreadable=()
    corp_dns="$(_tailscale_corp_dns)" || corp_dns=""
    command -v docker >/dev/null || return 0
    if ! running="$(docker ps --format '{{.Names}}' 2>/dev/null)"; then
        _audit_warn "无法列出运行中的 Docker 容器，跳过容器 DNS 与 WARP 检查"
        return 0
    fi
    while IFS= read -r container; do
        [[ -n "$container" ]] || continue
        [[ "$container" == warp ]] && warp_running=true
        if ! resolv_path="$(docker inspect --format '{{.ResolvConfPath}}' "$container" 2>/dev/null)" || [[ ! -f "$resolv_path" || ! -r "$resolv_path" ]]; then
            unreadable+=("$container")
        elif grep -Eq '(^|[^0-9.])100\.100\.100\.100([^0-9.]|$)' "$resolv_path" 2>/dev/null; then
            affected+=("$container")
        elif (( $? > 1 )); then
            unreadable+=("$container")
        fi
    done <<< "$running"

    if (( ${#unreadable[@]} )); then
        _audit_warn "无法读取以下容器的 ResolvConfPath: ${unreadable[*]}"
    fi
    if (( ${#affected[@]} )); then
        if [[ "$corp_dns" == false ]]; then
            _audit_fail "CorpDNS=false，容器 ${affected[*]} 仍引用 100.100.100.100。确认 Docker DNS 配置后执行 sudo docker restart ${affected[*]}"
        else
            _audit_warn "CorpDNS=${corp_dns:-unknown}，容器 ${affected[*]} 引用了 100.100.100.100"
        fi
    elif (( ${#unreadable[@]} == 0 )); then
        _audit_pass "运行中的容器均未引用 100.100.100.100（CorpDNS=${corp_dns:-unknown}）"
    fi

    _status_srv && [[ "$warp_running" == true ]] || return 0
    if declare -F stack_enabled >/dev/null && ! stack_enabled 08-warp; then return 0; fi
    local memory
    memory="$(docker inspect --format '{{.HostConfig.Memory}}' warp 2>/dev/null)" || memory=""
    if [[ "$memory" =~ ^[0-9]+$ ]] && (( memory > 0 )); then
        _audit_pass "warp 内存上限为 $((memory / 1024 / 1024)) MiB"
    elif [[ "$memory" == 0 ]]; then
        _audit_warn "warp 未设置内存上限"
    else
        _audit_warn "无法读取 warp 内存上限"
    fi
    if [[ -n "${WARP_RESTART_CALENDAR-default}" ]] && systemctl show-environment >/dev/null 2>&1; then
        if systemctl is-enabled --quiet "$timer" 2>/dev/null; then
            _audit_pass "vpskit-warp-restart.timer 已启用"
        else
            _audit_warn "vpskit-warp-restart.timer 未启用"
        fi
    fi
}

_ssh_installed_jump_user() {
    awk 'tolower($1) == "match" {exit} tolower($1) == "allowusers" {print $2; exit}' \
        /etc/ssh/sshd_config.d/00-vpskit-hardening.conf 2>/dev/null || true
}

_ssh_su_group() {
    awk '/^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel[.]so/ {
        for (i=4; i<=NF; i++) if ($i ~ /^group=/) {sub(/^group=/, "", $i); print $i; exit}
    }' /etc/pam.d/su 2>/dev/null || true
}

_ssh_effective() {
    sshd -T -C "user=$1,addr=$2,host=vpskit-audit" 2>/dev/null
}

_ssh_isolation_status() {
    local user group rescue public root_ts root_public
    user="$(_ssh_installed_jump_user)"; group="$(_ssh_su_group)"
    rescue="$(_ssh_effective root 100.64.0.1 || true)"
    public="$(_ssh_effective root 198.51.100.1 || true)"
    root_ts="$(awk '$1 == "permitrootlogin" {print $2}' <<< "$rescue")"
    root_public="$(awk '$1 == "permitrootlogin" {print $2}' <<< "$public")"
    printf '  SSH 专用用户       : %s\n' "${user:-未配置}"
    printf '  Tailscale/回环救援 : root=%s | 公网 root=%s（还受 AllowUsers 限制）\n' "${root_ts:-unknown}" "${root_public:-unknown}"
    printf '  PAM su 授权组      : %s (pam_wheel use_uid)\n' "${group:-未配置}"
}

_audit_ssh_isolation() {
    _ssh_isolation_status
    local user group public allow expected rescue addr effective root_policy groups member gid
    user="$(_ssh_installed_jump_user)"; group="$(_ssh_su_group)"
    public="$(_ssh_effective root 198.51.100.1 || true)"
    root_policy="$(awk '$1 == "permitrootlogin" {print $2}' <<< "$public")"
    if [[ "$root_policy" == no ]]; then
        _audit_pass "公网 PermitRootLogin=no"
    else
        _audit_warn "公网 PermitRootLogin=${root_policy:-unknown}（可能为显式覆盖）；必须由 AllowUsers 限制"
    fi
    allow="$(printf '%s\n' "$public" | _ssh_effective_allowusers)"
    expected="$user root@100.64.0.0/10 root@fd7a:115c:a1e0::/48 root@127.0.0.1 root@::1"
    rescue=false
    if [[ -n "$user" && "$allow" == "$expected" ]]; then
        rescue=true
        _audit_pass "AllowUsers 仅允许 ${user} 与 Tailscale/回环 root"
        local rescue_keys=/root/.ssh/authorized_keys
        if _ssh_root_rescue_path_safe "$rescue_keys" && [[ -s "$rescue_keys" ]] &&
           _validate_pubkey_content "$(cat -- "$rescue_keys")"; then
            _audit_pass "root 救援公钥文件权限与公钥格式有效"
        else
            _audit_fail "root 救援已启用，但 /root/.ssh/authorized_keys 缺失、权限不安全或无有效公钥"
        fi
    elif [[ -n "$user" && "$allow" == "$user" ]]; then
        _audit_pass "AllowUsers 仅允许 ${user}，root 救援关闭"
    else
        _audit_fail "AllowUsers 不符合专用用户隔离策略: ${allow:-未设置}"
    fi
    for addr in 100.64.0.1 fd7a:115c:a1e0::1 127.0.0.1 ::1; do
        effective="$(_ssh_effective root "$addr" || true)"
        root_policy="$(awk '$1 == "permitrootlogin" {print $2}' <<< "$effective")"
        if [[ "$rescue" == true && "$root_policy" != prohibit-password && "$root_policy" != without-password ]]; then
            _audit_fail "root 救援 ${addr} 未采用仅密钥策略: ${root_policy:-unknown}"
        fi
    done
    if [[ -n "$user" ]] && id "$user" >/dev/null 2>&1; then
        groups="$(id -nG "$user")"
        if [[ "$(id -u "$user")" == 0 || " $groups " =~ [[:space:]](sudo|docker|adm|systemd-journal|wheel)[[:space:]] ]]; then
            _audit_fail "SSH 用户 ${user} 具有特权身份或组: ${groups}"
        else
            _audit_pass "SSH 专用用户 ${user} 无 sudo/docker/adm/systemd-journal/wheel 组权限"
        fi
        [[ ! -e "/etc/sudoers.d/90-vpskit-${user}" ]] || _audit_fail "SSH 用户遗留受管 sudoers 授权"
    else
        _audit_fail "SSH 专用用户不存在"
    fi
    local rendered
    rendered="$(mktemp)"
    if [[ -n "$group" ]] && _render_su_pam "$group" < /etc/pam.d/su > "$rendered" && cmp -s "$rendered" /etc/pam.d/su; then
        member="$(getent group "$group" | cut -d: -f4 || true)"
        gid="$(getent group "$group" | cut -d: -f3 || true)"
        if [[ -n "$user" && "$member" == "$user" && -n "$gid" ]] && ! getent passwd | awk -F: -v gid="$gid" -v user="$user" '$4 == gid && $1 != user {bad=1} END {exit !bad}'; then
            _audit_pass "pam_rootok 后仅允许 ${group} (${user}) 使用 su"
        else
            _audit_fail "su 授权组成员不符合唯一 SSH 用户策略"
        fi
    else
        _audit_fail "PAM su 缺少紧随 pam_rootok 的 pam_wheel required use_uid 规则"
    fi
    rm -f "$rendered"
    [[ "$(passwd -S root 2>/dev/null | awk '{print $2}')" =~ ^P(S)?$ ]] || _audit_fail "root 密码锁定或未设置，su - 不可用"
}

_audit_directory_kernel_security() {
    local path expected actual key value
    while read -r path expected; do
        if [[ "$path" == /srv* ]] && ! _status_srv; then continue; fi
        [[ -e "$path" ]] || { _audit_warn "尚未创建 ${path}"; continue; }
        actual="$(stat -c '%a:%U:%G' "$path")"
        if [[ "$actual" == "$expected" ]]; then
            _audit_pass "${path} ${actual}"
        else
            _audit_fail "${path} 权限 ${actual}，预期 ${expected}"
        fi
    done <<'EOF'
/root 700:root:root
/opt/vps-init-kit 700:root:root
/var/backups/vps-init-kit 700:root:root
/var/log/vps-init-kit.log 600:root:root
/srv 750:root:root
/srv/stacks 750:root:root
/srv/data 750:root:root
/srv/logs 750:root:adm
/srv/ops 700:root:root
EOF
    if [[ "${IS_CONTAINER:-false}" == true ]]; then
        _audit_warn "容器环境：内核与 hidepid 由宿主管理"
        return 0
    fi
    for key in kernel.dmesg_restrict=1 kernel.kptr_restrict=2 fs.protected_hardlinks=1 fs.protected_symlinks=1 fs.suid_dumpable=0; do
        value="$(sysctl -n "${key%=*}" 2>/dev/null || true)"
        if [[ "$value" == "${key#*=}" ]]; then
            _audit_pass "$key"
        else
            _audit_fail "${key%=*}=${value:-unknown}，预期 ${key#*=}"
        fi
    done
    if findmnt -n -o OPTIONS /proc | grep -qE '(^|,)hidepid=(2|invisible)(,|$)'; then
        _audit_pass "/proc hidepid=2 生效"
    else
        _audit_fail "/proc hidepid=2 未生效"
    fi
    if awk '$1 !~ /^#/ && $2 == "/proc" && $3 == "proc" && $4 ~ /(^|,)hidepid=2(,|$)/ {ok=1} END {exit !ok}' /etc/fstab; then
        _audit_pass "/proc hidepid=2 已持久化"
    else
        _audit_warn "/proc hidepid=2 未写入 fstab"
    fi
}

_audit_ssh_fail2ban_whitelist() {
    local expected actual missing
    if ! expected="$(_firewall_ssh_ignore_ips)"; then
        _audit_fail "无法解析 SSH Fail2ban 白名单"
        return
    fi
    if ! actual="$(fail2ban-client get sshd ignoreip 2>/dev/null)"; then
        _audit_fail "无法查询 sshd jail 的实际 ignoreip"
        return
    fi
    # Compare network coverage, accepting canonical host/CIDR and wider rescue nets.
    missing="$("${VPSKIT_PYTHON:-python3}" - "$expected" "$actual" <<'PY'
import ipaddress as ip
import re
import sys
nets = []
for token in re.split(r"[\s,'\[\]]+", sys.argv[2]):
    try:
        nets.append(ip.ip_network(token))
    except ValueError:
        pass
for token in sys.argv[1].split():
    wanted = ip.ip_network(token)
    if not any(wanted.version == net.version and wanted.subnet_of(net) for net in nets):
        print(token)
PY
)"
    if [[ -z "$missing" ]]; then
        _audit_pass "sshd ignoreip 覆盖救援地址、有效白名单与缓存 DDNS"
    else
        _audit_fail "sshd ignoreip 缺少: ${missing//$'\n'/ }（重新运行 firewall 模块同步）"
    fi
    if (edge_managed && grep -qE '^mode[[:space:]]*=[[:space:]]*aggressive[[:space:]]*$' /etc/fail2ban/jail.d/99-vpskit-edge.local 2>/dev/null) || \
       grep -qE '^mode[[:space:]]*=[[:space:]]*aggressive[[:space:]]*$' /etc/fail2ban/jail.d/00-vpskit-sshd.local 2>/dev/null; then
        _audit_pass "sshd jail 配置 aggressive 探测封禁"
    else
        _audit_fail "sshd jail 未配置 aggressive 模式"
    fi
}

# ==============================================================================
# 实时入站请求与安全事件监控 (vpskit --live)
# 仅从进入时刻起捕获新事件 (-n 0 / --tail 0)，覆盖 SSH / NPMplus / s-ui /
# Fail2ban / 防火墙 / CPA / DERP 及可选 Docker 容器，自动脱敏凭据。
# ==============================================================================
live_inbound_run() {
    require_root
    command -v "${VPSKIT_PYTHON:-python3}" >/dev/null 2>&1 || die "实时入站监控需要 Python 3.10+。"
    if ! _status_cap web_edge && [[ " $* " != *" --sources "* ]]; then
        set -- --sources ssh,f2b,fw "$@"
    fi
    "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/live_inbound.py" "$@"
}

live_inbound_menu() {
    require_root
    command -v "${VPSKIT_PYTHON:-python3}" >/dev/null 2>&1 || die "实时入站监控需要 Python 3.10+。"
    if ! _status_cap web_edge; then
        live_inbound_run --sources ssh,f2b,fw || true
        return 0
    fi
    while true; do
        ui_screen_header "主菜单 > 实时监控" \
            "从进入时刻起捕获新事件，不回放历史；核心来源按已启用业务栈筛选，按 q 或 Ctrl+C 返回。" \
            "vpskit --live [sources] [--deny-only] [--whitelist-only] [--ip <IP>]"
        if _status_cap shield; then
            printf '  %b[1]%b 核心入站实时流（Web 入口：Shield → 实时访问）\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[1]%b 核心入站实时流\n' "$C_GREEN" "$C_RESET"
        fi
        printf '  %b[2]%b 仅看拦截与异常\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[3]%b Web 与全部容器实时流\n' "$C_CYAN" "$C_RESET"
        printf '  %b[4]%b 追踪指定 IP / 关键字\n' "$C_CYAN" "$C_RESET"
        printf '  %b[5]%b 自定义监听来源\n' "$C_CYAN" "$C_RESET"
        printf '  %b[6]%b 核心入站实时流 · 只看白名单\n' "$C_CYAN" "$C_RESET"
        printf '  %b[0]%b 返回上级\n' "$C_RED" "$C_RESET"
        echo ""
        local v_choice="" custom_src="" target_ip=""
        prompt_input "请选择操作" "0" v_choice
        case "$v_choice" in
            1) live_inbound_run || true ;;
            2) live_inbound_run --deny-only || true ;;
            3) live_inbound_run --sources all || true ;;
            4)
                prompt_input "输入要实时追踪的 IP 或关键字（回车取消）" "" target_ip
                [[ -n "$target_ip" ]] && live_inbound_run --sources all --ip "$target_ip" || true
                ;;
            5)
                prompt_input "输入逗号分隔来源 (支持 ssh,npm,sui,f2b,fw,cpa,derp,all 或容器名)" "ssh,npm,sui" custom_src
                [[ -n "$custom_src" ]] && live_inbound_run --sources "$custom_src" || true
                ;;
            6) live_inbound_run --whitelist-only || true ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${v_choice}" ;;
        esac
    done
}
