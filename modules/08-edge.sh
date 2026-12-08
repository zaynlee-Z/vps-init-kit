#!/usr/bin/env bash
# ==============================================================================
# modules/08-edge.sh - 公网边缘安全防护、地区策略、手工白名单与 DROP 情报交互面板
# ==============================================================================

# Independent component entry points, including pre-install render previews.
edge_cli() {
    PYTHONDONTWRITEBYTECODE=1 python3 "${VPSKIT_ROOT}/lib/edge_cli.py" "$@"
}

edge_managed() {
    [[ -e /srv/ops/edge-runtime/state/enabled ]]
}

# 安全执行边缘子命令（交互菜单专用：捕获非零退出码，不中断主菜单循环）
_edge_run_ui() {
    if edge_cli "$@"; then
        return 0
    else
        local rc=$?
        log_warn "操作未成功完成 (退出码: ${rc})，请根据上方提示核查后重试。"
        return "$rc"
    fi
}

# 格式化秒数为易读时长
_edge_format_ttl() {
    local sec="${1:-0}"
    if [[ "$sec" == "-1" ]]; then
        printf '永久'
        return
    fi
    if ! [[ "$sec" =~ ^[0-9]+$ ]]; then
        printf '%ss' "$sec"
        return
    fi
    local h=$((sec / 3600))
    local m=$(((sec % 3600) / 60))
    local s=$((sec % 60))
    if (( h > 0 )); then
        printf '%dh%02dm (%ds)' "$h" "$m" "$sec"
    elif (( m > 0 )); then
        printf '%dm%02ds (%ds)' "$m" "$s" "$sec"
    else
        printf '%ds' "$s"
    fi
}

# 单行状态摘要（供 99-status.sh 全景看板复用）
edge_status_summary_line() {
    if ! edge_managed && [[ ! -d /srv/ops/edge-runtime ]]; then
        printf '%b未启用%b (可通过 vpskit 菜单 [e] 渲染或接入)' "$C_DIM" "$C_RESET"
        return 0
    fi

    local nft_state="${C_YELLOW}未加载表${C_RESET}"
    if command -v nft >/dev/null 2>&1 && nft list table inet vpskit_edge >/dev/null 2>&1; then
        nft_state="${C_GREEN}inet vpskit_edge 在线${C_RESET}"
    fi

    local geo_desc="未知地区451"
    if [[ -f /srv/ops/geo-deny-countries.conf ]]; then
        local geo_raw
        geo_raw="$(edge_cli --geo list 2>/dev/null || true)"
        if [[ "$geo_raw" == mode:\ allow-only* ]]; then
            geo_desc="仅开放: ${geo_raw##*allowed: }"
        elif [[ "$geo_raw" == mode:\ blacklist* ]]; then
            local denied_list="${geo_raw##*denied: }"
            if (( ${#denied_list} > 24 )); then
                denied_list="${denied_list:0:21}..."
            fi
            geo_desc="拉黑: ${denied_list}"
        else
            geo_desc="仅拒未知地区"
        fi
    fi

    local wl_cnt=0 bl_cnt=0
    if [[ -f /srv/ops/source-whitelist.conf ]]; then
        wl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' /srv/ops/source-whitelist.conf 2>/dev/null || echo 0)"
    fi
    if [[ -f /srv/ops/source-blacklist.conf ]]; then
        bl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' /srv/ops/source-blacklist.conf 2>/dev/null || echo 0)"
    fi

    local drop_desc=""
    if [[ -f /srv/ops/edge-runtime/state/drop-status.json ]]; then
        drop_desc="$(python3 -c '
import json
try:
    d = json.load(open("/srv/ops/edge-runtime/state/drop-status.json"))
    v4 = d.get("families", {}).get("4", {}).get("distinct_cidrs", "-")
    v6 = d.get("families", {}).get("6", {}).get("distinct_cidrs", "-")
    print(f" | DROP: v4={v4}/v6={v6}")
except Exception:
    pass
' 2>/dev/null || true)"
    fi

    printf '%b | 地区=%s | 白名单=%s条 | 黑名单=%s条%s' "$nft_state" "$geo_desc" "$wl_cnt" "$bl_cnt" "$drop_desc"
}

# 可读化展示边缘动态封禁集合（供 --bans 与菜单 [b]/[e] 共用）
edge_show_bans_pretty() {
    require_root
    log_step "边缘安全封禁雷达 (inet vpskit_edge 动态超时集合)"

    local caller_ip=""
    if declare -F firewall_detect_caller_ip >/dev/null 2>&1; then
        caller_ip="$(firewall_detect_caller_ip)"
    fi
    if [[ -n "$caller_ip" ]]; then
        printf '  %b当前你的 SSH 登录来源 IP%b : %b%s%b\n' "$C_BOLD" "$C_RESET" "$C_CYAN" "$caller_ip" "$C_RESET"
    else
        printf '  %b当前你的 SSH 登录来源 IP%b : (本地控制台或非 SSH 会话)\n' "$C_BOLD" "$C_RESET"
    fi

    local raw=""
    if ! raw="$(edge_cli --edge-bans 2>&1)"; then
        log_warn "读取边缘封禁集合失败: ${raw}"
        return 1
    fi

    echo ""
    if [[ -z "$raw" ]]; then
        log_ok "当前没有任何 IP 处于边缘封禁集合 (guard / scan / proxy / portscan / recidive / ssh) 中。"
        log_info "提示：HTTP 451 属于地区限制（非封禁，不在此列表）；排查 451 / 444 / 连不上请用 [5] 或 vpskit --diagnose"
        return 0
    fi

    local total=0 caller_banned="false"
    local kind ip _ttl_word ttl label self_tag
    printf '  %-28s %-30s %s\n' "封禁集合 (类型)" "被封禁 IP" "剩余封禁时长"
    echo "  ----------------------------------------------------------------------"
    while read -r kind ip _ttl_word ttl; do
        [[ -z "${kind:-}" || -z "${ip:-}" ]] && continue
        total=$((total + 1))
        case "$kind" in
            guard)    label="guard    (444/TLS 边界扫描拦截)" ;;
            scan)     label="scan     (401/403 鉴权探测)" ;;
            proxy)    label="proxy    (Reality 扫段永久封禁)" ;;
            portscan) label="portscan (UFW 随机端口扫段封禁)" ;;
            recidive) label="recidive (惯犯/慢扫永久封禁)" ;;
            ssh)      label="ssh      (SSH 登录爆破拦截)" ;;
            *)        label="$kind" ;;
        esac
        self_tag=""
        if [[ -n "$caller_ip" && "$ip" == "$caller_ip" ]]; then
            self_tag=" ${C_RED}${C_BOLD}<-- ⚠️ 你当前的本机 IP！${C_RESET}"
            caller_banned="true"
        fi
        printf '  %-28s %b%-30s%b %s%b\n' "$label" "$C_YELLOW" "$ip" "$C_RESET" "$(_edge_format_ttl "$ttl")" "$self_tag"
    done <<< "$raw"
    echo ""

    if [[ "$caller_banned" == "true" ]]; then
        log_warn "检测到你当前的 IP (${caller_ip}) 处于封禁集合中！可按 [1] 或运行 sudo vpskit --unban self 一键解封。"
    else
        log_info "共 ${total} 条活动封禁记录（HTTP 451 属地区策略而非封禁，排查异常请运行 vpskit --diagnose）。"
    fi
}

# 顶部状态卡片
_edge_print_dashboard() {
    local phase_str="未渲染"
    if [[ -f /srv/ops/edge-runtime/state/rollback.json ]]; then
        phase_str="${C_YELLOW}受控回滚进行中 (rollback.json)${C_RESET}"
    elif edge_managed; then
        local mig_phase="unknown"
        if [[ -f /srv/ops/edge-runtime/state/migration.json ]]; then
            mig_phase="$(python3 -c 'import json; print(json.load(open("/srv/ops/edge-runtime/state/migration.json")).get("phase","unknown"))' 2>/dev/null || echo "unknown")"
        fi
        if command -v nft >/dev/null 2>&1 && nft list table inet vpskit_edge >/dev/null 2>&1; then
            phase_str="${C_GREEN}运行中 (phase=${mig_phase}, inet vpskit_edge 已加载)${C_RESET}"
        else
            phase_str="${C_YELLOW}已启用但内核表未加载 (phase=${mig_phase})${C_RESET}"
        fi
    elif [[ -d /srv/ops/edge-runtime ]]; then
        phase_str="${C_YELLOW}已渲染候选配置，尚未启用切流${C_RESET}"
    fi

    local geo_line="(尚未初始化 /srv/ops/geo-deny-countries.conf)"
    if [[ -f /srv/ops/geo-deny-countries.conf ]]; then
        geo_line="$(edge_cli --geo list 2>/dev/null || echo "读取异常")"
    fi

    local wl_cnt=0 bl_cnt=0
    if [[ -f /srv/ops/source-whitelist.conf ]]; then
        wl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' /srv/ops/source-whitelist.conf 2>/dev/null || echo 0)"
    fi
    if [[ -f /srv/ops/source-blacklist.conf ]]; then
        bl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' /srv/ops/source-blacklist.conf 2>/dev/null || echo 0)"
    fi

    echo ""
    printf '%b┌──────────────────────────────────────────────────────────────────────┐%b\n' "$C_CYAN" "$C_RESET"
    printf '%b│       08-edge 公网边缘安全控制台 (GeoIP 451 / 白名单 / DROP)         │%b\n' "$C_CYAN" "$C_RESET"
    printf '%b└──────────────────────────────────────────────────────────────────────┘%b\n' "$C_CYAN" "$C_RESET"
    printf '  %-16s : %b\n' "边缘引擎状态" "$phase_str"
    printf '  %-16s : %s\n' "当前地区策略" "$geo_line"
    printf '  %-16s : %s 条 %b(手工白名单优先级高于地区封禁)%b\n' "手工来源白名单" "$wl_cnt" "$C_DIM" "$C_RESET"
    local auto_bl_desc="未启用定时"
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
        auto_bl_desc="每天 04:15 自动拉黑已启用"
    fi
    printf '  %-16s : %s 条 %b(%s | 24h慢扫/端口扫/惯犯自动永封已接入)%b\n' "手工来源黑名单" "$bl_cnt" "$C_DIM" "$auto_bl_desc" "$C_RESET"
    echo "  ----------------------------------------------------------------------"
}

# 子面板 [3]: 地区策略管理（独立，进入即展示当前策略并循环操作）
_edge_menu_geo() {
    local g_choice="" codes_raw=""
    local codes_arr=()
    while true; do
        echo ""
        log_step "地区访问策略管理 (GeoIP 451，普通公开站点生效)"
        _edge_run_ui --geo list || true
        echo ""
        log_info "说明：手工白名单优先级始终高于地区黑名单；未知地区始终返回 451。"
        echo "  [1] 一键设为「仅开放中国大陆 CN + 白名单」 (--geo allow-only CN)"
        echo "  [2] 自定义「仅开放指定国家/地区」          (如输入: CN HK)"
        echo "  [3] 拉黑/封禁指定国家/地区                 (如输入: JP SG US)"
        echo "  [4] 解封/放行指定国家/地区                 (如输入: JP)"
        echo "  [5] 重置为空黑名单 (开放所有已知国家，仅拦截未知地区)"
        echo "  [0] 返回上一级"
        echo ""

        g_choice=""
        codes_raw=""
        codes_arr=()
        prompt_input "请选择地区策略操作" "0" g_choice
        case "$g_choice" in
            1)
                _edge_run_ui --geo allow-only CN && log_ok "已切换为「仅开放 CN + 手工白名单」模式！"
                ;;
            2)
                prompt_input "请输入仅允许开放的 2 位大写国家码（多个用空格分隔，如 CN HK）" "CN" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]]; then
                    _edge_run_ui --geo allow-only "${codes_arr[@]}" && log_ok "仅开放地区策略已更新生效！"
                fi
                ;;
            3)
                prompt_input "请输入要拉黑封禁的 2 位国家码（多个用空格分隔，如 JP SG）" "" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]]; then
                    _edge_run_ui --geo deny "${codes_arr[@]}" && log_ok "地区封禁策略已更新生效！"
                fi
                ;;
            4)
                prompt_input "请输入要解除封禁/追加放行的 2 位国家码（多个用空格分隔，如 JP）" "" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]]; then
                    _edge_run_ui --geo allow "${codes_arr[@]}" && log_ok "地区放行策略已更新生效！"
                fi
                ;;
            5)
                if prompt_confirm "确认重置地区策略为空黑名单（开放所有已知国家，仅拦截未知地区）吗？" "n"; then
                    _edge_run_ui --geo reset && log_ok "已重置地区策略为空黑名单！"
                fi
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${g_choice}"
                ;;
        esac
    done
}

# 子面板 [5]: 白名单管理（独立，进入即展示列表并支持增删与同步）
_edge_menu_wl() {
    local w_choice=""
    while true; do
        echo ""
        log_step "手工来源白名单管理（优先级高于地区 451 封禁，可选豁免 DROP）"
        _edge_run_ui --wl list || true
        echo ""
        echo "  [1] 添加白名单条目 (IP / CIDR / DDNS)"
        echo "  [2] 删除白名单条目 (按序号或原始来源)"
        echo "  [3] 立即同步白名单与地区策略 (--sync-whitelist)"
        echo "  [0] 返回上一级"
        echo ""
        w_choice=""
        prompt_input "请选择白名单操作" "0" w_choice
        case "$w_choice" in
            1|add) _edge_menu_wl_add || true ;;
            2|del) _edge_menu_wl_del || true ;;
            3|sync)
                _edge_run_ui --sync-whitelist && log_ok "白名单、DDNS 与地区策略已完成探针校验与热切换！"
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${w_choice}" ;;
        esac
    done
}

# 子面板 [3]: 添加手工白名单
_edge_menu_wl_add() {
    log_step "添加手工来源白名单 (优先级高于地区封禁)"
    local caller_ip=""
    if declare -F firewall_detect_caller_ip >/dev/null 2>&1; then
        caller_ip="$(firewall_detect_caller_ip)"
    fi
    [[ -n "$caller_ip" ]] && log_info "参考：你当前的 SSH 登录来源 IP 为 ${caller_ip}"
    log_info "支持格式：单 IP (如 203.0.113.8)、规范网段 CIDR (如 203.0.113.0/24) 或 DDNS 域名 (如 home.example.com)"

    local src="" scope_choice="" days_str="" note_str=""
    prompt_input "请输入要放行的 IP / CIDR / DDNS (留空取消)" "" src
    [[ -z "$src" ]] && return 0

    echo ""
    echo "  请选择白名单豁免范围："
    echo "  [1] 仅豁免地区 451 限制 (scope=geo，推荐日常使用)"
    echo "  [2] 同时豁免地区 451 + 公网 Web 新连接 Spamhaus DROP 情报拦截 (--exempt)"
    prompt_input "选择豁免范围" "1" scope_choice

    prompt_input "有效天数（直接回车表示永久有效，输入正整数如 7 表示 7 天后自动撤权）" "" days_str
    prompt_input "备注说明（可选，直接回车跳过）" "" note_str

    local args=(--wl add "$src")
    [[ "$scope_choice" == "2" ]] && args+=(--exempt)
    if [[ -n "$days_str" ]]; then
        if ! [[ "$days_str" =~ ^[0-9]+$ ]] || (( days_str <= 0 )); then
            log_warn "有效天数必须为正整数，已取消添加。"
            return 1
        fi
        args+=(--days "$days_str")
    fi
    [[ -n "$note_str" ]] && args+=(--note "$note_str")

    _edge_run_ui "${args[@]}" && log_ok "白名单条目已保存并完成校验切换！"
}

# 子面板 [4]: 删除手工白名单（支持按序号或按原始来源删除）
_edge_menu_wl_del() {
    log_step "删除手工来源白名单"
    local list_out=""
    list_out="$(edge_cli --wl list 2>/dev/null || true)"
    if [[ -z "$list_out" || "$list_out" == "(empty whitelist)" ]]; then
        log_info "当前手工白名单为空，无需删除。"
        return 0
    fi

    local sources=() line src idx=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        src="${line%% *}"
        sources+=("$src")
        idx=$((idx + 1))
        printf '  %b[%d]%b %s\n' "$C_YELLOW" "$idx" "$C_RESET" "$line"
    done <<< "$list_out"
    echo ""

    local target=""
    prompt_input "请输入要删除的【序号 1-${idx}】或【完整 IP/CIDR/DDNS】(留空取消)" "" target
    [[ -z "$target" ]] && return 0

    if [[ "$target" =~ ^[0-9]+$ ]] && (( target >= 1 && target <= idx )); then
        target="${sources[$((target - 1))]}"
    fi

    if prompt_confirm "确认从白名单移除 ${target} 吗？" "y"; then
        _edge_run_ui --wl del "$target" && log_ok "已移除白名单条目: ${target}"
    fi
}

# 子面板 [6]: 边缘升级与情报同步
_edge_menu_upgrade_and_sync() {
    local s_choice=""
    while true; do
        echo ""
        log_step "边缘规则在线升级与白名单/DROP 情报同步"
        echo "  [1] 在线无损升级边缘防护规则 (--edge-upgrade：更新 nft 集合与 Fail2ban 规则)"
        echo "  [2] 立即校验并同步白名单 / DDNS / 地区策略 (--sync-whitelist)"
        echo "  [3] 立即拉取并更新 Spamhaus DROP/v6 情报集 (--sync-drop)"
        echo "  [4] 两项情报全部同步 (先更新 DROP 情报，再同步白名单与地区策略)"
        echo "  [0] 返回上一级"
        echo ""
        s_choice=""
        prompt_input "请选择升级或同步动作" "0" s_choice
        case "$s_choice" in
            1)
                _edge_run_ui --edge-upgrade && log_ok "边缘防护运行态规则已无损升级完成！"
                ;;
            2)
                _edge_run_ui --sync-whitelist && log_ok "白名单、DDNS 与地区策略已完成探针校验与热切换！"
                ;;
            3)
                _edge_run_ui --sync-drop && log_ok "Spamhaus DROP 双栈情报集已原子更新！"
                ;;
            4)
                _edge_run_ui --sync-drop && log_ok "Spamhaus DROP 双栈情报集已原子更新！"
                _edge_run_ui --sync-whitelist && log_ok "白名单、DDNS 与地区策略已完成探针校验与热切换！"
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${s_choice}"
                ;;
        esac
    done
}

# 兼容别名
_edge_menu_sync() {
    _edge_menu_upgrade_and_sync
}

# 子面板 [6]: 边缘集合查封禁与解封
_edge_menu_bans() {
    while true; do
        edge_show_bans_pretty || true
        local caller_ip=""
        if declare -F firewall_detect_caller_ip >/dev/null 2>&1; then
            caller_ip="$(firewall_detect_caller_ip)"
        fi
        echo "  [1] 一键解封我自己的当前 IP (${caller_ip:-未检测到SSH来源})"
        echo "  [2] 输入指定 IPv4 / IPv6 进行解封"
        echo "  [3] 清空全部边缘动态封禁记录 (all)"
        echo "  [4] 刷新列表"
        echo "  [5] 排查 451 地区拦截 / 444 断连 / DROP 超时原因 (--diagnose)"
        echo "  [0] 返回上一级"
        echo ""
        local b_choice="" ip_in=""
        prompt_input "请选择操作" "0" b_choice
        case "$b_choice" in
            1)
                _edge_run_ui --edge-unban self && log_ok "已解封当前 SSH 客户端 IP！"
                ;;
            2)
                prompt_input "请输入要解封的 IPv4 或 IPv6 地址" "" ip_in
                [[ -n "$ip_in" ]] && _edge_run_ui --edge-unban "$ip_in" && log_ok "解封指令执行完毕: ${ip_in}"
                ;;
            3)
                if prompt_confirm "确定清空 guard / scan / proxy / portscan / recidive / ssh 全部动态封禁记录吗？" "n"; then
                    _edge_run_ui --edge-unban all && log_ok "已清空全部边缘动态封禁集合！"
                fi
                ;;
            4)
                continue
                ;;
            5)
                edge_menu_troubleshoot
                ;;
            *)
                return 0
                ;;
        esac
    done
}

# 独立可复用的 24h 异常访问统计与五层 IP 诊断面板
edge_menu_troubleshoot() {
    require_root
    local caller_ip=""
    if declare -F firewall_detect_caller_ip >/dev/null 2>&1; then
        caller_ip="$(firewall_detect_caller_ip)"
    fi
    local t_choice="" target_ip="" hours_in=""
    while true; do
        echo ""
        log_step "24h 异常访问统计与五层 IP 拦截诊断 (451 / 444 / 401 / 黑名单 / DROP)"
        echo "  [1] 近 24 小时全链路异常访问全景统计 (--anomalies: 444/TLS/401/451/UFW/SSH/Reality + 高危 /24)"
        echo "  [2] 输入指定 IP 进行五层拦截深度诊断 (Fail2ban + 黑名单 + DROP + 白名单 + GeoIP 451 + 日志)"
        echo "  [3] 诊断我当前 SSH IP (${caller_ip:-未检测到SSH来源}) + 扫描近期异常日志"
        echo "  [4] 进入实时入站请求监控 (--live)"
        echo "  [0] 返回上一级"
        echo ""
        t_choice="" target_ip="" hours_in=""
        prompt_input "请选择诊断项" "0" t_choice
        case "$t_choice" in
            1)
                prompt_input "统计近多少小时异常访问" "24" hours_in
                _edge_run_ui --edge-anomalies --hours "${hours_in:-24}" || true
                ;;
            2)
                prompt_input "请输入要诊断的 IPv4 或 IPv6 地址" "${caller_ip}" target_ip
                [[ -n "$target_ip" ]] && { _edge_run_ui --edge-diagnose "$target_ip" || true; }
                ;;
            3)
                _edge_run_ui --edge-diagnose || true
                ;;
            4)
                live_inbound_menu || true
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${t_choice}"
                ;;
        esac
    done
}

# 子面板 [7]: 边缘审计、探针与端口/日志核验
_edge_menu_diagnostics() {
    log_step "边缘运行态深度审计、三点探针与端口/日志核验"
    echo "  [1] 运行边缘运行态深度审计 (--edge-audit：核查内核表/挂载隔离/网关洗白/探针/动作归属)"
    echo "  [2] 运行候选策略容器内三点探针 (--edge-probe：离线测试 Country.mmdb + allow/deny/unknown)"
    echo "  [3] 核验运行中容器端口发布矩阵 (--edge-check-ports)"
    echo "  [4] 核验五类站点安全日志脱敏全覆盖 (--edge-check-logs，供 C2 切流前专项验收)"
    echo "  [0] 返回上一级"
    echo ""
    local d_choice=""
    prompt_input "请选择核验项" "1" d_choice
    case "$d_choice" in
        1)
            _edge_run_ui --edge-audit && log_ok "边缘运行态审计全部通过！"
            ;;
        2)
            _edge_run_ui --edge-probe && log_ok "候选策略三点探针校验通过！"
            ;;
        3)
            _edge_run_ui --edge-check-ports && log_ok "容器端口发布矩阵核验完成。"
            ;;
        4)
            _edge_run_ui --edge-check-logs && log_ok "五类站点安全日志覆盖与防网关洗白核验通过！"
            ;;
        *)
            return 0
            ;;
    esac
}

# 新机向导：自动探测 /srv 与主机网卡/IP，生成 edge.json、渲染配置并安装 systemd 单元
edge_init_from_srv_wizard() {
    local pass_args=()
    local has_root_arg="false"
    local arg
    for arg in "$@"; do
        [[ "$arg" == "--root" ]] && has_root_arg="true"
        pass_args+=("$arg")
    done

    # 若传了 --root 离线预览参数，直接透传给 Python CLI（允许非 root 离线预览）
    if [[ "$has_root_arg" == "true" ]]; then
        edge_cli --edge-init-from-srv "${pass_args[@]}"
        return $?
    fi

    require_root

    log_step "08-edge 新机初始化向导：自动探测 /srv、公网网卡与 IP 生成 edge.json"

    if edge_managed || (command -v nft >/dev/null 2>&1 && nft list table inet vpskit_edge >/dev/null 2>&1); then
        log_warn "检测到 08-edge 当前已处于激活状态 (/srv/ops/edge-runtime/state/enabled 或 inet vpskit_edge 在线)。"
        log_warn "修改网卡、公网 IP 或后台高位端口等拓扑前，须先执行 --edge-rollback --finish 卸表，再重生成并重新激活。"
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]] && prompt_confirm "是否立即执行受控回滚卸表 (--edge-rollback && --edge-rollback --finish) 并继续重配？" "n"; then
            if edge_cli --edge-rollback && edge_cli --edge-rollback --finish; then
                log_ok "已完成受控卸表，继续探测当前主机拓扑..."
            else
                log_warn "受控卸表未完成（可能仍有活动封禁需旧侧接管，或请按需核查）。已中止重配。"
                return 1
            fi
        else
            log_info "请先依次执行: sudo vpskit --edge-rollback && sudo vpskit --edge-rollback --finish"
            log_info "卸表完成后再运行: sudo vpskit --edge-init-from-srv"
            return 1
        fi
    fi

    local preview_json=""
    if ! preview_json="$(PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${VPSKIT_ROOT}/lib" python3 - <<'PY'
import json
from pathlib import Path
from edge_runtime import Edge

e = Edge(Path("/"))
cfg = e.discover_srv_defaults()
print(json.dumps(cfg, ensure_ascii=False))
PY
    )"; then
        log_warn "自动探测主机公网网卡/IP 或读取 /srv 失败，请先确认主机具备公网 IP 且已运行 --init-srv / --restore-srv。"
        return 1
    fi

    local det_domain det_wan det_web det_ssh det_admin det_gw
    det_domain="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["domain"])' "$preview_json")"
    det_wan="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(d["wan"]))' "$preview_json")"
    det_web="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(" | ".join(f"{r[\"wan\"]}={r[\"address\"]}" for r in d["web"]))' "$preview_json")"
    det_ssh="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(map(str,d["ssh_tcp"])))' "$preview_json")"
    det_admin="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(map(str,d["admin_tcp"])))' "$preview_json")"
    det_gw="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["bridge_gateway"])' "$preview_json")"

    echo ""
    printf '  %-18s : %s\n' "主域名 (domain)" "$det_domain"
    printf '  %-18s : %s\n' "公网网卡 (wan)" "$det_wan"
    printf '  %-18s : %s\n' "Web 监听地址" "$det_web"
    printf '  %-18s : %s\n' "SSH 放行端口" "$det_ssh"
    printf '  %-18s : %s\n' "后台高位拦截端口" "${det_admin:-无}"
    printf '  %-18s : %s\n' "Docker 网桥网关" "$det_gw"
    echo ""

    if [[ "${NON_INTERACTIVE:-false}" != "true" && "${#pass_args[@]}" -eq 0 ]]; then
        local in_domain="" in_wan=""
        prompt_input "请确认主域名 (直接回车保持探测值)" "$det_domain" in_domain
        [[ -n "$in_domain" ]] && pass_args+=(--domain "$in_domain")

        prompt_input "请确认公网网卡名 (多个逗号分隔，直接回车保持探测值)" "$det_wan" in_wan
        if [[ -n "$in_wan" && "$in_wan" != "$det_wan" ]]; then
            local w_item
            IFS=',' read -r -a _w_arr <<< "$in_wan"
            for w_item in "${_w_arr[@]}"; do
                w_item="${w_item// /}"
                [[ -n "$w_item" ]] && pass_args+=(--wan "$w_item")
            done
        fi

        if ! prompt_confirm "确认写入 /srv/ops/edge.json (0600)、渲染边缘配置并安装 systemd 单元吗？" "y"; then
            log_info "已取消边缘初始化。"
            return 0
        fi
    fi

    edge_cli --edge-init-from-srv "${pass_args[@]}" >/dev/null
    log_ok "已生成 /srv/ops/edge.json (0600)，渲染 /srv/ops/edge-runtime，并安装 systemd 单元。"

    if command -v nft >/dev/null 2>&1; then
        if nft -c -f /srv/ops/edge-runtime/nft/edge.nft >/dev/null 2>&1; then
            log_ok "nftables 规则语法预检通过 (nft -c -f edge.nft)。"
        else
            log_warn "nftables 规则预检未通过，请运行 nft -c -f /srv/ops/edge-runtime/nft/edge.nft 检查。"
        fi
    fi

    # 检查 Country.mmdb 是否存在
    if [[ ! -f /srv/ops/Country.mmdb && "${NON_INTERACTIVE:-false}" != "true" ]]; then
        log_warn "尚未检测到 /srv/ops/Country.mmdb（GeoIP 451 与三点探针必需）。"
        local mmdb_src=""
        prompt_input "如本机已有 Country.mmdb 文件可输入路径自动安装 (否则直接回车稍后放置)" "" mmdb_src
        if [[ -n "$mmdb_src" ]]; then
            if [[ -f "$mmdb_src" ]]; then
                install -m 0600 -o root -g root "$mmdb_src" /srv/ops/Country.mmdb
                log_ok "已安装 /srv/ops/Country.mmdb (0600 root:root)。"
            else
                log_warn "未找到文件: ${mmdb_src}，请稍后手动安装至 /srv/ops/Country.mmdb (0600)。"
            fi
        fi
    fi

    # 若 npmplus 已启动、挂载就绪且具备 Country.mmdb，可选一键完成底座启用与 C3 切流
    local npm_running="false"
    if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'npmplus'; then
        npm_running="true"
    fi

    if [[ "$npm_running" == "true" && -f /srv/ops/Country.mmdb ]] && command -v nft >/dev/null 2>&1; then
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]] && prompt_confirm "检测到 npmplus 已运行且 Country.mmdb 就绪，是否立即跑三点探针并激活 08-edge 全套防护？" "n"; then
            log_info "正在运行容器内三点探针 (--edge-probe)..."
            if edge_cli --edge-probe; then
                systemctl enable --now vpskit-npmplus-logrotate.timer vpskit-edge-nft.service
                edge_cli --sync-drop
                edge_cli --edge-migrate --commit
                edge_cli --sync-whitelist
                systemctl enable --now vpskit-whitelist-sync.timer vpskit-drop-sync.timer
                edge_cli --edge-audit
                log_ok "08-edge 边缘防护已全部激活并通过审计！"
                return 0
            else
                log_warn "三点探针未通过，请先按提示核查 NPMplus 镜像与挂载后再切流。"
            fi
        fi
    fi

    echo ""
    log_info "底座已就绪。后续完成容器与 MMDB 准备后，按以下顺序即可激活 08-edge："
    echo "    1) 确认 /srv/ops/Country.mmdb (0600) 已放置，且 01-npmplus 已构建并启动:"
    echo "       cd /srv/stacks/01-npmplus && docker compose build npmplus && docker compose up -d"
    echo "    2) 验证探针与端口矩阵:"
    echo "       sudo vpskit --edge-probe && sudo vpskit --edge-check-ports"
    echo "    3) 启用日志轮转、内核表、DROP 情报与切流:"
    echo "       sudo systemctl enable --now vpskit-npmplus-logrotate.timer vpskit-edge-nft.service"
    echo "       sudo vpskit --sync-drop && sudo vpskit --edge-migrate --commit && sudo vpskit --sync-whitelist"
    echo "       sudo systemctl enable --now vpskit-whitelist-sync.timer vpskit-drop-sync.timer"
}

# 子面板 [8]: C1-C3 存量迁移、渲染与受控回滚面板
_edge_menu_lifecycle() {
    log_step "C1–C3 存量迁移、配置渲染与受控回滚面板"
    log_info "完整操作规范与避坑说明见: ${VPSKIT_ROOT}/docs/edge-manual-migration.md"
    log_info "提示：新机首次生成 edge.json 请前往主菜单 [s] 新机开荒与基础初始化 -> [9]。"
    echo ""
    echo "  [1] 渲染边缘运行时配置 (--edge-render --config <edge.json>)"
    echo "  [2] C3 预交接：迁移旧票据至新表并保持双轨观察 (--edge-migrate)"
    echo "  [3] C3 正式提交：切换 Fail2ban 新动作并清理旧归属 UFW 规则 (--edge-migrate --commit)"
    echo "  [4] 受控回滚阶段一：切回 observation + 恢复旧 Fail2ban，保留新表兜底 (--edge-rollback)"
    echo "  [5] 受控回滚收尾：确认旧侧接管后卸载自有 inet vpskit_edge 表 (--edge-rollback --finish)"
    echo "  [6] ⚠️ 应急强制卸表 (--edge-rollback --force，仅限紧急故障恢复)"
    echo "  [0] 返回上一级"
    echo ""
    local m_choice="" cfg_path="" confirm_word=""
    prompt_input "请选择迁移/回滚操作" "0" m_choice
    case "$m_choice" in
        1)
            prompt_input "请输入本机 edge.json 配置文件路径" "/srv/ops/edge.json" cfg_path
            if [[ ! -f "$cfg_path" ]]; then
                log_warn "未找到配置文件: ${cfg_path}（可参考 ${VPSKIT_ROOT}/templates/edge/edge.example.json 创建）"
                return 1
            fi
            _edge_run_ui --edge-render --config "$cfg_path" && log_ok "边缘运行时配置已渲染至 /srv/ops/edge-runtime！"
            ;;
        2)
            if prompt_confirm "确认执行 C3 预交接 (--edge-migrate) 吗？" "n"; then
                _edge_run_ui --edge-migrate && log_ok "预交接完成！请核验新表计数后再执行 [3] --commit。"
            fi
            ;;
        3)
            if prompt_confirm "确认已核验新表接管计数，立即执行正式切流 (--edge-migrate --commit) 吗？" "n"; then
                _edge_run_ui --edge-migrate --commit && log_ok "正式切流完成 (phase=active)！"
            fi
            ;;
        4)
            if prompt_confirm "确认启动受控回滚第一阶段 (--edge-rollback) 吗？" "n"; then
                _edge_run_ui --edge-rollback && log_ok "已切回 observation 并恢复旧 Fail2ban 配置；核验旧侧接管后可执行 [5] --finish。"
            fi
            ;;
        5)
            if prompt_confirm "确认旧侧 Fail2ban 与 UFW 已接管，立即执行回滚收尾卸表 (--edge-rollback --finish) 吗？" "n"; then
                _edge_run_ui --edge-rollback --finish && log_ok "受控回滚收尾完成，已安全卸载 inet vpskit_edge 表。"
            fi
            ;;
        6)
            log_warn "应急强制卸表会直接移除 inet vpskit_edge（含 WAN 后台高位端口拦截与未迁回封禁），请务必确认云安全组或 UFW 已兜底！"
            prompt_input "如确认执行应急卸表，请输入大写 FORCE" "" confirm_word
            if [[ "$confirm_word" == "FORCE" ]]; then
                _edge_run_ui --edge-rollback --force && log_ok "已完成应急强制卸表，请立即核查 SSH、双救援后台与 /srv/ops/edge-runtime/state/last-rollback.json。"
            else
                log_info "输入不匹配，已取消应急强制卸表。"
            fi
            ;;
        *)
            return 0
            ;;
    esac
}

edge_menu_sites() {
    local op host role
    while true; do
        log_step "网站域名防护"
        if ! _edge_run_ui --site list; then
            log_warn "请检查 /srv/ops/edge.json；首次配置可从主菜单 [s] 新机开荒 -> [9] 进入边缘初始化向导。"
            return 0
        fi
        echo "  [1] 添加域名    [2] 移除域名    [0] 返回上一级"
        prompt_input "请选择域名操作" "0" op
        case "$op" in
            1|add)
                prompt_input "NPMplus 域名或子域名前缀（如 pan）" "" host
                [[ -n "$host" ]] || continue
                echo "  [1] 普通站点（444）    [2] API（444、401/403）    [3] 订阅（444、401/403）"
                prompt_input "请选择站点类型" "1" role
                case "$role" in
                    1|status) role=status ;;
                    2|api)    role=api ;;
                    3|sub)    role=sub ;;
                    0)        continue ;;
                    *) log_warn "无效的站点类型"; continue ;;
                esac
                _edge_run_ui --site add "$host" --role "$role" || continue
                ;;
            2|del)
                prompt_input "要移除的域名或子域名前缀" "" host
                [[ -n "$host" ]] || continue
                _edge_run_ui --site del "$host" || continue
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效的域名操作" ;;
        esac
    done
}

# 手工 IP / CIDR 黑名单交互子菜单 (--bl)
_edge_menu_bl() {
    local op target days note idx confirm_word
    while true; do
        echo ""
        log_step "黑名单管理（内核 prerouting 全端口静默丢弃，自动排除正常访问与 s-ui 活跃客户端段）"
        local timer_state="${C_YELLOW}未启用${C_RESET}"
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
            timer_state="${C_GREEN}已启用（每天 04:15 自动执行 --bl auto，封 30 天并自动清过期）${C_RESET}"
        fi
        printf '  每天定时自动拉黑 : %b\n' "$timer_state"
        echo ""
        _edge_run_ui --bl list || true
        echo ""
        echo "  [1] 一键拉黑 IP 或网段 (支持单 IP 或 /24 等 CIDR)"
        echo "  [2] 一键自动拉黑高危 /24 (--bl auto，先预览并需手动输入大写 YES 才生效)"
        echo "  [3] 查看高危 /24 建议并编号挑选拉黑 (--bl suggest，自动排除正常访问/s-ui 客户端段)"
        echo "  [4] 移除指定黑名单条目 (--bl del)"
        echo "  [5] 一键清空全部自动拉黑条目 (--bl clear-auto，保留手工条目，需输入大写 YES)"
        echo "  [6] 开启 / 关闭每天定时自动拉黑任务 (vpskit-blacklist-auto.timer)"
        echo "  [7] 立即同步黑名单至内核 nftables (--bl sync)"
        echo "  [0] 返回上一级"
        echo ""
        op="" target="" days="" note="" idx="" confirm_word=""
        prompt_input "请选择黑名单操作" "0" op
        case "$op" in
            1|add)
                prompt_input "请输入要永久/临时拉黑的 IP 或 CIDR (如 45.141.233.0/24 或 3.76.72.143)" "" target
                [[ -n "$target" ]] || continue
                prompt_input "拉黑天数 (直接回车为永久拉黑)" "" days
                prompt_input "备注 (可选，如 高频扫段/TLS扫描)" "" note
                local -a args=(--bl add "$target")
                if [[ -n "$days" ]]; then
                    args+=(--days "$days")
                fi
                if [[ -n "$note" ]]; then
                    args+=(--note "$note")
                fi
                _edge_run_ui "${args[@]}" && log_ok "已加入手工黑名单并生效。"
                ;;
            2|auto)
                log_info "正在预览将要自动拉黑的高危 /24 网段 (--dry-run)..."
                _edge_run_ui --bl auto --hours 24 --min-ips 5 --days 30 --dry-run || continue
                echo ""
                log_warn "注意：批量拉黑 /24 属于高影响操作（一般优先使用 [1] 单条拉黑或 [3] 人工挑选）。"
                prompt_input "如确认执行以上自动拉黑，请输入大写 YES（直接回车取消）" "" confirm_word
                if [[ "$confirm_word" == "YES" ]]; then
                    _edge_run_ui --bl auto --hours 24 --min-ips 5 --days 30 && log_ok "自动拉黑执行完成。"
                else
                    log_info "已取消自动拉黑。"
                fi
                ;;
            3|suggest)
                local hours="24" min_ips="5" sug_json="" pick=""
                prompt_input "统计近多少小时日志" "24" hours
                prompt_input "同 /24 至少包含多少个不同恶意 IP" "5" min_ips
                _edge_run_ui --bl suggest --hours "$hours" --min-ips "$min_ips" || continue
                sug_json="$(edge_cli --bl suggest --hours "$hours" --min-ips "$min_ips" --json 2>/dev/null || echo '[]')"
                local -a sug_cidrs=()
                mapfile -t sug_cidrs < <(python3 -c 'import json,sys; print("\n".join(x["cidr"] for x in json.loads(sys.argv[1])))' "$sug_json" 2>/dev/null || true)
                if (( ${#sug_cidrs[@]} == 0 )); then
                    continue
                fi
                echo ""
                prompt_input "输入要拉黑的编号（空格分隔如 '1 2'，输入 all 全部拉黑，回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                local -a selected_cidrs=()
                if [[ "$pick" == "all" || "$pick" == "ALL" ]]; then
                    selected_cidrs=("${sug_cidrs[@]}")
                else
                    local tok
                    for tok in $pick; do
                        if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#sug_cidrs[@]} )); then
                            selected_cidrs+=("${sug_cidrs[$((tok - 1))]}")
                        fi
                    done
                fi
                local cidr_item
                for cidr_item in "${selected_cidrs[@]}"; do
                    _edge_run_ui --bl add "$cidr_item" --note "高危/24扫段" || true
                done
                ;;
            4|del)
                local -a bl_items=()
                local line item
                while IFS= read -r line; do
                    item="${line%% *}"
                    [[ -n "$item" && "$item" != "(empty" ]] && bl_items+=("$item")
                done < <(edge_cli --bl list 2>/dev/null || true)
                if (( ${#bl_items[@]} == 0 )); then
                    log_info "当前黑名单为空。"
                    continue
                fi
                local i
                for i in "${!bl_items[@]}"; do
                    printf '    [%d] %s\n' "$((i + 1))" "${bl_items[$i]}"
                done
                prompt_input "请输入要移除的序号或 IP/CIDR" "" idx
                [[ -n "$idx" ]] || continue
                if [[ "$idx" =~ ^[0-9]+$ ]] && (( idx >= 1 && idx <= ${#bl_items[@]} )); then
                    target="${bl_items[$((idx - 1))]}"
                else
                    target="$idx"
                fi
                _edge_run_ui --bl del "$target" && log_ok "已从黑名单移除 ${target}。"
                ;;
            5|clear-auto)
                log_warn "此操作将清空所有由自动拉黑产生的条目（# auto-），保留你手工添加的黑名单条目。"
                prompt_input "确认清空全部自动拉黑条目吗？请输入大写 YES（直接回车取消）" "" confirm_word
                if [[ "$confirm_word" == "YES" ]]; then
                    _edge_run_ui --bl clear-auto && log_ok "已清空全部自动拉黑条目并同步内核。"
                else
                    log_info "已取消清空自动拉黑条目。"
                fi
                ;;
            6|timer)
                if systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
                    if prompt_confirm "当前每天定时自动拉黑已启用，是否关闭？" "n"; then
                        systemctl disable --now vpskit-blacklist-auto.timer 2>/dev/null || true
                        log_ok "已关闭 vpskit-blacklist-auto.timer。"
                    fi
                else
                    install -m 0644 "${VPSKIT_ROOT}/templates/edge/systemd/vpskit-blacklist-auto.service" /etc/systemd/system/
                    install -m 0644 "${VPSKIT_ROOT}/templates/edge/systemd/vpskit-blacklist-auto.timer" /etc/systemd/system/
                    systemctl daemon-reload
                    systemctl enable --now vpskit-blacklist-auto.timer
                    log_ok "已开启每天 04:15 定时自动拉黑（vpskit-blacklist-auto.timer）。"
                fi
                ;;
            7|sync)
                _edge_run_ui --bl sync && log_ok "手工黑名单已同步至内核。"
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${op}" ;;
        esac
    done
}

# 模块 08 交互式总入口
run_module_edge_menu() {
    require_root
    while true; do
        _edge_print_dashboard
        printf '  %b[1]%b 封禁雷达与一键解封         %b(查 guard/scan/proxy/portscan/recidive/ssh + 解封)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[2]%b 24h 异常访问与 IP 诊断     %b(--anomalies / --diagnose / --live 实时监控)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[3]%b 地区访问策略管理           %b(--geo: 查看与修改仅开 CN / 拉黑或放行国家)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[4]%b 黑名单管理                 %b(--bl: 列表 / 一键拉黑 / 建议挑选 / 清空自动项)%b\n' "$C_RED" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[5]%b 白名单管理                 %b(--wl: 列表 / 添加与删除 IP·CIDR·DDNS / 同步)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[6]%b 边缘升级与情报同步         %b(--edge-upgrade / --sync-whitelist / --sync-drop)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[7]%b 边缘审计、探针与端口/日志核验 %b(--edge-audit / --edge-probe / 端口与日志检查)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[8]%b C1–C3 迁移、渲染与受控回滚 %b(--edge-render / --edge-migrate / --edge-rollback)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[0]%b 返回工具箱主菜单\n' "$C_RED" "$C_RESET"
        echo ""

        local e_choice=""
        prompt_input "请选择边缘安全操作" "0" e_choice
        case "$e_choice" in
            1) _edge_menu_bans ;;
            2) edge_menu_troubleshoot ;;
            3) _edge_menu_geo ;;
            4) _edge_menu_bl ;;
            5) _edge_menu_wl ;;
            6) _edge_menu_upgrade_and_sync ;;
            7) _edge_menu_diagnostics ;;
            8) _edge_menu_lifecycle ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${e_choice}" ;;
        esac
    done
}
