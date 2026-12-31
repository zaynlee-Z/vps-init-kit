#!/usr/bin/env bash
# ==============================================================================
# modules/08-edge.sh - 公网边缘安全防护、地区策略、手工白名单与 DROP 情报交互面板
# ==============================================================================

# Independent component entry points, including pre-install render previews.
edge_cli() {
    local -a root_args=()
    if [[ -n "${VPSKIT_HOST_ROOT:-}" && " $* " != *" --root "* && " $* " != *" --root="* ]]; then
        root_args+=(--root "$VPSKIT_HOST_ROOT")
    fi
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/edge_cli.py" "$@" "${root_args[@]}"
}

_edge_shield_enabled() { ! declare -F cap_enabled >/dev/null || cap_enabled shield; }

_edge_is_standalone_host() {
    [[ "${VPSKIT_HOST_PROFILE:-}" == guard-only ]] ||
        { cap_enabled host_guard && ! cap_enabled web_edge; }
}

_edge_web_pending() {
    grep -qsE '"web_pending"[[:space:]]*:[[:space:]]*true' \
        "${GUARD_RUNTIME_DIR:-/srv/ops/edge-runtime}/state/migration.json"
}

shield_cli() {
    PYTHONDONTWRITEBYTECODE=1 python3 "${VPSKIT_ROOT}/lib/shield_cli.py" "$@"
}

edge_managed() {
    ! declare -F cap_enabled >/dev/null || cap_enabled host_guard || [[ "$VPSKIT_HOST_MODE" == orphaned-guard ]] || return 1
    [[ -e "${GUARD_RUNTIME_DIR:-/srv/ops/edge-runtime}/state/enabled" ]] ||
        [[ "${VPSKIT_HOST_PROFILE:-}" == guard-only && "${VPSKIT_HOST_ROOT:-/}" != / && -f "$GUARD_RUNTIME_DIR/state/migration.json" ]]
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

_edge_enable_sync_timer() {
    local timer="$1"
    if ! systemctl enable --now "$timer" || ! systemctl is-active --quiet "$timer"; then
        log_err "定时器 ${timer} 启用失败或未进入 active。检查 systemctl status ${timer} 后重试。"
        return 1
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
    local source_dir="${GUARD_CONFIG_DIR:-/srv/ops}" runtime_dir="${GUARD_RUNTIME_DIR:-/srv/ops/edge-runtime}"
    if _edge_is_standalone_host; then
        _main_menu_edge_brief
        if nft list table inet vpskit_edge >/dev/null 2>&1; then printf ' | nft 在线'; else printf ' | nft 离线'; fi
        printf ' | %s' "$(LC_ALL=C ufw status verbose 2>/dev/null | grep '^Logging:' || true)"
        local timer
        for timer in whitelist-sync drop-sync blacklist-auto; do
            printf ' | %s=%s' "$timer" "$(systemctl is-active "vpskit-$timer.timer" 2>/dev/null || true)"
        done
        if [[ "${VPSKIT_HOST_PROFILE:-}" == proxy ]]; then
            printf ' | cn-sync=%s' "$(systemctl is-active vpskit-cn-sync.timer 2>/dev/null || true)"
            printf ' | reality-guard=%s' "$(systemctl is-active vpskit-reality-guard.service 2>/dev/null || true)"
            local cn_status="$runtime_dir/state/cn/cn-status.json"
            if [[ -f "$cn_status" ]]; then
                local cn_counts
                cn_counts="$(python3 - "$cn_status" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
    print(f"v4={data.get('v4_count', 0)}/v6={data.get('v6_count', 0)}")
except Exception:
    print("unavailable")
PY
)"
                printf ' | CN allow-only=%s' "$cn_counts"
            else
                printf ' | CN allow-only=未配置'
            fi
        fi
        return 0
    fi
    if ! edge_managed && [[ ! -d $runtime_dir ]]; then
        printf '%b未启用%b (可通过 vpskit 菜单 [e] 渲染或接入)' "$C_DIM" "$C_RESET"
        return 0
    fi

    local nft_state="${C_YELLOW}未加载表${C_RESET}"
    if command -v nft >/dev/null 2>&1 && nft list table inet vpskit_edge >/dev/null 2>&1; then
        nft_state="${C_GREEN}inet vpskit_edge 在线${C_RESET}"
    fi

    local geo_desc="未知地区451"
    if _edge_web_pending; then
        geo_desc="Web 待接入"
    elif [[ -f /srv/ops/geo-deny-countries.conf ]]; then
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
    if [[ -f $source_dir/source-whitelist.conf ]]; then
        wl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' "$source_dir/source-whitelist.conf" 2>/dev/null || echo 0)"
    fi
    if [[ -f $source_dir/source-blacklist.conf ]]; then
        bl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' "$source_dir/source-blacklist.conf" 2>/dev/null || echo 0)"
    fi

    local drop_desc=""
    if [[ -f $runtime_dir/state/drop-status.json ]]; then
        drop_desc="$(python3 -c '
import json,sys
try:
    d = json.load(open(sys.argv[1]))
    v4 = d.get("families", {}).get("4", {}).get("distinct_cidrs", "-")
    v6 = d.get("families", {}).get("6", {}).get("distinct_cidrs", "-")
    print(f" | DROP: v4={v4}/v6={v6}")
except Exception:
    pass
' "$runtime_dir/state/drop-status.json" 2>/dev/null || true)"
    fi

    printf '%b | 地区=%s | 白名单=%s条 | 黑名单=%s条%s' "$nft_state" "$geo_desc" "$wl_cnt" "$bl_cnt" "$drop_desc"
}

_EDGE_LAST_BANNED_IPS=()

# 可读化展示边缘动态封禁集合（供 --bans 与封禁管理菜单共用）
edge_show_bans_pretty() {
    require_root
    _EDGE_LAST_BANNED_IPS=()
    ui_screen_header "主菜单 > 封禁管理" \
        "展示内核动态封禁集合与剩余时长；HTTP 451 属地区策略而非封禁。" \
        "vpskit --bans  |  vpskit --unban [self|<IP>|all]"

    local caller_ip=""
    if declare -F firewall_detect_caller_ip >/dev/null 2>&1; then
        caller_ip="$(firewall_detect_caller_ip)"
    fi
    if [[ -n "$caller_ip" ]]; then
        printf '  当前 SSH 来源 IP : %b%s%b\n' "$C_CYAN" "$caller_ip" "$C_RESET"
    else
        printf '  当前 SSH 来源 IP : (本地控制台或非 SSH 会话)\n'
    fi

    local raw=""
    if ! raw="$(edge_cli --edge-bans 2>&1)"; then
        log_warn "读取边缘封禁集合失败: ${raw}"
        return 1
    fi

    echo ""
    if [[ -z "$raw" ]]; then
        log_ok "当前无活动动态封禁记录。"
        return 0
    fi

    local total=0 caller_banned="false"
    local kind ip _ttl_word ttl label self_tag
    printf '  %-4s %-24s %-22s %s\n' "编号" "来源类型" "被封禁 IP" "剩余时长"
    echo "  ------------------------------------------------------------------"
    while read -r kind ip _ttl_word ttl; do
        [[ -z "${kind:-}" || -z "${ip:-}" ]] && continue
        total=$((total + 1))
        _EDGE_LAST_BANNED_IPS+=("$ip")
        case "$kind" in
            guard)    label="guard (444/TLS扫描)" ;;
            scan)     label="scan (401/403探测)" ;;
            proxy)    label="proxy (Reality扫描)" ;;
            proxy_perm) label="proxy_perm (Reality永久封禁)" ;;
            portscan) label="portscan (端口扫段)" ;;
            recidive) label="recidive (多次违规)" ;;
            ssh)      label="ssh (SSH爆破)" ;;
            *)        label="$kind" ;;
        esac
        self_tag=""
        if [[ -n "$caller_ip" && "$ip" == "$caller_ip" ]]; then
            self_tag=" ${C_RED}${C_BOLD}<-- 当前本机 IP${C_RESET}"
            caller_banned="true"
        fi
        printf '  %-4s %-24s %b%-22s%b %s%b\n' "${total}." "$label" "$C_YELLOW" "$ip" "$C_RESET" "$(_edge_format_ttl "$ttl")" "$self_tag"
    done <<< "$raw"
    echo ""

    if [[ "$caller_banned" == "true" ]]; then
        log_warn "检测到当前 IP (${caller_ip}) 处于封禁列表中，按 [1] 可立即解封。"
    else
        log_info "共 ${total} 条活动封禁记录。"
    fi
}

# 顶部状态卡片
_edge_print_dashboard() {
    local source_dir="${GUARD_CONFIG_DIR:-/srv/ops}" runtime_dir="${GUARD_RUNTIME_DIR:-/srv/ops/edge-runtime}"
    local phase_str="未渲染"
    if [[ -f $runtime_dir/state/rollback.json ]]; then
        phase_str="${C_YELLOW}回滚中${C_RESET}"
    elif edge_managed; then
        local mig_phase="unknown"
        if [[ -f $runtime_dir/state/migration.json ]]; then
            mig_phase="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("phase","unknown"))' "$runtime_dir/state/migration.json" 2>/dev/null || echo "unknown")"
        fi
        if command -v nft >/dev/null 2>&1 && nft list table inet vpskit_edge >/dev/null 2>&1; then
            phase_str="${C_GREEN}运行中 (${mig_phase})${C_RESET}"
        else
            phase_str="${C_YELLOW}已启用但内核表未加载 (${mig_phase})${C_RESET}"
        fi
    elif [[ -d $runtime_dir ]]; then
        phase_str="${C_YELLOW}已渲染待启用${C_RESET}"
    fi

    local geo_line="(未初始化)"
    if _edge_web_pending; then
        geo_line="Web 待接入，SSH 白名单可独立同步"
    elif [[ -f /srv/ops/geo-deny-countries.conf ]]; then
        geo_line="$(edge_cli --geo list 2>/dev/null || echo "读取异常")"
    fi

    local wl_cnt=0 bl_cnt=0
    if [[ -f $source_dir/source-whitelist.conf ]]; then
        wl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' "$source_dir/source-whitelist.conf" 2>/dev/null || echo 0)"
    fi
    if [[ -f $source_dir/source-blacklist.conf ]]; then
        bl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' "$source_dir/source-blacklist.conf" 2>/dev/null || echo 0)"
    fi

    local auto_bl_desc="定时关"
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
        auto_bl_desc="每 10 分钟自动拉黑"
    fi

    ui_screen_header "主菜单 > 访问控制" \
        "管理公网入口的黑名单、白名单、地区访问策略与边缘防护引擎。"
    printf '  引擎状态 : %b  |  地区策略: %s\n' "$phase_str" "$geo_line"
    printf '  黑名单   : %s 条 (%s)  |  白名单: %s 条\n' "$bl_cnt" "$auto_bl_desc" "$wl_cnt"
    if _edge_shield_enabled; then
        local shield_status="未安装"
        if [[ -f /etc/systemd/system/vpskit-shield.service ]]; then
            shield_status="已安装，未运行"
            if systemctl is-active --quiet vpskit-shield.service 2>/dev/null; then
                shield_status="Unix socket 运行中"
            fi
        fi
        printf '  VPSKit Shield : %s\n' "$shield_status"
    fi
    if [[ -f $runtime_dir/state/upgrade.json ]] &&
        grep -Eq '"status": "(failed|running)"' $runtime_dir/state/upgrade.json; then
        echo "  边缘升级 : 待续跑，可通过 [4] 重试或查看 --edge-audit。"
    fi
    if _edge_shield_enabled && [[ -f /etc/vpskit-shield/proxy.env ]]; then
        printf '  Shield 网关  : 已配置 | 使用 --shield audit 核验权限\n'
    fi
    echo "  ------------------------------------------------------------------"
}

# 子面板 [3]: 地区访问策略（独立，进入即展示当前策略并循环操作）
_edge_menu_geo() {
    local g_choice="" codes_raw=""
    local codes_arr=()
    while true; do
        ui_screen_header "主菜单 > 访问控制 > 地区访问策略" \
            "基于 GeoIP 对公开站点生效；未知地区默认拦截，手工白名单始终优先放行。" \
            "vpskit --geo <list|allow-only|deny|allow|set-deny|reset>"
        _edge_run_ui --geo list || true
        echo ""
        echo "  [1] 仅开放中国大陆 (CN)"
        echo "  [2] 自定义仅开放国家/地区"
        echo "  [3] 封禁指定国家/地区"
        echo "  [4] 放行指定国家/地区"
        echo "  [5] 重置为空黑名单 (需输入 YES)"
        echo "  [6] 用所选国家码替换地区黑名单 (需输入 YES)"
        echo "  [0] 返回上级"
        echo ""

        g_choice=""
        codes_raw=""
        codes_arr=()
        prompt_input "请选择操作" "0" g_choice
        case "$g_choice" in
            1)
                _edge_run_ui --geo allow-only CN && log_ok "已切换为仅开放 CN + 白名单。"
                ;;
            2)
                prompt_input "输入仅允许开放的国家码（空格分隔，如 CN HK）" "CN" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]]; then
                    _edge_run_ui --geo allow-only "${codes_arr[@]}" && log_ok "地区策略已更新生效。"
                fi
                ;;
            3)
                prompt_input "输入要封禁的国家码（空格分隔，如 JP SG）" "" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]]; then
                    _edge_run_ui --geo deny "${codes_arr[@]}" && log_ok "地区封禁策略已更新生效。"
                fi
                ;;
            4)
                prompt_input "输入要放行的国家码（空格分隔，如 JP）" "" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]]; then
                    _edge_run_ui --geo allow "${codes_arr[@]}" && log_ok "地区放行策略已更新生效。"
                fi
                ;;
            5)
                if prompt_confirm_yes "确认重置为空黑名单（开放全部已知国家，仅拦未知地区）"; then
                    _edge_run_ui --geo reset && log_ok "已重置地区策略为空黑名单。"
                else
                    log_info "已取消重置。"
                fi
                ;;
            6)
                prompt_input "输入新的黑名单国家码（空格分隔，留空取消）" "" codes_raw
                read -r -a codes_arr <<< "$codes_raw"
                if [[ "${#codes_arr[@]}" -gt 0 ]] && prompt_confirm_yes "替换地区黑名单并运行探针"; then
                    _edge_run_ui --geo set-deny "${codes_arr[@]}"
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

# 子面板 [2]: 白名单管理
_edge_menu_wl() {
    local w_choice="" target="" scope_help="手工白名单优先于地区 451 限制，可选同时豁免 Spamhaus DROP 拦截。"
    if _edge_is_standalone_host; then
        scope_help="白名单保护来源免于自动封禁。SSH 豁免仅覆盖发往本机 SSH 端口的新连接。"
    fi
    while true; do
        ui_screen_header "主菜单 > 访问控制 > 白名单管理" \
            "$scope_help" \
            "vpskit --wl <list|add|edit|del>  |  vpskit --sync-whitelist"
        _edge_run_ui --wl list || true
        echo ""
        echo "  [1] 添加白名单"
        echo "  [2] 删除白名单"
        echo "  [3] 修改白名单条目"
        echo "  [4] 一键解封并加白（7 天）"
        echo "  [5] 立即同步生效"
        echo "  [0] 返回上级"
        echo ""
        w_choice=""
        prompt_input "请选择操作" "0" w_choice
        case "$w_choice" in
            1|add) _edge_menu_wl_add || true ;;
            2|del) _edge_menu_wl_del || true ;;
            3|edit) _edge_menu_wl_edit || true ;;
            5|sync)
                _edge_run_ui --sync-whitelist && log_ok "白名单已校验并同步。"
                ;;
            4)
                prompt_input "输入要解封并加白的单个 IP（留空取消）" "" target
                if [[ -n "$target" ]] && prompt_confirm_yes "解封并加白 $target（7 天）"; then
                    _edge_run_ui --edge-unban "$target" --whitelist --days 7
                fi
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

    local src="" scope_choice="" days_str="7" note_str="" permanent=0 target=""
    prompt_input "请输入要放行的 IP / CIDR / DDNS (留空取消)" "" src
    [[ -z "$src" ]] && return 0

    echo ""
    echo "  请选择白名单豁免范围："
    if _edge_is_standalone_host; then
        echo "  [1] 加入防误封名单    [2] 同时豁免 SSH 新连接 DROP"
    else
        echo "  [1] 仅地区 451    [2] 地区与 Web DROP    [3] 仅 SSH DROP"
    fi
    prompt_input "选择豁免范围" "1" scope_choice

    if [[ "${VPSKIT_HOST_PROFILE:-}" == proxy ]]; then
        target="host-global"
        log_info "代理主机默认使用 host-global 白名单。"
    fi
    prompt_input "有效天数（默认 7 天，输入 0 或 permanent 表示永久）" "7" days_str
    prompt_input "备注说明（可选，直接回车跳过）" "" note_str

    local args=(--wl add "$src")
    [[ "$scope_choice" == "2" ]] && args+=(--exempt)
    [[ "$scope_choice" == "3" ]] && args+=(--exempt --target ssh)
    if [[ "$days_str" == "0" || "$days_str" == permanent ]]; then
        prompt_confirm_yes "确认添加永久白名单（无过期时间）" YES || return 0
        args+=(--permanent)
    else
        if ! [[ "$days_str" =~ ^[0-9]+$ ]] || (( days_str <= 0 )); then
            log_warn "有效天数必须为正整数，已取消添加。"
            return 1
        fi
        args+=(--days "$days_str")
    fi
    [[ -n "$target" ]] && args+=(--target "$target")
    [[ -n "$note_str" ]] && args+=(--note "$note_str")

    _edge_run_ui "${args[@]}" && log_ok "白名单条目已保存并完成校验切换！"
}

# 支持按序号或来源选择手工白名单。
_edge_menu_wl_select() {
    local verb="$1"
    local list_out=""
    list_out="$(edge_cli --wl list 2>/dev/null || true)"
    if [[ -z "$list_out" || "$list_out" == "(empty whitelist)" ]]; then
        log_info "当前手工白名单为空。"
        return 1
    fi

    local entries=() line src idx=0 match=""
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        entries+=("$line")
        idx=$((idx + 1))
        printf '  %b[%d]%b %s\n' "$C_YELLOW" "$idx" "$C_RESET" "$line"
    done <<< "$list_out"
    echo ""

    local target=""
    prompt_input "请输入要${verb}的序号或来源（留空取消）" "" target
    [[ -z "$target" ]] && return 1
    if [[ "$target" =~ ^[1-9][0-9]{0,8}$ ]] && (( target <= idx )); then
        wl_selection="${entries[$((target - 1))]}"
        return 0
    fi
    for line in "${entries[@]}"; do
        src="${line%% *}"
        if [[ "$target" == "$src" || "$src" == "$target/32" || "$src" == "$target/128" ]]; then
            if [[ -n "$match" ]]; then
                log_warn "该来源有多个条目，请用序号选择目标。"
                return 1
            fi
            match="$line"
        fi
    done
    if [[ -n "$match" ]]; then
        wl_selection="$match"
        return 0
    fi
    log_warn "未找到白名单条目：$target"
    return 1
}

_edge_menu_wl_del() {
    local wl_selection="" source="" scope="" expiry="" fields="" target=public-web
    _edge_menu_wl_select "删除" || return 0
    read -r source scope expiry fields <<< "$wl_selection"
    [[ "$fields" != target=* ]] || target="${fields%% *}" target="${target#target=}"
    if prompt_confirm "确认移除白名单条目 $source（$target）？" "n"; then
        _edge_run_ui --wl del "$source" --target "$target" && log_ok "已移除 $source（$target）。"
    fi
}

_edge_menu_wl_edit() {
    local wl_selection="" old="" scope="" expiry="" comment="" target=public-web
    _edge_menu_wl_select "修改" || return 0
    read -r old scope expiry comment <<< "$wl_selection"
    local src="" scope_choice="" duration="" note="" default_scope="1"
    [[ "$scope" == "scope=source-exempt" ]] && default_scope="2"
    prompt_input "新的 IP / CIDR / DDNS" "$old" src
    local scope_label="Web"
    [[ "$comment" != target=* ]] || target="${comment%% *}" target="${target#target=}"
    if [[ "$target" == ssh ]] || _edge_is_standalone_host; then scope_label=SSH; fi
    if [[ "$comment" == target=* ]]; then comment="${comment#target=* }"; [[ "$comment" != target=* ]] || comment=""; fi
    prompt_input "豁免范围（1 普通，2 同时豁免 $scope_label DROP）" "$default_scope" scope_choice
    prompt_input "有效期（keep 保持当前，permanent 永久，或输入 1–365 天）" "keep" duration
    prompt_input "备注（回车保留，输入 - 清空）" "${comment#\# }" note

    local args=(--wl edit "$old" --source "$src")
    case "$scope_choice" in
        1) ;;
        2) args+=(--exempt) ;;
        *) log_warn "无效豁免范围。"; return 1 ;;
    esac
    case "$duration" in
        keep) [[ "$expiry" == "expires=-" ]] || args+=(--expires "${expiry#expires=}") ;;
        permanent) args+=(--permanent) ;;
        *)
            if [[ ! "$duration" =~ ^[1-9][0-9]{0,2}$ ]] || (( duration > 365 )); then
                log_warn "有效天数必须为 1–365。"
                return 1
            fi
            args+=(--days "$duration")
            ;;
    esac
    [[ "$note" == "-" ]] || args+=(--note "$note")
    args+=(--old-target "$target")
    if prompt_confirm "保存并同步白名单条目 ${old} 的修改？" "n"; then
        _edge_run_ui "${args[@]}" && log_ok "白名单条目已更新并同步。"
    fi
}

# 子面板 [4]: 规则升级与情报同步
_edge_menu_upgrade_and_sync() {
    local s_choice=""
    while true; do
        ui_screen_header "主菜单 > 访问控制 > 规则升级与情报同步" \
            "在线无损升级 Fail2ban/nftables 规则，或手动同步白名单与 Spamhaus DROP 情报。" \
            "vpskit --edge-upgrade  |  vpskit --sync-whitelist  |  vpskit --sync-drop"
        echo "  [1] 在线升级边缘规则"
        echo "  [2] 同步白名单与访问策略"
        echo "  [3] 更新 Spamhaus DROP 情报"
        echo "  [4] 一键全部同步"
        echo "  [5] 将当前 SSH 监听端口同步到 Guard"
        echo "  [0] 返回上级"
        echo ""
        s_choice=""
        prompt_input "请选择操作" "0" s_choice
        case "$s_choice" in
            1)
                if _edge_is_standalone_host; then
                    prompt_confirm_yes "确认更新现有 Guard 防护规则" || continue
                fi
                if _edge_run_ui --edge-upgrade; then
                    if _edge_shield_enabled; then
                        log_ok "边缘规则、Shield 与同步定时器已通过升级验证。"
                    else
                        log_ok "边缘规则与同步定时器已通过升级验证。"
                    fi
                else
                    log_warn "请查看升级失败点，修复后从此菜单续跑，或在迁移与回滚菜单回退。"
                fi
                ;;
            2)
                _edge_run_ui --sync-whitelist && log_ok "白名单已校验并同步。"
                ;;
            3)
                _edge_run_ui --sync-drop && log_ok "Spamhaus DROP 双栈情报集已更新。"
                ;;
            4)
                _edge_run_ui --sync-drop && log_ok "Spamhaus DROP 双栈情报集已更新。"
                _edge_run_ui --sync-whitelist && log_ok "白名单已校验并同步。"
                ;;
            5)
                if prompt_confirm_yes "确认探测 SSH 监听并同步 Guard 启动规则与内核集合"; then
                    _edge_run_ui --edge-sync-ssh
                fi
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

# 统一复用封禁管理菜单
_edge_menu_bans() {
    firewall_bans_interactive_menu
}

# 主菜单 [2]: 异常处置中心（直出异常排行 + 按编号强制拉黑 + 深度诊断）
edge_menu_troubleshoot() {
    require_root
    local caller_ip=""
    if declare -F firewall_detect_caller_ip >/dev/null 2>&1; then
        caller_ip="$(firewall_detect_caller_ip)"
    fi
    local hours="24"
    local firewall="UFW"
    [[ "${FIREWALL_BACKEND:-ufw}" != firewalld ]] || firewall=firewalld
    local t_choice="" pick="" days="" target_ip="" hours_in=""
    while true; do
        ui_screen_header "主菜单 > 异常处置" \
            "汇总 SSH / NPM / TLS / ${firewall} / Reality 异常来源，支持按编号强制拉黑、一键解封或加入白名单。" \
            "vpskit --anomalies --hours ${hours}  |  vpskit --diagnose <IP>"

        local anom_json=""
        local -a anom_ips=() anom_prot=() anom_cidrs=()
        anom_json="$(edge_cli --edge-anomalies --hours "$hours" --json 2>&1 || true)"
        if [[ "$anom_json" == \{* ]]; then
            # 原子化渲染本次快照并提取编号索引，确保展示编号与处置目标 100% 一致
            "${VPSKIT_PYTHON:-python3}" - "$anom_json" "$firewall" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
hours = data.get("hours", 24)
cats = data.get("categories") or {}
ip_rows = data.get("ip_rows") or []
subnets = data.get("subnets") or []
cat_labels = {
    "fw": f"{sys.argv[2]} 随机端口扫段",
    "fw_trap": f"{sys.argv[2]} 高危诱饵端口",
    "tls": "NPM 443 TLS 拒绝",
    "npm444": "NPM 444 护栏断连",
    "npm400": "NPM 400 畸形协议",
    "npm_auth": "NPM 401/403 鉴权失败",
    "npm451": "NPM 451 地区限制",
    "ssh": "SSH 协议探测",
    "ssh_intrusion": "SSH 入侵尝试",
    "reality": "s-ui Reality 扫描",
    "f2b": "Fail2ban 封禁",
}
if not cats:
    print(f"  [正常] 近 {hours} 小时内未发现异常探测或拦截记录。")
else:
    print(f"  [分类汇总 - 近 {hours} 小时]")
    for k, label in cat_labels.items():
        if k in cats:
            print(f"    - {label:<20}: {cats[k]:6d} 次")
    if ip_rows:
        print(f"\n  [高频异常 IP 排行 TOP {len(ip_rows)}]")
        for idx, row in enumerate(ip_rows, 1):
            detail = ", ".join(f"{k}:{v}" for k, v in row["categories"].items())
            tags = []
            if row.get("banned"):
                tags.append("已封:" + "/".join(row["banned"]))
            if row.get("blacklisted"):
                tags.append("黑名单")
            if row.get("protected"):
                tags.append("含正常访问(保护)")
            state = f"[{' | '.join(tags)}]" if tags else "[未封禁]"
            print(f"    {idx:2d}. {row['ip']:<18} | {row['hits']:5d} 次 | {state:<22} | {detail}")
    if subnets:
        print(f"\n  [高危 /24 与 /64 网段候选（已排除正常访问与 s-ui 客户端，共 {len(subnets)} 段）]")
        for s_idx, row in enumerate(subnets[:10], 1):
            src_desc = ", ".join(f"{k}({v})" for k, v in row["sources"].items())
            tag = f"S{s_idx}."
            print(f"   {tag:>4} {row['cidr']:<18} | {row['distinct_ips']:2d} 个恶意 IP | {row['hits']:4d} 次 | {src_desc}")
PY
            local row_ip row_p
            while IFS=$'\t' read -r row_ip row_p; do
                [[ -n "$row_ip" ]] || continue
                anom_ips+=("$row_ip")
                anom_prot+=("$row_p")
            done < <(python3 -c 'import json,sys
for r in json.loads(sys.argv[1]).get("ip_rows", []):
    print(r["ip"], 1 if r.get("protected") else 0, sep="\t")' "$anom_json" 2>/dev/null || true)
            mapfile -t anom_cidrs < <(python3 -c 'import json,sys
for r in json.loads(sys.argv[1]).get("subnets", [])[:10]:
    print(r["cidr"])' "$anom_json" 2>/dev/null || true)
        elif [[ -n "$anom_json" ]]; then
            printf '%s\n' "$anom_json"
        fi

        echo ""
        echo "  [1] 强制拉黑异常 IP"
        echo "  [2] 拉黑高危 /24 或 /64 网段"
        echo "  [3] 一键解封异常 IP（24 小时内免于自动拉黑）"
        echo "  [4] 加入来源白名单"
        echo "  [5] 深度诊断指定 IP"
        echo "  [6] 诊断当前 SSH IP"
        printf '  [7] 切换统计窗口 (当前 %sh)\n' "$hours"
        echo "  [8] 刷新统计"
        echo "  [0] 返回上级"
        echo ""
        t_choice="" pick="" days="" target_ip="" hours_in=""
        prompt_input "请选择操作" "0" t_choice
        case "$t_choice" in
            1)
                prompt_input "输入异常 IP 编号（空格多选如 1 3）或直接输入 IP（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                prompt_input "封禁天数（直接回车为永久拉黑）" "" days
                local tok resolved_ip is_prot
                for tok in $pick; do
                    resolved_ip=""
                    is_prot="0"
                    if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#anom_ips[@]} )); then
                        resolved_ip="${anom_ips[$((tok - 1))]}"
                        is_prot="${anom_prot[$((tok - 1))]}"
                    else
                        resolved_ip="$tok"
                    fi
                    if [[ "$is_prot" == "1" ]]; then
                        log_warn "IP ${resolved_ip} 存在正常访问记录（保护标记），强制拉黑可能导致正常访问中断！"
                        if ! prompt_confirm_yes "确认仍要强制拉黑 ${resolved_ip}"; then
                            log_info "已跳过受保护 IP: ${resolved_ip}"
                            continue
                        fi
                    fi
                    local -a bl_args=(--bl add "$resolved_ip" --note "manual-anomaly")
                    if [[ -n "$days" && "$days" != "0" ]]; then
                        bl_args+=(--days "$days")
                    fi
                    _edge_run_ui "${bl_args[@]}" && log_ok "已强制拉黑 ${resolved_ip} 并同步内核。"
                done
                ;;
            2)
                prompt_input "输入网段编号（如 1 2 或 S1 S2）或直接输入 CIDR（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                prompt_input "封禁天数（填 0 为永久拉黑）" "30" days
                local tok num resolved_cidr
                for tok in $pick; do
                    num="${tok#[Ss]}"
                    if [[ "$num" =~ ^[0-9]+$ ]] && (( num >= 1 && num <= ${#anom_cidrs[@]} )); then
                        resolved_cidr="${anom_cidrs[$((num - 1))]}"
                    else
                        resolved_cidr="$tok"
                    fi
                    local -a bl_args=(--bl add "$resolved_cidr" --note "manual-anomaly-subnet")
                    if [[ -n "$days" && "$days" != "0" ]]; then
                        bl_args+=(--days "$days")
                    fi
                    _edge_run_ui "${bl_args[@]}" && log_ok "已拉黑网段 ${resolved_cidr} 并同步内核。"
                done
                ;;
            3)
                prompt_input "输入要解封的异常编号（空格多选如 1 2）或 IP（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                local tok resolved_ip
                for tok in $pick; do
                    if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#anom_ips[@]} )); then
                        resolved_ip="${anom_ips[$((tok - 1))]}"
                    else
                        resolved_ip="$tok"
                    fi
                    _edge_run_ui --edge-unban "$resolved_ip"
                done
                ;;
            4)
                prompt_input "输入要加白名单的异常编号（空格多选如 1 2）或 IP/CIDR/DDNS（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                echo "  [1] 仅豁免地区 451 限制    [2] 同时豁免地区 451 与 DROP"
                local scope_choice=""
                prompt_input "选择豁免范围" "1" scope_choice
                prompt_input "有效天数（直接回车为永久有效）" "" days
                local tok resolved_ip
                for tok in $pick; do
                    if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#anom_ips[@]} )); then
                        resolved_ip="${anom_ips[$((tok - 1))]}"
                    else
                        resolved_ip="$tok"
                    fi
                    local -a wl_args=(--wl add "$resolved_ip" --note "from-anomaly")
                    [[ "$scope_choice" == "2" ]] && wl_args+=(--exempt)
                    if [[ -n "$days" && "$days" != "0" ]]; then
                        wl_args+=(--days "$days")
                    fi
                    if _edge_run_ui "${wl_args[@]}"; then
                        log_ok "已加入来源白名单并同步生效: ${resolved_ip}"
                    fi
                done
                ;;
            5)
                prompt_input "输入异常编号或 IPv4/IPv6 地址" "${caller_ip}" target_ip
                [[ -n "$target_ip" ]] || continue
                if [[ "$target_ip" =~ ^[0-9]+$ ]] && (( target_ip >= 1 && target_ip <= ${#anom_ips[@]} )); then
                    target_ip="${anom_ips[$((target_ip - 1))]}"
                fi
                _edge_run_ui --edge-diagnose "$target_ip" || true
                ;;
            6)
                _edge_run_ui --edge-diagnose || true
                ;;
            7)
                prompt_input "统计近多少小时（如 6 / 24 / 72 / 168）" "$hours" hours_in
                if [[ "$hours_in" =~ ^[0-9]+$ ]] && (( hours_in > 0 )); then
                    hours="$hours_in"
                else
                    log_warn "小时数须为正整数，保持 ${hours}h。"
                fi
                ;;
            8)
                continue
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

# 子面板 [5]: 边缘审计与探针（循环操作）
_edge_menu_diagnostics() {
    local d_choice=""
    while true; do
        ui_screen_header "主菜单 > 访问控制 > 边缘审计与探针" \
            "核查边缘防护内核表、隔离挂载、GeoIP 探针、端口矩阵与日志脱敏覆盖。" \
            "vpskit --edge-audit  |  --edge-probe  |  --edge-check-ports  |  --edge-check-logs"
        echo "  [1] 边缘运行态审计"
        echo "  [2] 三点探针校验"
        echo "  [3] 容器端口发布检查"
        echo "  [4] 日志脱敏覆盖检查"
        echo "  [0] 返回上级"
        echo ""
        d_choice=""
        prompt_input "请选择操作" "0" d_choice
        case "$d_choice" in
            1)
                _edge_run_ui --edge-audit && log_ok "边缘运行态审计全部通过。"
                ;;
            2)
                _edge_run_ui --edge-probe && log_ok "三点探针校验通过。"
                ;;
            3)
                _edge_run_ui --edge-check-ports && log_ok "容器端口发布矩阵检查完成。"
                ;;
            4)
                _edge_run_ui --edge-check-logs && log_ok "五类站点日志覆盖与防网关洗白核验通过。"
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${d_choice}"
                ;;
        esac
    done
}

# 新机向导：自动探测 /srv 与主机网卡/IP，生成 edge.json、渲染配置并安装 systemd 单元
edge_init_from_srv_wizard() {
    local pass_args=()
    local has_root_arg="false"
    local arg
    for arg in "$@"; do
        [[ "$arg" == "--root" || "$arg" == --root=* ]] && has_root_arg="true"
        pass_args+=("$arg")
    done

    # 若传了 --root 离线预览参数，直接透传给 Python CLI（允许非 root 离线预览）
    if [[ "$has_root_arg" == "true" ]]; then
        edge_cli --edge-init-from-srv "${pass_args[@]}"
        return $?
    fi

    require_root

    if [[ "${VPSKIT_GUARD_LAYOUT:-}" == standalone ]] && edge_managed; then
        log_info "已检测到独立 Guard，保留原表。已有 Web 配置可使用 --upgrade。"
        if [[ ! -f /srv/ops/edge.json ]] && prompt_confirm_yes "确认增量接入 Web-Edge"; then
            edge_cli --edge-init "${pass_args[@]}"
        fi
        return
    fi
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

    local preview
    if ! preview="$(PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${VPSKIT_ROOT}/lib" python3 - <<'PYTHON'
from pathlib import Path

from edge_runtime import Edge

cfg = Edge(Path("/")).discover_srv_defaults()
fields = (
    cfg["domain"],
    ",".join(cfg["wan"]),
    " | ".join(f"{row['wan']}={row['address']}" for row in cfg["web"]),
    ",".join(map(str, cfg["ssh_tcp"])),
    ",".join(map(str, cfg["admin_tcp"])) or "无",
    cfg["bridge_gateway"],
)
if any(not field or "\n" in field or "\r" in field for field in fields):
    raise ValueError("invalid edge topology preview")
print("\n".join(fields))
PYTHON
    )"; then
        log_warn "无法生成边缘拓扑预览，请确认公网网卡/IP 与 /srv 端口档案有效。"
        return 1
    fi
    local -a fields
    mapfile -t fields <<< "$preview"
    if [[ "${#fields[@]}" -ne 6 ]]; then
        log_warn "边缘拓扑预览字段不完整，已中止初始化。"
        return 1
    fi
    local det_domain="${fields[0]}" det_wan="${fields[1]}" det_web="${fields[2]}"
    local det_ssh="${fields[3]}" det_admin="${fields[4]}" det_gw="${fields[5]}"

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

        if ! prompt_confirm "确认写入 /srv/ops/edge.json (0600)、渲染边缘配置并安装 systemd 单元吗？" "n"; then
            log_info "已取消边缘初始化。"
            return 0
        fi
    fi

    edge_cli --edge-init-from-srv "${pass_args[@]}" >/dev/null || return $?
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
                systemctl enable --now vpskit-npmplus-logrotate.timer vpskit-edge-nft.service || return 1
                edge_cli --sync-drop || return 1
                edge_cli --edge-migrate --commit || return 1
                edge_cli --sync-whitelist || return 1
                local timer
                for timer in vpskit-whitelist-sync.timer vpskit-drop-sync.timer vpskit-blacklist-auto.timer; do
                    _edge_enable_sync_timer "$timer" || return 1
                done
                edge_cli --edge-audit || return 1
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
    echo "       sudo vpskit --edge-upgrade && sudo vpskit --edge-audit"
}

# 子面板 [6]: 迁移与受控回滚（循环操作，高危操作需 YES / FORCE）
_edge_menu_lifecycle() {
    local m_choice="" cfg_path=""
    while true; do
        ui_screen_header "主菜单 > 访问控制 > 迁移与回滚" \
            "用于配置渲染、双轨切流与受控回滚；新机首次生成配置请走主菜单 [i] -> [8]。" \
            "文档: ${VPSKIT_ROOT}/docs/edge-manual-migration.md"
        echo "  [1] 渲染边缘配置"
        echo "  [2] 预交接（双轨观察）"
        echo "  [3] 正式切流生效 (需输入 YES)"
        echo "  [4] 受控回滚第一阶段 (需输入 YES)"
        echo "  [5] 回滚收尾卸表 (需输入 YES)"
        echo "  [6] 应急强制卸表 (需输入 FORCE)"
        echo "  [0] 返回上级"
        echo ""
        m_choice="" cfg_path=""
        prompt_input "请选择操作" "0" m_choice
        case "$m_choice" in
            1)
                prompt_input "本机 edge.json 路径" "/srv/ops/edge.json" cfg_path
                if [[ ! -f "$cfg_path" ]]; then
                    log_warn "未找到配置文件: ${cfg_path}"
                    continue
                fi
                _edge_run_ui --edge-render --config "$cfg_path" && log_ok "边缘运行时配置已渲染至 /srv/ops/edge-runtime。"
                ;;
            2)
                if prompt_confirm "确认执行 C3 预交接（双轨观察）？" "n"; then
                    _edge_run_ui --edge-migrate && log_ok "预交接完成，核验新表计数后可执行 [3] 正式切流。"
                fi
                ;;
            3)
                if prompt_confirm_yes "确认已核验新表计数并正式切流生效"; then
                    _edge_run_ui --edge-migrate --commit && log_ok "正式切流完成 (phase=active)。"
                else
                    log_info "已取消正式切流。"
                fi
                ;;
            4)
                if prompt_confirm_yes "确认启动受控回滚第一阶段（切回 observation 并恢复旧 Fail2ban）"; then
                    _edge_run_ui --edge-rollback && log_ok "已切回 observation；确认旧侧接管后可执行 [5] 收尾卸表。"
                else
                    log_info "已取消受控回滚。"
                fi
                ;;
            5)
                log_info "永久票据可在封禁管理菜单中逐个解封，或执行 vpskit --edge-unban IP。"
                if prompt_confirm_yes "确认旧侧已接管并卸载 inet vpskit_edge 表"; then
                    _edge_run_ui --edge-rollback --finish && log_ok "受控回滚收尾完成，已安全卸载内核表。"
                else
                    log_info "已取消收尾卸表。"
                fi
                ;;
            6)
                _edge_menu_force_rollback
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${m_choice}"
                ;;
        esac
    done
}

edge_menu_sites() {
    local op host role stack
    local -a args
    while true; do
        ui_screen_header "主菜单 > 域名与端口 > 网站域名防护" \
            "管理 NPMplus 站点日志分类与防护角色（普通站点 / API / 订阅）。" \
            "vpskit --site <list|add|del>"
        if ! _edge_run_ui --site list; then
            log_warn "请检查 /srv/ops/edge.json；首次配置可从主菜单 [i] 新机初始化 -> [8] 运行边缘向导。"
            return 0
        fi
        echo ""
        echo "  [1] 添加站点    [2] 移除站点    [0] 返回上级"
        echo ""
        prompt_input "请选择操作" "0" op
        case "$op" in
            1|add)
                prompt_input "NPMplus 域名或子域名前缀（如 pan）" "" host
                [[ -n "$host" ]] || continue
                echo "  [1] 普通站点（444）    [2] API（444/401/403）    [3] 订阅（444/401/403）"
                prompt_input "请选择站点类型" "1" role
                case "$role" in
                    1|status) role=status ;;
                    2|api)    role=api ;;
                    3|sub)    role=sub ;;
                    0)        continue ;;
                    *) log_warn "无效的站点类型"; continue ;;
                esac
                if declare -F _srv_ids >/dev/null; then
                    printf '  %s' "$(_srv_ids)"
                fi
                _edge_shield_enabled && printf '  vpskit-shield'
                echo
                prompt_input "关联栈 ID（可留空）" "" stack
                args=(--site add "$host" --role "$role")
                [[ -z "$stack" ]] || args+=(--stack "$stack")
                _edge_run_ui "${args[@]}" || continue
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

# 子面板 [1]: 黑名单管理（独立，进入直出列表与定时任务状态）
_edge_menu_bl() {
    local op target days note idx
    while true; do
        ui_screen_header "主菜单 > 访问控制 > 黑名单管理" \
            "白名单优先于内核黑名单。正常访问保护来源 IP 及其网段。" \
            "vpskit --bl <list|add|del|suggest|auto|clear-auto|sync>"
        local timer_state="${C_YELLOW}未启用${C_RESET}"
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
            timer_state="${C_GREEN}已启用（每 10 分钟检查，默认封 30 天，7 天内累计 3 次封禁可永久拉黑）${C_RESET}"
        fi
        printf '  定时自动拉黑 : %b\n\n' "$timer_state"
        _edge_run_ui --bl list || true
        echo ""
        echo "  [1] 手工拉黑 IP / 网段"
        echo "  [2] 自动拉黑高危网段和单 IP（先预览，需输入 YES）"
        echo "  [3] 挑选高危 /24 或 /64 网段"
        echo "  [4] 移除黑名单条目（24 小时内免于自动拉黑）"
        echo "  [5] 清空全部自动项 (需输入 YES)"
        echo "  [6] 开关 10 分钟定时自动拉黑"
        echo "  [7] 立即同步至内核"
        echo "  [8] 仅自动拉黑高危网段（先预览，需输入 YES）"
        echo "  [0] 返回上级"
        echo ""
        op="" target="" days="" note="" idx=""
        prompt_input "请选择操作" "0" op
        case "$op" in
            1|add)
                prompt_input "输入要拉黑的 IP 或 CIDR (如 45.141.233.0/24)" "" target
                [[ -n "$target" ]] || continue
                prompt_input "拉黑天数 (直接回车为永久拉黑)" "" days
                prompt_input "备注 (可选)" "" note
                local -a args=(--bl add "$target")
                if [[ -n "$days" ]]; then
                    args+=(--days "$days")
                fi
                if [[ -n "$note" ]]; then
                    args+=(--note "$note")
                fi
                _edge_run_ui "${args[@]}" && log_ok "已加入黑名单并生效。"
                ;;
            2|auto|8)
                local -a auto_args=(--bl auto --hours 24 --min-ips 4 --days 30)
                if [[ "$op" == "8" ]]; then
                    auto_args+=(--no-single-ip)
                else
                    local repeat_bans
                    prompt_input "7 天内累计封禁几次后永久拉黑单 IP（0 为本次关闭）" "3" repeat_bans
                    auto_args+=(--repeat-bans "$repeat_bans")
                fi
                _edge_run_ui "${auto_args[@]}" --dry-run || continue
                echo ""
                if prompt_confirm_yes "确认执行以上自动拉黑"; then
                    _edge_run_ui "${auto_args[@]}" && log_ok "自动拉黑执行完成。"
                else
                    log_info "已取消自动拉黑。"
                fi
                ;;
            3|suggest)
                local hours="24" min_ips="4" sug_json="" pick=""
                prompt_input "统计近多少小时日志" "24" hours
                prompt_input "同 /24 或 /64 的不同恶意 IP 数量阈值" "4" min_ips
                _edge_run_ui --bl suggest --hours "$hours" --min-ips "$min_ips" || continue
                sug_json="$(edge_cli --bl suggest --hours "$hours" --min-ips "$min_ips" --json 2>/dev/null || echo '[]')"
                local -a sug_cidrs=()
                mapfile -t sug_cidrs < <(python3 -c 'import json,sys; print("\n".join(x["cidr"] for x in json.loads(sys.argv[1])))' "$sug_json" 2>/dev/null || true)
                if (( ${#sug_cidrs[@]} == 0 )); then
                    continue
                fi
                echo ""
                prompt_input "输入要拉黑的编号（空格分隔如 1 2，输入 all 全选，回车取消）" "" pick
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
                    _edge_run_ui --bl add "$cidr_item" --note "manual-scan-subnet" || true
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
                prompt_input "输入序号或 IP/CIDR（无单 IP 条目时会移除覆盖它的网段，回车取消）" "" idx
                [[ -n "$idx" ]] || continue
                if [[ "$idx" =~ ^[0-9]+$ ]] && (( idx >= 1 && idx <= ${#bl_items[@]} )); then
                    target="${bl_items[$((idx - 1))]}"
                else
                    target="$idx"
                fi
                _edge_run_ui --bl del "$target" && log_ok "已从黑名单移除 ${target}。"
                ;;
            5|clear-auto)
                log_warn "此操作将清空所有自动拉黑条目（含永久累犯项），保留你手工添加的黑名单条目。"
                if prompt_confirm_yes "确认清空全部自动拉黑条目"; then
                    _edge_run_ui --bl clear-auto && log_ok "已清空全部自动拉黑条目并同步内核。"
                else
                    log_info "已取消清空自动拉黑条目。"
                fi
                ;;
            6|timer)
                if systemctl is-active --quiet vpskit-blacklist-auto.timer 2>/dev/null; then
                    if prompt_confirm "是否关闭 10 分钟定时自动拉黑？" "n"; then
                        systemctl disable --now vpskit-blacklist-auto.timer && log_ok "已关闭 vpskit-blacklist-auto.timer。"
                    fi
                elif prompt_confirm_yes "确认开启自动拉黑（每 10 分钟检查，7 天内累计 3 次封禁可永久拉黑单 IP）"; then
                    if _edge_is_standalone_host; then
                        _edge_enable_sync_timer vpskit-blacklist-auto.timer
                        continue
                    fi
                    install -m 0644 "${VPSKIT_ROOT}/templates/edge/systemd/vpskit-blacklist-auto.service" /etc/systemd/system/ &&
                        install -m 0644 "${VPSKIT_ROOT}/templates/edge/systemd/vpskit-blacklist-auto.timer" /etc/systemd/system/ &&
                        systemctl daemon-reload &&
                        _edge_enable_sync_timer vpskit-blacklist-auto.timer &&
                        log_ok "已开启每 10 分钟定时自动拉黑。"
                fi
                ;;
            7|sync)
                _edge_run_ui --bl sync && log_ok "黑名单已同步至内核。"
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${op}" ;;
        esac
    done
}

_edge_menu_shield() {
    if ! _edge_shield_enabled; then
        log_warn "当前模式未启用 Shield，已拒绝此操作。"
        return 0
    fi
    require_root
    local choice="" confirm="" recovery="" proxy_origin="" proxy_uid="" proxy_gid=""
    local -a proxy_args=()
    while true; do
        ui_screen_header "VPSKit Shield 安全管控面板与急救箱" "双救援 HTTPS 网关、Unix Socket 控制台与 SSH 凭据恢复"
        printf '%s\n' '  [1] 服务状态与审计' '  [2] SSH 凭据注册或沿用' '  [3] 启动服务' \
            '  [4] 停用服务' '  [5] SSH 凭据急救' '  [6] 回滚并移除服务' \
            '  [7] /srv 服务栈' '  [8] 安全合规体检' '  [9] 最近 50 条脱敏审计流水' \
            '  [c] 清零 NPMplus 累计未解析日志计数' \
            '  [p] 配置 NPMplus 双救援域名代理 (proxy-config)' '  [0] 返回上级'
        prompt_input "请选择操作" "0" choice
        case "$choice" in
            1) shield_cli audit || true; shield_cli ssh status || true ;;
            2) shield_cli ssh enroll || true ;;
            3) shield_cli start || true ;;
            4) shield_cli stop || true ;;
            5)
                prompt_input "输入 reset-password / reset-2fa / revoke-sessions / unlock" "" recovery
                case "$recovery" in
                    reset-password|reset-2fa|revoke-sessions|unlock)
                        if prompt_confirm_yes "执行 Shield SSH 凭据急救"; then
                            shield_cli ssh "$recovery" || true
                        fi
                        ;;
                esac
                ;;
            6)
                if prompt_confirm_yes "停用并移除 Shield 服务"; then
                    shield_cli rollback --yes || true
                fi
                ;;
            7) shield_cli stacks || true ;;
            8) shield_cli compliance || true ;;
            9) shield_cli audit-log || true ;;
            c|C)
                if prompt_confirm "清零 NPMplus 累计未解析日志计数？" "n"; then
                    shield_cli clear-unparsed || true
                fi
                ;;
            p|P)
                prompt_input "HTTPS 代理 Origin（留空使用 /srv 主域名）" "" proxy_origin
                prompt_input "NPMplus 代理 UID" "20010" proxy_uid
                prompt_input "NPMplus 代理 GID" "$proxy_uid" proxy_gid
                proxy_args=(--proxy-uid "$proxy_uid" --proxy-gid "$proxy_gid")
                if [[ -n "$proxy_origin" ]]; then
                    proxy_args+=(--origin "$proxy_origin")
                fi
                if prompt_confirm_yes "保存手工代理配置并重启已启用的 Shield 服务"; then
                    shield_cli proxy-config "${proxy_args[@]}" || true
                fi
                ;;
            0|q|Q) return ;;
            *) log_warn "无效选项: $choice" ;;
        esac
        prompt_input "按回车返回 Shield 菜单" "" confirm
    done
}

# 模块 08 交互式总入口（主菜单 [4] 访问控制）
run_module_edge_menu() {
    require_root
    if _edge_is_standalone_host || { host_is_uninitialized && ! edge_managed; }; then
        guard_only_menu
        return
    fi
    while true; do
        _edge_print_dashboard
        printf '  %b[1]%b 黑名单管理\n' "$C_RED" "$C_RESET"
        printf '  %b[2]%b 白名单管理\n' "$C_GREEN" "$C_RESET"
        printf '  %b[3]%b 地区访问策略\n' "$C_CYAN" "$C_RESET"
        printf '  %b[4]%b 规则升级与情报同步\n' "$C_CYAN" "$C_RESET"
        printf '  %b[5]%b 边缘审计与探针\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[6]%b 迁移与回滚\n' "$C_YELLOW" "$C_RESET"
        _edge_shield_enabled && printf '  %b[7]%b VPSKit Shield\n' "$C_CYAN" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""

        local e_choice=""
        prompt_input "请选择操作" "0" e_choice
        case "$e_choice" in
            1) _edge_menu_bl ;;
            2) _edge_menu_wl ;;
            3) _edge_menu_geo ;;
            4) _edge_menu_upgrade_and_sync ;;
            5) _edge_menu_diagnostics ;;
            6) _edge_menu_lifecycle ;;
            7) if _edge_shield_enabled; then _edge_menu_shield; else log_warn "未启用 Shield"; fi ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${e_choice}" ;;
        esac
    done
}

_edge_menu_force_rollback() {
    log_warn "应急卸表会清理 Guard 运行票据。请先确认云安全组或宿主机防火墙能够接管。"
    if prompt_confirm_yes "确认执行应急强制卸表" "FORCE"; then
        _edge_run_ui --edge-rollback --force && log_ok "已完成应急卸表，请立即核查 SSH 与宿主机防护。"
    else
        log_info "输入不匹配，已取消应急强制卸表。"
    fi
}

guard_backup_menu() {
    local op="" archive=""
    echo "  [1] 宿主机配置备份    [2] 恢复策略配置"
    if cap_enabled host_guard; then
        echo "  [3] 受控回滚防护    [4] 核验旧侧接管后收尾卸表    [5] 重新探测并初始化"
        echo "  [6] 应急强制卸表（需输入 FORCE）"
    fi
    prompt_input "请选择（0 返回）" 0 op
    case "$op" in
        1) prompt_input "归档路径" "vpskit-host-$(date +%Y%m%d-%H%M%S).tar.gz" archive
           _edge_run_ui --backup-host "$archive" ;;
        2) prompt_input "待恢复的 0600 归档路径" "" archive
           if [[ -n "$archive" ]] && prompt_confirm_yes "确认覆盖主机策略"; then
               _edge_run_ui --restore-host "$archive" && vpskit_load_capabilities
           fi ;;
        3|4|5)
           cap_enabled host_guard || return 1
           if prompt_confirm_yes "确认执行所选防护变更"; then
               case "$op" in
                   3) _edge_run_ui --edge-rollback ;;
                   4) _edge_run_ui --edge-rollback --finish ;;
                   5) _edge_run_ui --edge-init ;;
               esac
           fi ;;
        6) cap_enabled host_guard && _edge_menu_force_rollback ;;
    esac
}

guard_only_menu() {
    local state="${VPSKIT_HOST_ROOT:-/}" choice="" operation=""
    state="${state%/}/var/lib/vpskit/guard/state"
    if [[ -f "$state/rollback.json" ]] || grep -qsE '"phase"[[:space:]]*:[[:space:]]*"(installing|pending)"' "$state/migration.json" ||
        grep -qsE '"status"[[:space:]]*:[[:space:]]*"(running|failed)"' "$state/upgrade.json"; then
        log_warn "检测到未完成 Guard 事务。请核验 SSH 和当前防护状态。"
        if ! _edge_is_standalone_host; then
            log_info "仅允许诊断或救援，请从原有防护入口恢复。"
            return
        fi
        if [[ -f "$state/rollback.json" ]]; then
            guard_backup_menu
        elif prompt_confirm_yes "确认续跑迁移"; then
            _edge_run_ui --edge-migrate --commit
        fi
        return
    fi
    case "$(host_profile)" in
        guard-only) ;;
        proxy)
            if ! cap_enabled host_guard; then
                log_info "Host-Guard 尚未启用，请执行 --proxy enable-guard 或从 [p] -> [13] 开启。"
                return
            fi ;;
        bootstrap-only|uninitialized) _profile_apply guard-only; return ;;
        full|no-panel|legacy) log_info "本机已有完整边缘防护，保留原入口，不接管其他机器。"; return ;;
        *) log_warn "安装冲突或 orphaned-guard，仅允许只读诊断与救援，请核验 host.json。"
           echo "  [1] 诊断    [2] 解封当前 SSH 来源    [3] 从受信任归档恢复声明"
           prompt_input "选择救援操作" 0 choice
           case "$choice" in
               1) _edge_run_ui --edge-diagnose ;;
               2) firewall_unban_ip self ;;
               3) prompt_input "归档路径" "" operation
                  if [[ -n "$operation" ]] && prompt_confirm_yes "确认恢复主机声明"; then
                      _edge_run_ui --restore-host "$operation" && vpskit_load_capabilities
                  fi ;;
           esac
           return ;;
    esac
    while _edge_is_standalone_host; do
        echo "  独立 Host-Guard · $(_main_menu_edge_brief)"
        if [[ "$(host_profile)" == proxy ]]; then
            echo "  [1] 重新探测并刷新 Host-Guard"
        else
            echo "  [1] 新增防护能力"
        fi
        echo "  [2] 更新现有防护规则"
        echo "  [3] 检查与安全审计"
        echo "  [4] 管理封禁与黑白名单"
        echo "  [5] 宿主机配置备份与受控回滚"
        if [[ "$(host_profile)" == proxy ]]; then
            echo "  [6] CN 双栈准入 (status/sync/on/off)"
            echo "  [7] REALITY Guard (status/strikes/reset)"
        fi
        echo "  [0] 返回"
        prompt_input "请选择操作" 0 choice
        case "$choice" in
            1) if [[ "$(host_profile)" == proxy ]]; then
                   if prompt_confirm_yes "确认重新探测 WAN 和 SSH 并发布"; then _edge_run_ui --edge-init || true; fi
                   continue
               fi
               echo "  [1] 业务节点 no-panel    [2] 全套 full    [3] 初始化或重探测 Host-Guard"
               prompt_input "选择增量能力" 0 operation
               case "$operation" in
                   1) _profile_apply no-panel || true ;;
                   2) _profile_apply full || true ;;
                   3) if prompt_confirm_yes "确认重新探测 WAN 和 SSH 并发布"; then _edge_run_ui --edge-init || true; fi ;;
               esac ;;
            2) _edge_menu_upgrade_and_sync ;;
            3) run_module_security_audit || true ;;
            4) echo "  [1] 动态封禁与解封    [2] 黑名单    [3] 白名单"
               prompt_input "选择管理项" 0 operation
               case "$operation" in
                   1) firewall_bans_interactive_menu ;;
                   2) _edge_menu_bl ;;
                   3) _edge_menu_wl ;;
               esac ;;
            5) guard_backup_menu || true ;;
            6) if [[ "$(host_profile)" == proxy ]]; then
                   prompt_input "输入 status、sync、on 或 off（留空取消）" "status" operation
                   case "$operation" in
                       status|sync) _edge_run_ui --cn-allow "$operation" ;;
                       on|off) prompt_confirm_yes "确认切换 CN 双栈准入为 $operation（请先核对白名单）" && _edge_run_ui --cn-allow "$operation" ;;
                       *) log_warn "无效 CN 准入操作。" ;;
                   esac
               fi ;;
            7) if [[ "$(host_profile)" == proxy ]]; then
                   prompt_input "输入 status、strikes 或 reset（留空取消）" "status" operation
                   case "$operation" in
                       status|strikes) _edge_run_ui --reality-guard "$operation" ;;
                       reset) prompt_confirm_yes "清除全部 REALITY strikes 状态" && _edge_run_ui --reality-guard reset ;;
                       *) log_warn "无效 REALITY Guard 操作。" ;;
                   esac
               fi ;;
            0|q|Q) return 0 ;;
        esac
    done
}
