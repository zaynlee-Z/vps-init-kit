#!/usr/bin/env bash
# Profile plans are read-only, including the full to no-panel transition.
_profile_plan() {
    local profile="$1"
    shift
    os_profile_supported "$profile" || return 1
    if [[ "$profile" == proxy ]]; then
        echo "计划部署临时代理：Docker、管理员 SSH 与面板白名单、S-UI VLESS + REALITY + Vision，可选 Komari 探针。" >&2
        _host_manifest plan proxy --root "${VPSKIT_HOST_ROOT:-/}" --os-tier "$OS_TIER" "$@" || return 1
        if declare -F proxy_profile_plan >/dev/null; then proxy_profile_plan >&2; fi
        return
    fi
    if [[ "$profile" == no-panel && "$(host_profile)" == full ]]; then
        echo "降级 full -> no-panel。停止并移除 Shield 服务、网关配置和挂载，保留 /var/lib/vpskit-shield* 历史。" >&2
        echo "停止并取消管理 00-dockge、04-komari，保留 /srv/data/*。请移除旧 NPMplus 网关 Proxy Host。" >&2
    elif [[ "$profile" == guard-only ]]; then
        if [[ "$(host_profile)" == bootstrap-only ]]; then
            echo "C → B 原地增量升级，保留已完成的开荒和 SSH，仅接入 Host-Guard。" >&2
        else
            echo "B 新机初始化，盘点端口后执行 SSH 隔离、防火墙、Fail2ban 和独立 Host-Guard。" >&2
        fi
    elif [[ "$(host_profile)" == guard-only || "$(host_profile):$profile" == no-panel:full ]]; then
        echo "原地追加所选业务栈与 Web-Edge，保留 Guard 路径、内核表、票据和名单。" >&2
    elif [[ "$profile" == full || "$profile" == no-panel ]]; then
        echo "计划执行 clean → base → Docker → SSH 与防火墙 → 可选 Komari Agent → 初始化所选栈 → host.json → 状态检查。" >&2
    fi
    _host_manifest plan "$profile" --root "${VPSKIT_HOST_ROOT:-/}" --os-tier "$OS_TIER" "$@"
}

_profile_apply() {
    local profile="$1" root="${VPSKIT_HOST_ROOT:-/}"
    shift
    if [[ "$profile" == proxy ]]; then
        require_root || return 1
        os_profile_supported proxy || return 1
        _host_manifest plan proxy --root "$root" --os-tier "$OS_TIER" "$@" >/dev/null || return 1
        proxy_profile_apply "$@"
        return
    fi
    require_root
    _profile_plan "$profile" "$@" || return 1
    if [[ "$profile" == no-panel && "$(host_profile)" == full ]]; then
        _profile_downgrade "$@" || return 1
        vpskit_load_capabilities || return 1
        run_module_status
        return
    fi
    case "$(host_profile):$profile" in
        uninitialized:guard-only|bootstrap-only:guard-only|guard-only:no-panel|guard-only:full|no-panel:full)
            _profile_increment "$profile" "$@"
            return ;;
    esac
    case "$profile" in
        bootstrap-only|full|no-panel) ;;
        *) log_err "当前模式仅可预览。"; return 1 ;;
    esac
    local first_install=false
    if host_is_uninitialized; then
        first_install=true
    elif ! host_is_managed_manifest || [[ "$profile" != bootstrap-only || "$(host_profile)" != bootstrap-only ]]; then
        log_err "当前模式 $(host_profile) 不允许直接覆盖。请保留现有安装。"
        return 1
    fi
    if [[ "$NON_INTERACTIVE" != true ]]; then
        prompt_confirm_yes "确认执行以上开荒计划并写入 host.json" || { log_info "已取消。"; return 0; }
    elif ! host_is_uninitialized; then
        log_err "已初始化主机需要在终端输入 YES 确认。"
        return 1
    elif [[ "$SKIP_SSH_CONFIRM" != true ]]; then
        log_err "非交互加固需要 --skip-ssh-confirm，且必须保留当前 SSH 端口。"
        return 1
    fi

    # Scope the projected capabilities to this installation, including the SSH subshell.
    (
        set -e
        vpskit_load_capabilities "$profile" --os-tier "$OS_TIER" "$@"
        run_all_detections
        if [[ "$NON_INTERACTIVE" == true ]]; then
            local CLI_SSH_PORT="${CLI_SSH_PORT:-$CURRENT_SSH_PORT}"
            if [[ "${CURRENT_SSH_PORTS[*]}" != "$CLI_SSH_PORT" ]]; then
                die "SSH 端口迁移必须交互验证，未开始开荒。"
            fi
            if cap_enabled komari_agent &&
                [[ -z "${CLI_KOMARI_ENDPOINT:-${KOMARI_ENDPOINT:-}}" || -z "${CLI_KOMARI_TOKEN:-${KOMARI_TOKEN:-}}" ]]; then
                die "非交互安装探针需要 --komari-endpoint 和 --komari-token。"
            fi
        fi
        local -a finalize=()
        local CURRENT_BACKUP_DIR="" ENABLE_UFW=true ENABLE_FAIL2BAN=true ENABLE_UFW_DOCKER_PROTECTION=true
        backup_init_session "$profile"
        if [[ "$first_install" == true ]]; then
            finalize+=(--bootstrap-snapshot "$CURRENT_BACKUP_DIR")
        fi
        run_module_clean
        run_module_base
        if cap_enabled docker; then run_module_docker; fi
        run_module_security true
        if cap_enabled komari_agent; then komari_install_zig_agent; fi
        if cap_enabled srv; then
            backup_register_target "${root%/}/srv/ops/ports.env"
            run_module_srv_stacks
        fi
        backup_register_target "${root%/}/etc/vpskit/host.json"
        _host_manifest write "$profile" --root "$root" --os-tier "$OS_TIER" "$@" "${finalize[@]}" >/dev/null
    )
    vpskit_load_capabilities
    run_module_status
}

_profile_downgrade() {
    local root="${VPSKIT_HOST_ROOT:-/}" previous="$VPSKIT_HOST_STACKS" next removed
    next="$(vpskit_load_capabilities no-panel --os-tier "$OS_TIER" "$@" && echo "$VPSKIT_HOST_STACKS")" || return 1
    removed="$(_srv_removed "$previous" "$next")"
    echo "本次停用 ${removed:-无}，保留 $next"
    _srv_confirm_disable "确认降级为 no-panel 并移除 Shield" || return 1
    _srv_retire "$removed" || return 1
    if [[ "$root" == / ]]; then
        shield_cli rollback --yes || return 1
    else
        PYTHONPATH="$VPSKIT_ROOT/lib" python3 -B -c '
from pathlib import Path
import sys
from shield_lifecycle import stop
stop(None, remove=True, root=Path(sys.argv[1]))' "$root" || return 1
    fi
    _host_manifest write no-panel --root "$root" --os-tier "$OS_TIER" "$@" >/dev/null || return 1
    vpskit_load_capabilities || return 1
    if [[ -n "$(_srv_removed "$next" "$previous")" ]]; then
        run_module_srv_stacks || return 1
    fi
    _srv_refresh_selection
}

profile_command() {
    case "$PROFILE_ACTION" in
        list) _host_manifest list ;;
        show|detect) _host_manifest "$PROFILE_ACTION" --root "${VPSKIT_HOST_ROOT:-/}" ;;
        plan) _profile_plan "$PROFILE_NAME" "${PROFILE_OPTIONS[@]}" ;;
        apply) _profile_apply "$PROFILE_NAME" "${PROFILE_OPTIONS[@]}" ;;
        *) die "--profile 需要 list、show、detect、plan 或 apply" ;;
    esac
}

_profile_select() {
    local first="$1" selection profile stacks
    local -a options=()
    while true; do
        options=()
        if [[ "$first" == true ]]; then
            echo "  首次运行 · 主机模式向导"
        else
            ui_screen_header "主机模式与能力管理" "当前模式 $(host_profile)，选择目标模式预览计划。" "vpskit --profile show"
            echo "  [v] 查看当前能力声明"
        fi
        echo "  [1] 主节点全套"
        echo "  [2] 业务节点 · 无独立面板"
        echo "  [3] 仅安全防护"
        echo "  [4] 仅系统开荒"
        echo "  [5] 自定义能力组合"
        echo "  [6] 临时代理服务器 (S-UI VLESS+REALITY+Vision)"
        if [[ "$first" == true ]]; then
            echo "  [M] 直接进入完整工具箱"
            echo "  [0] 退出"
        else
            echo "  [0] 返回"
        fi
        prompt_input "选择模式" 0 selection
        case "$selection" in
            1) profile=full ;;
            2) profile=no-panel ;;
            3) guard_only_menu; return ;;
            4) profile=bootstrap-only ;;
            5) profile=custom ;;
            6) profile=proxy ;;
            v|V) _host_manifest show --root "${VPSKIT_HOST_ROOT:-/}"; continue ;;
            m|M) [[ "$first" != true ]] || return 0; continue ;;
            0|q|Q) [[ "$first" != true ]] || exit 0; return 0 ;;
            *) log_warn "无效选项"; continue ;;
        esac
        if [[ "$profile" == full || "$profile" == no-panel ]]; then
            _srv_registry list
            prompt_input "选择栈 ID（逗号分隔，留空使用预设，降级时保留已选业务栈）" "" stacks
            [[ -z "$stacks" ]] || options+=(--stacks "$stacks")
            if [[ "$profile" == no-panel && "$first" == true ]]; then
                prompt_confirm "追加 Komari Zig Agent？" n && options+=(--with-komari-agent)
            fi
            if host_is_uninitialized || [[ "$(host_profile)" == guard-only || "$(host_profile):$profile" == no-panel:full || "$(host_profile):$profile" == full:no-panel ]]; then
                _profile_apply "$profile" "${options[@]}"
                return
            fi
        elif [[ "$profile" == proxy ]]; then
            if host_is_uninitialized || [[ "$(host_profile)" == proxy ]]; then
                _profile_apply proxy "${options[@]}" || return 1
                vpskit_load_capabilities || return 1
                return
            fi
        elif [[ "$profile" == custom || "$first" == false ]]; then
            if [[ "$profile" == custom ]]; then
                prompt_confirm "追加系统开荒？" n && options+=(--with-bootstrap)
            fi
            prompt_confirm "追加 Docker 和转发防护？" n && options+=(--with-docker)
            prompt_confirm "追加 Komari Zig Agent？" n && options+=(--with-komari-agent)
            if [[ "$profile" == custom ]]; then
                prompt_input "选择栈 ID（逗号分隔，留空使用预设）" "" stacks
                [[ -z "$stacks" ]] || options+=(--stacks "$stacks")
            fi
        fi
        if [[ "$profile" == bootstrap-only && "$first" == true ]]; then
            _profile_apply "$profile" "${options[@]}"
            return
        fi
        _profile_plan "$profile" "${options[@]}" || continue
        if [[ "$profile" == bootstrap-only ]] && { host_is_uninitialized || [[ "$(host_profile)" == bootstrap-only ]]; }; then
            if prompt_confirm "进入开荒执行确认？" n; then
                _profile_apply "$profile" "${options[@]}"
                return
            fi
        else
            log_info "本次仅预览计划，未修改系统。"
        fi
    done
}

# Keep standalone Guard recovery independent of the legacy Edge runtime.
_check_host_action() {
    local action="$1"
    if [[ "$(host_mode)" == orphaned-guard ]]; then
        case "$action" in
            --restore-host|profile|audit|status|99|ssh-logs|ssh-rollback|rollback|list-backups|bans|unban|live-inbound|--edge-audit|--edge-diagnose|--diagnose|--edge-unban) return 0 ;;
            *) die "orphaned-guard 缺少 host.json，仅允许诊断或救援。请使用 --audit、--unban 或 --rollback。" ;;
        esac
    fi
    host_is_managed_manifest || return 0
    case "$action" in
        all) [[ "$VPSKIT_HOST_PROFILE" == full ]] ;;
        --shield|--panel) cap_enabled shield ;;
        --geo|--site)
            cap_enabled web_edge && { [[ "$action" == --site ]] || cap_enabled geoip; } ||
                die "当前主机未启用 Web-Edge / GeoIP，未修改任何文件" ;;
        --edge-init-from-srv|--edge-probe|--edge-check-*) cap_enabled web_edge ;;
        --edge-*|--bl|--wl|--sync-*|--anomalies|--diagnose|edge|08) cap_enabled host_guard ;;
        clean|01|base|02) cap_enabled bootstrap ;;
        docker|03) cap_enabled docker ;;
        firewall|05) cap_enabled firewall ;;
        fail2ban|bans|unban) cap_enabled fail2ban ;;
        security|04|passwd-*|rename-ssh-user|ssh-user-manage) cap_enabled ssh ;;
        komari|06) cap_enabled komari_agent || cap_enabled komari_server ;;
        proxy|09) [[ "$VPSKIT_HOST_PROFILE" == proxy ]] || die "当前模式 $(host_profile) 不兼容临时代理操作。" ;;
        restore-srv) cap_enabled srv || die "当前模式未启用 SRV 能力，请先启用 SRV 再恢复归档。" ;;
        stacks|--stacks) cap_enabled srv || die "当前模式未启用 /srv，无法管理业务栈。" ;;
        srv|07|backup-srv) cap_enabled srv ;;
        npm-*) stack_enabled 01-npmplus ;;
        cpa-plugins) stack_enabled 03-cpa ;;
        allow-docker-port|deny-docker-port) cap_enabled docker_firewall ;;
        *) return 0 ;;
    esac || die "当前模式 $(host_profile) 未启用 $action。"
}

_menu_allowed() {
    case "$1:${2,,}" in
        main:s) cap_enabled shield ;;
        main:p) [[ "${VPSKIT_HOST_PROFILE:-}" == proxy ]] || { declare -F proxy_is_configured >/dev/null && proxy_is_configured; } ;;
        main:1) cap_enabled fail2ban ;;
        main:2|main:4) cap_enabled host_guard ;;
        init:8) cap_enabled web_edge ;;
        main:5|init:6) cap_enabled firewall ;;
        main:6) [[ "$VPSKIT_HOST_PROFILE" != guard-only ]] && { cap_enabled docker || cap_enabled komari_agent; } ;;
        main:7|init:5) cap_enabled ssh ;;
        init:1) cap_enabled bootstrap && cap_enabled docker && cap_enabled komari_agent && cap_enabled srv ;;
        init:2|init:3) cap_enabled bootstrap ;;
        init:4) cap_enabled docker ;;
        init:7|init:s|backup:[12]) cap_enabled srv ;;
        *) return 0 ;;
    esac
}

_menu_check() {
    _menu_allowed "$@" && return 0
    log_warn "当前模式 $(host_profile) 未启用此功能，已拒绝选项 $2。"
    return 1
}

_host_label() {
    local label
    label="$(host_profile)"
    if host_is_legacy; then label=Legacy; fi
    printf '%s %s | %s' "${OS_ID^}" "$OS_VERSION_ID" "$label"
}

_guard_inventory() {
    local ports="" item
    echo "B 新机初始化 · 只读盘点监听端口和未纳管 Docker"
    ss -Hltunp || { log_err "无法盘点监听端口，未修改防火墙。"; return 1; }
    if [[ -S /run/docker.sock ]] || pgrep -x dockerd >/dev/null 2>&1; then
        log_warn "发现未纳管 Docker，请核对已发布端口。独立防护不会修改容器转发策略。"
    fi
    prompt_input "确认需保留的公网业务端口（如 443/tcp 53/udp，留空不新增）" "" ports
    read -r -a GUARD_BUSINESS_PORTS <<< "$ports"
    for item in "${GUARD_BUSINESS_PORTS[@]}"; do
        [[ "$item" =~ ^[1-9][0-9]{0,4}/(tcp|udp)$ ]] && is_valid_port "${item%/*}" ||
            { log_err "业务端口格式无效。"; return 1; }
    done
    echo "保留现有规则和 SSH，新增放行 ${ports:-无}。"
}

_profile_increment() {
    local profile="$1" previous root="${VPSKIT_HOST_ROOT:-/}" had_docker=false had_agent=false
    local -a GUARD_BUSINESS_PORTS=() finalize=()
    shift
    previous="$(host_profile)"
    if [[ "$NON_INTERACTIVE" == true ]]; then
        log_err "需要在终端核对端口和防护变更并输入 YES。"
        return 1
    fi
    if host_is_uninitialized; then
        _guard_inventory || return 1
    else
        cap_enabled docker && had_docker=true
        cap_enabled komari_agent && had_agent=true
        local state="${root%/}/var/lib/vpskit/guard/state"
        if [[ -e "$state/rollback.json" ]] ||
            grep -qsE '"phase"[[:space:]]*:[[:space:]]*"installing"' "$state/migration.json" ||
            grep -qsE '"status"[[:space:]]*:[[:space:]]*"(failed|running)"' "$state/upgrade.json"; then
            log_err "请先在防护菜单完成待处理事务。"
            return 1
        fi
        if [[ "$previous" == no-panel ]] && grep -qsE '"web_pending": *true' "$state/migration.json"; then
            log_err "请先启动 Web 服务并执行 --edge-migrate --commit 再追加面板。"
            return 1
        fi
        if [[ "$previous" == guard-only && ( -f "$root/srv/ops/ports.env" || -d "$root/srv/ops/edge-runtime" ) ]]; then
            log_err "发现未纳管业务配置，请先诊断冲突。"
            return 1
        fi
    fi
    prompt_confirm_yes "确认执行 $previous → $profile 并更新 host.json" || { log_info "已取消。"; return 0; }
    (
        local CURRENT_BACKUP_DIR="" ENABLE_UFW=true ENABLE_FAIL2BAN=true ENABLE_UFW_DOCKER_PROTECTION=true
        local DEFER_PROFILE_EDGE=true
        vpskit_load_capabilities "$profile" --os-tier "$OS_TIER" "$@" || exit 1
        backup_init_session "$profile" || exit 1
        if [[ "$previous" == uninitialized ]]; then
            finalize+=(--bootstrap-snapshot "$CURRENT_BACKUP_DIR")
            run_all_detections || exit 1
            if cap_enabled bootstrap; then
                run_module_clean && run_module_base || exit 1
            fi
        fi
        if [[ "$profile" == guard-only && "$root" == / ]]; then
            command -v nft >/dev/null || pkg_install nftables || exit 1
            [[ -x /usr/local/bin/vpskit ]] || install_global_cli || exit 1
        fi
        if cap_enabled docker && [[ "$had_docker" != true ]]; then run_module_docker || exit 1; fi
        if [[ "$previous" == uninitialized ]]; then run_module_security true || exit 1; fi
        if cap_enabled komari_agent && [[ "$had_agent" != true ]]; then komari_install_zig_agent || exit 1; fi
        if cap_enabled srv; then run_module_srv_stacks || exit 1; fi
        backup_register_target "${root%/}/etc/vpskit/host.json" || exit 1
        _host_manifest write "$profile" --root "$root" --os-tier "$OS_TIER" "$@" "${finalize[@]}" >/dev/null || exit 1
    ) || return 1
    vpskit_load_capabilities || return 1
    if [[ "$profile" == guard-only ]]; then
        edge_cli --edge-init || return 1
        run_module_security_audit
    elif [[ "$previous" == guard-only ]]; then
        edge_cli --edge-init || return 1
        log_info "已保留原表和名单，SSH 白名单可独立同步。启动 npmplus 并准备 Country.mmdb 后，请执行 --edge-migrate --commit、--sync-whitelist 和 --edge-audit。"
    elif edge_managed; then
        edge_cli --upgrade
    else
        _srv_render_edge
    fi
}
