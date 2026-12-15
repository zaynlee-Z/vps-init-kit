#!/usr/bin/env bash
# ==============================================================================
# modules/06-komari.sh - Komari 监控面板与 Zig Agent 极轻量探针管理模块
# 上游项目：
#   - 被控端 Zig Agent: https://github.com/luodaoyi/komari-zig-agent (~1.2MB RSS)
#   - 主控端 Komari Server: https://github.com/komari-monitor/komari
# ==============================================================================

# 网络失败可换源，内容校验失败则立即停止。
_fetch_komari_script() {
    local script_name="$1" out_file="$2" expected="" actual
    local ref="${KOMARI_ZIG_INSTALL_REF:-}"
    case "$script_name" in
        install.sh) expected="${KOMARI_ZIG_INSTALL_SHA256:-}" ;;
        replace.sh) expected="${KOMARI_ZIG_REPLACE_SHA256:-}" ;;
    esac
    if [[ ! "$ref" =~ ^[a-fA-F0-9]{40}$ || ! "$expected" =~ ^[a-fA-F0-9]{64}$ ]]; then
        rm -f -- "$out_file"
        log_err "请在 config/local.conf 或环境中配置完整 KOMARI_ZIG_INSTALL_REF 和对应脚本的 SHA-256。"
        return 1
    fi

    detect_network
    local raw="https://raw.githubusercontent.com/luodaoyi/komari-zig-agent/${ref}/${script_name}"
    local cdn="https://fastly.jsdelivr.net/gh/luodaoyi/komari-zig-agent@${ref}/${script_name}"
    local urls=("$raw" "$cdn")
    [[ "${IS_CN_NET:-false}" != "true" ]] || urls=("$cdn" "$raw")

    local url
    for url in "${urls[@]}"; do
        if curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 5 --retry 2 "$url" -o "$out_file"; then
            if actual="$(sha256sum < "$out_file")" && [[ "${actual%% *}" == "${expected,,}" ]]; then
                return 0
            fi
            rm -f -- "$out_file"
            log_err "Komari ${script_name} SHA-256 校验失败，安装已中止。"
            return 1
        fi
    done
    rm -f -- "$out_file"
    log_err "两个下载源均无法获取 Komari ${script_name}。"
    return 1
}

# 在独立临时文件中完成校验、执行与清理。
_run_komari_script() (
    local script_name="$1" installer
    shift
    installer="$(mktemp /tmp/komari-zig.XXXXXXXX.sh)" || return 1
    trap 'rm -f -- "$installer"' EXIT
    _fetch_komari_script "$script_name" "$installer" || return 1
    sh "$installer" "$@"
)

# 安装或更新被控端 Komari Zig Agent
komari_install_zig_agent() {
    log_step "部署被控端探针: Komari Zig Agent (luodaoyi/komari-zig-agent)"
    require_root

    if ! command -v curl >/dev/null 2>&1; then
        pkg_refresh || return 1
        pkg_install curl ca-certificates || return 1
    fi

    local endpoint="${CLI_KOMARI_ENDPOINT:-${KOMARI_ENDPOINT:-}}"
    local token="${CLI_KOMARI_TOKEN:-${KOMARI_TOKEN:-}}"
    local disable_web_ssh="${CLI_KOMARI_DISABLE_WEB_SSH:-${KOMARI_DISABLE_WEB_SSH:-true}}"
    local disable_auto_update="${KOMARI_DISABLE_AUTO_UPDATE:-false}"
    local ignore_cert="${CLI_KOMARI_IGNORE_CERT:-${KOMARI_IGNORE_UNSAFE_CERT:-false}}"

    while [[ -z "$endpoint" || ! "$endpoint" =~ ^https?:// ]]; do
        if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
            die "未提供合法的 Komari 面板地址 (--komari-endpoint https://...)！"
        fi
        prompt_input "请输入 Komari 主控面板地址 (如 https://status.example.com)" "$endpoint" endpoint
        endpoint="${endpoint%/}"
        if [[ ! "$endpoint" =~ ^https?:// ]]; then
            log_warn "面板地址必须以 http:// 或 https:// 开头，请重新输入。"
            endpoint=""
        fi
    done

    while [[ -z "$token" ]]; do
        if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
            die "未提供 Komari 节点鉴权 Token (--komari-token <TOKEN>)！"
        fi
        prompt_input "请输入 Komari 节点 Token" "" token
    done

    if [[ -z "${CLI_KOMARI_DISABLE_WEB_SSH:-}" && "${NON_INTERACTIVE:-false}" != "true" ]]; then
        if prompt_confirm "安全建议：是否禁用探针的远程 Web SSH 控制功能 (--disable-web-ssh)？" "y"; then
            disable_web_ssh="true"
        else
            disable_web_ssh="false"
        fi
    fi

    local install_args=(
        "--endpoint" "$endpoint"
        "--token" "$token"
    )
    [[ "$disable_web_ssh" == "true" ]] && install_args+=("--disable-web-ssh")
    [[ "$disable_auto_update" == "true" ]] && install_args+=("--disable-auto-update")
    [[ "$ignore_cert" == "true" ]] && install_args+=("--ignore-unsafe-cert")

    log_info "正在校验并执行固定版本的 Komari 安装脚本..."
    _run_komari_script install.sh "${install_args[@]}" || return 1

    sleep 1
    if systemctl is-active --quiet komari-agent 2>/dev/null; then
        local rss_kb rss_str=""
        rss_kb="$(ps -o rss= -p "$(systemctl show -p MainPID --value komari-agent 2>/dev/null || echo 0)" 2>/dev/null | tr -d ' ' || true)"
        if [[ -n "$rss_kb" && "$rss_kb" =~ ^[0-9]+$ ]] && (( rss_kb > 0 )); then
            rss_str=" (当前内存占用: $(awk -v k="$rss_kb" 'BEGIN {printf "%.2f MB", k/1024}'))"
        fi
        log_ok "Komari Zig Agent 已成功启动并设为开机自启${rss_str}！"
    else
        log_warn "komari-agent 服务未处于 active 状态，请执行 journalctl -u komari-agent -n 30 查看详情。"
        if declare -F host_is_managed_manifest >/dev/null && host_is_managed_manifest; then return 1; fi
    fi
}

# 将已有原版 Go Agent 平滑替换为 Zig Agent
komari_replace_go_with_zig() {
    log_step "平滑替换官方 Go 版 komari-agent 为 Zig 版"
    require_root

    _run_komari_script replace.sh || return 1
    log_ok "已成功替换为 Komari Zig Agent！"
}

# 卸载被控端 Komari Agent
komari_uninstall_agent() {
    log_step "卸载被控端 Komari Agent"
    require_root

    if ! prompt_confirm_yes "确认停止并彻底卸载本机 komari-agent 探针"; then
        log_info "已取消卸载。"
        return 0
    fi

    systemctl stop komari-agent 2>/dev/null || true
    systemctl disable komari-agent 2>/dev/null || true
    rm -f /etc/systemd/system/komari-agent.service
    systemctl daemon-reload 2>/dev/null || true

    # 仅移除 agent 二进制与发现配置，避免误删可能同目录部署的 Server 数据
    rm -f /opt/komari/agent /opt/komari/auto-discovery.json
    rmdir /opt/komari 2>/dev/null || true

    log_ok "本机 Komari Agent 已卸载完毕（请记得在主控面板后台同步删除对应节点）。"
}

# 部署主控端 Komari Server 面板 (Docker Compose 方式)
komari_deploy_server_docker() {
    if declare -F cap_enabled >/dev/null && ! cap_enabled komari_server; then
        log_warn "当前主机模式未启用 Komari Server。"
        return 1
    fi
    log_step "部署主控端面板: Komari Server (Docker Compose)"
    require_root

    if ! command -v docker >/dev/null 2>&1; then
        log_warn "当前尚未安装 Docker，主控端部署依赖 Docker 环境。"
        if prompt_confirm_yes "是否立即先执行模块 03 安装官方稳定版 Docker？"; then
            run_module_docker
        else
            return 0
        fi
    fi

    local srv_dir="${KOMARI_SERVER_DIR:-/opt/komari-server}"
    local srv_port="${KOMARI_SERVER_PORT:-25774}"
    local bind_mode="1"

    printf '\n  [1] 仅监听本地回环 127.0.0.1:%s (强烈推荐：配合 Caddy / Nginx 域名反代开启 HTTPS)\n' "$srv_port"
    printf '  [2] 监听公网全网卡 0.0.0.0:%s   (直接通过 IP:%s 访问，自动同步 UFW 规则)\n' "$srv_port" "$srv_port"
    prompt_input "请选择端口绑定模式" "1" bind_mode

    local port_mapping="127.0.0.1:${srv_port}:25774"
    if [[ "$bind_mode" == "2" ]]; then
        port_mapping="${srv_port}:25774"
    fi

    install -d -m 0755 "${srv_dir}/data"
    write_file_idempotent "${srv_dir}/docker-compose.yml" 0644 <<EOF || true
services:
  komari:
    image: ghcr.io/komari-monitor/komari:latest
    container_name: komari-server
    restart: unless-stopped
    ports:
      - "${port_mapping}"
    volumes:
      - ./data:/app/data
EOF

    log_info "正在拉取镜像并启动 Komari Server 容器..."
    (cd "$srv_dir" && docker compose up -d)

    if [[ "$bind_mode" == "2" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        firewall_allow_docker_port "25774/tcp"
    fi

    log_ok "Komari Server 主控端已启动！目录: ${srv_dir}"
    log_info "首次启动初始管理员账号密码可通过以下命令查看："
    printf '    %bdocker logs komari-server | head -n 30%b\n' "$C_CYAN" "$C_RESET"
}

# 一键开荒全流程 (--all) 中的自动化/轻量询问钩子
run_module_komari_init() {
    log_step "模块 [06/06]: Komari + Zig Agent 监控探针接入"

    # 若已通过命令行或配置文件提供了 Endpoint 与 Token，直接静默安装
    if [[ -n "${CLI_KOMARI_ENDPOINT:-${KOMARI_ENDPOINT:-}}" && -n "${CLI_KOMARI_TOKEN:-${KOMARI_TOKEN:-}}" ]]; then
        komari_install_zig_agent
        return $?
    fi

    if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
        log_info "未传入 --komari-endpoint / --komari-token，跳过探针自动接入（后续可随时运行 vpskit -m komari 安装）。"
        return 0
    fi

    if prompt_confirm "是否现在安装并接入被控端 Komari Zig Agent 探针？(跳过可后续随时接入)" "y"; then
        komari_install_zig_agent
    else
        log_info "已跳过探针安装，后续你随时可执行 'sudo vpskit -m komari' 接入。"
    fi
}

# 独立调用模块 (-m komari 或主菜单进入)
run_module_komari() {
    require_root

    local agent=true server=true
    if declare -F cap_enabled >/dev/null; then
        cap_enabled komari_agent || agent=false
        cap_enabled komari_server || server=false
    fi
    # 若命令行直接带齐了参数，直接执行 Agent 安装无需进子菜单
    if [[ -n "${CLI_KOMARI_ENDPOINT:-}" && -n "${CLI_KOMARI_TOKEN:-}" ]]; then
        [[ "$agent" == true ]] || return 1
        komari_install_zig_agent
        return $?
    fi

    while true; do
        ui_screen_header "主菜单 > 容器与服务 > Komari 探针管理" \
            "管理轻量 Zig 探针接入、平滑替换与运行状态。" \
            "vpskit -m komari"
        local status_line="${C_YELLOW}未安装${C_RESET}"
        if systemctl is-active --quiet komari-agent.service 2>/dev/null; then
            status_line="${C_GREEN}运行中 (komari-agent.service)${C_RESET}"
        else
            local load_state
            load_state="$(systemctl show -p LoadState --value komari-agent.service 2>/dev/null || true)"
            if [[ "$load_state" == loaded ]]; then
                status_line="${C_RED}已停止 (komari-agent.service)${C_RESET}"
            elif [[ -n "$load_state" && "$load_state" != not-found ]]; then
                status_line="${C_RED}已停止 (komari-agent.service, ${load_state})${C_RESET}"
            fi
        fi
        printf '  本机探针状态: %b\n' "$status_line"
        printf '  固定安装版本: %s\n\n' "${KOMARI_ZIG_INSTALL_REF:-未配置（见 config/defaults.conf）}"
        [[ "$agent" != true ]] || echo "  [1] 安装 / 更新 Zig 探针"
        [[ "$agent" != true ]] || echo "  [2] Go 探针平滑替换为 Zig"
        [[ "$server" != true ]] || echo "  [3] 部署 Komari 主控面板"
        [[ "$agent" != true ]] || echo "  [4] 查看探针状态与日志"
        [[ "$agent" != true ]] || echo "  [5] 卸载本机探针 (需输入 YES)"
        echo "  [0] 返回上级"
        echo ""

        local choice=""
        prompt_input "请选择操作" "0" choice
        if [[ "$choice" == 3 && "$server" != true || "$choice" =~ ^[1245]$ && "$agent" != true ]]; then
            log_warn "当前模式未启用此功能。"
            continue
        fi
        case "$choice" in
            1) komari_install_zig_agent || log_warn "探针安装未完成。" ;;
            2) komari_replace_go_with_zig || log_warn "探针替换未完成。" ;;
            3) komari_deploy_server_docker ;;
            4)
                systemctl status komari-agent --no-pager -l 2>/dev/null || log_warn "未检测到 komari-agent 服务。"
                ;;
            5) komari_uninstall_agent ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${choice}" ;;
        esac
    done
}
