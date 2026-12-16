#!/usr/bin/env bash
# ==============================================================================
# modules/06-komari.sh - Komari 监控面板与 Zig Agent 极轻量探针管理模块
# 上游项目：
#   - 被控端 Zig Agent: https://github.com/luodaoyi/komari-zig-agent (~1.2MB RSS)
#   - 主控端 Komari Server: https://github.com/komari-monitor/komari
# ==============================================================================

KOMARI_UNIT_FILE="${KOMARI_UNIT_FILE:-/etc/systemd/system/komari-agent.service}"
KOMARI_AGENT_BIN="${KOMARI_AGENT_BIN:-/opt/komari/agent}"

# 读取 ExecStart，保留程序路径，只公开脱敏后的主控地址。
_komari_exec_config() {
    local -n binary_out="$1"
    local command_line arg flag="" endpoint="" token="" authority path scheme
    local word_pattern="^[[:space:]]*(([^[:space:]\"'\\\\]|\\\\.|\"([^\"\\\\]|\\\\.)*\"|'[^']*')+)"
    local authority_pattern='^(\[[[:xdigit:]:.]+\]|[[:alnum:]_][[:alnum:]_.-]*)(:[0-9]{1,5})?$'
    command_line="$(systemctl show -p ExecStart --value komari-agent.service 2>/dev/null)" || command_line=""
    case "$command_line" in
        '{ path='*' ; argv[]='*)
            binary_out="${command_line#\{ path=}"
            binary_out="${binary_out%%' ; argv[]='*}"
            command_line="${command_line#*' ; argv[]='}"
            command_line="${command_line%%' ; ignore_errors='*}"
            ;;
        *)
            if [[ ! "$command_line" =~ ^(ExecStart=)?[-@:+!]*[\"\']?/ && -f "$KOMARI_UNIT_FILE" ]]; then
                command_line="$(awk '
                    /^[[:space:]]*[#;]/ { next }
                    /^[[:space:]]*\[/ { service = ($0 ~ /^[[:space:]]*\[Service\][[:space:]]*$/); section = 1 }
                    !continued && (!section || service) && /^[[:space:]]*ExecStart[[:space:]]*=/ {
                        sub(/^[^=]*=[[:space:]]*/, "")
                        exec_start = ""
                        continued = 1
                    }
                    continued {
                        continued = sub(/\\$/, "")
                        exec_start = exec_start $0 (continued ? " " : "")
                    }
                    END { print exec_start }
                ' "$KOMARI_UNIT_FILE" 2>/dev/null)" || command_line=""
            fi
            command_line="${command_line#ExecStart=}"
            ;;
    esac

    if [[ "$command_line" =~ $word_pattern ]]; then
        arg="${BASH_REMATCH[1]}"
        command_line="${command_line:${#BASH_REMATCH[0]}}"
        if [[ -z "$binary_out" ]]; then
            arg="${arg#"${arg%%[!@:+!-]*}"}"
            case "$arg" in \"*\"|\'*\') arg="${arg:1:-1}" ;; esac
            binary_out="$arg"
        fi
    fi
    while [[ "$command_line" =~ $word_pattern ]]; do
        arg="${BASH_REMATCH[1]}"
        command_line="${command_line:${#BASH_REMATCH[0]}}"
        case "$arg" in \"*\"|\'*\') arg="${arg:1:-1}" ;; esac
        if [[ -z "$flag" ]]; then
            case "$arg" in
                --endpoint|-e|--token|-t) flag="$arg"; continue ;;
                --endpoint=*|-e=*|--token=*|-t=*) flag="${arg%%=*}"; arg="${arg#*=}" ;;
                *) continue ;;
            esac
            case "$arg" in \"*\"|\'*\') arg="${arg:1:-1}" ;; esac
        fi
        case "$flag" in
            --endpoint|-e) endpoint="$arg" ;;
            --token|-t) token="$arg" ;;
        esac
        flag=""
    done

    endpoint="${endpoint%%[?#]*}"
    if [[ ! "$endpoint" =~ ^https?:// || "$endpoint" == *[[:space:][:cntrl:]\\]* ]]; then
        return 0
    fi
    scheme="${endpoint%%://*}"
    authority="${endpoint#*://}"
    path="${authority#"${authority%%/*}"}"
    authority="${authority%%/*}"
    authority="${authority##*@}"
    [[ "$authority" =~ $authority_pattern ]] || return 0

    local secret decoded_path="$path"
    if [[ "$path" == *%* ]]; then
        printf -v decoded_path '%b' "${path//%/\\x}" 2>/dev/null || path=""
    fi
    for secret in "$token" "${CLI_KOMARI_TOKEN:-}" "${KOMARI_TOKEN:-}"; do
        [[ -n "$secret" ]] || continue
        [[ "$scheme://$authority" != *"$secret"* ]] || return 0
        if [[ "$path" == *"$secret"* || "$decoded_path" == *"$secret"* ]]; then path=""; fi
    done
    KOMARI_CONFIGURED_ENDPOINT="$scheme://$authority$path"
}

_komari_journal_event() {
    local invocation_id
    local -a filters=(--since -15min)
    invocation_id="$(systemctl show -p InvocationID --value komari-agent.service 2>/dev/null || true)"
    if [[ "$invocation_id" =~ ^[0-9a-fA-F]{32}$ && "$invocation_id" != 00000000000000000000000000000000 ]]; then
        filters+=("_SYSTEMD_INVOCATION_ID=$invocation_id")
    fi
    journalctl -u komari-agent.service -n 40 --no-pager "${filters[@]}" 2>/dev/null | awk '
        {
            line = tolower($0)
            if (line ~ /httpunauthorized|unauthorized/) {
                event = "error:主控鉴权失败"
            } else if (line ~ /websocket connect failed|connectionrefused|handshake failed|connection reset/) {
                event = "error:与主控的连接失败或中断"
            } else if (line ~ /websocket (write|read|post fallback) failed|report websocket exited|failed to send heartbeat|basic info upload failed/) {
                event = "error:向主控上报失败或连接中断"
            } else if (line ~ /report websocket connected|basic info upload finished successfully/) {
                event = "online:日志显示已连接主控或成功上报"
            }
        }
        END { print event }
    '
}

_komari_socket_connected() {
    local pid="$1" endpoint="$KOMARI_CONFIGURED_ENDPOINT" host port peers peer addresses
    local endpoint_pattern='^(https?)://(\[[^]]+\]|[^/:]+)(:([0-9]+))?(/|$)'
    [[ "$pid" =~ ^[1-9][0-9]*$ && "$endpoint" =~ $endpoint_pattern ]] || return 1
    host="${BASH_REMATCH[2]}"
    host="${host#\[}"
    host="${host%\]}"
    port="${BASH_REMATCH[4]}"
    if [[ -z "$port" ]]; then
        port=80
        [[ "${BASH_REMATCH[1]}" != https ]] || port=443
    fi
    (( 10#$port > 0 && 10#$port <= 65535 )) || return 1
    port="$((10#$port))"

    peers="$(ss -Htnp state established 2>/dev/null | awk -v pid="$pid" -v port="$port" '
        $0 ~ ("(^|[(,[:space:]])pid=" pid "([,)[:space:]]|$)") {
            peer = ($1 == "ESTAB" ? $5 : $4)
            if (sub(":" port "$", "", peer)) {
                gsub(/^\[|\]$/, "", peer)
                sub(/^::ffff:/, "", peer)
                print peer
            }
        }
    ')" || return 1
    [[ -n "$peers" ]] || return 1
    addresses="$(RES_OPTIONS='timeout:1 attempts:1' getent ahosts "$host" 2>/dev/null | awk '{ print $1 }')" || addresses=""
    addresses+=$'\n'"${host#::ffff:}"
    while IFS= read -r peer; do
        if [[ $'\n'"${addresses,,}"$'\n' == *$'\n'"${peer,,}"$'\n'* ]]; then
            return 0
        fi
    done <<< "$peers"
    return 1
}

komari_detect_status() {
    local -
    { set +x; } 2>/dev/null
    local is_active=false load_state active_state="" local_install=false
    local exec_binary="" main_pid="" process_pid="" rss_kb event="" install_detail=""
    local status_color="${C_RED:-}" online_label online_color="${C_YELLOW:-}"

    KOMARI_INSTALL_STATE=not-installed
    KOMARI_PROCESS_STATE=not-installed
    KOMARI_ONLINE_STATE=unconfigured
    KOMARI_ONLINE_DETAIL="尚未配置本机探针"
    KOMARI_CONFIGURED_ENDPOINT=""
    KOMARI_RSS_MB=""

    if systemctl is-active --quiet komari-agent.service >/dev/null 2>&1; then is_active=true; fi
    load_state="$(systemctl show -p LoadState --value komari-agent.service 2>/dev/null)" || load_state=""
    if [[ "$is_active" == false ]]; then
        active_state="$(systemctl show -p ActiveState --value komari-agent.service 2>/dev/null)" || active_state=""
    fi
    if [[ -f "$KOMARI_UNIT_FILE" || -L "$KOMARI_UNIT_FILE" || -f "$KOMARI_AGENT_BIN" && -x "$KOMARI_AGENT_BIN" ]]; then
        local_install=true
    fi

    case "$load_state" in
        loaded|masked) KOMARI_INSTALL_STATE=installed ;;
        bad-setting|error) KOMARI_INSTALL_STATE=broken ;;
        ''|not-found)
            if [[ "$local_install" == true ]]; then
                KOMARI_INSTALL_STATE=binary-only
                install_detail="systemd 未加载探针服务"
            fi
            ;;
    esac
    if [[ "$KOMARI_INSTALL_STATE" == not-installed && ( "$is_active" == true || "$active_state" =~ ^(active|activating|reloading|failed)$ ) ]]; then
        KOMARI_INSTALL_STATE=installed
    fi
    if [[ "$KOMARI_INSTALL_STATE" != not-installed ]]; then
        _komari_exec_config exec_binary
        if [[ "$load_state" == loaded && -f "$KOMARI_UNIT_FILE" && "$exec_binary" == /* &&
              "$exec_binary" != *[\\%\$]* && ! -e "$exec_binary" ]]; then
            KOMARI_INSTALL_STATE=broken
            install_detail="探针程序文件缺失"
        fi
    fi

    if [[ "$is_active" == true || "$active_state" == active ]]; then
        KOMARI_PROCESS_STATE=running
    elif [[ "$active_state" == activating || "$active_state" == reloading ]]; then
        KOMARI_PROCESS_STATE=activating
    elif [[ "$active_state" == failed ]]; then
        KOMARI_PROCESS_STATE=failed
    else
        case "$load_state" in
            loaded) KOMARI_PROCESS_STATE=stopped ;;
            masked|bad-setting) KOMARI_PROCESS_STATE="$load_state" ;;
            error) KOMARI_PROCESS_STATE=unknown ;;
        esac
        if [[ "$KOMARI_INSTALL_STATE" == binary-only ]]; then
            local binary_pattern
            binary_pattern="$(printf '%s\n' "$KOMARI_AGENT_BIN" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
            if ! command -v pgrep >/dev/null 2>&1; then
                KOMARI_PROCESS_STATE=unknown
            elif process_pid="$(pgrep -f -o -- "^(${binary_pattern}|([^[:space:]]*/)?(komari(-zig)?-agent|komari/agent))([[:space:]]|$)" 2>/dev/null)" &&
                 [[ "$process_pid" =~ ^[1-9][0-9]*$ ]]; then
                KOMARI_PROCESS_STATE=running
            else
                KOMARI_PROCESS_STATE=stopped
            fi
        fi
    fi

    case "$KOMARI_PROCESS_STATE" in
        running)
            status_color="${C_GREEN:-}"
            KOMARI_STATUS_LINE="运行中 (komari-agent.service)"
            if [[ "$KOMARI_INSTALL_STATE" == binary-only && -n "$process_pid" ]]; then
                KOMARI_STATUS_LINE="运行中 (systemd 未加载服务)"
            else
                main_pid="$(systemctl show -p MainPID --value komari-agent.service 2>/dev/null)" || main_pid=""
                process_pid="$main_pid"
            fi
            if [[ "$process_pid" =~ ^[1-9][0-9]*$ ]]; then
                rss_kb="$(ps -o rss= -p "$process_pid" 2>/dev/null | tr -d '[:blank:]')" || rss_kb=""
                if [[ "$rss_kb" =~ ^[0-9]+$ ]]; then
                    KOMARI_RSS_MB="$(LC_ALL=C awk -v k="$rss_kb" 'BEGIN {if (k > 0) printf "%.2f", k/1024}')"
                fi
            fi
            ;;
        activating)
            status_color="${C_YELLOW:-}"
            KOMARI_STATUS_LINE="启动/重启中 (komari-agent.service, activating)"
            ;;
        failed|masked|bad-setting) KOMARI_STATUS_LINE="已停止 (komari-agent.service, ${KOMARI_PROCESS_STATE})" ;;
        stopped)
            KOMARI_STATUS_LINE="已停止 (komari-agent.service)"
            if [[ "$KOMARI_INSTALL_STATE" == binary-only ]]; then
                KOMARI_STATUS_LINE="已停止 (systemd 未加载服务)"
            fi
            ;;
        unknown)
            status_color="${C_YELLOW:-}"
            KOMARI_STATUS_LINE="运行状态未知 (komari-agent.service)"
            ;;
        not-installed)
            status_color="${C_YELLOW:-}"
            KOMARI_STATUS_LINE="未安装"
            ;;
    esac
    if [[ -n "$KOMARI_RSS_MB" ]]; then KOMARI_STATUS_LINE+=" (RSS: ${KOMARI_RSS_MB} MB)"; fi
    KOMARI_STATUS_LINE="$status_color$KOMARI_STATUS_LINE${C_RESET:-}"

    if [[ "$KOMARI_PROCESS_STATE" == running ]]; then
        if command -v journalctl >/dev/null 2>&1; then
            event="$(_komari_journal_event)" || event=""
        fi
        case "$event" in
            error:*|online:*)
                KOMARI_ONLINE_STATE="${event%%:*}"
                KOMARI_ONLINE_DETAIL="${event#*:}"
                ;;
            *)
                KOMARI_ONLINE_STATE=unknown
                if _komari_socket_connected "$process_pid"; then
                    KOMARI_ONLINE_DETAIL="已检测到至主控端口的 TCP 连接，但缺少当前周期鉴权/上报日志确认，请在主控面板核实"
                else
                    KOMARI_ONLINE_DETAIL="进程运行中，主控在线状态待在面板核实"
                fi
                ;;
        esac
    elif [[ "$KOMARI_INSTALL_STATE" != not-installed ]]; then
        KOMARI_ONLINE_STATE=offline
        KOMARI_ONLINE_DETAIL="探针进程未处于运行状态"
    fi
    if [[ -n "$install_detail" ]]; then KOMARI_ONLINE_DETAIL+="，$install_detail"; fi
    case "$KOMARI_ONLINE_STATE" in
        online) online_label="在线"; online_color="${C_GREEN:-}" ;;
        error) online_label="连接异常"; online_color="${C_RED:-}" ;;
        offline) online_label="离线"; online_color="${C_RED:-}" ;;
        unknown) online_label="待核实" ;;
        unconfigured) online_label="未配置" ;;
    esac
    KOMARI_ONLINE_LINE="$online_color$online_label（$KOMARI_ONLINE_DETAIL）${C_RESET:-}"
}

komari_status_kv() {
    komari_detect_status
    printf 'install_state=%s\nprocess_state=%s\nonline_state=%s\nendpoint=%s\nrss_mb=%s\nonline_detail=%s\n' \
        "$KOMARI_INSTALL_STATE" "$KOMARI_PROCESS_STATE" "$KOMARI_ONLINE_STATE" \
        "$KOMARI_CONFIGURED_ENDPOINT" "$KOMARI_RSS_MB" "$KOMARI_ONLINE_DETAIL"
}

_komari_print_status() {
    printf '  本机探针状态: %b\n  主控在线状态: %b\n' "$KOMARI_STATUS_LINE" "$KOMARI_ONLINE_LINE"
    if [[ "$KOMARI_INSTALL_STATE" != not-installed || -n "$KOMARI_CONFIGURED_ENDPOINT" ]]; then
        printf '  主控面板地址: %s\n' "${KOMARI_CONFIGURED_ENDPOINT:-未配置}"
    fi
}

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
    if [[ "$script_name" == install.sh ]]; then
        # 上游安装输出可能包含写入 ExecStart 的凭据。
        sh "$installer" "$@" >/dev/null 2>&1
        return $?
    fi
    sh "$installer" "$@"
)

# 安装或更新被控端 Komari Zig Agent
komari_install_zig_agent() {
    local -
    { set +x; } 2>/dev/null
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
        prompt_input "请输入 Komari 主控面板地址 (如 https://status.example.com)" "" endpoint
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
        if [[ ! -t 0 ]] && { : </dev/tty; } 2>/dev/null; then
            printf '请输入 Komari 节点 Token（输入不回显）: ' >/dev/tty
            if ! IFS= read -rs token </dev/tty; then return 1; fi
            printf '\n' >/dev/tty
        else
            if ! IFS= read -rs -p '请输入 Komari 节点 Token（输入不回显）: ' token; then return 1; fi
            if [[ -t 0 ]]; then printf '\n'; fi
        fi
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
    local install_rc=0
    _run_komari_script install.sh "${install_args[@]}" || install_rc=$?
    if [[ -f "$KOMARI_UNIT_FILE" && ! -L "$KOMARI_UNIT_FILE" &&
          "$(stat -c '%a' -- "$KOMARI_UNIT_FILE" 2>/dev/null)" != 600 ]]; then
        if ! chmod 0600 -- "$KOMARI_UNIT_FILE" 2>/dev/null; then
            log_err "无法收紧 Komari 服务文件权限。"
            return 1
        fi
        if ! systemctl daemon-reload >/dev/null 2>&1; then
            log_warn "已收紧 Komari 服务文件权限，systemd 重载失败。"
        fi
    fi
    if (( install_rc != 0 )); then
        log_err "Komari 安装脚本执行失败。"
        return "$install_rc"
    fi

    sleep 2
    komari_detect_status
    _komari_print_status
    if [[ "$KOMARI_PROCESS_STATE" != running ]]; then
        log_warn "komari-agent 服务未处于运行状态。"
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
    local -
    { set +x; } 2>/dev/null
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
    local -
    { set +x; } 2>/dev/null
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
        komari_detect_status
        _komari_print_status
        printf '  固定安装版本: %s\n\n' "${KOMARI_ZIG_INSTALL_REF:-未配置（见 config/defaults.conf）}"
        [[ "$agent" != true ]] || echo "  [1] 安装 / 更新 Zig 探针"
        [[ "$agent" != true ]] || echo "  [2] Go 探针平滑替换为 Zig"
        [[ "$server" != true ]] || echo "  [3] 部署 Komari 主控面板"
        [[ "$agent" != true ]] || echo "  [4] 刷新探针状态与连接诊断"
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
            4) continue ;;
            5) komari_uninstall_agent ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${choice}" ;;
        esac
    done
}
