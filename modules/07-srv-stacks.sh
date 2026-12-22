#!/usr/bin/env bash
# ==============================================================================
# modules/07-srv-stacks.sh - 企业级 /srv 容器编排脚手架、最小权限隔离与网关防刷初始化
# 设计原则：
#   1. 严格遵循关注点分离：/srv/{stacks,data,logs,ops}
#   2. 专用无登录 UID/GID (20010~20060) 权限隔离 + .env 0600 机密保护
#   3. 自动分配不冲突的随机高位端口并持久化至 /srv/ops/ports.env
#   4. 联动 Tailscale 私网放行 + UFW 公网最小暴露 + Fail2ban (NPMplus alog 状态码防扫)
#   5. 仅生成完整编排目录与配置，【绝不自动拉起容器】，确保管理员逐个审阅、逐个启动！
# ==============================================================================

if [[ -n "${VPSKIT_HOST_ROOT:-}" ]]; then
    readonly SRV_ROOT="${VPSKIT_HOST_ROOT%/}/srv"
else
    readonly SRV_ROOT="/srv"
fi
readonly SRV_PORTS_FILE="$SRV_ROOT/ops/ports.env"

_srv_registry() {
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/stack_registry.py" "$@"
}

_srv_selected() {
    if [[ -v SRV_SELECTION ]]; then
        [[ ",$SRV_SELECTION," == *",$1,"* ]]
    else
        ! declare -F stack_enabled >/dev/null || stack_enabled "$1"
    fi
}

_srv_ids() {
    if [[ -v SRV_SELECTION ]]; then
        printf '%s\n' "$SRV_SELECTION"
    elif [[ "${VPSKIT_HOST_MODE:-}" == managed ]]; then
        printf '%s\n' "$VPSKIT_HOST_STACKS"
    else
        _srv_registry list --csv
    fi
}

_srv_write_manifest() {
    local -a flags=()
    _srv_shield_enabled && flags+=(--shield)
    [[ "${SRV_LEGACY:-false}" == true ]] && flags+=(--legacy)
    _srv_registry write-manifest --srv-root "$SRV_ROOT" --stacks "$SRV_SELECTION" "${flags[@]}"
}

_USED_PORTS_SESSION=()

# 在调用方 shell 中预留端口，先随机起点再逐个检查，避免重复抽取和无限循环。
_pick_unused_high_port() {
    local result_var="$1" candidate offset start occupied=""
    start=$(( (RANDOM * 37 + RANDOM) % 27000 ))
    if command -v ss >/dev/null 2>&1; then
        occupied="$(ss -Htuln | awk '{sub(/^.*:/, "", $5); if ($5 ~ /^[0-9]+$/) print $5}')" || return 1
    fi
    local -A used=()
    local port
    for port in ${occupied} "${_USED_PORTS_SESSION[@]}"; do
        [[ "$port" =~ ^[0-9]+$ ]] && used[$port]=1
    done
    for (( offset=0; offset<27000; offset++ )); do
        candidate=$(( 32000 + (start + offset) % 27000 ))
        [[ -z "${used[$candidate]:-}" ]] || continue
        _USED_PORTS_SESSION+=("$candidate")
        printf -v "$result_var" '%s' "$candidate"
        return 0
    done
    log_err "32000–58999 范围内没有可用端口。"
    return 1
}

_validate_srv_port_matrix() {
    local allow_missing="${1:-false}" key port
    local -A seen=()
    for key in "${_SRV_PORT_VARS[@]}"; do
        port="${!key:-}"
        [[ -z "$port" && "$allow_missing" == true ]] && continue
        if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
            log_err "端口矩阵缺少有效的 ${key}。"
            return 1
        fi
        if [[ -n "${seen[$port]:-}" ]]; then
            log_err "端口矩阵重复: ${seen[$port]} 与 ${key} 均使用 ${port}。"
            return 1
        fi
        seen[$port]="$key"
    done
}

_allocate_srv_ports() {
    detect_ssh_state
    # 预留固定的 Tailscale UDP 端口，即使 tailscaled 尚未开始监听。
    _USED_PORTS_SESSION=("${CURRENT_SSH_PORTS[@]:-${CURRENT_SSH_PORT:-22}}" 41641)
    local key
    for key in "${_SRV_PORT_VARS[@]}"; do
        [[ -z "${!key:-}" ]] || _USED_PORTS_SESSION+=("${!key}")
    done
    for key in "$@"; do
        _pick_unused_high_port "$key" || return 1
    done
}

# 生成高强度随机十六进制密钥
_gen_secret_hex() {
    local bytes="${1:-24}"
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$bytes"
    else
        head -c "$bytes" /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

# 创建无登录权限的专用系统隔离账户
_ensure_service_uid() {
    local uid="$1"
    local name="$2"
    if ! getent group "$uid" >/dev/null 2>&1 && ! getent group "$name" >/dev/null 2>&1; then
        groupadd -g "$uid" -r "$name"
    fi
    if ! getent passwd "$uid" >/dev/null 2>&1 && ! id "$name" >/dev/null 2>&1; then
        useradd -u "$uid" -g "$uid" -r -M -d /nonexistent -s /usr/sbin/nologin "$name"
        log_ok "已创建专用无登录隔离用户: ${name} (${uid}:${uid})"
    fi
}

# 规范化订阅路径前缀（确保以 / 开头且以 / 结尾，如 /sub/）
_normalize_sub_path() {
    local p="${1:-/sub/}"
    [[ "$p" != /* ]] && p="/${p}"
    [[ "$p" != */ ]] && p="${p}/"
    printf '%s' "$p"
}

_srv_state() {
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/srv_restore.py" "$@"
}

_srv_load_ports() {
    local entries key value
    entries="$(_srv_state ports "${1:-$SRV_PORTS_FILE}")" || return 1
    while IFS='=' read -r key value; do
        [[ -n "$key" ]] || continue
        printf -v "$key" '%s' "$value"
    done <<< "$entries"
}

# Reserve retained ports too, including resources of temporarily disabled stacks.
_init_or_load_srv_ports() {
    install -d -m 0700 "${SRV_ROOT}/ops" || return 1
    local ids keys key suffix secret first=true
    local -a _SRV_PORT_VARS=() missing=() fields=()
    ids="$(_srv_ids)" || return 1
    keys="$(_srv_registry ports)" || return 1
    mapfile -t _SRV_PORT_VARS <<< "$keys"
    # Avoid reusing values left in the menu process by another operation.
    local settings
    settings="$(_srv_state keys)" || return 1
    for key in $settings; do unset "$key"; done
    if [[ -f "$SRV_PORTS_FILE" ]]; then
        first=false
        _srv_load_ports || return 1
        _validate_srv_port_matrix true || return 1
    fi
    keys="$(_srv_registry ports --stacks "$ids")" || return 1
    for key in $keys; do
        [[ -n "${!key:-}" ]] || missing+=("$key")
    done
    if (( ${#missing[@]} )); then
        _allocate_srv_ports "${missing[@]}" || return 1
        fields+=("${missing[@]}")
    fi
    _validate_srv_port_matrix true || return 1

    keys="$(_srv_registry static-ips --stacks "$ids")" || return 1
    while read -r key suffix; do
        [[ -n "$key" && -z "${!key:-}" ]] || continue
        printf -v "$key" '%s.%s' "${NET_CORE_PREFIX:-172.22.0}" "$suffix"
        fields+=("$key")
    done <<< "$keys"
    keys="$(_srv_registry secrets --stacks "$ids")" || return 1
    for key in $keys; do
        if [[ -n "${!key:-}" || ( "$key" == SUBBOOST_SETUP_TOKEN && -v SUBBOOST_SETUP_TOKEN ) ]]; then
            continue
        fi
        case "$key" in
            CPA_API_KEY) secret="sk-cpa-$(_gen_secret_hex 20)" ;;
            CPA_MGMT_SECRET) secret="$(_gen_secret_hex 20)" ;;
            PROM_SCRAPE_TOKEN) secret="prom-$(_gen_secret_hex 20)" ;;
            KEEPER_LOGIN_PASSWORD) secret="$(_gen_secret_hex 16)" ;;
            VW_ADMIN_TOKEN|SUBBOOST_DB_PASSWORD) secret="$(_gen_secret_hex 24)" ;;
            *) secret="$(_gen_secret_hex 32)" ;;
        esac || return 1
        printf -v "$key" '%s' "$secret"
        fields+=("$key")
    done

    if [[ -z "${SRV_TZ:-}" ]]; then
        SRV_TZ="$(timedatectl show -p Timezone --value 2>/dev/null || echo Etc/UTC)"
        fields+=(SRV_TZ)
    fi
    SRV_DOMAIN="${CLI_SRV_DOMAIN:-${SRV_DOMAIN:-example.com}}"
    N100_TS_IP="${CLI_N100_TS_IP:-${N100_TS_IP:-100.64.0.254}}"
    fields+=(SRV_DOMAIN N100_TS_IP)
    if [[ "$first" == true && "${NON_INTERACTIVE:-false}" != true && -z "${CLI_SRV_DOMAIN:-}" ]]; then
        prompt_input "请输入主域名" "example.com" SRV_DOMAIN
    fi
    if _srv_selected 02-s-ui; then
        SUI_ADMIN_USER="${CLI_SUI_ADMIN:-${SUI_ADMIN_USER:-YOUR_ADMIN_USER}}"
        SUI_SUB_PATH="${CLI_SUI_SUB_PATH:-${SUI_SUB_PATH:-/sub/}}"
        if [[ "$first" == true && "${NON_INTERACTIVE:-false}" != true ]]; then
            [[ -n "${CLI_SUI_ADMIN:-}" ]] || prompt_input "请输入 s-ui 唯一管理员用户名" "YOUR_ADMIN_USER" SUI_ADMIN_USER
            [[ -n "${CLI_SUI_SUB_PATH:-}" ]] || prompt_input "请输入 s-ui 订阅路径前缀" "/sub/" SUI_SUB_PATH
        fi
        SUI_SUB_PATH="$(_normalize_sub_path "$SUI_SUB_PATH")"
        fields+=(SUI_ADMIN_USER SUI_SUB_PATH)
    fi
    # Publish all additions atomically. Unknown legacy assignments remain opaque.
    for key in "${fields[@]}"; do
        [[ "${!key}" != *$'\n'* ]] || return 1
    done
    {
        for key in "${fields[@]}"; do printf '%s=%s\n' "$key" "${!key}"; done
    } | _srv_state update-ports "$SRV_ROOT" "$ids" || return 1
    _srv_load_ports
}

# 构建 /srv 四层目录结构与最小权限控制
_setup_srv_directories_and_permissions() {
    log_info "正在构建 /srv/{stacks,data,logs,ops} 四层目录与最小权限边界..."

    _srv_ensure_service_users || return 1
    _srv_state bind-dirs "$SRV_ROOT" "$(_srv_ids)" || return 1
    _srv_selected 03-cpa || return 0
    local trusted_proxies="trusted-proxies: []"
    if _srv_selected 01-npmplus; then
        trusted_proxies="trusted-proxies:
  - \"${NPM_NET_IP}/32\""
    fi

    # 03-cpa (UID 20030 业务状态可写 + root:20030 插件二进制只读防篡改)
    local cpa_template_status
    cpa_template_status="$(_srv_cpa template-status "${SYNC_SRV_TEMPLATES:-false}")" || return 1
    if [[ "$cpa_template_status" == upgrade && -z "${CURRENT_BACKUP_DIR:-}" ]]; then
        backup_init_session "cpa-config-upgrade" || return 1
    fi
    cpa_template_status="$(_srv_cpa template "${SYNC_SRV_TEMPLATES:-false}" "${CURRENT_BACKUP_DIR:-}" <<EOF
# CLIProxyAPI (CPA) 生产安全与 8 插件精简协同配置 (0600, UID 20030)
host: ""
port: 8317
auth-dir: "/CLIProxyAPI/auths"
# 仅信任 NPMplus 固定内网 IP 透传真实客户端 IP（防客户端伪造 X-Forwarded-For）
${trusted_proxies}

remote-management:
  allow-remote: true
  secret-key: "" # 由环境变量 MANAGEMENT_PASSWORD 强口令保护
  disable-control-panel: false

# 客户端原生 API Key 列表（Keeper 100% 识别；日常多用途/熟人分权请在 API Key Manager 面板新建备注与限额）
api-keys:
  - "${CPA_API_KEY}"

# 安全基线与排障日志（主日志落盘；request-log 开启供 request-viewer 浏览完整对话，1GiB 硬上限自动滚动删最旧，防爆盘；
# 注意：request-log=true 时 CPA 自带「错误请求日志」标签页为空，4xx/5xx 记录请在 request-viewer 中查看；日志含明文对话，目录保持 0750）
ws-auth: true
usage-statistics-enabled: true
debug: false
logging-to-file: true
logs-max-total-size-mb: 1024
error-logs-max-files: 20
request-log: true
pprof:
  enable: false

# 原生多号容灾自愈与长思考流式保活（原生 fill-first 调度 + codex-quota-guard 硬额度准入保护）
request-retry: 3
max-retry-interval: 30
quota-exceeded:
  switch-project: true
  switch-preview-model: true
routing:
  strategy: "fill-first"
  session-affinity: false
streaming:
  keepalive-seconds: 15
  bootstrap-retries: 1
nonstream-keepalive-interval: 15

# 原生只读插件流水线（执行 sudo vpskit --cpa-plugins --pull 一键拉取 SHA256 校验安装 8 款官方 .so 并升级镜像）
plugins:
  enabled: true
  dir: "/CLIProxyAPI/plugins"
  store-sources:
    - "https://raw.githubusercontent.com/router-for-me/CLIProxyAPI-Plugins-Store/main/registry.json"
  configs:
    # [1] 官方原生 API Key 备注、过期时间、Token/金额限额与单 Key 模型白名单（Keeper 100% 识别）
    cpa-secret-manager:
      enabled: true
      priority: 100
      state_path: "/CLIProxyAPI/plugin-data/secret-manager/state.json"

    # [2] Codex OAuth 5h/周额度硬准入保护（单号达线换号，全号达线返回 429 绝不回退偷吃最后 10%）
    #     默认 88% 留 2% 并发在途余量以实际保底 ≥10%；需 CPA v8.1.18+（RPC Schema 12）
    codex-quota-guard:
      enabled: true
      five_hour_used_percent: 88
      weekly_used_percent: 88
      refresh_seconds: 15

    # [3] Codex 多号切路由安全保护（route_affinity 设为 false 不抢调度，切号时自动 strip 清理跨号加密状态防 400）
    codex-switch-guard:
      enabled: true
      priority: 60
      route_affinity: false
      persistence_enabled: true
      state_file: "/CLIProxyAPI/plugin-data/codex-switch-guard/route-state-v1.json"
      compaction_policy: "strip"
      state_ttl: "4h"
      max_sessions: 4096
      max_pending: 8192
      diagnostics: "actions"

    # [4] Antigravity OAuth Access Token 主动提前续期（防 Google 提前吊销触发 401）
    antigravity-proactive-refresh:
      enabled: true
      priority: 20
      refresh_interval_seconds: 1500
      early_refresh_seconds: 900

    # [5] 多渠道 5h 窗口重置自动点火与 Bark/Telegram/Webhook 额度告警（轮询放宽至 900s 降低上游探测频率）
    lamplighter:
      enabled: true
      priority: 15
      models_api_key: "${CPA_API_KEY}"
      data_dir: "/CLIProxyAPI/plugin-data/lamplighter"
      poll_interval_seconds: 900
      request_timeout_seconds: 20
      passive_skip_seconds: 60

    # [6] 官方 Keeper 桥接插件（侧边栏同源内嵌 cpa-usage-keeper 面板，需搭配 cpa-keeper 容器）
    keeper:
      enabled: true
      priority: 10
      keeper_url: "https://ops-cpa.${SRV_DOMAIN}/keeper/"

    # [7] 会话归档（默认停用；需要时改 true 并启动 collector：docker compose --profile archive up -d cpa-session-collector）
    cpa-session-archive:
      enabled: false
      priority: -90
      endpoint: "http://cpa-session-collector:8080"
      queue_size: 32
      max_body_bytes: 4194304
      timeout: "10s"
      store_upstream_request: false

    # [8] 对话记录浏览器（只读 CPA 请求日志渲染聊天视图，无额外容器/数据库；依赖上方 request-log: true）
    request-viewer:
      enabled: true
      logs-dir: "/CLIProxyAPI/logs"
      ws-listen: "off"
EOF
    )" || return 1
    if [[ "$cpa_template_status" == "preserved" ]]; then
        _srv_cpa_ensure_trusted_proxies || return 1
    else
        log_info "CPA 安全配置: ${cpa_template_status}"
    fi

    # 注册 03-cpa 归档库每日自动 GC 与 15GiB 磁盘红线清理守护任务 (守护 20GB 预算上限)
    local root="${VPSKIT_HOST_ROOT:-/}"
    write_file_idempotent "${root%/}/etc/cron.daily/vpskit-cpa-archive-gc" 0755 <<'EOF' || true
#!/usr/bin/env bash
# Managed by vps-init-kit: CPA session archive online GC & 15GiB ceiling guard
set -euo pipefail
ARCHIVE_DIR="/srv/data/cpa/plugin-data/archive"
MAX_KB=$((15 * 1024 * 1024))

[[ -d "$ARCHIVE_DIR" ]] || exit 0

was_running="false"
if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa-session-collector'; then
    was_running="true"
    docker exec cpa sh -c '
        if command -v curl >/dev/null 2>&1; then
            curl -fsS -m 30 -X POST http://cpa-session-collector:8080/v1/maintenance/gc
        elif command -v wget >/dev/null 2>&1; then
            wget -qO- -T 30 --post-data="" http://cpa-session-collector:8080/v1/maintenance/gc
        fi
    ' >/dev/null 2>&1 || true
fi

CUR_KB="$(du -sk "$ARCHIVE_DIR" 2>/dev/null | awk '{print $1}')"
if [[ "${CUR_KB:-0}" -gt "$MAX_KB" ]]; then
    logger -t vpskit-cpa-gc "WARN: CPA session archive exceeded 15GiB (${CUR_KB} KB), rotating archive files..."
    docker stop cpa-session-collector >/dev/null 2>&1 || true
    rm -f "${ARCHIVE_DIR}"/archive.sqlite*
    rm -rf "${ARCHIVE_DIR}"/blobs/* 2>/dev/null || true
    if [[ "$was_running" == "true" ]]; then
        docker start cpa-session-collector >/dev/null 2>&1 || true
    fi
fi
EOF

    log_ok "/srv 目录树与服务级 UID 权限边界配置完成。"
}

# 创建 Docker 自定义内置网络 net_core 并探测网段前缀
_ensure_docker_net_core() {
    if ! command -v docker >/dev/null 2>&1; then
        die "尚未安装 Docker，请先运行模块 03 安装最新稳定版 Docker。"
    fi

    if docker network inspect net_core >/dev/null 2>&1; then
        log_info "Docker 内置网络 'net_core' 已存在，跳过创建。"
    else
        if ! docker network create --driver bridge --subnet 172.22.0.0/24 --gateway 172.22.0.1 net_core >/dev/null 2>&1; then
            docker network create --driver bridge net_core >/dev/null
        fi
        log_ok "已创建 Docker 独立桥接内置网络: net_core"
    fi

    local detected_subnet=""
    detected_subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' net_core 2>/dev/null || true)"
    if [[ "$detected_subnet" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+/ ]]; then
        NET_CORE_PREFIX="${BASH_REMATCH[1]}"
    else
        NET_CORE_PREFIX="172.22.0"
    fi
}

_srv_shield_enabled() {
    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]]; then cap_enabled shield
    elif [[ -v SRV_SHIELD ]]; then [[ "$SRV_SHIELD" == true ]]
    else ! declare -F cap_enabled >/dev/null || cap_enabled shield
    fi
}

_srv_snippets() {
    local shield=false ids
    ids="$(_srv_ids)" || return 1
    _srv_shield_enabled && shield=true
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "$VPSKIT_ROOT/lib/srv_admin_bind.py" snippets "$SRV_ROOT" "$ids" "$shield" \
        "$SRV_DOMAIN" "${SUI_NET_IP:-}" "${NPM_NET_IP:-}" "${SUI_SUB_PATH:-/sub/}"
}

# Compare, preview and install the same profile-specific Compose file.
_srv_compose() {
    local action="$1" stack="$2" source_file="${VPSKIT_ROOT}/templates/srv/stacks/$2/compose.yaml"
    local target="${SRV_ROOT}/stacks/${stack}/compose.yaml"
    if [[ "$stack" == 03-cpa ]] && ! _srv_selected 01-npmplus; then
        local rendered
        rendered="$(sed '/^ *- TRUSTED_PROXY_CIDRS=/d' "$source_file")" || return 1
        _srv_compose_file "$action" /dev/stdin "$target" <<< "$rendered"
    elif [[ "$stack" == 01-npmplus ]] && ! _srv_shield_enabled; then
        local rendered
        rendered="$(sed '\|^ *- /run/vpskit-shield-http:/run/vpskit-shield-http$|d' "$source_file")" || return 1
        _srv_compose_file "$action" /dev/stdin "$target" <<< "$rendered"
    else
        _srv_compose_file "$action" "$source_file" "$target"
    fi
}

_srv_compose_file() {
    case "$1" in
        install) install -m 0640 -o root -g root "$2" "$3" ;;
        compare) cmp -s "$2" "$3" ;;
        diff) diff -u "$3" "$2" ;;
    esac
}

# 渲染各独立 Stack 的 compose.yaml（支持三态智能对比 + 快照备份升级）与 0600 .env 文件
_render_stack_files() {
    local ids
    local -a stacks=()
    ids="$(_srv_ids)" || return 1
    IFS=, read -ra stacks <<< "$ids"
    local s dst_dir outdated_stacks=()
    for s in "${stacks[@]}"; do
        dst_dir="${SRV_ROOT}/stacks/${s}"
        install -d -m 0750 -o root -g root "$dst_dir" || return 1
        if [[ ! -f "${dst_dir}/compose.yaml" ]]; then
            _srv_compose install "$s" || return 1
        elif ! _srv_compose compare "$s"; then
            outdated_stacks+=("$s")
        fi
    done

    # 三态智能对比同步机制（先快照备份再更新，绝不无备份静默覆盖）
    if [[ "${#outdated_stacks[@]}" -gt 0 ]]; then
        local do_sync="false"
        if [[ "${SYNC_SRV_TEMPLATES:-false}" == "true" ]]; then
            do_sync="true"
        elif [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
            echo ""
            log_warn "检测到以下现有 compose.yaml 与仓库最新标准模板存在差异: ${outdated_stacks[*]}"
            for s in "${outdated_stacks[@]}"; do
                printf '%b--- diff: %s/compose.yaml ---%b\n' "$C_DIM" "$s" "$C_RESET"
                _srv_compose diff "$s" | head -n 24 || true
            done
            if prompt_confirm "是否先将旧 compose.yaml 备份至快照目录，再同步为最新模板？" "n"; then
                do_sync="true"
            fi
        else
            log_info "已有 compose.yaml 存在差异 (${outdated_stacks[*]})，默认保留原文件不动；如需先备份再强制同步请加 --sync-srv-templates"
        fi

        if [[ "$do_sync" == "true" ]]; then
            [[ -z "${CURRENT_BACKUP_DIR:-}" ]] && backup_init_session "srv-templates"
            for s in "${outdated_stacks[@]}"; do
                backup_register_target "${SRV_ROOT}/stacks/${s}/compose.yaml" || return 1
                _srv_compose install "$s" || return 1
                log_ok "已备份旧配置并同步最新模板: /srv/stacks/${s}/compose.yaml"
            done
        fi
    fi

    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/srv_admin_bind.py" "$SRV_ROOT" "$ids" || return 1
    _srv_snippets || return 1

    # 幂等写入各服务的 .env (已存在则绝不覆盖用户手改过的参数)
    if _srv_selected 00-dockge; then
        _write_env_once "${SRV_ROOT}/stacks/00-dockge/.env" <<EOF || return 1
TZ=${SRV_TZ}
DOCKGE_PORT=${DOCKGE_PORT}
EOF
    fi
    if _srv_selected 01-npmplus; then
        _write_env_once "${SRV_ROOT}/stacks/01-npmplus/.env" <<EOF || return 1
TZ=${SRV_TZ}
NPM_ADMIN_PORT=${NPM_ADMIN_PORT}
NPM_NET_IP=${NPM_NET_IP}
ACME_EMAIL=admin@example.com
EOF
        _ensure_env_key "${SRV_ROOT}/stacks/01-npmplus/.env" "NPM_NET_IP" "${NPM_NET_IP}" || return 1
    fi
    if _srv_selected 02-s-ui; then
        _write_env_once "${SRV_ROOT}/stacks/02-s-ui/.env" <<EOF || return 1
TZ=${SRV_TZ}
SUI_PANEL_PORT=${SUI_PANEL_PORT}
SUI_SUB_LOCAL_PORT=${SUI_SUB_LOCAL_PORT}
SUI_REALITY_PORT=${SUI_REALITY_PORT}
SUI_HY2_PORT=${SUI_HY2_PORT}
SUI_ANYTLS_PORT=${SUI_ANYTLS_PORT}
SUI_NET_IP=${SUI_NET_IP}
EOF
        _ensure_env_key "${SRV_ROOT}/stacks/02-s-ui/.env" "SUI_NET_IP" "${SUI_NET_IP}" || return 1
    fi
    if _srv_selected 03-cpa; then
        _write_env_once "${SRV_ROOT}/stacks/03-cpa/.env" <<EOF || return 1
TZ=${SRV_TZ}
CLI_PROXY_IMAGE=docker.io/eceasy/cli-proxy-api:latest
CPA_KEEPER_IMAGE=ghcr.io/willxup/cpa-usage-keeper:latest
CPA_ADMIN_PORT=${CPA_ADMIN_PORT}
CPA_KEEPER_PORT=${CPA_KEEPER_PORT}
CPA_OAUTH_LOCAL_PORT=${CPA_OAUTH_LOCAL_PORT}
CPA_MGMT_SECRET=${CPA_MGMT_SECRET}
KEEPER_LOGIN_PASSWORD=${KEEPER_LOGIN_PASSWORD}
EOF
        _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "CPA_KEEPER_IMAGE" "ghcr.io/willxup/cpa-usage-keeper:latest" || return 1
        _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "CPA_KEEPER_PORT" "${CPA_KEEPER_PORT}" || return 1
        if _srv_selected 01-npmplus; then
            _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "NPM_NET_IP" "${NPM_NET_IP}" || return 1
        fi
        _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "CPA_MGMT_SECRET" "${CPA_MGMT_SECRET}" || return 1
        _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "KEEPER_LOGIN_PASSWORD" "${KEEPER_LOGIN_PASSWORD}" || return 1
    fi
    if _srv_selected 04-komari; then
        _write_env_once "${SRV_ROOT}/stacks/04-komari/.env" <<EOF || return 1
TZ=${SRV_TZ}
KOMARI_LOCAL_PORT=${KOMARI_LOCAL_PORT}
EOF
    fi
    if _srv_selected 05-vaultwarden; then
        _write_env_once "${SRV_ROOT}/stacks/05-vaultwarden/.env" <<EOF || return 1
TZ=${SRV_TZ}
VW_LOCAL_PORT=${VW_LOCAL_PORT}
ROCKET_PORT=8080
DOMAIN=https://vw.example.com
SIGNUPS_ALLOWED=true
INVITATIONS_ALLOWED=true
WEBSOCKET_ENABLED=true
ADMIN_TOKEN=${VW_ADMIN_TOKEN}
EOF
    fi
    if _srv_selected 06-filebrowser; then
        _write_env_once "${SRV_ROOT}/stacks/06-filebrowser/.env" <<EOF || return 1
TZ=${SRV_TZ}
FB_PORT=${FB_PORT}
EOF
    fi
    if _srv_selected 07-derper; then
        detect_network
        local derp_host_ip="${PUBLIC_IPV4:-127.0.0.1}"
        _write_env_once "${SRV_ROOT}/stacks/07-derper/.env" <<EOF || return 1
TZ=${SRV_TZ}
DERP_HOST=${derp_host_ip}
DERP_PORT=${DERP_PORT}
DERP_STUN_PORT=${DERP_STUN_PORT}
EOF
    fi
    if _srv_selected 08-warp; then
        _write_env_once "${SRV_ROOT}/stacks/08-warp/.env" <<EOF || return 1
TZ=${SRV_TZ}
WARP_LOCAL_PORT=${WARP_LOCAL_PORT}
WARP_NET_IP=${WARP_NET_IP}
WARP_LICENSE_KEY=
EOF
    fi
    if _srv_selected 09-subboost; then
        _write_env_once "${SRV_ROOT}/stacks/09-subboost/.env" <<EOF || return 1
TZ=${SRV_TZ}
SUBBOOST_IMAGE=ghcr.io/subboost/subboost:latest
SUBBOOST_LOCAL_PORT=${SUBBOOST_LOCAL_PORT}
POSTGRES_DB=subboost
POSTGRES_USER=subboost
SUBBOOST_DB_PASSWORD=${SUBBOOST_DB_PASSWORD}
SUBBOOST_ENCRYPTION_KEY=${SUBBOOST_ENCRYPTION_KEY}
SUBBOOST_JWT_SECRET=${SUBBOOST_JWT_SECRET}
SUBBOOST_CRON_SECRET=${SUBBOOST_CRON_SECRET}
SUBBOOST_SETUP_TOKEN=${SUBBOOST_SETUP_TOKEN}
TRUST_PROXY_HEADERS=true
APP_URL=https://boost.${SRV_DOMAIN}
EOF
        if [[ "${SRV_DOMAIN}" != "example.com" ]] && grep -qx 'APP_URL=https://boost\.example\.com' "${SRV_ROOT}/stacks/09-subboost/.env" 2>/dev/null; then
            sed -i "s|^APP_URL=https://boost\\.example\\.com$|APP_URL=https://boost.${SRV_DOMAIN}|" "${SRV_ROOT}/stacks/09-subboost/.env"
            chmod 0600 "${SRV_ROOT}/stacks/09-subboost/.env"
        fi
    fi
    if _srv_selected 10-smtp-relay; then
        _write_env_once "${SRV_ROOT}/stacks/10-smtp-relay/.env" <<EOF || return 1
TZ=${SRV_TZ}
SMTP_RELAY_LOCAL_PORT=${SMTP_RELAY_LOCAL_PORT}
SMTP_RELAY_HOST=
SMTP_RELAY_PORT=465
SMTP_RELAY_USER=
SMTP_RELAY_PASSWORD=
SMTP_SENDER_DOMAIN=${SRV_DOMAIN}
SMTP_MYNETWORKS=127.0.0.0/8,${NET_CORE_PREFIX}.0/24
SMTP_TLS_WRAPPERMODE=yes
SMTP_TLS_SECURITY_LEVEL=encrypt
EOF
    fi
    if _srv_selected 05-vaultwarden && _srv_selected 10-smtp-relay; then
        local vaultwarden_env="${SRV_ROOT}/stacks/05-vaultwarden/.env"
        _ensure_env_key "$vaultwarden_env" "SMTP_HOST" "smtp-relay" || return 1
        _ensure_env_key "$vaultwarden_env" "SMTP_PORT" "25" || return 1
        _ensure_env_key "$vaultwarden_env" "SMTP_SECURITY" "off" || return 1
        _ensure_env_key "$vaultwarden_env" "SMTP_FROM" "noreply@${SRV_DOMAIN}" || return 1
        _ensure_env_key "$vaultwarden_env" "SMTP_FROM_NAME" "Vaultwarden" || return 1
        if [[ "${SRV_DOMAIN}" != "example.com" ]] && grep -qx 'SMTP_FROM=noreply@example.com' "$vaultwarden_env" 2>/dev/null; then
            sed -i "s|^SMTP_FROM=noreply@example.com$|SMTP_FROM=noreply@${SRV_DOMAIN}|" "$vaultwarden_env"
            chmod 0600 "$vaultwarden_env"
        fi
    fi
    for s in 01-npmplus 02-s-ui; do
        if _srv_selected "$s" && ! grep -q "ipv4_address:" "$SRV_ROOT/stacks/$s/compose.yaml"; then
            log_warn "$s 未配置固定内网 IP，可用 --init-srv --sync-srv-templates 备份并同步。"
        fi
    done
    log_ok "${#stacks[@]} 个服务编排目录与 0600 .env 已就绪。"
}

_write_env_once() {
    local env_path="$1"
    if [[ -L "$env_path" ]]; then return 1; fi
    if [[ -f "$env_path" ]]; then
        chmod 0600 "$env_path" || return 1
        return 0
    fi
    (
        umask 077
        cat > "$env_path"
    ) || return 1
    chmod 0600 "$env_path" || return 1
    chown root:root "$env_path"
}

_ensure_env_key() {
    local env_path="$1"
    local key="$2"
    local val="$3"
    if [[ -f "$env_path" ]] && ! grep -q "^${key}=" "$env_path" 2>/dev/null; then
        printf '%s=%s\n' "$key" "$val" >> "$env_path"
        chmod 0600 "$env_path"
    fi
}

_tailscale_corp_dns() {
    command -v tailscale >/dev/null && systemctl is-active --quiet tailscaled 2>/dev/null || return 1
    tailscale debug prefs 2>/dev/null | jq -r '.CorpDNS | select(type == "boolean")' 2>/dev/null
}

_setup_warp_maintenance_timer() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    local unit="${root%/}/etc/systemd/system/vpskit-warp-restart" timer
    [[ ${WARP_RESTART_CALENDAR+x} ]] || return 0
    local calendar="${WARP_RESTART_CALENDAR-}"
    if [[ -z "$calendar" ]]; then
        local path units=()
        for path in "${unit}.timer" "${unit}.service"; do
            [[ -e "$path" || -L "$path" ]] || continue
            backup_register_target "$path" || return 1
            units+=("${path##*/}")
        done
        (( ${#units[@]} )) || return 0
        path="${unit%/*}/timers.target.wants/${unit##*/}.timer"
        if [[ -L "$path" ]]; then
            backup_register_target "$path" || return 1
        fi
        systemctl disable --now "${units[@]}" || return 1
        rm -f -- "${unit}.timer" "${unit}.service" || return 1
        systemctl daemon-reload || return 1
        log_ok "WARP 维护定时器已停用，旧单元文件已清理。"
        return 0
    fi
    systemctl show-environment >/dev/null 2>&1 || return 0
    if [[ "$calendar" == *$'\n'* ]] || {
        command -v systemd-analyze >/dev/null && ! systemd-analyze calendar -- "$calendar" >/dev/null
    }; then
        die "无效的 WARP_RESTART_CALENDAR: ${calendar}"
    fi

    local template="${VPSKIT_ROOT}/templates/srv/systemd/vpskit-warp-restart"
    timer="$(<"${template}.timer")"
    write_file_idempotent "${unit}.service" 0644 --ok-if-unchanged < "${template}.service" || return 1
    write_file_idempotent "${unit}.timer" 0644 --ok-if-unchanged <<< "${timer/__WARP_RESTART_CALENDAR__/"$calendar"}" || return 1
    systemctl daemon-reload || return 1
    systemctl enable --now vpskit-warp-restart.timer || return 1
    log_ok "WARP 维护定时器已启用（${calendar}，随机延迟最多 10 分钟）。"
}

_srv_public_rules() {
    local action="$1" rules port proto
    rules="$(_srv_registry public --stacks "$2")" || return 1
    while read -r port proto; do
        [[ -n "$port" ]] || continue
        # UFW route rules match the destination after Docker DNAT (STUN 3478).
        [[ "$port" != DERP_STUN_PORT ]] || continue
        if [[ ! "$port" =~ ^[0-9]+$ ]]; then port="${!port:-}"; fi
        [[ -n "$port" ]] || continue
        "firewall_${action}_docker_port" "$port/$proto" || return 1
    done <<< "$rules"
}

# 安装配置 Tailscale 私网 + UFW 端口精确放行 + Fail2ban NPMplus 规则
_setup_tailscale_ufw_and_fail2ban() {
    # 恢复标准 umask 022，防止 APT 源列表或公钥因 0600 权限导致 _apt 用户无法读取
    umask 022

    # 1. Tailscale 安装（默认直接安装打通私网底座）
    if ! command -v tailscale >/dev/null 2>&1; then
        local distro=debian suite="${OS_CODENAME:-}" repo
        [[ "${OS_ID:-}" != ubuntu ]] || distro=ubuntu
        if [[ -z "$suite" || "$suite" == unknown ]]; then
            suite="$(os_apt_suite)" || return 1
        fi
        repo="https://pkgs.tailscale.com/stable/${distro}/${suite}"
        log_info "正在添加 Tailscale 官方 ${distro} (${suite}) 软件源并安装..."
        install -d -m 0755 /usr/share/keyrings
        if curl -fsSL --retry 3 "${repo}.noarmor.gpg" \
                -o /usr/share/keyrings/tailscale-archive-keyring.gpg && \
           curl -fsSL --retry 3 "${repo}.tailscale-keyring.list" \
                -o /etc/apt/sources.list.d/tailscale.list; then
            chmod 0644 /usr/share/keyrings/tailscale-archive-keyring.gpg /etc/apt/sources.list.d/tailscale.list
            apt_update_safe || return 1
            apt_install_safe tailscale || return 1
        else
            log_warn "回退使用 Tailscale 官方一键安装脚本..."
            rm -f /etc/apt/sources.list.d/tailscale.list
            curl -fsSL https://tailscale.com/install.sh | sh || return 1
        fi
        systemctl enable --now tailscaled || return 1
        log_ok "Tailscale 已安装，执行 'tailscale up --accept-dns=false' 登录，避免 MagicDNS 改写宿主机 /etc/resolv.conf 导致容器 DNS 返回 SERVFAIL。"
    else
        systemctl enable --now tailscaled 2>/dev/null || true
        log_ok "检测到 Tailscale 已就绪。"
        if [[ "$(_tailscale_corp_dns)" == "true" ]]; then
            log_warn "Tailscale 已启用 CorpDNS。建议执行 sudo tailscale set --accept-dns=false，避免 MagicDNS 改写宿主机 /etc/resolv.conf 导致容器 DNS 返回 SERVFAIL。"
        fi
    fi

    # 2. UFW 同步规则：确保 IPv4/IPv6 DOCKER-USER 防绕过齐备 + 放行 Tailscale 虚拟网卡全通 + 精确放行业务端口
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        if [[ "${ENABLE_UFW_DOCKER_PROTECTION:-true}" == "true" ]]; then
            _inject_ufw_docker_rules || return 1
            _inject_ufw_docker_ipv6_rules || return 1
        fi
        log_info "正在配置 UFW，信任 tailscale0 并放行已选栈的公网端口。"
        ufw allow 41641/udp comment 'Tailscale P2P UDP' >/dev/null || return 1
        ufw allow in on tailscale0 comment 'Tailscale Host Admin' >/dev/null || return 1
        ufw route allow in on tailscale0 comment 'Tailscale Docker Admin' >/dev/null || return 1

        _srv_public_rules allow "$(_srv_ids)" || return 1
        if ! ufw reload; then
            log_err "UFW 重载失败。请核查 IPv4/IPv6 的 DOCKER-USER 链，并运行 vpskit --audit 验证。"
            return 1
        fi
        log_ok "UFW 规则同步完成；按 C1–C3 核验 Docker 双栈后台端口和管理路径。"
    fi

    log_info "边缘 Web jail 通过 --edge-migrate 单独接入。参见 docs/edge-manual-migration.md。"

}

# 生成 /srv/README.md 本机专属速查档案 (0600)
_generate_srv_runbook() {
    if [[ "${SRV_LEGACY:-false}" != true && ( -v SRV_SELECTION || "${VPSKIT_HOST_MODE:-}" == managed ) ]]; then
        local shield=false
        _srv_shield_enabled && shield=true
        (set -o pipefail; _srv_state runbook "$SRV_ROOT" "$(_srv_ids)" "$shield" | _srv_state write-runbook "$SRV_ROOT")
        return
    fi
    local ts_ip="<执行 tailscale up --accept-dns=false 后获取的 100.x.y.z>"
    if command -v tailscale >/dev/null 2>&1; then
        local detected_ts
        detected_ts="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
        [[ -n "$detected_ts" ]] && ts_ip="$detected_ts"
    fi

    local pub_ip="${PUBLIC_IPV4:-<你的服务器公网IPv4>}"
    local shield_label="" shield_proxy=""
    if _srv_shield_enabled; then
        shield_label="、**VPSKit Shield**"
        shield_proxy="   - \`ops-kit.${SRV_DOMAIN}\` | 转发地址填 \`http://127.0.0.1:80\` 占位、Custom Locations 留空 | Advanced 完整粘贴 \`admin-shield-guard.conf\`，由它接管 Unix Socket 转发。首次执行 \`sudo vpskit --shield ssh enroll && sudo vpskit --shield start\` 激活。Tailscale 客户端应将该域名解析到宿主机 Tailscale IPv4，并通过私网直连。"
    fi

    (
        umask 077
        _srv_state write-runbook "$SRV_ROOT" <<EOF
# 本机 /srv 容器编排运维手册 (权限 0600)

> **隐私保护提示**：本机的真实公网 IP、Tailscale IP、随机高位端口与初始密钥已统一收纳至本文档**最底部【附录：本机专属端口与密钥档案（截图勿露）】**；前方操作章节均已做通用脱敏展示。

---

## 一、 架构访问边界总览

1. **管理后台（宿主机回环、SSH 转发与 NPMplus 管理域名）**
   - 包含：**00-dockge**、**01-npmplus 后台**、**02-s-ui 面板**、**03-cpa 管理端**${shield_label}。
   - 管理端口默认绑定 127.0.0.1，可以通过 SSH 本地转发访问。若需 Tailscale 直连，在对应 Stack 的 .env 设置 ADMIN_BIND_PREFIX=<本机 Tailscale IPv4>:，再重建该 Stack。
   - **公网陌生人**：高位端口由 \`inet vpskit_edge\` WAN 原始目的规则与 UFW 丢弃；管理域名基于真实对端 \`\$vpskit_peer\` 白名单校验，陌生人一律返回 \`444\` 静默断连并进入独立 \`f2b_guard\` 集合封禁（绝不连坐 SSH）。
   - **非管理员节点用户**：在 \`s-ui\` 路由层直接 \`reject\` 拦截，无法触达管理域与内网 IP。
   - *(💡 本地代理提示：若本地电脑开启了系统代理连 \`s-ui\`，请在本地代理规则中将 Tailscale 网段 \`100.64.0.0/10\` 设为 \`DIRECT\` 直连，否则访问 TS 地址会被远端 \`ip_is_private\` 规则拒绝。)*
2. **公开/共享业务服务（经 NPMplus 443 公网 HTTPS 暴露，受 08-edge 地区策略与 DROP 情报保护）**
   - **02-s-ui 订阅服务** (\`http://s-ui:2096\`)：配 \`sui-sub-guard.conf\`（含 \`ordinary.conf\` 地区策略入口）仅放行订阅路径前缀。
   - **03-cpa 推理接口** (\`http://cpa:8317\`)：配 \`cpa-v1-guard.conf\`（含 \`ordinary.conf\` 地区策略入口）仅放行带合法凭证头（Bearer / x-api-key / x-goog-api-key）的 \`/v1/*\` 与 \`/v1beta/*\`。
   - **04-komari / 05-vaultwarden / 06-filebrowser 共享网盘** (\`http://filebrowser:8080\`)：通过 NPMplus 反代普通三级域名（如 \`pan.<你的域名>\`，**不贴**管理白名单），外网可直接访问与使用分享链接。
   - **09-subboost 订阅转换与私有模板库** (\`http://subboost:3000\`)：配 \`subboost-guard.conf\`（封死内部 \`/api/cron/*\` 并防伪造源 IP 头），支持游客纯前端无状态转换，管理员登录后独享加密模板库与自动刷新托管订阅。
   - **10-smtp-relay 邮件中继** (\`smtp-relay:25\`)：仅绑定宿主机回环 \`127.0.0.1:${SMTP_RELAY_LOCAL_PORT}\`，供 Vaultwarden 与其他容器通过 net_core 转发邮件。与 **05-vaultwarden** 同时选择时自动写入 SMTP_HOST=smtp-relay、SMTP_PORT=25、SMTP_SECURITY=off、SMTP_FROM=noreply@${SRV_DOMAIN}、SMTP_FROM_NAME=Vaultwarden。
   - **Komari UI SMTP 参数**：Host 填 \`smtp-relay\`，Port 填 \`25\`，TLS 选择 \`None\`，Auth 保持为空。
   - *(💡 提示：某个后端容器尚未启动前，请先在 NPMplus 中将其对应的 Proxy Host 设为 **Disabled**，避免 Nginx 每 35 秒刷 \`could not be resolved\` 日志；启动容器后再点 Enable 即可。)*
3. **纯内网隔离出口组件（零公网暴露）**
   - **08-warp**：固定内网地址 \`${WARP_NET_IP}:1080\`，容器内自带 Cloudflare WARP IPv6/IPv4 双栈出口，专供 \`02-s-ui\` 防送中分流与 \`03-cpa\` 按需调用，绝不接管宿主机路由。
   - \`vpskit-warp-restart.timer\` 仅重启运行中的 warp。本次配置的维护时间为 \`${WARP_RESTART_CALENDAR:-已停用}\`，随机延迟最多 10 分钟。

---

## 二、 逐个手动启动顺序指南

1. **激活 Tailscale 私网底座**（救援通道 #1）：
   \`\`\`bash
   tailscale up --accept-dns=false && tailscale ip -4
   \`\`\`
   保留宿主机 /etc/resolv.conf 的 DNS 设置，避免 MagicDNS 改写后导致容器解析返回 SERVFAIL。
2. **按需逐个启动容器栈**：
   \`\`\`bash
   cd /srv/stacks/00-dockge && docker compose up -d
   # 使用仓库 docs/edge-manual-migration.md 完成 C1/C2 的日志、网卡、后台高位端口与管理路径预检。
   cd /srv/stacks/01-npmplus && docker compose up -d
   cd /srv/stacks/02-s-ui && docker compose up -d
   cd /srv/stacks/08-warp && docker compose up -d
   # 后续业务组件按需启动（启动后再在 NPMplus 中 Enable 对应反代站点）：
   # 03-cpa 默认已开启会话归档，需加 --profile archive 一并拉起 cpa、cpa-keeper 与 collector：
   # cd /srv/stacks/03-cpa && docker compose --profile archive up -d
   # cd /srv/stacks/04-komari && docker compose up -d
   # cd /srv/stacks/05-vaultwarden && docker compose up -d
   # cd /srv/stacks/06-filebrowser && docker compose up -d
   # cd /srv/stacks/07-derper && docker compose up -d
   # cd /srv/stacks/09-subboost && docker compose up -d
   # cd /srv/stacks/10-smtp-relay && docker compose up -d
   \`\`\`

---

## 三、 双救援管理口 + 订阅收口 + s-ui 一键导入路由

1. **同步最新模板并预渲染本机配置片段**（自动快照备份旧 \`compose.yaml\`）：
   \`\`\`bash
   sudo vpskit --init-srv --sync-srv-templates \\
     --srv-domain <你的主域名> \\
     --sui-admin <s-ui唯一管理员用户名> \\
     --sui-sub-path </自定义订阅前缀/>
   \`\`\`
2. **NPMplus 站点配置对照表**（共用 \`*.<你的主域名>\` 泛域名证书，Cloudflare 设为灰云仅 DNS，\`Settings -> Default Site\` 设为 \`444\`）：
   - **⚠️ 鉴权铁律**：所有站点的 \`Access List\` 均保持 \`Publicly Accessible\`（**切勿启用 NPMplus Basic Auth 密码弹窗**，否则会覆盖 \`Authorization: Bearer\` 头导致后台无限 401 弹窗及 AI 客户端报错；真白名单与鉴权由下方 Advanced 代码块接管）。
   - \`ops-dg.<你的主域名>\` -> \`http://dockge:5001\` | 开 WebSockets | Advanced 粘贴 \`admin-rescue-guard.conf\`
   - \`ops-npm.<你的主域名>\` -> \`https://npmplus:81\` | 开 WebSockets | Advanced 粘贴 \`admin-rescue-guard.conf\`
   - \`ops-sui.<你的主域名>\` -> \`http://s-ui:2095\` | 开 WebSockets | Advanced 粘贴 \`admin-sui-guard.conf\` (自动跳 \`/app/\`)
   - \`ops-cpa.<你的主域名>\` -> \`http://cpa:8317\` | 开 WebSockets + **Disable Response Buffering** | Advanced 粘贴 \`admin-cpa-guard.conf\` (自动跳 \`/management.html\`，并同源挂载 \`/keeper/\` 用量面板)
${shield_proxy}
   - \`sub.<你的主域名>\` -> \`http://s-ui:2096\` | Advanced 粘贴 \`sui-sub-guard.conf\` *(⚠️ 务必与 s-ui 订阅路径前缀一致)*
   - \`boost.<你的主域名>\` -> \`http://subboost:3000\` | Advanced 粘贴 \`subboost-guard.conf\` *(首次初始化请用底部附录的 Setup 链接创建管理员；若拉取本机 \`http://s-ui:2096...\` 内网源请在 SubBoost 设置开启允许本地/内网订阅源)*
   - \`api.<你的主域名>\` -> \`http://cpa:8317\` | **必开 Disable Response Buffering**，**勿勾 Block Common Exploits**（防代码含 SQL/Shell 误报 403）| Advanced 粘贴 \`cpa-v1-guard.conf\`
   - \`pan.<你的主域名>\` -> \`http://filebrowser:8080\` | **不贴**管理白名单（公网正常访问与分享；开 Disable Request Buffering）
3. **03-cpa 后台登录、Keeper 用量面板、上游绑号与熟人分发子 Key 流程**：
   - 通过宿主机回环或 SSH 转发 (\`http://127.0.0.1:${CPA_ADMIN_PORT}/management.html\`) 或挂本机 \`s-ui\` 唯一管理员节点打开 \`https://ops-cpa.${SRV_DOMAIN}\`，输入底部附录的 **CPA 远程管理 Secret** 登录。
   - **Keeper 用量与配额面板**：随 \`03-cpa\` 一并启动 \`cpa-keeper\` 容器；在 CPA 后台左侧栏直接点 \`Keeper\`（或直开 \`https://ops-cpa.${SRV_DOMAIN}/keeper/\`），使用底部附录的 **Keeper 登录密码** 即可解锁持久用量统计、导出备份与号池监控。
   - **添加号池**：在 \`OAuth Providers\` 点击 Antigravity / Claude / Codex 获取登录链接，本地浏览器授权后将跳转失败的 \`http://localhost:...\` 完整 URL 粘贴回面板即可落盘。
   - **按用途/熟人分 Key（Keeper 100% 识别）**：点侧栏 \`API Key Manager\`（\`cpa-secret-manager\`），直接创建官方同构 \`sk-...\` 密钥，为每把 Key 设置中文备注、过期时间、Token/金额预算上限与**独立模型白名单**（客户端填 \`https://api.${SRV_DOMAIN}/v1\`）。
   - **Codex ≥10% 硬额度保护（\`codex-quota-guard\`）**：选号后拦截（含 sticky session），默认 \`five_hour_used_percent: 88\` / \`weekly_used_percent: 88\`（留 2% 给在途并发缓冲，\`refresh_seconds: 15\`）。单号到线自动换下一个可用号，全号达线直接返回 \`429\` 绝不回退偷吃最后 10%，查询失败 fail-closed 返回 \`503\`。需 CPA \`v8.1.18+\`（RPC Schema 12）；状态查看：\`GET /v0/management/plugins/codex-quota-guard/status?refresh=1\`。
   - \`codex-switch-guard\`（\`strip\`）自动清理 Codex 跨号加密状态；\`antigravity-proactive-refresh\` 提前续期防 \`401\`；\`Lamplighter\` 设置页可配 Bark/Telegram 告警与 5h 点火。
4. **s-ui 路由一键导入**：
   - 【出站管理】新建 \`SOCKS\` 出站：标签 \`warp-out\`，地址 \`${WARP_NET_IP}\`，端口 \`1080\`，版本 \`5\`；
   - 查看 \`cat /srv/ops/s-ui-snippets/routing-and-warp.json\`，在【路由列表 -> 导入规则 -> JSON】选【替换】导入，最后点击**页面右上角总【保存】**。

---

## 四、 日常安全巡检与工具箱操作

运行 \`sudo vpskit\` 后，从主菜单选择：

- **[w] 网站域名防护**：选 [1] 添加，输入域名或前缀（如 pan），再选普通站点、API 或订阅。选 [2] 移除登记。地区限制需在该 Proxy Host 的 Advanced 中包含 \`include /etc/vpskit-edge/ordinary.conf;\`。
- **[p] 端口放行与撤销**：先查看 UFW 规则及 Docker 端口映射。[1]/[4] 放行或撤销宿主机端口，[2]/[3] 放行或撤销容器目标端口。本机 DERP 的宿主机端口 \`${DERP_STUN_PORT}/udp\` 映射到容器，Docker 规则应填 \`3478/udp\`。
- **[e] 公网边缘防护 → [u]**：更新工具箱后，为已启用 edge 的主机加载新版站点和封禁规则。

\`\`\`bash
# 0. 打开可视化交互工具箱（按 [e] 进入公网边缘安全控制台，免记命令管理地区/白名单/DROP/封禁）
sudo vpskit

# 1. 地区策略与手工白名单快捷命令（手工白名单优先级高于地区封禁，修改自动跑三点探针生效）
sudo vpskit --geo allow-only CN         # 一键仅开放中国大陆 CN + 白名单（其余地区返回 451）
sudo vpskit --geo deny JP SG            # 拉黑指定国家/地区（解封用 --geo allow JP）
sudo vpskit --wl add <IP/CIDR/DDNS>     # 添加白名单放行（加 --exempt 同时豁免 Web DROP，加 --days 7 限时）
sudo vpskit --wl list                   # 查看当前白名单

# 2. 异常拦截排障（查 451 地区限制 / 444 断连 / DROP 超时）、封禁雷达与一键解封
sudo vpskit --diagnose                  # 扫描近期异常日志并智能诊断（也可传具体 IP: --diagnose <IP>）
sudo vpskit --bans
sudo vpskit --unban self
sudo vpskit --unban <IP>

# 3. 自动查出 NPMplus 管理员邮箱并无痕重置密码
sudo vpskit --npm-reset-pw

# 4. 深度安全与架构合规审计（含 08-edge 边缘运行态联合审计）
sudo vpskit --edge-audit
sudo vpskit --audit

# 5. 一键从官方源拉取、SHA256 强校验并只读锁定 03-cpa 全套原生 .so 插件（--pull 同步拉取重建最新 cpa 镜像）
sudo vpskit --cpa-plugins --pull

# 6. [按需启停] 关闭/重新开启 03-cpa 会话归档收集器 (默认已开启并受每日 15GiB GC 红线守护)
# 关闭：先修改 /srv/data/cpa/config.yaml 中 cpa-session-archive.enabled 为 false，再执行（务必指定服务名防停掉 cpa/cpa-keeper）：
# cd /srv/stacks/03-cpa && docker compose --profile archive stop cpa-session-collector && docker restart cpa
# 开启：将 enabled 改回 true 后执行：
# cd /srv/stacks/03-cpa && docker compose --profile archive up -d && docker restart cpa

# 7. 验证 08-warp 隧道与 IPv6 出口状态
curl -s --socks5-hostname 127.0.0.1:${WARP_LOCAL_PORT:-1080} https://www.cloudflare.com/cdn-cgi/trace | grep -E 'ip=|loc=|warp='
\`\`\`

---

## 附录：本机专属端口、密钥与 Tailscale DERP 档案【敏感区 · 截图勿露】

### 1. 宿主机回环管理地址
- **Tailscale 本机内网 IP**: \`${ts_ip}\`
- **00-dockge 控制台**   : \`http://127.0.0.1:${DOCKGE_PORT}\`
- **01-npmplus 管理后台**: \`https://127.0.0.1:${NPM_ADMIN_PORT}\` *(HTTPS 自签证书)*
- **02-s-ui 节点面板**   : \`http://127.0.0.1:${SUI_PANEL_PORT}/app/\`
- **03-cpa 管理面板**    : \`http://127.0.0.1:${CPA_ADMIN_PORT}/management.html\`
- **03-cpa Keeper 面板** : \`http://127.0.0.1:${CPA_KEEPER_PORT}/keeper/\` *(同源域名: \`https://ops-cpa.${SRV_DOMAIN}/keeper/\`)*
- **06-filebrowser 调试**: \`http://127.0.0.1:${FB_PORT}\` *(公网共享请走 NPMplus 443 反代)*

### 2. 公网已放行端口与内网固定地址
- **NPMplus HTTPS 网关** : \`443/tcp\` + \`443/udp\` (net_core: \`${NPM_NET_IP}\`)
- **s-ui 预放行节点端口**: Reality=\`${SUI_REALITY_PORT}/tcp\` | Hy2=\`${SUI_HY2_PORT}/udp\` | AnyTLS=\`${SUI_ANYTLS_PORT}/tcp\` (net_core: \`${SUI_NET_IP}\`)
- **07-derper 私有中转** : DERP=\`${DERP_PORT}/tcp\` | STUN=\`${DERP_STUN_PORT}/udp\`
- **08-warp 内网代理**   : 容器间调用 \`${WARP_NET_IP}:1080\` | 宿主机回环调试 \`127.0.0.1:${WARP_LOCAL_PORT}\`
- **09-subboost 转换器** : 容器间反代 \`http://subboost:3000\` | 宿主机回环调试 \`127.0.0.1:${SUBBOOST_LOCAL_PORT}\`
- **10-smtp-relay 邮件中继** : 容器间使用 \`smtp-relay:25\` | 宿主机仅回环 \`127.0.0.1:${SMTP_RELAY_LOCAL_PORT}\`

### 3. 本机初始高强度随机密钥
- **CPA 初始客户端 API Key** : \`${CPA_API_KEY}\` *(日常多用途/熟人分权请在 API Key Manager 面板新建带备注与限额的独立 Key)*
- **CPA 远程管理 Secret**   : \`${CPA_MGMT_SECRET}\`
- **Keeper 登录密码**       : \`${KEEPER_LOGIN_PASSWORD}\`
- **Vaultwarden Admin Token**: \`${VW_ADMIN_TOKEN}\`
- **SubBoost 首次建号链接** : \`https://boost.${SRV_DOMAIN}/login#setup-token=${SUBBOOST_SETUP_TOKEN}\` *(仅首次创建管理员账号时使用一次)*

### 4. Tailscale 私有 DERP ACL 配置片段 (\`07-derper\`)
\`\`\`json
"derpMap": {
  "OmitDefaultRegions": false,
  "Regions": {
    "901": {
      "RegionID": 901,
      "RegionCode": "vps-private-derp",
      "RegionName": "Private Self-Hosted DERP",
      "Nodes": [
        {
          "Name": "901a",
          "RegionID": 901,
          "HostName": "${pub_ip}",
          "IPv4": "${pub_ip}",
          "DERPPort": ${DERP_PORT},
          "STUNPort": ${DERP_STUN_PORT},
          "InsecureForTests": true
        }
      ]
    }
  }
}
\`\`\`
EOF
    )
}

_srv_render_edge() {
    _srv_selected 01-npmplus || return 0
    local -a options=()
    if [[ -n "${VPSKIT_HOST_ROOT:-}" ]]; then options+=(--root "$VPSKIT_HOST_ROOT"); fi
    edge_cli --edge-render --domain "${SRV_DOMAIN:-example.com}" "${options[@]}"
}

_setup_vpskit_alert_patrol() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    [[ -f "$root/srv/ops/ports.env" ]] || return 0
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/vpskit_notify.py" \
        --root "$root" refresh-units --repo-root "$VPSKIT_ROOT" || return 1
    if [[ "$root" == / ]] && systemctl show-environment >/dev/null 2>&1 && [[ "$(_notify_cfg_enabled 2>/dev/null || echo false)" == true ]]; then
        systemctl daemon-reload || return 1
        systemctl enable --now vpskit-alert-patrol.timer || return 1
    fi
}

run_module_srv_stacks() (
    log_step "模块 [07]: 初始化 /srv 企业级容器编排目录树、随机高位端口与独立 Stack"
    require_root
    detect_os

    local SRV_SELECTION SRV_LEGACY=false
    if [[ "${OS_TIER:-}" == 2 ]]; then
        log_err "EL 9/10 暂不支持业务栈初始化。"
        return 1
    fi
    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]]; then
        SRV_SELECTION="$(_srv_registry list --csv --stacks "$VPSKIT_HOST_STACKS")" || return 1
    elif [[ -n "${CLI_SRV_STACKS:-}" ]]; then
        SRV_SELECTION="$(_srv_registry list --csv --stacks "$CLI_SRV_STACKS")" || return 1
        local SRV_SHIELD=false
    else
        SRV_SELECTION="$(_srv_registry list --csv)" || return 1
        SRV_LEGACY=true
    fi
    _ensure_docker_net_core || return 1
    _init_or_load_srv_ports || return 1
    _setup_srv_directories_and_permissions || return 1
    _srv_write_manifest || return 1
    if [[ "${DEFER_PROFILE_EDGE:-false}" != true ]]; then _srv_render_edge || return 1; fi
    _render_stack_files || return 1
    _setup_tailscale_ufw_and_fail2ban || return 1
    if _srv_selected 08-warp; then _setup_warp_maintenance_timer || return 1; fi
    _setup_vpskit_alert_patrol || return 1
    _generate_srv_runbook || return 1
    if [[ "$SRV_LEGACY" != true ]]; then
        log_ok "已初始化 $SRV_SELECTION，未启动业务容器。"
        log_info "下一步请执行 tailscale up --accept-dns=false，检查 /srv/README.md 和各栈 .env 后按需执行 docker compose up -d。"
        if _srv_selected 01-npmplus; then log_info "准备好公网域名和网卡后，执行 sudo vpskit --edge-init-from-srv。"; fi
        return 0
    fi

    echo ""
    printf '%b┌────────────────────────────────────────────────────────────────────┐%b\n' "$C_GREEN" "$C_RESET"
    printf '%b│       /srv 企业级编排脚手架初始化完成（所有容器保持未启动状态）    │%b\n' "$C_GREEN" "$C_RESET"
    printf '%b└────────────────────────────────────────────────────────────────────┘%b\n' "$C_GREEN" "$C_RESET"
    printf '  %-24s : %s\n' "Stack 编排根目录" "/srv/stacks/ (00-dockge ~ 10-smtp-relay)"
    printf '  %-24s : %s\n' "专属速查与密钥手册" "/srv/README.md (chmod 0600)"
    echo "  --------------------------------------------------------------------"
    printf '  %-24s : %s/tcp (默认回环)\n' "00-dockge 面板端口" "$DOCKGE_PORT"
    printf '  %-24s : %s/tcp | net_core=%s (双救援)\n' "01-npmplus 后台端口" "$NPM_ADMIN_PORT" "$NPM_NET_IP"
    printf '  %-24s : %s/tcp | net_core=%s (双救援)\n' "02-s-ui 管理面板端口" "$SUI_PANEL_PORT" "$SUI_NET_IP"
    printf '  %-24s : Reality=%s/tcp | Hy2=%s/udp | AnyTLS=%s/tcp\n' "02-s-ui 预放行节点端口" "$SUI_REALITY_PORT" "$SUI_HY2_PORT" "$SUI_ANYTLS_PORT"
    printf '  %-24s : CPA=%s/tcp | Keeper=%s/tcp (默认回环)\n' "03-cpa 管理与 Keeper" "$CPA_ADMIN_PORT" "$CPA_KEEPER_PORT"
    printf '  %-24s : 公网经 NPMplus 443 反代共享 | 回环=%s/tcp\n' "06-filebrowser 共享网盘" "$FB_PORT"
    printf '  %-24s : DERP=%s/tcp | STUN=%s/udp (防白嫖已开)\n' "07-derper 私有中转端口" "$DERP_PORT" "$DERP_STUN_PORT"
    printf '  %-24s : %s:1080 (内网) | 127.0.0.1:%s (调试)\n' "08-warp 独立出口代理" "$WARP_NET_IP" "$WARP_LOCAL_PORT"
    printf '  %-24s : 公网经 NPMplus 443 反代 | 127.0.0.1:%s (回环)\n' "09-subboost 订阅转换" "$SUBBOOST_LOCAL_PORT"
    printf '  %-24s : 容器内 smtp-relay:25 | 127.0.0.1:%s (回环)\n' "10-smtp-relay 邮件中继" "$SMTP_RELAY_LOCAL_PORT"
    echo "  --------------------------------------------------------------------"
    printf '  下一步：1) 运行 %btailscale up --accept-dns=false%b 登录内网，避免 MagicDNS 改写 /etc/resolv.conf 导致容器 DNS 返回 SERVFAIL。\n' "$C_CYAN" "$C_RESET"
    printf '          2) 查看 %bcat /srv/README.md%b 获取初始密钥、双救援白名单与 WARP 分流指南；\n' "$C_CYAN" "$C_RESET"
    printf '          3) 按需启动 %b08-warp%b 及其他服务，绝不干扰宿主机路由！\n\n' "$C_CYAN" "$C_RESET"
    if _srv_selected 05-vaultwarden && _srv_selected 10-smtp-relay; then
        printf '  %bVaultwarden 已自动链接 smtp-relay:25；Komari SMTP 可填 Host=smtp-relay Port=25 TLS=None Auth=空。%b\n' "$C_GREEN" "$C_RESET"
    elif _srv_selected 10-smtp-relay; then
        printf '  %bKomari SMTP 可填 Host=smtp-relay Port=25 TLS=None Auth=空。%b\n' "$C_GREEN" "$C_RESET"
    fi
)

# ==============================================================================
# NPMplus 管理员邮箱自检与安全无痕密码重置工具 (vpskit --npm-reset-pw)
# ==============================================================================
srv_npmplus_reset_password() {
    require_root
    log_step "NPMplus 管理员账号查询与无损密码重置"

    if ! command -v docker >/dev/null 2>&1 || ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'npmplus'; then
        die "未检测到正在运行的 'npmplus' 容器，请先启动 /srv/stacks/01-npmplus。"
    fi

    local default_email=""
    if command -v "${VPSKIT_PYTHON:-python3}" >/dev/null 2>&1; then
        log_info "正在从宿主机读取 /srv/data/npmplus SQLite 数据库中的有效管理员邮箱..."
        local users_out=""
        users_out="$("${VPSKIT_PYTHON:-python3}" -c "
import sqlite3, glob
for db in sorted(glob.glob('/srv/data/npmplus/**/*.sqlite', recursive=True)):
    try:
        conn = sqlite3.connect(db)
        rows = conn.execute('SELECT id, email, is_deleted FROM user').fetchall()
        for r in rows:
            print(f'{r[0]}|{r[1]}|{r[2]}')
    except Exception:
        pass
" 2>/dev/null || true)"

        if [[ -n "$users_out" ]]; then
            local line uid uemail udel
            while IFS='|' read -r uid uemail udel; do
                [[ -z "$uemail" ]] && continue
                if [[ "$udel" == "0" ]]; then
                    printf '  - [ID=%s] %b%s%b (正常启用)\n' "$uid" "$C_GREEN" "$uemail" "$C_RESET"
                    [[ -z "$default_email" ]] && default_email="$uemail"
                else
                    printf '  - [ID=%s] %s (已标记删除)\n' "$uid" "$uemail"
                fi
            done <<< "$users_out"
        else
            log_warn "未在 /srv/data/npmplus 下检索到 user 表记录（首次启动请查看 docker logs npmplus）。"
        fi
    fi

    local target_email=""
    prompt_input "请输入要重置密码的 NPMplus 管理员邮箱" "${default_email:-admin@example.org}" target_email
    [[ -z "$target_email" ]] && die "邮箱不能为空。"

    local new_pw="" new_pw_confirm=""
    if [[ -t 0 ]]; then
        read -r -s -p "请输入新密码 (输入时不回显，至少 8 位): " new_pw
        echo ""
        read -r -s -p "请再次输入新密码确认: " new_pw_confirm
        echo ""
    elif [[ -r /dev/tty ]]; then
        printf "请输入新密码 (输入时不回显，至少 8 位): " > /dev/tty
        read -r -s new_pw < /dev/tty
        echo "" > /dev/tty
        printf "请再次输入新密码确认: " > /dev/tty
        read -r -s new_pw_confirm < /dev/tty
        echo "" > /dev/tty
    else
        die "密码重置需要交互式终端输入，避免密码在命令行参数中明文暴露。"
    fi

    [[ -z "$new_pw" ]] && die "新密码不能为空。"
    [[ "$new_pw" != "$new_pw_confirm" ]] && die "两次输入的密码不一致，已取消重置。"

    local disable_mfa_flag=""
    if prompt_confirm "是否同时解除该账号的 2FA 两步验证锁定 (--disable-mfa)？" "n"; then
        disable_mfa_flag="--disable-mfa"
    fi

    # 通过环境变量传入容器内部，避免宿主机命令历史记录明文密码
    if [[ -n "$disable_mfa_flag" ]]; then
        docker exec -e _NPM_TARGET_EMAIL="$target_email" -e _NPM_NEW_PW="$new_pw" npmplus \
            sh -c 'node /usr/local/bin/password-reset.js "$_NPM_TARGET_EMAIL" "$_NPM_NEW_PW" --disable-mfa'
    else
        docker exec -e _NPM_TARGET_EMAIL="$target_email" -e _NPM_NEW_PW="$new_pw" npmplus \
            sh -c 'node /usr/local/bin/password-reset.js "$_NPM_TARGET_EMAIL" "$_NPM_NEW_PW"'
    fi
    unset new_pw new_pw_confirm
    log_ok "NPMplus 账号 (${target_email}) 密码重置成功！"
}

# ==============================================================================
# NPMplus 异常自愈与加固镜像重建工具 (vpskit --npm-repair [--rebuild])
# 解决容器重启/异常退出后残留 /tmp/vpskit-edge-active.sock、/run/nginx.sock 或
# /run/npmplus.sock 导致的 nginx / index.js 无限崩溃与 111 Connection refused 问题。
# ==============================================================================
srv_npmplus_repair() {
    require_root
    local rebuild="${1:-false}"
    log_step "NPMplus 异常自愈与运行态核验"

    if ! command -v docker >/dev/null 2>&1; then
        die "未检测到 docker 命令。"
    fi

    local srv_root="${VPSKIT_TEST_SRV_ROOT:-$SRV_ROOT}"
    local compose_file="${srv_root}/stacks/01-npmplus/compose.yaml"
    local build_dir="${srv_root}/ops/edge-runtime/npmplus-build"
    local has_container="false"
    local is_running="false"
    if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx 'npmplus'; then
        has_container="true"
    fi
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'npmplus'; then
        is_running="true"
    fi

    if [[ "$is_running" == "true" ]]; then
        log_info "正在清理 npmplus 容器内可能残留的 Unix socket 文件..."
        docker exec npmplus rm -f \
            /tmp/vpskit-edge-active.sock \
            /run/vpskit-edge-active.sock \
            /run/nginx.sock \
            /run/npmplus.sock 2>/dev/null || true
    fi

    if [[ "$rebuild" == "true" ]]; then
        [[ -f "$compose_file" ]] || die "未找到 ${compose_file}，请先运行 --init-srv 或检查 01-npmplus 编排文件。"
        if [[ -d "${VPSKIT_ROOT}/templates/edge/npmplus" ]]; then
            install -d -m 0755 "$build_dir"
            cp -a "${VPSKIT_ROOT}/templates/edge/npmplus/." "$build_dir/"
            chmod 0755 "${build_dir}/patch-logging.sh" 2>/dev/null || true
            log_info "已同步最新 NPMplus 镜像修补脚本至 ${build_dir}。"
        fi
        log_info "正在重建并重新拉起 npmplus 容器（保留全部数据卷）..."
        docker compose -f "$compose_file" build npmplus
        docker compose -f "$compose_file" up -d --force-recreate npmplus
    else
        if [[ "$has_container" != "true" ]]; then
            die "未检测到 'npmplus' 容器；如需从编排文件拉起，请执行: sudo vpskit --npm-repair --rebuild"
        fi
        log_info "正在干净重启 npmplus 容器（start.sh 将自动清理 /run/*.sock 与 nginx.pid）..."
        docker restart npmplus >/dev/null
    fi

    local max_attempts=23 wait_secs=45
    if [[ "$rebuild" == "true" ]]; then
        max_attempts=45
        wait_secs=90
        log_info "等待 nginx 与 /run/npmplus.sock 后端就绪（重建容器需重新安装 certbot DNS 插件并初始化，最多等待 ${wait_secs} 秒）..."
    else
        log_info "等待 nginx 与 /run/npmplus.sock 后端就绪（最多等待 ${wait_secs} 秒）..."
    fi
    local ready="false"
    local attempt
    for attempt in $(seq 1 "$max_attempts"); do
        if docker exec npmplus sh -c '
            pid="$(cat /usr/local/nginx/logs/nginx.pid 2>/dev/null || true)"
            [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null &&
            if command -v healthcheck.sh >/dev/null 2>&1; then
                healthcheck.sh >/dev/null 2>&1
            else
                curl -sfk --max-time 2 https://127.0.0.1:81/api >/dev/null 2>&1
            fi
        ' >/dev/null 2>&1; then
            ready="true"
            break
        fi
        sleep 2
    done

    if [[ "$ready" == "true" ]]; then
        log_ok "NPMplus 已恢复健康：nginx 进程正常且后端 /run/npmplus.sock 已响应！"
        # 若边缘防护已启用且当前策略仍指向旧 /tmp socket（或刚执行过 --rebuild），自动刷新至 /run socket
        if [[ -f "${GUARD_RUNTIME_DIR:-$srv_root/ops/edge-runtime}/state/enabled" ]]; then
            local cur_policy="${srv_root}/ops/edge-runtime/nginx/current/policy.conf"
            if [[ "$rebuild" == "true" ]] || grep -q 'listen unix:/tmp/vpskit-edge-active\.sock;' "$cur_policy" 2>/dev/null; then
                log_info "检测到边缘策略需同步至 /run/vpskit-edge-active.sock，正在执行 --sync-whitelist..."
                if edge_cli --sync-whitelist; then
                    log_ok "边缘策略已平滑切换至 /run/vpskit-edge-active.sock。"
                else
                    log_warn "边缘策略自动同步未完成，可稍后手动执行: sudo vpskit --sync-whitelist"
                fi
            fi
        fi
        if [[ "$rebuild" != "true" ]] && ! docker exec npmplus grep -q 'vpskit-edge-active\.sock' /usr/local/bin/launch.sh 2>/dev/null; then
            log_info "提示：当前运行中的镜像尚未内置 launch.sh socket 清理补丁，建议择机执行 'sudo vpskit --npm-repair --rebuild' 永久根治。"
        fi
        return 0
    fi

    log_warn "NPMplus 在 ${wait_secs} 秒内尚未完全就绪，以下为现场诊断信息："
    echo "--- 容器内进程 (ps aux) ---"
    docker exec npmplus ps aux 2>/dev/null || true
    echo "--- Socket 文件 (/run & /tmp) ---"
    docker exec npmplus sh -c 'ls -la /run/ /tmp/vpskit-edge* 2>/dev/null || true' || true
    echo "--- 最近 30 行容器日志 ---"
    docker logs --tail 30 npmplus 2>&1 || true
    return 1
}

srv_npmplus_menu() {
    require_root
    while true; do
        ui_screen_header "主菜单 > 容器与服务 > NPMplus 维护与改密" \
            "清理残留 Socket 自愈重启、重建边缘加固镜像或无损重置管理员密码。" \
            "vpskit --npm-repair [--rebuild]  |  vpskit --npm-reset-pw"
        printf '  %b[1]%b 清理残留 Socket 并重启\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2]%b 重建加固镜像并同步策略\n' "$C_CYAN" "$C_RESET"
        printf '  %b[3]%b 重置管理员密码\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[0]%b 返回上级\n' "$C_RED" "$C_RESET"
        echo ""
        local n_choice=""
        prompt_input "请选择操作" "0" n_choice
        case "$n_choice" in
            1) srv_npmplus_repair "false" || true ;;
            2) srv_npmplus_repair "true" || true ;;
            3) srv_npmplus_reset_password || true ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${n_choice}" ;;
        esac
    done
}

# 容器运行状态总览、日志速查与安全重启子菜单（npmplus 自动走 Socket 自愈通道）
srv_containers_control_menu() {
    require_root
    if ! command -v docker >/dev/null 2>&1; then
        log_warn "未检测到 Docker，请先安装 Docker 后再管理容器。"
        return 0
    fi
    while true; do
        ui_screen_header "主菜单 > 容器与服务 > 容器总览与重启" \
            "查看全部容器状态与最近日志；重启 npmplus 时自动清理残留 Socket 并做健康检查。"
        local -a cnames=()
        local line
        docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' 2>/dev/null || true
        while IFS= read -r line; do
            [[ -n "$line" ]] && cnames+=("$line")
        done < <(docker ps -a --format '{{.Names}}' 2>/dev/null || true)
        echo ""
        if (( ${#cnames[@]} == 0 )); then
            log_info "当前没有发现任何容器。"
            return 0
        fi
        local i
        for i in "${!cnames[@]}"; do
            printf '    %b[%d]%b %s\n' "$C_CYAN" "$((i + 1))" "$C_RESET" "${cnames[$i]}"
        done
        echo ""
        echo "  [1] 安全重启指定容器"
        echo "  [2] 查看最近 30 行日志"
        echo "  [3] 刷新列表"
        echo "  [0] 返回上级"
        echo ""
        local c_op="" pick="" target=""
        prompt_input "请选择操作" "0" c_op
        case "$c_op" in
            1)
                prompt_input "输入要重启的容器编号或名称（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                if [[ "$pick" =~ ^[0-9]+$ ]] && (( pick >= 1 && pick <= ${#cnames[@]} )); then
                    target="${cnames[$((pick - 1))]}"
                else
                    target="$pick"
                fi
                if [[ "$target" == "npmplus" ]] && { ! declare -F stack_enabled >/dev/null || stack_enabled 01-npmplus; }; then
                    log_info "检测到目标为 npmplus，自动调用安全自愈通道 (--npm-repair)..."
                    srv_npmplus_repair "false" || true
                else
                    if prompt_confirm_yes "确认重启容器 ${target}？"; then
                        if docker restart "$target" >/dev/null 2>&1; then
                            log_ok "容器 ${target} 已重启。"
                            docker ps -a --filter "name=^/${target}$" --format '  状态: {{.Names}} | {{.Status}}' 2>/dev/null || true
                        else
                            log_warn "容器 ${target} 重启失败，请查看日志排查。"
                        fi
                    fi
                fi
                ;;
            2)
                prompt_input "输入要查看日志的容器编号或名称（回车取消）" "" pick
                [[ -n "$pick" ]] || continue
                if [[ "$pick" =~ ^[0-9]+$ ]] && (( pick >= 1 && pick <= ${#cnames[@]} )); then
                    target="${cnames[$((pick - 1))]}"
                else
                    target="$pick"
                fi
                log_info "最近 30 行容器日志 (${target})："
                docker logs --tail 30 "$target" 2>&1 || true
                ;;
            3)
                continue
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                log_warn "无效选项: ${c_op}"
                ;;
        esac
    done
}

_srv_list_stacks() {
    local inventory rows id service category containers state enabled name
    inventory="$(_srv_registry inventory)" || return 1
    rows="$(docker ps -a --format '{{.Names}} {{.State}}' 2>/dev/null)" || rows=""
    printf '%-20s %s    %s    %s\n' "栈 ID" "分类" "管理" "容器状态"
    while read -r id service category containers; do
        enabled=停用
        if host_is_managed_manifest; then
            stack_enabled "$id" && enabled=启用
        elif [[ -f "$SRV_ROOT/ops/stack-manifest.json" ]]; then
            [[ ",$SRV_SELECTION," == *",$id,"* ]] && enabled=启用
        elif [[ -f "$SRV_ROOT/stacks/$id/compose.yaml" ]]; then
            enabled=启用
        fi
        printf '%-20s %s    %s   ' "$id" "$category" "$enabled"
        for name in $containers; do
            state="$(awk -v n="$name" '$1==n {print $2}' <<< "$rows")"
            printf ' %s=%s' "$name" "${state:-未发现}"
        done
        echo
    done <<< "$inventory"
}

_srv_confirm_disable() {
    if [[ "${NON_INTERACTIVE:-false}" == true || ( ! -t 0 && "${VPSKIT_TEST_TTY:-false}" != true ) ]]; then
        log_err "停用或降级需要交互终端输入大写 YES。"
        return 1
    fi
    prompt_confirm_yes "$1" || { log_info "已取消。"; return 1; }
}

_srv_removed() {
    local id
    local -a previous removed=()
    IFS=, read -ra previous <<< "$1"
    for id in "${previous[@]}"; do
        [[ ",$2," == *",$id,"* ]] || removed+=("$id")
    done
    local IFS=,
    echo "${removed[*]}"
}

_srv_retire() (
    local SRV_SELECTION="$1" root="${VPSKIT_HOST_ROOT:-/}"
    [[ -n "$SRV_SELECTION" ]] || return 0
    local SRV_RETIRING=true
    _srv_stop_running_containers || { _srv_resume_stopped_containers; return 1; }
    if _srv_selected 08-warp; then
        local WARP_RESTART_CALENDAR=""
        _setup_warp_maintenance_timer || return 1
    fi
    if _srv_selected 03-cpa; then
        rm -f -- "${root%/}/etc/cron.daily/vpskit-cpa-archive-gc" || return 1
    fi
    if [[ -f "$SRV_PORTS_FILE" ]] && command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
        _srv_load_ports || return 1
        _srv_public_rules deny "$SRV_SELECTION" || return 1
    fi
    if _srv_selected 02-s-ui; then
        log_warn "请清理 NPMplus Proxy Host 的 Advanced 中旧 SUI_NET_IP 放行，并执行 --edge-audit。"
    fi
)

_srv_refresh_selection() (
    local SRV_SELECTION="$VPSKIT_HOST_STACKS"
    if [[ -f "$SRV_PORTS_FILE" ]]; then
        _srv_load_ports || return 1
        SRV_DOMAIN="${SRV_DOMAIN:-example.com}"
        _srv_write_manifest || return 1
        _srv_snippets || return 1
        if edge_managed; then
            edge_cli --edge-upgrade || return 1
        else
            _srv_render_edge || return 1
        fi
        _generate_srv_runbook || return 1
    elif [[ -d "$SRV_ROOT/ops" ]]; then
        SRV_DOMAIN=example.com
        _srv_write_manifest || return 1
        _srv_snippets || return 1
    fi
)

srv_stacks_command() {
    local action="$1" root="${VPSKIT_HOST_ROOT:-/}"
    shift
    local ids next removed previous="$VPSKIT_HOST_STACKS"
    ids="$(IFS=,; echo "$*")"
    if [[ "$action" == list ]]; then
        (( $# == 0 )) || { log_err "list 不接受栈 ID"; return 1; }
        local SRV_SELECTION
        SRV_SELECTION="$(_srv_registry read-manifest --csv --srv-root "$SRV_ROOT")" || return 1
        _srv_list_stacks
        return
    fi
    if host_is_legacy && [[ "$action" != list && "$action" != plan ]]; then
        log_err "当前主机是 Legacy，缺少受管 host.json，无法修改业务栈。请先执行 sudo vpskit --init-srv，或通过 --profile 切换主机模式。"
        return 1
    fi
    [[ "$action" == plan || -n "$ids" ]] || { log_err "需要指定栈 ID"; return 1; }
    next="$(_host_manifest stacks "$action" "$ids" --root "$root")" || return 1
    removed="$(_srv_removed "$previous" "$next")"
    echo "目标业务栈 $next"
    if [[ "$action" == plan ]]; then
        _srv_registry ports --stacks "$next"
        _srv_registry secrets --stacks "$next"
        _srv_registry uids --stacks "$next"
        _srv_registry static-ips --stacks "$next"
        return
    fi
    require_root
    if [[ -n "$removed" ]]; then
        echo "将停止受管容器、撤销相应放行与片段，保留 /srv/data/*、端口及密钥。停用 $removed"
        _srv_confirm_disable "确认停用 $removed" || return 1
        _srv_retire "$removed" || return 1
    fi
    _host_manifest stacks "$action" "$ids" --root "$root" --publish >/dev/null || return 1
    vpskit_load_capabilities || return 1
    if [[ "$action" == disable ]]; then
        _srv_refresh_selection || return 1
    elif ! run_module_srv_stacks; then
        _host_manifest stacks replace "$previous" --root "$root" --publish >/dev/null || return 1
        vpskit_load_capabilities || return 1
        _srv_refresh_selection || log_warn "请检查业务栈片段与当前声明是否一致。"
        return 1
    elif edge_managed; then
        edge_cli --edge-upgrade || return 1
    fi
}

srv_stacks_menu() {
    local op ids
    local -a names
    while true; do
        srv_stacks_command list || return 1
        echo "  [1] 预览  [2] 添加或重新启用  [3] 停用并保留数据  [0] 返回"
        prompt_input "选择操作" 0 op
        case "$op" in
            1) op=plan ;;
            2) op=enable ;;
            3) op=disable ;;
            0|q|Q) return 0 ;;
            *) continue ;;
        esac
        prompt_input "栈 ID（可用逗号分隔）" "" ids
        [[ -n "$ids" || "$op" == plan ]] || continue
        IFS=, read -ra names <<< "$ids"
        srv_stacks_command "$op" "${names[@]}" || log_warn "本次操作未完成。"
    done
}

srv_sui_sni_menu() {
    require_root
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/sui_sni.py" --interactive
}

# 主菜单 [6]: 容器与服务
srv_services_menu() {
    require_root
    local npm=true cpa=true komari=true sui=false
    if declare -F stack_enabled >/dev/null; then
        stack_enabled 01-npmplus || npm=false
        stack_enabled 03-cpa || cpa=false
        cap_enabled komari_agent || cap_enabled komari_server || komari=false
        stack_enabled 02-s-ui && sui=true
    fi
    [[ -f "$SRV_ROOT/data/s-ui/db/s-ui.db" || -f "/usr/local/s-ui/db/s-ui.db" ]] && sui=true
    while true; do
        ui_screen_header "主菜单 > 容器与服务" \
            "管理容器和当前模式已启用的服务。"
        printf '  %b[1]%b 容器总览与重启\n' "$C_GREEN" "$C_RESET"
        [[ "$npm" == true ]] && printf '  %b[2]%b NPMplus 维护与改密\n' "$C_CYAN" "$C_RESET"
        [[ "$cpa" == true ]] && printf '  %b[3]%b CPA 插件同步校验与镜像升级\n' "$C_CYAN" "$C_RESET"
        if cap_enabled srv; then echo "  [5] 业务栈清单、预览、启用与停用"; fi
        [[ "$komari" == true ]] && printf '  %b[4]%b Komari 探针管理\n' "$C_YELLOW" "$C_RESET"
        [[ "$sui" == true ]] && printf '  %b[6]%b s-ui Reality 伪装域名探测与切换\n' "$C_CYAN" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        local s_choice=""
        prompt_input "请选择操作" "0" s_choice
        if [[ "$s_choice:$npm" == 2:false || "$s_choice:$cpa" == 3:false || "$s_choice:$komari" == 4:false ]]; then
            log_warn "当前模式未启用此功能。"
            continue
        fi
        case "$s_choice" in
            1) srv_containers_control_menu || true ;;
            2) srv_npmplus_menu || true ;;
            3) srv_cpa_sync_plugins || true ;;
            4) run_module_komari || true ;;
            5) if cap_enabled srv; then srv_stacks_menu; return; fi ;;
            6) if [[ "$sui" == true ]]; then srv_sui_sni_menu || true; fi ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${s_choice}" ;;
        esac
    done
}

# ==============================================================================
# 03-cpa 宿主机特权只读插件拉取、SHA256 强校验与锁权安装器 (vpskit --cpa-plugins)
# 设计原则：cpa 容器进程永不拥有 /CLIProxyAPI/plugins 写权限 (:ro)；
#           所有 .so 动态库与 collector 二进制仅在宿主机由 root 校验哈希后原子替换并锁死 root:20030 (0640/0750)。
# ==============================================================================
# 幂等补齐 request-viewer 所需的 CPA 配置（兼容 v8 嵌套 observability.logs 与旧扁平布局）：
#   - request-log 仅在「缺失」时写入 true（用户显式写了 false 则尊重并提示）
#   - 写入 request-log 时，同步把过小的 logs-max-total-size-mb 抬到 1024
#   - plugins.configs.request-viewer 缺少 logs-dir / ws-listen 时补齐
_srv_cpa() {
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/cpa_config.py" "$SRV_ROOT" "$@"
}

_srv_cpa_ensure_viewer_config() {
    local out
    out="$(_srv_cpa viewer)" || return 1
    [[ -n "$out" ]] && log_info "CPA request-viewer: ${out}" || true
}

_srv_cpa_ensure_quota_guard_config() {
    local out
    out="$(_srv_cpa quota-guard)" || return 1
    [[ -n "$out" ]] && log_info "CPA codex-quota-guard: ${out}" || true
}

# 仅信任 NPMplus 单 IP 透传真实调用方 IP，兼容 v8 与旧扁平布局。
_srv_cpa_ensure_trusted_proxies() {
    _srv_selected 01-npmplus || return 0
    local out
    out="$(_srv_cpa trusted-proxies "${NPM_NET_IP:-}")" || return 1
    [[ -n "$out" ]] && log_info "CPA trusted-proxies: ${out}" || true
}

# 读取运行中 cpa 容器的版本号（格式如 8.1.29），失败时返回空字符串。
_srv_cpa_running_version() {
    command -v docker >/dev/null 2>&1 || return 0
    docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa' || return 0
    local raw="" ver=""
    raw="$(docker exec cpa ./CLIProxyAPI -h 2>&1 | head -n 5 || true)"
    if [[ "$raw" =~ CLIProxyAPI[[:space:]]+Version:[[:space:]]*v?([0-9]+\.[0-9]+\.[0-9]+) ]]; then
        ver="${BASH_REMATCH[1]}"
    else
        raw="$(docker logs --tail 200 cpa 2>&1 | grep -m1 'CLIProxyAPI Version:' || true)"
        if [[ "$raw" =~ CLIProxyAPI[[:space:]]+Version:[[:space:]]*v?([0-9]+\.[0-9]+\.[0-9]+) ]]; then
            ver="${BASH_REMATCH[1]}"
        fi
    fi
    printf '%s' "$ver"
}

# 判断 semver $1 是否严格小于 $2（如 8.1.8 < 8.1.18）。
_srv_cpa_version_lt() {
    local a="$1" b="$2"
    [[ -n "$a" && -n "$b" && "$a" != "$b" ]] || return 1
    [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)" == "$a" ]]
}

# 拉取最新 cpa 镜像并原地重建容器（仅更新 cpa 服务，拉取失败绝不停机）。
_srv_cpa_pull_and_recreate() {
    local compose_file="${SRV_ROOT}/stacks/03-cpa/compose.yaml"
    local env_file="${SRV_ROOT}/stacks/03-cpa/.env"
    [[ -f "$compose_file" ]] || {
        log_err "未找到 ${compose_file}，无法通过 Docker Compose 拉取并重建 cpa 镜像。"
        return 1
    }
    local -a cmd=(docker compose -f "$compose_file")
    [[ -f "$env_file" ]] && cmd+=(--env-file "$env_file")
    log_info "正在拉取最新 CPA 镜像 (docker compose pull cpa)..."
    "${cmd[@]}" pull cpa || {
        log_err "拉取 CPA 最新镜像失败，已保留当前运行容器不变。"
        return 1
    }
    log_info "正在重建 cpa 容器以应用最新镜像与只读插件..."
    "${cmd[@]}" up -d --no-deps cpa || return 1
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa-session-collector'; then
        docker restart cpa-session-collector >/dev/null || return 1
        log_ok "cpa-session-collector 容器已同步重启并加载最新归档器二进制。"
    fi
    local new_ver=""
    new_ver="$(_srv_cpa_running_version)"
    log_ok "cpa 容器已升级并重建完成${new_ver:+（当前版本: v${new_ver}）}。"
}

srv_cpa_sync_plugins() {
    require_root
    detect_os
    log_step "03-cpa 原生插件宿主机安全拉取、SHA256 校验与只读锁权"

    local goarch=""
    case "${CPU_ARCH}" in
        amd64|x86_64)  goarch="amd64" ;;
        arm64|aarch64) goarch="arm64" ;;
        *) die "当前 CPU 架构 (${CPU_ARCH}) 暂不支持预编译 CPA 原生插件 (仅支持 amd64/arm64)。" ;;
    esac

    if ! command -v curl >/dev/null 2>&1; then
        pkg_install curl ca-certificates || return 1
    fi

    SRV_SELECTION=03-cpa _srv_ensure_service_users || return 1
    GITHUB_TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}" _srv_cpa plugin-sync "$goarch" || return 1
    _srv_cpa_ensure_quota_guard_config || return 1
    _srv_cpa_ensure_viewer_config || return 1
    _srv_cpa_ensure_trusted_proxies || return 1

    if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa'; then
        local cpa_ver="" needs_upgrade="false" compose_file="${SRV_ROOT}/stacks/03-cpa/compose.yaml"
        cpa_ver="$(_srv_cpa_running_version)"
        if [[ -n "$cpa_ver" ]] && _srv_cpa_version_lt "$cpa_ver" "8.1.18"; then
            needs_upgrade="true"
            log_warn "检测到当前 cpa 容器版本为 v${cpa_ver}，低于 codex-quota-guard 所需的 v8.1.18（RPC Schema 12），需拉取最新镜像并重建容器。"
        fi

        if [[ "${CLI_CPA_PULL:-false}" == "true" ]]; then
            _srv_cpa_pull_and_recreate || return 1
        elif [[ -f "$compose_file" && "${NON_INTERACTIVE:-false}" != "true" ]] && \
            prompt_confirm "检测到 cpa 容器正在运行，是否拉取最新 CPA 镜像并重建容器以加载最新插件（codex-quota-guard 需 v8.1.18+）？" "y"; then
            _srv_cpa_pull_and_recreate || return 1
        elif [[ "${NON_INTERACTIVE:-false}" == "true" ]] || prompt_confirm "是否仅重启现有 cpa 容器以加载最新插件动态库？" "y"; then
            if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa-session-collector'; then
                docker restart cpa-session-collector >/dev/null || return 1
                log_ok "cpa-session-collector 容器已同步重启并加载最新归档器二进制。"
            fi
            docker restart cpa >/dev/null || return 1
            log_ok "cpa 容器已平滑重启并加载最新只读插件。"
            if [[ "$needs_upgrade" == "true" ]]; then
                log_warn "当前仍停留在 CPA v${cpa_ver}，请执行 sudo vpskit --cpa-plugins --pull 升级镜像以启用 codex-quota-guard。"
            fi
        fi
    elif [[ "${CLI_CPA_PULL:-false}" == "true" && -f "${SRV_ROOT}/stacks/03-cpa/compose.yaml" ]] && command -v docker >/dev/null 2>&1; then
        _srv_cpa_pull_and_recreate || return 1
    fi
}

# ==============================================================================
# /srv 业务栈跨机打包备份与无损恢复 (vpskit --backup-srv / --restore-srv)
# 设计原则：
#   1. 备份归档强制 umask 077 (0600 root:root)，可选 GPG AES-256 对称加密，绝不在日志中回显密钥或敏感配置。
#   2. 备份前自动暂停运行中的 /srv 容器保证 SQLite 状态一致性，结束后（含异常退出）自动恢复原运行容器。
#   3. 排除临时日志与宿主机强绑定运行态 (edge-runtime/state, nft, README)，避免跨机污染。
#   4. 恢复时校验归档路径安全性（防路径穿越），保留数值 UID/GID，自动适配新机公网 IP、网桥与 UFW 规则。
# ==============================================================================
_SRV_STOPPED_CONTAINERS=()
_SRV_STOP_IN_PROGRESS=""

_srv_archive_lock() {
    exec {srv_archive_lock}>/run/vpskit-srv-archive.lock || return 1
    flock -n "$srv_archive_lock" || die "另一项 /srv 备份或恢复正在运行。"
}

# 只追踪本轮原本运行的容器 ID，避免误启动原先停止或被替换的容器。
_srv_stop_running_containers() {
    command -v docker >/dev/null 2>&1 || return 0
    local running_list cname id
    local -a filters=() stacks=()
    if [[ "${SRV_RETIRING:-false}" == true ]]; then
        filters+=(--filter label=com.docker.compose.project)
    fi
    running_list="$(docker ps --no-trunc "${filters[@]}" --format '{{.ID}} {{.Names}}')" || return 1
    local order selected
    if [[ "${1:-}" != all ]]; then
        selected="$(_srv_ids)" || return 1
        stacks=(--stacks "$selected")
    fi
    order="$(_srv_registry stop-order "${stacks[@]}")" || return 1
    for cname in $order; do
        id="$(awk -v name="$cname" '$2 == name {print $1; exit}' <<< "$running_list")"
        [[ -n "$id" ]] || continue
        log_info "正在平滑停止容器以保证数据库一致性: ${cname}"
        _SRV_STOP_IN_PROGRESS="$id"
        if ! docker stop -t 20 "$id" >/dev/null; then
            log_err "停止容器 ${cname} 失败，正在中止并恢复已停止容器。"
            return 1
        fi
        _SRV_STOPPED_CONTAINERS+=("$id")
        _SRV_STOP_IN_PROGRESS=""
    done
}

_srv_resume_stopped_containers() {
    local running id i status=0
    local -a failed=()
    if [[ -n "$_SRV_STOP_IN_PROGRESS" ]]; then
        # docker stop 的客户端可能在 daemon 完成停止后才报错或被中断。
        if running="$(docker inspect -f '{{.State.Running}}' "$_SRV_STOP_IN_PROGRESS")"; then
            if [[ "$running" == false ]] && { (( ${#_SRV_STOPPED_CONTAINERS[@]} == 0 )) || [[ "${_SRV_STOPPED_CONTAINERS[-1]}" != "$_SRV_STOP_IN_PROGRESS" ]]; }; then
                _SRV_STOPPED_CONTAINERS+=("$_SRV_STOP_IN_PROGRESS")
            fi
            _SRV_STOP_IN_PROGRESS=""
        else
            status=1
            log_err "无法核对中断中的容器状态: ${_SRV_STOP_IN_PROGRESS}"
        fi
    fi
    for (( i=${#_SRV_STOPPED_CONTAINERS[@]}-1; i>=0; i-- )); do
        id="${_SRV_STOPPED_CONTAINERS[i]}"
        log_info "正在恢复启动容器: ${id}"
        if ! docker start "$id" >/dev/null; then
            failed=("$id" "${failed[@]}")
            log_err "容器 ${id} 自动恢复失败。"
            status=1
        fi
    done
    _SRV_STOPPED_CONTAINERS=("${failed[@]}")
    return "$status"
}

_srv_ensure_service_users() {
    local users name uid
    users="$(_srv_registry uids --stacks "$(_srv_ids)")" || return 1
    while read -r name uid; do
        [[ -n "$name" ]] || continue
        _ensure_service_uid "$uid" "svc_$name" || return 1
    done <<< "$users"
}

_srv_restore_network_plan() {
    local tree="$1" action="$2" ipam networks
    command -v docker >/dev/null 2>&1 || die "恢复前需安装并启动 Docker (模块 03)。"
    if ! ipam="$(docker network inspect --format '{{json .IPAM.Config}}' net_core 2>/dev/null)"; then
        networks="$(docker network ls --filter 'name=^net_core$' --format '{{.Name}}')" || return 1
        [[ -z "$networks" ]] || die "无法读取现有 net_core 的 IPAM，请检查 docker network inspect net_core。"
        ipam=null
    elif [[ "$ipam" == null ]]; then
        ipam='[]'
    fi
    _srv_state "$action" "$tree" ${SRV_SELECTION+"$SRV_SELECTION"} <<< "$ipam"
}

# 跨机打包备份 /srv 业务数据与配置 (vpskit --backup-srv)
srv_backup_archive() (
    require_root
    log_step "/srv 业务栈跨机脱敏打包备份"

    if [[ ! -d "${SRV_ROOT}/ops" && ! -d "${SRV_ROOT}/stacks" && ! -d "${SRV_ROOT}/data" ]]; then
        die "未检测到 /srv 业务目录，无需备份。"
    fi

    local out_path="${CLI_BACKUP_SRV_PATH:-}"
    local exclude_archive="${CLI_EXCLUDE_CPA_ARCHIVE:-false}"
    local use_encrypt="${CLI_BACKUP_ENCRYPT:-false}"

    local ts
    ts="$(date '+%Y%m%d-%H%M%S')"
    local default_out="${SRV_BACKUP_DIR:-/var/backups/vps-init-kit/archives}/vpskit-srv-backup-${ts}.tar.gz"
    if [[ -z "$out_path" ]]; then
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
            prompt_input "请输入备份归档输出路径" "$default_out" out_path
        else
            out_path="$default_out"
        fi
    fi

    if [[ "$exclude_archive" != "true" && -d "${SRV_ROOT}/data/cpa/plugin-data/archive" ]]; then
        if compgen -G "${SRV_ROOT}/data/cpa/plugin-data/archive/archive.sqlite*" >/dev/null 2>&1; then
            local arc_size
            arc_size="$(du -sh "${SRV_ROOT}/data/cpa/plugin-data/archive" 2>/dev/null | awk '{print $1}' || echo "未知")"
            if [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
                if prompt_confirm "检测到 03-cpa 会话归档库 (占用约 ${arc_size})，是否排除以大幅减小备份体积？" "y"; then
                    exclude_archive="true"
                fi
            fi
        fi
    fi

    if [[ "$use_encrypt" != "true" && "${NON_INTERACTIVE:-false}" != "true" ]] && command -v gpg >/dev/null 2>&1; then
        if prompt_confirm "备份包内含密钥与密码库，是否使用 GPG AES-256 对称密码加密归档？" "y"; then
            use_encrypt="true"
        fi
    fi

    if [[ "$use_encrypt" == "true" ]]; then
        command -v gpg >/dev/null 2>&1 || die "未安装 gpg，无法执行对称加密（请先安装 gnupg 或不加 --encrypt）。"
        [[ "$out_path" != *.gpg ]] && out_path="${out_path}.gpg"
    fi

    local out_dir
    out_dir="$(dirname -- "$out_path")"
    if [[ ! -d "$out_dir" ]]; then
        (umask 077; mkdir -p -m 0700 -- "$out_dir") || return 1
    fi
    local srv_archive_lock
    _srv_archive_lock || return 1

    local include_items=()
    local sub
    for sub in stacks data ops; do
        [[ -e "${SRV_ROOT}/${sub}" ]] && include_items+=("srv/${sub}")
    done
    [[ "${#include_items[@]}" -eq 0 ]] && die "/srv 下无可备份的数据或配置目录。"

    local inventory id service rest
    local declared_srv=false
    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]] && cap_enabled srv; then
        declared_srv=true
    fi
    if [[ "$declared_srv" == true || -f "$SRV_ROOT/ops/stack-manifest.json" ]]; then
        local SRV_SELECTION
        if [[ "$declared_srv" == true ]]; then
            SRV_SELECTION="$VPSKIT_HOST_STACKS"
            if [[ ! -f "$SRV_ROOT/ops/stack-manifest.json" ]]; then
                _srv_write_manifest || return 1
            fi
        else
            SRV_SELECTION="$(_srv_registry read-manifest --csv --srv-root "$SRV_ROOT")" || return 1
        fi
        if ! _srv_state audit "$SRV_ROOT" "$SRV_SELECTION"; then
            log_err "/srv 清单或端口配置校验失败，已中止备份。请核对 host.json、stack-manifest.json 和 ports.env。"
            return 1
        fi
        inventory="$(_srv_registry inventory --stacks "$SRV_SELECTION")" || return 1
        include_items=(srv/ops)
        while read -r id service rest; do
            [[ -n "$id" ]] || continue
            [[ ! -d "$SRV_ROOT/stacks/$id" ]] || include_items+=("srv/stacks/$id")
            [[ ! -d "$SRV_ROOT/data/$service" ]] || include_items+=("srv/data/$service")
        done <<< "$inventory"
        if _srv_selected 01-npmplus && [[ -d "$SRV_ROOT/data/vpskit-geoip" ]]; then
            include_items+=(srv/data/vpskit-geoip)
        fi
    fi

    local tar_excludes=(
        "--exclude=srv/logs"
        "--exclude=srv/README.md"
        "--exclude=srv/ops/edge-runtime/state"
        "--exclude=srv/ops/edge-runtime/nft"
        "--exclude=srv/ops/edge-runtime/npmplus-build"
        "--exclude=srv/ops/edge-runtime/nginx/v-*"
        "--exclude=srv/ops/edge-runtime/nginx/current"
    )
    if [[ -f "${SRV_ROOT}/ops/Country.mmdb" ]]; then
        tar_excludes+=("--exclude=srv/data/vpskit-geoip/*.mmdb")
    fi
    if [[ "$exclude_archive" == "true" ]]; then
        tar_excludes+=("--exclude=srv/data/cpa/plugin-data/archive/archive.sqlite*")
    fi

    local work="" work_name="" archive_tmp srv_parent out_fd work_fd
    srv_parent="$(dirname -- "$SRV_ROOT")"
    exec {out_fd}<"$out_dir" || return 1
    local out_ref="/proc/self/fd/$out_fd"
    _SRV_STOPPED_CONTAINERS=()
    _SRV_STOP_IN_PROGRESS=""
    _cleanup_backup_srv() {
        local status=$?
        trap - EXIT ERR
        trap '' HUP INT TERM
        _srv_resume_stopped_containers || status=1
        if [[ -n "$work_name" && -n "${work_fd:-}" ]] &&
            [[ "$out_ref/$work_name" -ef "/proc/self/fd/$work_fd" ]]; then
            rm -rf -- "$out_ref/$work_name" || status=1
        fi
        exit "$status"
    }
    trap _cleanup_backup_srv EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    work="$(mktemp -d -- "${out_ref}/.vpskit-srv-archive.XXXXXXXX")" || return 1
    work_name="${work##*/}"
    exec {work_fd}<"$work" || return 1
    local work_ref="/proc/self/fd/$work_fd"
    [[ "$(stat -Lc '%u %a' -- "$work_ref")" == "$EUID 700" ]] || return 1
    archive_tmp="$(mktemp -- "${work_ref}/archive.XXXXXXXX")" || return 1

    if command -v docker >/dev/null 2>&1; then
        local running
        running="$(docker ps -q)" || return 1
        if [[ -n "$running" ]]; then
            if [[ "${NON_INTERACTIVE:-false}" == "true" ]] || prompt_confirm "是否临时平滑停止运行中的 /srv 容器以确保 SQLite 数据库无损一致（打包后自动恢复）？" "y"; then
                _srv_stop_running_containers || return 1
            else
                log_warn "已选择热备，如正在写入 SQLite（NPMplus / s-ui / Keeper）可能产生锁或半写状态。"
            fi
        fi
    fi

    log_info "正在生成 /srv 归档..."
    if [[ "$use_encrypt" == "true" ]]; then
        log_info "正在执行 GPG AES-256 对称加密（请在提示处设置强口令）..."
        (
            set -o pipefail
            tar -C "$srv_parent" --numeric-owner "${tar_excludes[@]}" -czpf - "${include_items[@]}" |
                gpg --symmetric --cipher-algo AES256 --batch --yes > "$archive_tmp"
        ) || return 1
    else
        tar -C "$srv_parent" --numeric-owner "${tar_excludes[@]}" -czpf "$archive_tmp" "${include_items[@]}" || return 1
    fi
    chmod 0600 -- "$archive_tmp" || return 1
    if ! "${VPSKIT_PYTHON:-python3}" - "$archive_tmp" 2>/dev/null <<'PYTHON'
import os
import sys
path = sys.argv[1]
info = os.stat(path)
os.setxattr(path, "user.vpskit.srv-archive", f"1:{info.st_size}:{info.st_mtime_ns}".encode())
PYTHON
    then
        log_warn "归档文件系统不支持来源标记，自动清理仅处理可验证的明文归档。"
    fi
    _srv_resume_stopped_containers || return 1
    mv -fT -- "$archive_tmp" "$out_ref/${out_path##*/}" || return 1

    local arc_bytes arc_sha stacks_summary="无"
    arc_bytes="$(du -h "$out_path" 2>/dev/null | awk '{print $1}' || echo "未知")"
    arc_sha="$(sha256sum "$out_path" 2>/dev/null | awk '{print $1}' || echo "未知")"
    if [[ -v SRV_SELECTION ]]; then
        stacks_summary="$SRV_SELECTION"
    elif [[ -d "${SRV_ROOT}/stacks" ]]; then
        stacks_summary="$(find "${SRV_ROOT}/stacks" -mindepth 1 -maxdepth 1 -type d -printf '%f ' 2>/dev/null | xargs || echo "无")"
    fi

    echo ""
    log_ok "/srv 跨机备份归档生成完成（已自动脱敏，日志未打印任何密钥/域名/IP 明文）！"
    printf '  %-18s : %s (权限 0600)\n' "归档文件路径" "$out_path"
    printf '  %-18s : %s\n' "归档体积" "$arc_bytes"
    printf '  %-18s : %s\n' "SHA-256 校验值" "$arc_sha"
    printf '  %-18s : %s\n' "包含业务栈" "$stacks_summary"
    printf '  %-18s : %s\n' "CPA 归档库状态" "$( [[ "$exclude_archive" == "true" ]] && echo "已排除 (减小体积)" || echo "已完整包含" )"
    printf '  %-18s : %s\n' "加密方式" "$( [[ "$use_encrypt" == "true" ]] && echo "GPG AES-256 对称加密" || echo "未加密 tar.gz (请务必通过 scp/rsync 加密隧道传输并在传完后清理)" )"
    echo ""
    log_info "新机恢复示例: sudo vpskit --restore-srv <传输后的归档路径>"
)

# 跨机无损恢复 /srv 业务数据与配置 (vpskit --restore-srv <archive>)
srv_restore_archive() (
    require_root
    if [[ "${VPSKIT_HOST_MODE:-}" == managed ]] && ! cap_enabled srv; then
        log_err "请先启用 SRV 能力再恢复归档。"
        return 1
    fi
    detect_os
    log_step "/srv 业务栈跨机恢复与新机环境适配"

    local arc_path="${1:-${CLI_RESTORE_SRV_PATH:-}}"
    if [[ -z "$arc_path" ]]; then
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
            prompt_input "请输入要恢复的备份归档路径 (.tar.gz 或 .tar.gz.gpg)" "" arc_path
        fi
    fi
    [[ -z "$arc_path" ]] && die "请指定备份归档路径: sudo vpskit --restore-srv <归档路径>"
    [[ ! -f "$arc_path" ]] && die "找不到备份归档文件: ${arc_path}"

    local stage="" work="" root_created=false accepted=false created_net=""
    local plain_tar="$arc_path" srv_archive_lock
    _srv_archive_lock || return 1
    _SRV_STOPPED_CONTAINERS=()
    _SRV_STOP_IN_PROGRESS=""
    _cleanup_restore_srv() {
        local status=$? restored=true
        trap - EXIT ERR
        trap '' HUP INT TERM
        if [[ "$accepted" != true ]]; then
            if [[ -n "$work" && -f "$work/publishing" ]] && ! _srv_state rollback-commit "$SRV_ROOT" "$work"; then
                log_err "自动恢复原 /srv 目录失败，原目录备份保留在 ${work}/old。"
                restored=false
                status=1
            fi
            if [[ -n "$created_net" ]]; then
                docker network rm "$created_net" >/dev/null || status=1
            fi
            if [[ "$restored" == true ]]; then
                _srv_resume_stopped_containers || status=1
            fi
        fi
        if [[ -n "$work" && "$restored" == true ]]; then
            rm -rf -- "$work" || status=1
        fi
        if [[ "$root_created" == true && "$accepted" != true && "$restored" == true ]]; then
            rmdir -- "$SRV_ROOT" || status=1
        fi
        if [[ -n "$stage" ]]; then
            rm -rf -- "$stage" || status=1
        fi
        exit "$status"
    }
    trap _cleanup_restore_srv EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    stage="$(mktemp -d /tmp/.vpskit-restore.XXXXXXXX)" || return 1

    if [[ "$arc_path" == *.gpg ]]; then
        command -v gpg >/dev/null 2>&1 || die "归档已加密但系统缺少 gpg，请先安装 gnupg。"
        plain_tar="$stage/archive.tar.gz"
        log_info "检测到 GPG 加密归档，请输入解密口令..."
        (umask 077; gpg --decrypt --output "$plain_tar" -- "$arc_path") || return 1
    fi

    log_info "正在校验全部归档成员，并解包至 root 私有暂存目录..."
    _srv_state stage "$plain_tar" "$stage" || return 1
    local SRV_LEGACY=true
    if [[ -f "$stage/srv/ops/stack-manifest.json" || "${VPSKIT_HOST_MODE:-}" == managed ]]; then
        local SRV_SELECTION
        SRV_LEGACY=false
        SRV_SELECTION="$(_srv_state restore-selection "$stage/srv" "${VPSKIT_HOST_MODE:-legacy}" "${VPSKIT_HOST_STACKS:-}")" || return 1
        if [[ "${VPSKIT_HOST_MODE:-}" != managed ]]; then
            local SRV_SHIELD=false
            if [[ "$(_srv_state archive-shield "$stage/srv")" == true ]]; then SRV_SHIELD=true; fi
        fi
    fi
    _srv_state check-merge "$stage" "$SRV_ROOT" || return 1
    _srv_restore_network_plan "$stage/srv" net-core >/dev/null || return 1

    if [[ -f "${SRV_ROOT}/ops/ports.env" || -d "${SRV_ROOT}/data" ]]; then
        log_warn "检测到本机已存在 /srv 数据或 ports.env，继续恢复将覆盖同路径文件。"
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
            if ! prompt_confirm_yes "将归档恢复并覆盖 /srv 中的同路径文件"; then
                log_info "已取消恢复操作。"
                return 0
            fi
        fi
    fi

    # 1.5 同机原地恢复防呆：若本机当前已启用 08-edge，必须先受控卸表再覆盖 /srv
    local host_edge_active="false"
    if edge_managed || (command -v nft >/dev/null 2>&1 && nft list table inet vpskit_edge >/dev/null 2>&1); then
        host_edge_active="true"
    fi
    if [[ "$host_edge_active" == "true" ]]; then
        log_warn "检测到本机当前已激活 08-edge 防护 (inet vpskit_edge 在线)。"
        log_warn "原地覆盖 /srv 会清理运行态标记，恢复前须先受控回滚并卸载自有内核表。"
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]] && prompt_confirm "是否立即执行受控回滚卸表 (--edge-rollback && --edge-rollback --finish) 后继续恢复？" "n"; then
            if edge_cli --edge-rollback && edge_cli --edge-rollback --finish; then
                log_ok "已完成 08-edge 受控回滚与卸表，继续执行 /srv 恢复..."
            else
                die "受控卸表未完成（可能仍有未交接的活动封禁）。请先按提示处理完回滚卸表后再执行 --restore-srv。"
            fi
        else
            die "请先执行 'sudo vpskit --edge-rollback && sudo vpskit --edge-rollback --finish' 卸表后再运行 --restore-srv。"
        fi
    fi

    # prepare-commit copies the live tree, including stacks absent from the archive.
    _srv_stop_running_containers all || return 1
    if [[ ! -d "$SRV_ROOT" ]]; then
        mkdir -m 0750 -- "$SRV_ROOT" || return 1
        root_created=true
    fi
    local -a pending
    pending=("$SRV_ROOT"/.vpskit-restore.*)
    if [[ -e "${pending[0]}" || -L "${pending[0]}" ]]; then
        die "发现未清理的 /srv 恢复事务，请核验 ${pending[0]} 后再重试。"
    fi
    work="$(mktemp -d -- "$SRV_ROOT/.vpskit-restore.XXXXXXXX")" || return 1
    log_info "正在准备恢复目录并保留现有 /srv 数据..."
    _srv_state prepare-commit "$stage" "$SRV_ROOT" "$work" ${SRV_SELECTION+"$SRV_SELECTION"} || return 1

    # Recheck the merged candidate, including any .env retained from the target host.
    local plan subnet gateway
    plan="$(_srv_restore_network_plan "$work/srv" net-core-save)" || return 1
    read -r NET_CORE_PREFIX subnet gateway <<< "$plan" || return 1
    if [[ "$subnet" != - ]]; then
        if ! created_net="$(docker network create --driver bridge --subnet "$subnet" --gateway "$gateway" net_core)"; then
            die "无法按归档子网 ${subnet} 创建 net_core，请检查 Docker 地址池和已有网桥冲突。"
        fi
        _srv_restore_network_plan "$work/srv" net-core >/dev/null || return 1
    fi

    _srv_state clear-runtime "$work/srv" || return 1
    _srv_state migrate-edge "$work/srv" || return 1
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/srv_admin_bind.py" "$work/srv" "$(_srv_ids)" || return 1
    detect_network
    if _srv_selected 07-derper && [[ -n "${PUBLIC_IPV4:-}" ]]; then
        _srv_state derp-host "$work/srv" "$PUBLIC_IPV4" || return 1
    fi

    log_info "正在提交 /srv 恢复，保留原目录直到验收完成..."
    _srv_state apply-commit "$SRV_ROOT" "$work" || return 1
    _srv_ensure_service_users || return 1
    _init_or_load_srv_ports || return 1
    if [[ "$SRV_LEGACY" != true ]]; then
        _srv_write_manifest || return 1
        _srv_snippets || return 1
    fi
    _srv_render_edge >/dev/null || return 1
    _generate_srv_runbook || return 1
    _setup_tailscale_ufw_and_fail2ban || return 1
    if _srv_selected 08-warp; then _setup_warp_maintenance_timer || return 1; fi
    _setup_vpskit_alert_patrol || return 1

    accepted=true
    if (( ${#_SRV_STOPPED_CONTAINERS[@]} > 0 )); then
        log_info "已停止本机原有容器，恢复完成后请按提示重新核验再启动。"
    fi

    echo ""
    log_ok "/srv 数据、密钥与编排栈已恢复至本机！（所有敏感凭据已保持 0600 锁定，未输出到日志）"
    echo "  --------------------------------------------------------------------"
    printf '  %b下一步迁移收尾（按顺序执行）：%b\n' "$C_CYAN" "$C_RESET"
    echo "    1) 登录 Tailscale 私网:           sudo tailscale up --accept-dns=false"
    echo "       保留宿主机 /etc/resolv.conf，避免 MagicDNS 改写后导致容器 DNS 返回 SERVFAIL。"
    if _srv_selected 07-derper; then echo "    在 Tailscale ACL 更新 derpMap IP"; fi
    if _srv_selected 01-npmplus; then echo "    更新域名 DNS 后执行 sudo vpskit --edge-init-from-srv"; fi
    if _srv_selected 03-cpa; then echo "    需要更新 CPA 插件时执行 sudo vpskit --cpa-plugins"; fi
    echo "    核验 /srv/README.md 和各栈配置后按需启动容器。"
    echo "  --------------------------------------------------------------------"
)
