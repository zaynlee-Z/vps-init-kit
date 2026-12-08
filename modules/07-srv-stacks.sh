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

readonly SRV_ROOT="/srv"
readonly SRV_PORTS_FILE="/srv/ops/ports.env"

# 随机挑选一个当前未被监听且未在本次集合中重复的高位端口 (32000~58999)
_USED_PORTS_SESSION=()
_pick_unused_high_port() {
    local candidate
    while true; do
        candidate=$(( 32000 + (RANDOM * 37 + RANDOM) % 27000 ))
        # 检查本次会话是否已分配
        local p collision="false"
        for p in "${_USED_PORTS_SESSION[@]:-}"; do
            if [[ "$p" == "$candidate" ]]; then
                collision="true"
                break
            fi
        done
        [[ "$collision" == "true" ]] && continue

        # 检查当前系统 TCP/UDP 是否已占用
        if command -v ss >/dev/null 2>&1; then
            if ss -tuln 2>/dev/null | awk '{print $5}' | grep -qE "(^|:)${candidate}$"; then
                continue
            fi
        fi

        _USED_PORTS_SESSION+=("$candidate")
        printf '%s' "$candidate"
        return 0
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

# 安全更新或追加 /srv/ops/ports.env 中的单个键值
_upsert_ports_env_var() {
    local key="$1"
    local val="$2"
    [[ ! -f "$SRV_PORTS_FILE" ]] && return 0
    local tmp_f
    tmp_f="$(mktemp)"
    awk -v k="$key" -v v="$val" '
        BEGIN { found=0 }
        $0 ~ "^" k "=" { print k "=\"" v "\""; found=1; next }
        { print }
        END { if (!found) print k "=\"" v "\"" }
    ' "$SRV_PORTS_FILE" > "$tmp_f"
    (
        umask 077
        cat "$tmp_f" > "$SRV_PORTS_FILE"
    )
    rm -f "$tmp_f"
    chmod 0600 "$SRV_PORTS_FILE"
    chown root:root "$SRV_PORTS_FILE"
}

# 规范化订阅路径前缀（确保以 / 开头且以 / 结尾，如 /sub/）
_normalize_sub_path() {
    local p="${1:-/sub/}"
    [[ "$p" != /* ]] && p="/${p}"
    [[ "$p" != */ ]] && p="${p}/"
    printf '%s' "$p"
}

# 初始化或读取持久化的随机高位端口与初始密钥
_init_or_load_srv_ports() {
    install -d -m 0700 "${SRV_ROOT}/ops"

    if [[ -f "$SRV_PORTS_FILE" ]]; then
        log_info "检测到已有端口与密钥档案 (${SRV_PORTS_FILE})，保持既有分配不变。"
        # shellcheck disable=SC1090
        source "$SRV_PORTS_FILE"

        # 兼容平滑升级：若旧档案中尚未分配 07-derper 端口，增量补齐并追加写入
        if [[ -z "${DERP_PORT:-}" || -z "${DERP_STUN_PORT:-}" ]]; then
            detect_ssh_state
            _USED_PORTS_SESSION=(
                "${CURRENT_SSH_PORT:-22}"
                "${DOCKGE_PORT:-0}" "${NPM_ADMIN_PORT:-0}" "${SUI_PANEL_PORT:-0}"
                "${SUI_SUB_LOCAL_PORT:-0}" "${SUI_REALITY_PORT:-0}" "${SUI_HY2_PORT:-0}"
                "${SUI_ANYTLS_PORT:-0}" "${CPA_ADMIN_PORT:-0}" "${CPA_OAUTH_LOCAL_PORT:-0}"
                "${KOMARI_LOCAL_PORT:-0}" "${VW_LOCAL_PORT:-0}" "${FB_PORT:-0}"
            )
            DERP_PORT="${DERP_PORT:-$(_pick_unused_high_port)}"
            DERP_STUN_PORT="${DERP_STUN_PORT:-$(_pick_unused_high_port)}"
            (
                umask 077
                cat >> "$SRV_PORTS_FILE" <<EOF

# [C级 Tailscale 私有防白嫖 DERP 中转高位端口 (07-derper)]
DERP_PORT=${DERP_PORT}
DERP_STUN_PORT=${DERP_STUN_PORT}
EOF
            )
            chmod 0600 "$SRV_PORTS_FILE"
            log_ok "已为已有档案增量补充 07-derper 随机高位端口: DERP=${DERP_PORT}/tcp, STUN=${DERP_STUN_PORT}/udp"
        fi
        # 兼容平滑升级：若旧档案中尚未分配 08-warp 端口或静态内网 IP，增量补齐并追加写入
        if [[ -z "${WARP_LOCAL_PORT:-}" || -z "${NPM_NET_IP:-}" || -z "${SUI_NET_IP:-}" || -z "${WARP_NET_IP:-}" ]]; then
            detect_ssh_state
            _USED_PORTS_SESSION=(
                "${CURRENT_SSH_PORT:-22}"
                "${DOCKGE_PORT:-0}" "${NPM_ADMIN_PORT:-0}" "${SUI_PANEL_PORT:-0}"
                "${SUI_SUB_LOCAL_PORT:-0}" "${SUI_REALITY_PORT:-0}" "${SUI_HY2_PORT:-0}"
                "${SUI_ANYTLS_PORT:-0}" "${CPA_ADMIN_PORT:-0}" "${CPA_OAUTH_LOCAL_PORT:-0}"
                "${KOMARI_LOCAL_PORT:-0}" "${VW_LOCAL_PORT:-0}" "${FB_PORT:-0}"
                "${DERP_PORT:-0}" "${DERP_STUN_PORT:-0}"
            )
            WARP_LOCAL_PORT="${WARP_LOCAL_PORT:-$(_pick_unused_high_port)}"
            NPM_NET_IP="${NPM_NET_IP:-${NET_CORE_PREFIX:-172.22.0}.10}"
            SUI_NET_IP="${SUI_NET_IP:-${NET_CORE_PREFIX:-172.22.0}.20}"
            WARP_NET_IP="${WARP_NET_IP:-${NET_CORE_PREFIX:-172.22.0}.80}"
            (
                umask 077
                cat >> "$SRV_PORTS_FILE" <<EOF

# [A级 08-warp 纯本机调试回环端口 + net_core 固定内网 IP]
WARP_LOCAL_PORT=${WARP_LOCAL_PORT}
NPM_NET_IP=${NPM_NET_IP}
SUI_NET_IP=${SUI_NET_IP}
WARP_NET_IP=${WARP_NET_IP}
EOF
            )
            chmod 0600 "$SRV_PORTS_FILE"
            log_ok "已为已有档案增量补充 08-warp 与固定内网 IP: NPM=${NPM_NET_IP}, s-ui=${SUI_NET_IP}, WARP=${WARP_NET_IP} (本地调试 127.0.0.1:${WARP_LOCAL_PORT})"
        fi

        # 兼容平滑升级：增量补齐 N100 Prometheus 专属只读采集令牌与 N100 Tailscale IP
        if [[ -z "${PROM_SCRAPE_TOKEN:-}" ]]; then
            PROM_SCRAPE_TOKEN="prom-$(_gen_secret_hex 20)"
            _upsert_ports_env_var "PROM_SCRAPE_TOKEN" "$PROM_SCRAPE_TOKEN"
            log_ok "已为已有档案增量生成 N100 Prometheus 专属只读令牌 (PROM_SCRAPE_TOKEN)"
        fi

        # 兼容平滑升级：增量补齐 cpa-usage-keeper 高位管理端口与登录密码
        if [[ -z "${CPA_KEEPER_PORT:-}" || -z "${KEEPER_LOGIN_PASSWORD:-}" ]]; then
            detect_ssh_state
            _USED_PORTS_SESSION=(
                "${CURRENT_SSH_PORT:-22}"
                "${DOCKGE_PORT:-0}" "${NPM_ADMIN_PORT:-0}" "${SUI_PANEL_PORT:-0}"
                "${SUI_SUB_LOCAL_PORT:-0}" "${SUI_REALITY_PORT:-0}" "${SUI_HY2_PORT:-0}"
                "${SUI_ANYTLS_PORT:-0}" "${CPA_ADMIN_PORT:-0}" "${CPA_OAUTH_LOCAL_PORT:-0}"
                "${KOMARI_LOCAL_PORT:-0}" "${VW_LOCAL_PORT:-0}" "${FB_PORT:-0}"
                "${DERP_PORT:-0}" "${DERP_STUN_PORT:-0}" "${WARP_LOCAL_PORT:-0}"
            )
            if [[ -z "${CPA_KEEPER_PORT:-}" ]]; then
                CPA_KEEPER_PORT="$(_pick_unused_high_port)"
                _upsert_ports_env_var "CPA_KEEPER_PORT" "$CPA_KEEPER_PORT"
                log_ok "已为已有档案增量分配 cpa-usage-keeper 私网高位端口: ${CPA_KEEPER_PORT}/tcp"
            fi
            if [[ -z "${KEEPER_LOGIN_PASSWORD:-}" ]]; then
                KEEPER_LOGIN_PASSWORD="$(_gen_secret_hex 16)"
                _upsert_ports_env_var "KEEPER_LOGIN_PASSWORD" "$KEEPER_LOGIN_PASSWORD"
                log_ok "已为已有档案增量生成 cpa-usage-keeper 登录密码 (KEEPER_LOGIN_PASSWORD)"
            fi
        fi

        # 兼容平滑升级：增量补齐 09-subboost 本地回环端口与全套加密/初始化密钥
        if [[ -z "${SUBBOOST_LOCAL_PORT:-}" || -z "${SUBBOOST_DB_PASSWORD:-}" || -z "${SUBBOOST_ENCRYPTION_KEY:-}" || -z "${SUBBOOST_JWT_SECRET:-}" || -z "${SUBBOOST_CRON_SECRET:-}" || ! -v SUBBOOST_SETUP_TOKEN ]]; then
            detect_ssh_state
            _USED_PORTS_SESSION=(
                "${CURRENT_SSH_PORT:-22}"
                "${DOCKGE_PORT:-0}" "${NPM_ADMIN_PORT:-0}" "${SUI_PANEL_PORT:-0}"
                "${SUI_SUB_LOCAL_PORT:-0}" "${SUI_REALITY_PORT:-0}" "${SUI_HY2_PORT:-0}"
                "${SUI_ANYTLS_PORT:-0}" "${CPA_ADMIN_PORT:-0}" "${CPA_KEEPER_PORT:-0}"
                "${CPA_OAUTH_LOCAL_PORT:-0}" "${KOMARI_LOCAL_PORT:-0}" "${VW_LOCAL_PORT:-0}"
                "${FB_PORT:-0}" "${DERP_PORT:-0}" "${DERP_STUN_PORT:-0}" "${WARP_LOCAL_PORT:-0}"
            )
            if [[ -z "${SUBBOOST_LOCAL_PORT:-}" ]]; then
                SUBBOOST_LOCAL_PORT="$(_pick_unused_high_port)"
                _upsert_ports_env_var "SUBBOOST_LOCAL_PORT" "$SUBBOOST_LOCAL_PORT"
            fi
            [[ -z "${SUBBOOST_DB_PASSWORD:-}" ]]    && { SUBBOOST_DB_PASSWORD="$(_gen_secret_hex 24)";    _upsert_ports_env_var "SUBBOOST_DB_PASSWORD" "$SUBBOOST_DB_PASSWORD"; }
            [[ -z "${SUBBOOST_ENCRYPTION_KEY:-}" ]] && { SUBBOOST_ENCRYPTION_KEY="$(_gen_secret_hex 32)"; _upsert_ports_env_var "SUBBOOST_ENCRYPTION_KEY" "$SUBBOOST_ENCRYPTION_KEY"; }
            [[ -z "${SUBBOOST_JWT_SECRET:-}" ]]     && { SUBBOOST_JWT_SECRET="$(_gen_secret_hex 32)";     _upsert_ports_env_var "SUBBOOST_JWT_SECRET" "$SUBBOOST_JWT_SECRET"; }
            [[ -z "${SUBBOOST_CRON_SECRET:-}" ]]    && { SUBBOOST_CRON_SECRET="$(_gen_secret_hex 32)";    _upsert_ports_env_var "SUBBOOST_CRON_SECRET" "$SUBBOOST_CRON_SECRET"; }
            [[ ! -v SUBBOOST_SETUP_TOKEN ]]          && { SUBBOOST_SETUP_TOKEN="$(_gen_secret_hex 32)";    _upsert_ports_env_var "SUBBOOST_SETUP_TOKEN" "$SUBBOOST_SETUP_TOKEN"; }
            log_ok "已为已有档案增量补充 09-subboost 本地回环端口 (127.0.0.1:${SUBBOOST_LOCAL_PORT}) 与全套高强度密钥"
        fi

        # 处理可选域名 / s-ui 管理员账号 / 订阅路径前缀 / N100 TS IP 的持久化与 CLI 覆盖
        [[ -n "${CLI_SRV_DOMAIN:-}" ]] && SRV_DOMAIN="$CLI_SRV_DOMAIN"
        [[ -n "${CLI_SUI_ADMIN:-}" ]] && SUI_ADMIN_USER="$CLI_SUI_ADMIN"
        [[ -n "${CLI_SUI_SUB_PATH:-}" ]] && SUI_SUB_PATH="$(_normalize_sub_path "$CLI_SUI_SUB_PATH")"
        [[ -n "${CLI_N100_TS_IP:-}" ]] && N100_TS_IP="$CLI_N100_TS_IP"

        SRV_DOMAIN="${SRV_DOMAIN:-example.com}"
        SUI_ADMIN_USER="${SUI_ADMIN_USER:-YOUR_ADMIN_USER}"
        SUI_SUB_PATH="$(_normalize_sub_path "${SUI_SUB_PATH:-/sub/}")"
        N100_TS_IP="${N100_TS_IP:-100.64.0.254}"

        _upsert_ports_env_var "SRV_DOMAIN" "$SRV_DOMAIN"
        _upsert_ports_env_var "SUI_ADMIN_USER" "$SUI_ADMIN_USER"
        _upsert_ports_env_var "SUI_SUB_PATH" "$SUI_SUB_PATH"
        _upsert_ports_env_var "N100_TS_IP" "$N100_TS_IP"
        return 0
    fi

    detect_ssh_state
    _USED_PORTS_SESSION=("${CURRENT_SSH_PORT:-22}")

    local sys_tz
    sys_tz="$(timedatectl show -p Timezone --value 2>/dev/null || echo "Etc/UTC")"

    DOCKGE_PORT="$(_pick_unused_high_port)"
    NPM_ADMIN_PORT="$(_pick_unused_high_port)"
    SUI_PANEL_PORT="$(_pick_unused_high_port)"
    SUI_SUB_LOCAL_PORT="$(_pick_unused_high_port)"
    SUI_REALITY_PORT="$(_pick_unused_high_port)"
    SUI_HY2_PORT="$(_pick_unused_high_port)"
    SUI_ANYTLS_PORT="$(_pick_unused_high_port)"
    CPA_ADMIN_PORT="$(_pick_unused_high_port)"
    CPA_KEEPER_PORT="$(_pick_unused_high_port)"
    CPA_OAUTH_LOCAL_PORT="$(_pick_unused_high_port)"
    KOMARI_LOCAL_PORT="$(_pick_unused_high_port)"
    VW_LOCAL_PORT="$(_pick_unused_high_port)"
    FB_PORT="$(_pick_unused_high_port)"
    DERP_PORT="$(_pick_unused_high_port)"
    DERP_STUN_PORT="$(_pick_unused_high_port)"
    WARP_LOCAL_PORT="$(_pick_unused_high_port)"
    SUBBOOST_LOCAL_PORT="$(_pick_unused_high_port)"

    NPM_NET_IP="${NET_CORE_PREFIX:-172.22.0}.10"
    SUI_NET_IP="${NET_CORE_PREFIX:-172.22.0}.20"
    WARP_NET_IP="${NET_CORE_PREFIX:-172.22.0}.80"

    SRV_DOMAIN="${CLI_SRV_DOMAIN:-example.com}"
    SUI_ADMIN_USER="${CLI_SUI_ADMIN:-YOUR_ADMIN_USER}"
    SUI_SUB_PATH="$(_normalize_sub_path "${CLI_SUI_SUB_PATH:-/sub/}")"
    N100_TS_IP="${CLI_N100_TS_IP:-100.64.0.254}"

    if [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
        [[ -z "${CLI_SRV_DOMAIN:-}" ]] && prompt_input "请输入你的主域名以预渲染配置片段 (留空回车用 example.com)" "example.com" SRV_DOMAIN
        [[ -z "${CLI_SUI_ADMIN:-}" ]] && prompt_input "请输入 s-ui 唯一管理员用户名以预渲染单账号规则" "YOUR_ADMIN_USER" SUI_ADMIN_USER
        if [[ -z "${CLI_SUI_SUB_PATH:-}" ]]; then
            local input_sub_path=""
            prompt_input "请输入 s-ui 订阅路径前缀 (若打算在面板修改订阅路径请同步填写)" "/sub/" input_sub_path
            SUI_SUB_PATH="$(_normalize_sub_path "$input_sub_path")"
        fi
    fi

    CPA_API_KEY="sk-cpa-$(_gen_secret_hex 20)"
    CPA_MGMT_SECRET="$(_gen_secret_hex 20)"
    KEEPER_LOGIN_PASSWORD="$(_gen_secret_hex 16)"
    PROM_SCRAPE_TOKEN="prom-$(_gen_secret_hex 20)"
    VW_ADMIN_TOKEN="$(_gen_secret_hex 24)"
    SUBBOOST_DB_PASSWORD="$(_gen_secret_hex 24)"
    SUBBOOST_ENCRYPTION_KEY="$(_gen_secret_hex 32)"
    SUBBOOST_JWT_SECRET="$(_gen_secret_hex 32)"
    SUBBOOST_CRON_SECRET="$(_gen_secret_hex 32)"
    SUBBOOST_SETUP_TOKEN="$(_gen_secret_hex 32)"

    (
        umask 077
        cat > "$SRV_PORTS_FILE" <<EOF
# Auto-generated by vps-init-kit (chmod 0600)
SRV_TZ="${sys_tz}"

# [B级 Tailscale 私网管理端口]
DOCKGE_PORT=${DOCKGE_PORT}
NPM_ADMIN_PORT=${NPM_ADMIN_PORT}
SUI_PANEL_PORT=${SUI_PANEL_PORT}
CPA_ADMIN_PORT=${CPA_ADMIN_PORT}
CPA_KEEPER_PORT=${CPA_KEEPER_PORT}
FB_PORT=${FB_PORT}

# [C级 公网代理入站随机高位端口 (s-ui)]
SUI_REALITY_PORT=${SUI_REALITY_PORT}
SUI_HY2_PORT=${SUI_HY2_PORT}
SUI_ANYTLS_PORT=${SUI_ANYTLS_PORT}

# [C级 Tailscale 私有防白嫖 DERP 中转高位端口 (07-derper)]
DERP_PORT=${DERP_PORT}
DERP_STUN_PORT=${DERP_STUN_PORT}

# [A级 纯本地回环 127.0.0.1 内部端口]
SUI_SUB_LOCAL_PORT=${SUI_SUB_LOCAL_PORT}
CPA_OAUTH_LOCAL_PORT=${CPA_OAUTH_LOCAL_PORT}
KOMARI_LOCAL_PORT=${KOMARI_LOCAL_PORT}
VW_LOCAL_PORT=${VW_LOCAL_PORT}
WARP_LOCAL_PORT=${WARP_LOCAL_PORT}
SUBBOOST_LOCAL_PORT=${SUBBOOST_LOCAL_PORT}

# [Docker net_core 固定内网 IP (双救援白名单与 WARP 内网解耦)]
NPM_NET_IP=${NPM_NET_IP}
SUI_NET_IP=${SUI_NET_IP}
WARP_NET_IP=${WARP_NET_IP}

# [业务域名、s-ui 路由与 N100 监控穿透边界参数]
SRV_DOMAIN="${SRV_DOMAIN}"
SUI_ADMIN_USER="${SUI_ADMIN_USER}"
SUI_SUB_PATH="${SUI_SUB_PATH}"
N100_TS_IP="${N100_TS_IP}"

# [初始随机高强度密钥]
CPA_API_KEY="${CPA_API_KEY}"
CPA_MGMT_SECRET="${CPA_MGMT_SECRET}"
KEEPER_LOGIN_PASSWORD="${KEEPER_LOGIN_PASSWORD}"
PROM_SCRAPE_TOKEN="${PROM_SCRAPE_TOKEN}"
VW_ADMIN_TOKEN="${VW_ADMIN_TOKEN}"
SUBBOOST_DB_PASSWORD="${SUBBOOST_DB_PASSWORD}"
SUBBOOST_ENCRYPTION_KEY="${SUBBOOST_ENCRYPTION_KEY}"
SUBBOOST_JWT_SECRET="${SUBBOOST_JWT_SECRET}"
SUBBOOST_CRON_SECRET="${SUBBOOST_CRON_SECRET}"
SUBBOOST_SETUP_TOKEN="${SUBBOOST_SETUP_TOKEN}"
EOF
    )
    chmod 0600 "$SRV_PORTS_FILE"
    chown root:root "$SRV_PORTS_FILE"
    log_ok "已生成全套随机高位端口与初始密钥档案: ${SRV_PORTS_FILE}"
}

# 构建 /srv 四层目录结构与最小权限控制
_setup_srv_directories_and_permissions() {
    log_info "正在构建 /srv/{stacks,data,logs,ops} 四层目录与最小权限边界..."

    _ensure_service_uid 20010 svc_npmplus
    _ensure_service_uid 20030 svc_cpa
    _ensure_service_uid 20040 svc_komari
    _ensure_service_uid 20050 svc_vaultwarden
    _ensure_service_uid 20060 svc_filebrowser

    install -d -m 0750 -o root -g root "$SRV_ROOT"
    install -d -m 0750 -o root -g root "${SRV_ROOT}/stacks"
    install -d -m 0750 -o root -g root "${SRV_ROOT}/data"
    install -d -m 0750 -o root -g adm  "${SRV_ROOT}/logs"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/ops"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/ops/nginx-snippets"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/ops/s-ui-snippets"

    # 00-dockge
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/dockge"

    # 01-npmplus (PUID/PGID 20010)
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/data/npmplus"
    # 预先以 20010:20010 创建证书子目录，防止 02-s-ui 先启动挂载 /npm-cert:ro 时被 Docker 创建为 root 导致 NPMplus 无权写证书
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/data/npmplus/tls"
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/data/npmplus/tls/certbot"
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/logs/npmplus"
    # 预先创建空日志文件，确保宿主机 Fail2ban 在容器未启动前也能顺利加载监控规则
    local lf
    for lf in access.log fallback_access.log error.log; do
        if [[ ! -f "${SRV_ROOT}/logs/npmplus/${lf}" ]]; then
            install -m 0640 -o 20010 -g 20010 /dev/null "${SRV_ROOT}/logs/npmplus/${lf}"
        fi
    done

    # 02-s-ui
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/s-ui"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/s-ui/db"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/s-ui/cert"

    # 03-cpa (UID 20030 业务状态可写 + root:20030 插件二进制只读防篡改)
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/auths"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/static"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/secret-manager"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/codex-fleet-manager"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/codex-switch-guard"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/lamplighter"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/keeper"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/keeper/backups"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/keeper/logs"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/plugin-data/archive"
    install -d -m 0750 -o root  -g 20030 "${SRV_ROOT}/data/cpa/plugins"
    install -d -m 0750 -o root  -g 20030 "${SRV_ROOT}/data/cpa/bin"
    install -d -m 0750 -o 20030 -g 20030 "${SRV_ROOT}/logs/cpa"
    install -d -m 0750 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/logs"
    rm -f "${SRV_ROOT}/data/cpa/plugins/quota_auto_balance_originals.json"
    local write_cpa_cfg="false"
    if [[ ! -f "${SRV_ROOT}/data/cpa/config.yaml" ]]; then
        write_cpa_cfg="true"
    elif ! grep -q '^plugins:' "${SRV_ROOT}/data/cpa/config.yaml" 2>/dev/null && \
         (grep -q '^# CLIProxyAPI (CPA) 初始安全配置' "${SRV_ROOT}/data/cpa/config.yaml" 2>/dev/null || [[ "${SYNC_SRV_TEMPLATES:-false}" == "true" ]]); then
        [[ -z "${CURRENT_BACKUP_DIR:-}" ]] && backup_init_session "cpa-config-upgrade"
        backup_register_target "${SRV_ROOT}/data/cpa/config.yaml"
        log_info "检测到未启用的旧版占位 /srv/data/cpa/config.yaml，已备份快照并升级为 8 插件精简安全版配置..."
        write_cpa_cfg="true"
    fi

    if [[ "$write_cpa_cfg" == "true" ]]; then
        cat > "${SRV_ROOT}/data/cpa/config.yaml" <<EOF
# CLIProxyAPI (CPA) 生产安全与 8 插件精简协同配置 (0600, UID 20030)
host: ""
port: 8317
auth-dir: "/CLIProxyAPI/auths"
# 仅信任 NPMplus 固定内网 IP 透传真实客户端 IP（防客户端伪造 X-Forwarded-For）
trusted-proxies:
  - "${NPM_NET_IP:-172.22.0.10}/32"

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

# 原生多号容灾自愈与长思考流式保活（Codex 调度交由 codex-fleet-manager；其无可用号时回落原生 fill-first）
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

# 原生只读插件流水线（执行 sudo vpskit --cpa-plugins 一键拉取 SHA256 校验安装 8 款官方 .so）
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

    # [2] Fleet Manager 只调度 CPA 账号优先级最高的 Codex 组。每个账号可开启 10% 保护。
    #     全组受保护时 CPA 仍可能回退选用其中一个账号。Compose 指定可写的状态目录。
    codex-fleet-manager:
      enabled: true
      priority: 80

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

    # [5] 多渠道 5h 窗口重置自动点火与 Bark/Telegram/Webhook 额度告警（轮询放宽至 900s 避免与 codex-fleet-manager 重复刷接口）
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
        chown 20030:20030 "${SRV_ROOT}/data/cpa/config.yaml"
        chmod 0600 "${SRV_ROOT}/data/cpa/config.yaml"
    else
        _srv_cpa_ensure_trusted_proxies
    fi

    # 注册 03-cpa 归档库每日自动 GC 与 15GiB 磁盘红线清理守护任务 (守护 20GB 预算上限)
    write_file_idempotent "/etc/cron.daily/vpskit-cpa-archive-gc" 0755 <<'EOF' || true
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

    # 04-komari (UID 20040)
    install -d -m 0750 -o 20040 -g 20040 "${SRV_ROOT}/data/komari"

    # 05-vaultwarden (UID 20050 - 最高敏感级 0700)
    install -d -m 0700 -o 20050 -g 20050 "${SRV_ROOT}/data/vaultwarden"

    # 06-filebrowser (UID 20060)
    install -d -m 0750 -o 20060 -g 20060 "${SRV_ROOT}/data/filebrowser"
    install -d -m 0750 -o 20060 -g 20060 "${SRV_ROOT}/data/filebrowser/files"
    install -d -m 0750 -o 20060 -g 20060 "${SRV_ROOT}/data/filebrowser/db"
    install -d -m 0750 -o 20060 -g 20060 "${SRV_ROOT}/data/filebrowser/config"

    # 07-derper (Tailscale 私有 DERP 中转自签证书目录)
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/derper"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/derper/certs"

    # 08-warp (Cloudflare WARP 独立容器持久化目录)
    install -d -m 0700 -o root -g root "${SRV_ROOT}/data/warp"

    # 09-subboost (PostgreSQL 16 Alpine 默认 UID/GID 70 持久化目录，最高敏感级 0700)
    install -d -m 0750 -o root -g root "${SRV_ROOT}/data/subboost"
    install -d -m 0700 -o 70   -g 70   "${SRV_ROOT}/data/subboost/db"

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

# 将配置片段中的占位符安全渲染为本机实际参数
_render_srv_snippet() {
    local src="$1"
    local dst="$2"
    local safe_domain="${SRV_DOMAIN:-example.com}"
    local safe_admin="${SUI_ADMIN_USER:-YOUR_ADMIN_USER}"
    local safe_sub="${SUI_SUB_PATH:-/sub/}"
    local safe_n100_ip="${N100_TS_IP:-100.64.0.254}"
    local safe_prom_tok="${PROM_SCRAPE_TOKEN:-}"
    local safe_cpa_mgmt="${CPA_MGMT_SECRET:-}"

    # 剥离可能破坏 sed 分隔符的字符
    safe_domain="${safe_domain//[|&\\]/}"
    safe_admin="${safe_admin//[|&\\]/}"
    safe_sub="${safe_sub//[|&\\]/}"
    safe_n100_ip="${safe_n100_ip//[|&\\]/}"
    safe_prom_tok="${safe_prom_tok//[|&\\]/}"
    safe_cpa_mgmt="${safe_cpa_mgmt//[|&\\]/}"

    (
        umask 077
        sed \
            -e "s|__SUI_NET_IP__|${SUI_NET_IP}|g" \
            -e "s|__NPM_NET_IP__|${NPM_NET_IP}|g" \
            -e "s|__WARP_NET_IP__|${WARP_NET_IP}|g" \
            -e "s|__SRV_DOMAIN__|${safe_domain}|g" \
            -e "s|__SUI_ADMIN_USER__|${safe_admin}|g" \
            -e "s|__SUI_SUB_PATH__|${safe_sub}|g" \
            -e "s|__N100_TS_IP__|${safe_n100_ip}|g" \
            -e "s|__PROM_SCRAPE_TOKEN__|${safe_prom_tok}|g" \
            -e "s|__CPA_MGMT_SECRET__|${safe_cpa_mgmt}|g" \
            "$src" > "$dst"
    )
    chmod 0600 "$dst"
    chown root:root "$dst"
}

# 渲染各独立 Stack 的 compose.yaml（支持三态智能对比 + 快照备份升级）与 0600 .env 文件
_render_stack_files() {
    local tpl_base="${VPSKIT_ROOT}/templates/srv"
    local stacks=(
        "00-dockge"
        "01-npmplus"
        "02-s-ui"
        "03-cpa"
        "04-komari"
        "05-vaultwarden"
        "06-filebrowser"
        "07-derper"
        "08-warp"
        "09-subboost"
    )

    local s dst_dir outdated_stacks=()
    for s in "${stacks[@]}"; do
        dst_dir="${SRV_ROOT}/stacks/${s}"
        install -d -m 0750 -o root -g root "$dst_dir"
        if [[ ! -f "${dst_dir}/compose.yaml" ]]; then
            install -m 0640 -o root -g root "${tpl_base}/stacks/${s}/compose.yaml" "${dst_dir}/compose.yaml"
        elif ! cmp -s "${tpl_base}/stacks/${s}/compose.yaml" "${dst_dir}/compose.yaml"; then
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
                diff -u "${SRV_ROOT}/stacks/${s}/compose.yaml" "${tpl_base}/stacks/${s}/compose.yaml" | head -n 24 || true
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
                backup_register_target "${SRV_ROOT}/stacks/${s}/compose.yaml"
                install -m 0640 -o root -g root "${tpl_base}/stacks/${s}/compose.yaml" "${SRV_ROOT}/stacks/${s}/compose.yaml"
                log_ok "已备份旧配置并同步最新模板: /srv/stacks/${s}/compose.yaml"
            done
        fi
    fi

    # 渲染全套 Nginx 边缘防护片段与 s-ui 一键导入路由 JSON (权限全部 0600)
    _render_srv_snippet "${tpl_base}/nginx-snippets/cpa-v1-guard.conf"        "${SRV_ROOT}/ops/nginx-snippets/cpa-v1-guard.conf"
    _render_srv_snippet "${tpl_base}/nginx-snippets/admin-rescue-guard.conf"  "${SRV_ROOT}/ops/nginx-snippets/admin-rescue-guard.conf"
    _render_srv_snippet "${tpl_base}/nginx-snippets/admin-sui-guard.conf"     "${SRV_ROOT}/ops/nginx-snippets/admin-sui-guard.conf"
    _render_srv_snippet "${tpl_base}/nginx-snippets/admin-cpa-guard.conf"     "${SRV_ROOT}/ops/nginx-snippets/admin-cpa-guard.conf"
    _render_srv_snippet "${tpl_base}/nginx-snippets/sui-sub-guard.conf"       "${SRV_ROOT}/ops/nginx-snippets/sui-sub-guard.conf"
    _render_srv_snippet "${tpl_base}/nginx-snippets/subboost-guard.conf"      "${SRV_ROOT}/ops/nginx-snippets/subboost-guard.conf"
    _render_srv_snippet "${tpl_base}/nginx-snippets/geoip-region-example.conf" "${SRV_ROOT}/ops/nginx-snippets/geoip-region-example.conf"
    _render_srv_snippet "${tpl_base}/s-ui-snippets/routing-and-warp.json"     "${SRV_ROOT}/ops/s-ui-snippets/routing-and-warp.json"

    # 幂等写入各服务的 .env (已存在则绝不覆盖用户手改过的参数)
    _write_env_once "${SRV_ROOT}/stacks/00-dockge/.env" <<EOF
TZ=${SRV_TZ}
DOCKGE_PORT=${DOCKGE_PORT}
EOF

    _write_env_once "${SRV_ROOT}/stacks/01-npmplus/.env" <<EOF
TZ=${SRV_TZ}
NPM_ADMIN_PORT=${NPM_ADMIN_PORT}
NPM_NET_IP=${NPM_NET_IP}
ACME_EMAIL=admin@example.com
EOF
    _ensure_env_key "${SRV_ROOT}/stacks/01-npmplus/.env" "NPM_NET_IP" "${NPM_NET_IP}"

    _write_env_once "${SRV_ROOT}/stacks/02-s-ui/.env" <<EOF
TZ=${SRV_TZ}
SUI_PANEL_PORT=${SUI_PANEL_PORT}
SUI_SUB_LOCAL_PORT=${SUI_SUB_LOCAL_PORT}
SUI_REALITY_PORT=${SUI_REALITY_PORT}
SUI_HY2_PORT=${SUI_HY2_PORT}
SUI_ANYTLS_PORT=${SUI_ANYTLS_PORT}
SUI_NET_IP=${SUI_NET_IP}
EOF
    _ensure_env_key "${SRV_ROOT}/stacks/02-s-ui/.env" "SUI_NET_IP" "${SUI_NET_IP}"

    _write_env_once "${SRV_ROOT}/stacks/03-cpa/.env" <<EOF
TZ=${SRV_TZ}
CLI_PROXY_IMAGE=docker.io/eceasy/cli-proxy-api:latest
CPA_KEEPER_IMAGE=ghcr.io/willxup/cpa-usage-keeper:latest
CPA_ADMIN_PORT=${CPA_ADMIN_PORT}
CPA_KEEPER_PORT=${CPA_KEEPER_PORT}
CPA_OAUTH_LOCAL_PORT=${CPA_OAUTH_LOCAL_PORT}
NPM_NET_IP=${NPM_NET_IP}
CPA_MGMT_SECRET=${CPA_MGMT_SECRET}
KEEPER_LOGIN_PASSWORD=${KEEPER_LOGIN_PASSWORD}
EOF
    _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "CPA_KEEPER_IMAGE" "ghcr.io/willxup/cpa-usage-keeper:latest"
    _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "CPA_KEEPER_PORT" "${CPA_KEEPER_PORT}"
    _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "NPM_NET_IP" "${NPM_NET_IP}"
    _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "CPA_MGMT_SECRET" "${CPA_MGMT_SECRET}"
    _ensure_env_key "${SRV_ROOT}/stacks/03-cpa/.env" "KEEPER_LOGIN_PASSWORD" "${KEEPER_LOGIN_PASSWORD}"

    _write_env_once "${SRV_ROOT}/stacks/04-komari/.env" <<EOF
TZ=${SRV_TZ}
KOMARI_LOCAL_PORT=${KOMARI_LOCAL_PORT}
EOF

    _write_env_once "${SRV_ROOT}/stacks/05-vaultwarden/.env" <<EOF
TZ=${SRV_TZ}
VW_LOCAL_PORT=${VW_LOCAL_PORT}
ROCKET_PORT=8080
DOMAIN=https://vw.example.com
SIGNUPS_ALLOWED=true
INVITATIONS_ALLOWED=true
WEBSOCKET_ENABLED=true
ADMIN_TOKEN=${VW_ADMIN_TOKEN}
EOF

    _write_env_once "${SRV_ROOT}/stacks/06-filebrowser/.env" <<EOF
TZ=${SRV_TZ}
FB_PORT=${FB_PORT}
EOF

    detect_network
    local derp_host_ip="${PUBLIC_IPV4:-127.0.0.1}"
    _write_env_once "${SRV_ROOT}/stacks/07-derper/.env" <<EOF
TZ=${SRV_TZ}
DERP_HOST=${derp_host_ip}
DERP_PORT=${DERP_PORT}
DERP_STUN_PORT=${DERP_STUN_PORT}
EOF

    _write_env_once "${SRV_ROOT}/stacks/08-warp/.env" <<EOF
TZ=${SRV_TZ}
WARP_LOCAL_PORT=${WARP_LOCAL_PORT}
WARP_NET_IP=${WARP_NET_IP}
WARP_LICENSE_KEY=
EOF

    _write_env_once "${SRV_ROOT}/stacks/09-subboost/.env" <<EOF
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

    # 若旧机器已存在未绑定静态 IP 的 compose.yaml 且刚才未选择同步，给出明确提示
    if ! grep -q "ipv4_address:" "${SRV_ROOT}/stacks/01-npmplus/compose.yaml" 2>/dev/null || \
       ! grep -q "ipv4_address:" "${SRV_ROOT}/stacks/02-s-ui/compose.yaml" 2>/dev/null; then
        log_warn "检测到已有 01-npmplus 或 02-s-ui 的 compose.yaml 尚未包含固定内网 IP（双救援白名单必需）。"
        log_warn "可执行: sudo vpskit --init-srv --sync-srv-templates 自动备份旧文件并同步最新模板。"
    fi

    log_ok "10 个独立服务编排文件夹 (/srv/stacks/00~09) 与 0600 .env 已就绪。"
}

_write_env_once() {
    local env_path="$1"
    if [[ -f "$env_path" ]]; then
        chmod 0600 "$env_path"
        return 0
    fi
    (
        umask 077
        cat > "$env_path"
    )
    chmod 0600 "$env_path"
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
    local calendar="${WARP_RESTART_CALENDAR-}"
    [[ -n "$calendar" ]] || return 0
    systemctl show-environment >/dev/null 2>&1 || return 0
    if [[ "$calendar" == *$'\n'* ]] || {
        command -v systemd-analyze >/dev/null && ! systemd-analyze calendar -- "$calendar" >/dev/null
    }; then
        die "无效的 WARP_RESTART_CALENDAR: ${calendar}"
    fi

    local template="${VPSKIT_ROOT}/templates/srv/systemd/vpskit-warp-restart"
    local unit="/etc/systemd/system/vpskit-warp-restart" timer
    timer="$(<"${template}.timer")"
    write_file_idempotent "${unit}.service" 0644 --ok-if-unchanged < "${template}.service"
    write_file_idempotent "${unit}.timer" 0644 --ok-if-unchanged <<< "${timer/__WARP_RESTART_CALENDAR__/"$calendar"}"
    systemctl daemon-reload
    systemctl enable --now vpskit-warp-restart.timer
    log_ok "WARP 维护定时器已启用（${calendar}，随机延迟最多 10 分钟）。"
}

# 安装配置 Tailscale 私网 + UFW 端口精确放行 + Fail2ban NPMplus 规则
_setup_tailscale_ufw_and_fail2ban() {
    # 恢复标准 umask 022，防止 APT 源列表或公钥因 0600 权限导致 _apt 用户无法读取
    umask 022

    # 1. Tailscale 安装（默认直接安装打通私网底座）
    if ! command -v tailscale >/dev/null 2>&1; then
        log_info "正在添加 Tailscale 官方 Debian (${OS_CODENAME:-trixie}) 软件源并安装..."
        install -d -m 0755 /usr/share/keyrings
        if curl -fsSL --retry 3 "https://pkgs.tailscale.com/stable/debian/${OS_CODENAME:-trixie}.noarmor.gpg" \
                -o /usr/share/keyrings/tailscale-archive-keyring.gpg && \
           curl -fsSL --retry 3 "https://pkgs.tailscale.com/stable/debian/${OS_CODENAME:-trixie}.tailscale-keyring.list" \
                -o /etc/apt/sources.list.d/tailscale.list; then
            chmod 0644 /usr/share/keyrings/tailscale-archive-keyring.gpg /etc/apt/sources.list.d/tailscale.list
            apt_update_safe
            apt_install_safe tailscale
        else
            log_warn "回退使用 Tailscale 官方一键安装脚本..."
            rm -f /etc/apt/sources.list.d/tailscale.list
            curl -fsSL https://tailscale.com/install.sh | sh
        fi
        systemctl enable --now tailscaled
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
            _inject_ufw_docker_rules
            _inject_ufw_docker_ipv6_rules
        fi
        log_info "正在配置 UFW：信任 tailscale0 内网管理流量，并精确放行 443 与 s-ui / derper 节点端口..."
        ufw allow 41641/udp comment 'Tailscale P2P UDP' >/dev/null
        ufw allow in on tailscale0 comment 'Tailscale Host Admin' >/dev/null
        ufw route allow in on tailscale0 comment 'Tailscale Docker Admin' >/dev/null

        firewall_allow_docker_port "443/tcp"
        firewall_allow_docker_port "443/udp"
        firewall_allow_docker_port "${SUI_REALITY_PORT}/tcp"
        firewall_allow_docker_port "${SUI_HY2_PORT}/udp"
        firewall_allow_docker_port "${SUI_ANYTLS_PORT}/tcp"
        # 07-derper: DERP_PORT 映射同名容器内端口，STUN 高位端口映射到容器内部 3478/udp
        firewall_allow_docker_port "${DERP_PORT}/tcp"
        firewall_allow_docker_port "3478/udp"
        ufw reload >/dev/null 2>&1 || true
        log_ok "UFW 规则同步完成；按 C1–C3 核验 Docker 双栈后台端口和管理路径。"
    fi

    log_info "边缘 Web jail 通过 --edge-migrate 单独接入。参见 docs/edge-manual-migration.md。"

}

# 生成 /srv/README.md 本机专属速查档案 (0600)
_generate_srv_runbook() {
    local ts_ip="<执行 tailscale up --accept-dns=false 后获取的 100.x.y.z>"
    if command -v tailscale >/dev/null 2>&1; then
        local detected_ts
        detected_ts="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
        [[ -n "$detected_ts" ]] && ts_ip="$detected_ts"
    fi

    local pub_ip="${PUBLIC_IPV4:-<你的服务器公网IPv4>}"

    (
        umask 077
        cat > "${SRV_ROOT}/README.md" <<EOF
# 本机 /srv 容器编排运维手册 (权限 0600)

> **隐私保护提示**：本机的真实公网 IP、Tailscale IP、随机高位端口与初始密钥已统一收纳至本文档**最底部【附录：本机专属端口与密钥档案（截图勿露）】**；前方操作章节均已做通用脱敏展示。

---

## 一、 架构访问边界总览

1. **四大管理后台（双救援通道：Tailscale 私网 ⇄ s-ui 唯一管理员账号域名，对等互备）**
   - 包含：**00-dockge**、**01-npmplus 后台**、**02-s-ui 面板**、**03-cpa 管理端**。
   - **公网陌生人**：高位端口由 \`inet vpskit_edge\` WAN 原始目的规则与 UFW 丢弃；管理域名基于真实对端 \`\$vpskit_peer\` 白名单校验，陌生人一律返回 \`444\` 静默断连并进入独立 \`f2b_guard\` 集合封禁（绝不连坐 SSH）。
   - **非管理员节点用户**：在 \`s-ui\` 路由层直接 \`reject\` 拦截，无法触达管理域与内网 IP。
   - *(💡 本地代理提示：若本地电脑开启了系统代理连 \`s-ui\`，请在本地代理规则中将 Tailscale 网段 \`100.64.0.0/10\` 设为 \`DIRECT\` 直连，否则访问 TS 地址会被远端 \`ip_is_private\` 规则拒绝。)*
2. **公开/共享业务服务（经 NPMplus 443 公网 HTTPS 暴露，受 08-edge 地区策略与 DROP 情报保护）**
   - **02-s-ui 订阅服务** (\`http://s-ui:2096\`)：配 \`sui-sub-guard.conf\`（含 \`ordinary.conf\` 地区策略入口）仅放行订阅路径前缀。
   - **03-cpa 推理接口** (\`http://cpa:8317\`)：配 \`cpa-v1-guard.conf\`（含 \`ordinary.conf\` 地区策略入口）仅放行带合法凭证头（Bearer / x-api-key / x-goog-api-key）的 \`/v1/*\` 与 \`/v1beta/*\`。
   - **04-komari / 05-vaultwarden / 06-filebrowser 共享网盘** (\`http://filebrowser:8080\`)：通过 NPMplus 反代普通三级域名（如 \`pan.<你的域名>\`，**不贴**管理白名单），外网可直接访问与使用分享链接。
   - **09-subboost 订阅转换与私有模板库** (\`http://subboost:3000\`)：配 \`subboost-guard.conf\`（封死内部 \`/api/cron/*\` 并防伪造源 IP 头），支持游客纯前端无状态转换，管理员登录后独享加密模板库与自动刷新托管订阅。
   - *(💡 提示：某个后端容器尚未启动前，请先在 NPMplus 中将其对应的 Proxy Host 设为 **Disabled**，避免 Nginx 每 35 秒刷 \`could not be resolved\` 日志；启动容器后再点 Enable 即可。)*
3. **纯内网隔离出口组件（零公网暴露）**
   - **08-warp**：固定内网地址 \`${WARP_NET_IP}:1080\`，容器内自带 Cloudflare WARP IPv6/IPv4 双栈出口，专供 \`02-s-ui\` 防送中分流与 \`03-cpa\` 按需调用，绝不接管宿主机路由。
   - \`vpskit-warp-restart.timer\` 仅重启运行中的 warp。本次配置的维护时间为 \`${WARP_RESTART_CALENDAR:-跳过安装}\`，随机延迟最多 10 分钟。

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
   - \`sub.<你的主域名>\` -> \`http://s-ui:2096\` | Advanced 粘贴 \`sui-sub-guard.conf\` *(⚠️ 务必与 s-ui 订阅路径前缀一致)*
   - \`boost.<你的主域名>\` -> \`http://subboost:3000\` | Advanced 粘贴 \`subboost-guard.conf\` *(首次初始化请用底部附录的 Setup 链接创建管理员；若拉取本机 \`http://s-ui:2096...\` 内网源请在 SubBoost 设置开启允许本地/内网订阅源)*
   - \`api.<你的主域名>\` -> \`http://cpa:8317\` | **必开 Disable Response Buffering**，**勿勾 Block Common Exploits**（防代码含 SQL/Shell 误报 403）| Advanced 粘贴 \`cpa-v1-guard.conf\`
   - \`pan.<你的主域名>\` -> \`http://filebrowser:8080\` | **不贴**管理白名单（公网正常访问与分享；开 Disable Request Buffering）
3. **03-cpa 后台登录、Keeper 用量面板、上游绑号与熟人分发子 Key 流程**：
   - 通过 Tailscale (\`http://${ts_ip}:${CPA_ADMIN_PORT}/management.html\`) 或挂本机 \`s-ui\` 唯一管理员节点打开 \`https://ops-cpa.${SRV_DOMAIN}\`，输入底部附录的 **CPA 远程管理 Secret** 登录。
   - **Keeper 用量与配额面板**：随 \`03-cpa\` 一并启动 \`cpa-keeper\` 容器；在 CPA 后台左侧栏直接点 \`Keeper\`（或直开 \`https://ops-cpa.${SRV_DOMAIN}/keeper/\`），使用底部附录的 **Keeper 登录密码** 即可解锁持久用量统计、导出备份与号池监控。
   - **添加号池**：在 \`OAuth Providers\` 点击 Antigravity / Claude / Codex 获取登录链接，本地浏览器授权后将跳转失败的 \`http://localhost:...\` 完整 URL 粘贴回面板即可落盘。
   - **按用途/熟人分 Key（Keeper 100% 识别）**：点侧栏 \`API Key Manager\`（\`cpa-secret-manager\`），直接创建官方同构 \`sk-...\` 密钥，为每把 Key 设置中文备注、过期时间、Token/金额预算上限与**独立模型白名单**（客户端填 \`https://api.${SRV_DOMAIN}/v1\`）。
   - **Fleet Manager 只显示一个账号时**，在 CPA 认证文件列表核对 Codex 凭据数量和账号优先级。插件只接管最高组。要共同调度，把目标账号设为相同的最高优先级，再到 Fleet Manager 刷新额度并核对账号数。
   - **10% 保护**需要在每个账号的【Edit】开启 Protection mode，【Settings】中可分别设置 5 小时和周阈值。插件依据最近一次额度读数避开受保护账号。全部候选不可用时 CPA 仍可能回退选中受保护账号。若要立即停止向某个账号派发新请求，在 CPA 认证文件列表停用该凭据，窗口重置后再启用。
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

# 5. 一键从官方源拉取、SHA256 强校验并只读锁定 03-cpa 全套原生 .so 插件
sudo vpskit --cpa-plugins

# 6. [按需启停] 关闭/重新开启 03-cpa 会话归档收集器 (默认已开启并受每日 15GiB GC 红线守护)
# 关闭：先修改 /srv/data/cpa/config.yaml 中 cpa-session-archive.enabled 为 false，再执行（务必指定服务名防停掉 cpa/cpa-keeper）：
# cd /srv/stacks/03-cpa && docker compose --profile archive stop cpa-session-collector && docker restart cpa
# 开启：将 enabled 改回 true 后执行：
# cd /srv/stacks/03-cpa && docker compose --profile archive up -d && docker restart cpa

# 7. 验证 08-warp 隧道与 IPv6 出口状态
source /srv/ops/ports.env
curl -s --socks5-hostname 127.0.0.1:\${WARP_LOCAL_PORT} https://www.cloudflare.com/cdn-cgi/trace | grep -E 'ip=|loc=|warp='
\`\`\`

---

## 附录：本机专属端口、密钥与 Tailscale DERP 档案【敏感区 · 截图勿露】

### 1. Tailscale 私网直连管理地址 (救援通道 #1)
- **Tailscale 本机内网 IP**: \`${ts_ip}\`
- **00-dockge 控制台**   : \`http://${ts_ip}:${DOCKGE_PORT}\`
- **01-npmplus 管理后台**: \`https://${ts_ip}:${NPM_ADMIN_PORT}\` *(HTTPS 自签证书)*
- **02-s-ui 节点面板**   : \`http://${ts_ip}:${SUI_PANEL_PORT}/app/\`
- **03-cpa 管理面板**    : \`http://${ts_ip}:${CPA_ADMIN_PORT}/management.html\`
- **03-cpa Keeper 面板** : \`http://${ts_ip}:${CPA_KEEPER_PORT}/keeper/\` *(同源域名: \`https://ops-cpa.${SRV_DOMAIN}/keeper/\`)*
- **06-filebrowser 调试**: \`http://${ts_ip}:${FB_PORT}\` *(公网共享请走 NPMplus 443 反代)*

### 2. 公网已放行端口与内网固定地址
- **NPMplus HTTPS 网关** : \`443/tcp\` + \`443/udp\` (net_core: \`${NPM_NET_IP}\`)
- **s-ui 预放行节点端口**: Reality=\`${SUI_REALITY_PORT}/tcp\` | Hy2=\`${SUI_HY2_PORT}/udp\` | AnyTLS=\`${SUI_ANYTLS_PORT}/tcp\` (net_core: \`${SUI_NET_IP}\`)
- **07-derper 私有中转** : DERP=\`${DERP_PORT}/tcp\` | STUN=\`${DERP_STUN_PORT}/udp\`
- **08-warp 内网代理**   : 容器间调用 \`${WARP_NET_IP}:1080\` | 宿主机回环调试 \`127.0.0.1:${WARP_LOCAL_PORT}\`
- **09-subboost 转换器** : 容器间反代 \`http://subboost:3000\` | 宿主机回环调试 \`127.0.0.1:${SUBBOOST_LOCAL_PORT}\`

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
    chmod 0600 "${SRV_ROOT}/README.md"
    chown root:root "${SRV_ROOT}/README.md"
}

run_module_srv_stacks() {
    log_step "模块 [07]: 初始化 /srv 企业级容器编排目录树、随机高位端口与独立 Stack"
    require_root
    detect_os

    _ensure_docker_net_core
    _init_or_load_srv_ports
    _setup_srv_directories_and_permissions
    edge_cli --edge-render --domain "${SRV_DOMAIN:-example.com}"
    _render_stack_files
    _setup_tailscale_ufw_and_fail2ban
    _setup_warp_maintenance_timer
    _generate_srv_runbook

    echo ""
    printf '%b┌────────────────────────────────────────────────────────────────────┐%b\n' "$C_GREEN" "$C_RESET"
    printf '%b│       /srv 企业级编排脚手架初始化完成（所有容器保持未启动状态）    │%b\n' "$C_GREEN" "$C_RESET"
    printf '%b└────────────────────────────────────────────────────────────────────┘%b\n' "$C_GREEN" "$C_RESET"
    printf '  %-24s : %s\n' "Stack 编排根目录" "/srv/stacks/ (00-dockge ~ 09-subboost)"
    printf '  %-24s : %s\n' "专属速查与密钥手册" "/srv/README.md (chmod 0600)"
    echo "  --------------------------------------------------------------------"
    printf '  %-24s : %s/tcp (双救援: TS私网 + s-ui管理员域)\n' "00-dockge 面板端口" "$DOCKGE_PORT"
    printf '  %-24s : %s/tcp | net_core=%s (双救援)\n' "01-npmplus 后台端口" "$NPM_ADMIN_PORT" "$NPM_NET_IP"
    printf '  %-24s : %s/tcp | net_core=%s (双救援)\n' "02-s-ui 管理面板端口" "$SUI_PANEL_PORT" "$SUI_NET_IP"
    printf '  %-24s : Reality=%s/tcp | Hy2=%s/udp | AnyTLS=%s/tcp\n' "02-s-ui 预放行节点端口" "$SUI_REALITY_PORT" "$SUI_HY2_PORT" "$SUI_ANYTLS_PORT"
    printf '  %-24s : CPA=%s/tcp | Keeper=%s/tcp (双救援: TS私网 + s-ui管理员域)\n' "03-cpa 管理与 Keeper" "$CPA_ADMIN_PORT" "$CPA_KEEPER_PORT"
    printf '  %-24s : 公网经 NPMplus 443 反代共享 | TS直连=%s/tcp\n' "06-filebrowser 共享网盘" "$FB_PORT"
    printf '  %-24s : DERP=%s/tcp | STUN=%s/udp (防白嫖已开)\n' "07-derper 私有中转端口" "$DERP_PORT" "$DERP_STUN_PORT"
    printf '  %-24s : %s:1080 (内网) | 127.0.0.1:%s (调试)\n' "08-warp 独立出口代理" "$WARP_NET_IP" "$WARP_LOCAL_PORT"
    printf '  %-24s : 公网经 NPMplus 443 反代 | 127.0.0.1:%s (回环)\n' "09-subboost 订阅转换" "$SUBBOOST_LOCAL_PORT"
    echo "  --------------------------------------------------------------------"
    printf '  下一步：1) 运行 %btailscale up --accept-dns=false%b 登录内网，避免 MagicDNS 改写 /etc/resolv.conf 导致容器 DNS 返回 SERVFAIL。\n' "$C_CYAN" "$C_RESET"
    printf '          2) 查看 %bcat /srv/README.md%b 获取初始密钥、双救援白名单与 WARP 分流指南；\n' "$C_CYAN" "$C_RESET"
    printf '          3) 按需启动 %b08-warp%b 及其他服务，绝不干扰宿主机路由！\n\n' "$C_CYAN" "$C_RESET"
}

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
    if command -v python3 >/dev/null 2>&1; then
        log_info "正在从宿主机读取 /srv/data/npmplus SQLite 数据库中的有效管理员邮箱..."
        local users_out=""
        users_out="$(python3 -c "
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
        if [[ -f "${srv_root}/ops/edge-runtime/state/enabled" ]]; then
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
        echo ""
        log_step "NPMplus 维护、自愈与账号管理"
        printf '  %b[1]%b 异常自愈：清理残留 Socket 并干净重启 %b(--npm-repair)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[2]%b 重建边缘加固镜像并同步策略           %b(--npm-repair --rebuild)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[3]%b 管理员账号查询与无损密码重置         %b(--npm-reset-pw)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[0]%b 返回上一级\n' "$C_RED" "$C_RESET"
        echo ""
        local n_choice=""
        prompt_input "请选择 NPMplus 操作" "0" n_choice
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
        echo ""
        log_step "容器运行状态总览与安全重启"
        local -a cnames=()
        local line cname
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
        echo "  [1] 安全重启指定容器 (若选 npmplus 自动清理残留 Socket 并健康校验)"
        echo "  [2] 查看指定容器最近 30 行日志"
        echo "  [3] 刷新容器列表"
        echo "  [0] 返回上一级"
        echo ""
        local c_op="" pick="" target=""
        prompt_input "请选择容器操作" "0" c_op
        case "$c_op" in
            1)
                prompt_input "请输入要重启的容器序号或名称 (回车取消)" "" pick
                [[ -n "$pick" ]] || continue
                if [[ "$pick" =~ ^[0-9]+$ ]] && (( pick >= 1 && pick <= ${#cnames[@]} )); then
                    target="${cnames[$((pick - 1))]}"
                else
                    target="$pick"
                fi
                if [[ "$target" == "npmplus" ]]; then
                    log_info "检测到目标为 npmplus，自动调用安全自愈通道 (--npm-repair)..."
                    srv_npmplus_repair "false" || true
                else
                    if prompt_confirm "确认重启容器 ${target} 吗？" "y"; then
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
                prompt_input "请输入要查看日志的容器序号或名称 (回车取消)" "" pick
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

# 主菜单 [6]: 服务维护与容器总控
srv_services_menu() {
    require_root
    while true; do
        echo ""
        log_step "服务维护与容器总控"
        printf '  %b[1]%b NPMplus 维护、自愈与密码重置 %b(--npm-repair / --npm-reset-pw)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[2]%b CPA 只读插件同步与校验       %b(--cpa-plugins: SHA256 强校验并锁权)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[3]%b 容器运行状态总览与安全重启   %b(查看全部容器 / 日志 / npmplus 自动走自愈通道)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[4]%b Komari + Zig Agent 探针管理  %b(06-komari: 探针接入 / 状态 / 主控部署)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        local s_choice=""
        prompt_input "请选择服务维护项" "0" s_choice
        case "$s_choice" in
            1) srv_npmplus_menu || true ;;
            2) srv_cpa_sync_plugins || true ;;
            3) srv_containers_control_menu || true ;;
            4) run_module_komari || true ;;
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
_srv_cpa_ensure_viewer_config() {
    local cfg="${SRV_ROOT}/data/cpa/config.yaml"
    [[ -f "$cfg" ]] || return 0
    compgen -G "${SRV_ROOT}/data/cpa/plugins/linux/*/request-viewer*.so" >/dev/null 2>&1 || return 0
    command -v python3 >/dev/null 2>&1 || { log_warn "未找到 python3，跳过 request-viewer 配置自动补齐。"; return 0; }
    local bak
    bak="$(mktemp "${cfg}.bak.$(date +%Y%m%d%H%M%S).XXXXXX")"
    cp "$cfg" "$bak"
    chmod 0600 "$bak"
    chown root:root "$bak"
    local out
    out="$(python3 - "$cfg" <<'PY'
import re, sys
path = sys.argv[1]
lines = open(path, encoding="utf-8").read().split("\n")
notes = []

def indent_of(l): return len(l) - len(l.lstrip(" "))

# ---- request-log / logs-max-total-size-mb ----
rl = [i for i, l in enumerate(lines) if re.match(r"^\s*request-log:", l)]
if rl:
    if re.search(r"request-log:\s*false", lines[rl[0]]):
        notes.append("request-log 已被显式设为 false，保持不变（request-viewer 将只能看到错误日志）")
else:
    anchor = None
    for i, l in enumerate(lines):
        if re.match(r"^\s*logging-to-file:", l):
            anchor = i
            break
    if anchor is None:
        for i, l in enumerate(lines):
            if re.match(r"^\s+logs:\s*$", l):
                anchor = i
                break
    if anchor is not None:
        ind = " " * (indent_of(lines[anchor]) if re.match(r"^\s*logging-to-file:", lines[anchor]) else indent_of(lines[anchor]) + 2)
        lines.insert(anchor + 1, f"{ind}request-log: true")
        notes.append("已写入 request-log: true")
    else:
        lines.append("request-log: true")
        notes.append("已在文件末尾写入 request-log: true")
    for i, l in enumerate(lines):
        m = re.match(r"^(\s*)logs-max-total-size-mb:\s*(\d+)", l)
        if m and int(m.group(2)) < 1024:
            lines[i] = f"{m.group(1)}logs-max-total-size-mb: 1024"
            notes.append("logs-max-total-size-mb 已抬到 1024")

# ---- plugins.configs.request-viewer ----
want = {"logs-dir": '"/CLIProxyAPI/logs"', "ws-listen": '"off"'}
start = next((i for i, l in enumerate(lines) if re.match(r"^\s+request-viewer:\s*$", l)), None)
if start is not None:
    base = indent_of(lines[start])
    end = start + 1
    present = set()
    while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
        m = re.match(r"^\s+([\w-]+):", lines[end])
        if m: present.add(m.group(1))
        end += 1
    # 回退尾部空行，避免插到下一个块之后
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    add = [f"{' ' * (base + 2)}{k}: {v}" for k, v in want.items() if k not in present]
    if add:
        lines[end:end] = add
        notes.append("已补齐 request-viewer 的 " + "/".join(k for k in want if k not in present))
else:
    cfgi = next((i for i, l in enumerate(lines) if re.match(r"^\s+configs:\s*$", l)), None)
    if cfgi is not None:
        ind = " " * (indent_of(lines[cfgi]) + 2)
        block = [f"{ind}request-viewer:", f"{ind}  enabled: true"] + [f"{ind}  {k}: {v}" for k, v in want.items()]
        lines[cfgi + 1:cfgi + 1] = block
        notes.append("已新增 plugins.configs.request-viewer 块")
    else:
        notes.append("未找到 plugins.configs，请手动添加 request-viewer 配置")

open(path, "w", encoding="utf-8").write("\n".join(lines))
print("; ".join(notes))
PY
)"
    if cmp -s -- "$cfg" "$bak"; then
        rm -f -- "$bak"
        log_info "request-viewer 配置未变更。${out}"
    else
        log_ok "request-viewer 配置检查: ${out}（备份: ${bak}）"
    fi
}

# 幂等补齐 CPA 的 trusted-proxies（仅信任 NPMplus 单 IP 透传真实调用方 IP，兼容 v8 server.trusted-proxies 与旧扁平布局）
_srv_cpa_ensure_trusted_proxies() {
    local cfg="${SRV_ROOT}/data/cpa/config.yaml"
    [[ -f "$cfg" ]] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    local npm_ip="${NPM_NET_IP:-}"
    if [[ -z "$npm_ip" && -f "${SRV_ROOT}/ops/ports.env" ]]; then
        npm_ip="$(awk -F= '/^NPM_NET_IP=/{gsub(/["'\''[:space:]]/, "", $2); print $2; exit}' "${SRV_ROOT}/ops/ports.env" 2>/dev/null || true)"
    fi
    npm_ip="${npm_ip:-172.22.0.10}"
    local cidr="${npm_ip}/32"

    local bak
    bak="$(mktemp "${cfg}.bak.$(date +%Y%m%d%H%M%S).XXXXXX")"
    cp "$cfg" "$bak"
    chmod 0600 "$bak"
    chown root:root "$bak" 2>/dev/null || true

    local out
    out="$(python3 - "$cfg" "$npm_ip" "$cidr" <<'PY'
import re, sys
path, npm_ip, cidr = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path, encoding="utf-8").read().split("\n")

def indent_of(l): return len(l) - len(l.lstrip(" "))

tp_idx = next((i for i, l in enumerate(lines) if re.match(r"^\s*trusted-proxies\s*:", l)), None)
if tp_idx is not None:
    line = lines[tp_idx]
    base = indent_of(line)
    # 检查行内列表，如 trusted-proxies: [] 或 trusted-proxies: ["172.22.0.10/32"]
    after = line.split(":", 1)[1].split("#", 1)[0].strip()
    if after:
        if npm_ip in after:
            print("trusted-proxies 已包含 NPMplus IP")
            sys.exit(0)
        if after == "[]":
            lines[tp_idx] = f"{' ' * base}trusted-proxies:"
            lines.insert(tp_idx + 1, f"{' ' * (base + 2)}- \"{cidr}\"")
            open(path, "w", encoding="utf-8").write("\n".join(lines))
            print(f"已为 trusted-proxies 补入 {cidr}")
            sys.exit(0)
        # 非空行内数组，如 ["127.0.0.1"]
        if after.startswith("[") and after.endswith("]"):
            inner = after[1:-1].strip()
            new_val = f'[{inner}, "{cidr}"]' if inner else f'["{cidr}"]'
            lines[tp_idx] = f"{' ' * base}trusted-proxies: {new_val}"
            open(path, "w", encoding="utf-8").write("\n".join(lines))
            print(f"已向 trusted-proxies 追加 {cidr}")
            sys.exit(0)
    end = tp_idx + 1
    found = False
    while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
        if re.search(rf'(?:^|[\s"\'-]){re.escape(npm_ip)}(?:/32)?(?:$|[\s"\'])', lines[end]):
            found = True
        end += 1
    if found:
        print("trusted-proxies 已包含 NPMplus IP")
        sys.exit(0)
    while end > tp_idx + 1 and not lines[end - 1].strip():
        end -= 1
    lines.insert(end, f"{' ' * (base + 2)}- \"{cidr}\"")
    open(path, "w", encoding="utf-8").write("\n".join(lines))
    print(f"已向 trusted-proxies 追加 {cidr}")
    sys.exit(0)

# 不存在 trusted-proxies：优先识别 v8 嵌套 server: 块，否则写入顶层
srv_idx = next((i for i, l in enumerate(lines) if re.match(r"^server:\s*(?:#.*)?$", l)), None)
if srv_idx is not None:
    end = srv_idx + 1
    port_idx = None
    while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > 0):
        if re.match(r"^\s+port:\s*", lines[end]):
            port_idx = end
        end += 1
    insert_at = (port_idx + 1) if port_idx is not None else (srv_idx + 1)
    ind = " " * (indent_of(lines[port_idx]) if port_idx is not None else 2)
    lines[insert_at:insert_at] = [f"{ind}trusted-proxies:", f"{ind}  - \"{cidr}\""]
    open(path, "w", encoding="utf-8").write("\n".join(lines))
    print(f"已在 server 下写入 trusted-proxies: [{cidr}]")
else:
    port_idx = next((i for i, l in enumerate(lines) if re.match(r"^port:\s*", l)), None)
    insert_at = (port_idx + 1) if port_idx is not None else 0
    lines[insert_at:insert_at] = ["trusted-proxies:", f"  - \"{cidr}\""]
    open(path, "w", encoding="utf-8").write("\n".join(lines))
    print(f"已在顶层写入 trusted-proxies: [{cidr}]")
PY
)"
    if cmp -s -- "$cfg" "$bak"; then
        rm -f -- "$bak"
        log_info "CPA trusted-proxies 未变更。${out}"
    else
        chown 20030:20030 "$cfg" 2>/dev/null || true
        chmod 0600 "$cfg" 2>/dev/null || true
        log_ok "CPA 真实 IP 透传配置已更新: ${out}（重启 cpa 容器后生效；备份: ${bak}）"
    fi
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

    local cmd
    for cmd in curl jq unzip sha256sum; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_info "检测到缺少依赖工具 '${cmd}'，正在自动补装..."
            apt_update_safe
            apt_install_safe curl jq unzip coreutils
            break
        fi
    done

    _ensure_service_uid 20030 svc_cpa
    local plugin_root="${SRV_ROOT}/data/cpa/plugins"
    local target_so_dir="${plugin_root}/linux/${goarch}"
    local target_bin_dir="${SRV_ROOT}/data/cpa/bin"
    install -d -m 0750 -o root -g 20030 "$plugin_root"
    install -d -m 0750 -o root -g 20030 "${plugin_root}/linux"
    install -d -m 0750 -o root -g 20030 "$target_so_dir"
    install -d -m 0750 -o root -g 20030 "$target_bin_dir"

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${tmp_dir}'" RETURN

    local official_plugins=(
        "cpa-secret-manager|ygq-future/cpa-secret-manager"
        "codex-fleet-manager|doer-ee/cpa-plugin-codex-fleet-manager"
        "codex-switch-guard|Rat0323/cpa-plugin-codex-switch-guard"
        "antigravity-proactive-refresh|Senn-s-Team/cpa-antigravity-proactive-refresh"
        "lamplighter|PosvdM/cpa-plugin-lamplighter"
        "keeper|Willxup/cpa-plugin-usage-keeper"
        "cpa-session-archive|linonetwo/cpa-session-archive"
        "request-viewer|sfhsu/cpa_request_viewer"
    )

    local ok_cnt=0 fail_cnt=0 col_updated="false"
    local entry pid repo rel_json tag_name zip_name zip_url sum_url exp_sha act_sha so_found
    local gh_auth_hdr=()
    if [[ -n "${GITHUB_TOKEN:-${GH_TOKEN:-}}" ]]; then
        gh_auth_hdr=(-H "Authorization: Bearer ${GITHUB_TOKEN:-${GH_TOKEN}}")
    fi

    # 1. 拉取并校验官方商店精简全套 8 款 GitHub Release 插件 (+ session-collector 独立二进制)
    for entry in "${official_plugins[@]}"; do
        pid="${entry%%|*}"
        repo="${entry#*|}"
        log_info "正在查询 [${pid}] (${repo}) 最新 Release 元数据..."

        rel_json="$(curl -fsSL --retry 3 -H "User-Agent: vps-init-kit/${VPSKIT_VERSION:-1.4}" \
            "${gh_auth_hdr[@]}" \
            "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null || true)"
        if [[ -z "$rel_json" ]]; then
            log_warn "无法获取 ${repo} Release 信息（可能受 GitHub API 速率限制），跳过 ${pid}。"
            fail_cnt=$((fail_cnt + 1))
            continue
        fi

        tag_name="$(jq -r '.tag_name // empty' <<< "$rel_json")"
        read -r zip_name zip_url <<< "$(jq -r --arg arch "$goarch" \
            '.assets[] | select(.name | test("_linux_" + $arch + "\\.zip$")) | "\(.name) \(.browser_download_url)"' \
            <<< "$rel_json" | head -n 1)"

        local sum_urls=() u
        while IFS= read -r u; do
            [[ -n "$u" ]] && sum_urls+=("$u")
        done < <(jq -r '.assets[] | select(.name == "SHA256SUMS" or .name == "checksums.txt") | .browser_download_url' <<< "$rel_json")

        if [[ -z "$zip_url" || "${#sum_urls[@]}" -eq 0 ]]; then
            log_warn "[${pid}] 未找到适配 linux/${goarch} 的 zip 资产或 checksums 文件，跳过。"
            fail_cnt=$((fail_cnt + 1))
            continue
        fi

        : > "${tmp_dir}/${pid}.sums"
        for u in "${sum_urls[@]}"; do
            curl -fsSL --retry 3 -H "User-Agent: curl/8.5.0" "$u" >> "${tmp_dir}/${pid}.sums" 2>/dev/null || true
            printf '\n' >> "${tmp_dir}/${pid}.sums"
        done

        if ! curl -fsSL --retry 3 -H "User-Agent: curl/8.5.0" "$zip_url" -o "${tmp_dir}/${zip_name}" || \
           [[ ! -s "${tmp_dir}/${pid}.sums" ]]; then
            log_warn "[${pid}] 下载资产失败，跳过。"
            fail_cnt=$((fail_cnt + 1))
            continue
        fi

        exp_sha="$(awk -v fn="$zip_name" '$2 == fn || $2 == "*"fn || $2 ~ "/"fn"$" {print $1; exit}' "${tmp_dir}/${pid}.sums")"
        act_sha="$(sha256sum "${tmp_dir}/${zip_name}" | awk '{print $1}')"
        if [[ -z "$exp_sha" || "${act_sha,,}" != "${exp_sha,,}" ]]; then
            log_err "[${pid}] SHA-256 校验失败！(预期: ${exp_sha:-未知}, 实际: ${act_sha})，已拦截防篡改！"
            fail_cnt=$((fail_cnt + 1))
            continue
        fi

        install -d -m 0700 "${tmp_dir}/ext_${pid}"
        unzip -oq "${tmp_dir}/${zip_name}" -d "${tmp_dir}/ext_${pid}"
        so_found="$(find "${tmp_dir}/ext_${pid}" -type f -name "*.so" | head -n 1)"
        if [[ -z "$so_found" ]]; then
            log_warn "[${pid}] 解压包内未检索到 .so 动态库，跳过。"
            fail_cnt=$((fail_cnt + 1))
            continue
        fi

        rm -f "${target_so_dir}/${pid}"*.so "${plugin_root}/${pid}"*.so
        install -m 0640 -o root -g 20030 "$so_found" "${target_so_dir}/$(basename "$so_found")"
        ok_cnt=$((ok_cnt + 1))
        log_ok "[${pid} ${tag_name}] SHA-256 校验通过 -> 已只读锁权写入 ${target_so_dir}/$(basename "$so_found")"

        # 顺带同步 cpa-session-archive 配套的 collector 独立二进制（供特殊时期 --profile archive 使用）
        if [[ "$pid" == "cpa-session-archive" ]]; then
            local col_name="cpa-session-collector-linux-${goarch}"
            local col_url col_exp col_act
            col_url="$(jq -r --arg cn "$col_name" '.assets[] | select(.name == $cn) | .browser_download_url' <<< "$rel_json" | head -n 1)"
            if [[ -n "$col_url" ]]; then
                if curl -fsSL --retry 3 -H "User-Agent: curl/8.5.0" "$col_url" -o "${tmp_dir}/${col_name}"; then
                    col_exp="$(awk -v fn="$col_name" '$2 == fn || $2 == "*"fn || $2 ~ "/"fn"$" {print $1; exit}' "${tmp_dir}/${pid}.sums")"
                    col_act="$(sha256sum "${tmp_dir}/${col_name}" | awk '{print $1}')"
                    if [[ -n "$col_exp" && "${col_act,,}" == "${col_exp,,}" ]]; then
                        install -m 0750 -o root -g 20030 "${tmp_dir}/${col_name}" "${target_bin_dir}/cpa-session-collector"
                        col_updated="true"
                        log_ok "[cpa-session-collector ${tag_name}] SHA-256 校验通过 -> 已写入 ${target_bin_dir}/cpa-session-collector"
                    else
                        log_warn "[cpa-session-collector] SHA-256 校验未通过，未更新二进制。"
                    fi
                fi
            fi
        fi
    done

    # 2. 清理已精简淘汰的旧插件动态库，确保只读插件目录干净零冗余
    local legacy_pid
    for legacy_pid in cpa-manager-plus privacyfilter quota-auto-balance quota-pacer cpa-key-policy cpa-reductant client-guard live-routes cpa-prometheus team-routing; do
        if compgen -G "${target_so_dir}/${legacy_pid}*.so" >/dev/null 2>&1 || \
           compgen -G "${plugin_root}/${legacy_pid}*.so" >/dev/null 2>&1; then
            rm -f "${target_so_dir}/${legacy_pid}"*.so "${plugin_root}/${legacy_pid}"*.so
            log_info "已清理已淘汰的旧插件动态库: ${legacy_pid}"
        fi
    done
    rm -f "${plugin_root}/quota_auto_balance_originals.json"

    # 3. 终态递归加固防篡改权限 (root:20030, 目录 0750, 动态库与只读占位 0640)
    chown -R root:20030 "$plugin_root" "$target_bin_dir"
    find "$plugin_root" -type d -exec chmod 0750 {} +
    find "$plugin_root" -type f -exec chmod 0640 {} +

    _srv_cpa_ensure_viewer_config
    _srv_cpa_ensure_trusted_proxies

    echo ""
    log_info "CPA 插件同步汇总: 成功=${ok_cnt} | 失败/跳过=${fail_cnt} (目录锁死 root:20030 只读)"

    if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa'; then
        if [[ "${NON_INTERACTIVE:-false}" == "true" ]] || prompt_confirm "检测到 cpa 容器正在运行，是否立即重启以加载最新插件动态库？" "y"; then
            if [[ "$col_updated" == "true" ]] && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'cpa-session-collector'; then
                docker restart cpa-session-collector >/dev/null
                log_ok "cpa-session-collector 容器已同步重启并加载最新归档器二进制。"
            fi
            docker restart cpa >/dev/null
            log_ok "cpa 容器已平滑重启并加载最新只读插件。"
        fi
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
readonly -a _SRV_CONTAINER_STOP_ORDER=(
    cpa-session-collector
    cpa-keeper
    cpa
    subboost-cron
    subboost
    subboost-db
    npmplus
    s-ui
    dockge
    komari
    vaultwarden
    filebrowser
    derper
    warp
)

# 停止当前正在运行的 /srv 容器并将名称记录到全局数组 _SRV_STOPPED_CONTAINERS
_SRV_STOPPED_CONTAINERS=()
_srv_stop_running_containers() {
    _SRV_STOPPED_CONTAINERS=()
    command -v docker >/dev/null 2>&1 || return 0

    local running_list
    running_list="$(docker ps --format '{{.Names}}' 2>/dev/null || true)"
    [[ -z "$running_list" ]] && return 0

    local cname
    for cname in "${_SRV_CONTAINER_STOP_ORDER[@]}"; do
        if grep -qx "$cname" <<< "$running_list"; then
            log_info "正在平滑停止容器以保证数据库一致性: ${cname}"
            if docker stop -t 20 "$cname" >/dev/null 2>&1; then
                _SRV_STOPPED_CONTAINERS+=("$cname")
            else
                log_warn "容器 ${cname} 停止返回非零状态，请稍后核查。"
            fi
        fi
    done
}

# 按逆序恢复此前停止的容器（幂等安全）
_srv_resume_stopped_containers() {
    local count="${#_SRV_STOPPED_CONTAINERS[@]}"
    (( count == 0 )) && return 0
    command -v docker >/dev/null 2>&1 || return 0

    local i cname
    for (( i = count - 1; i >= 0; i-- )); do
        cname="${_SRV_STOPPED_CONTAINERS[$i]}"
        log_info "正在恢复启动容器: ${cname}"
        docker start "$cname" >/dev/null 2>&1 || log_warn "容器 ${cname} 自动重启失败，请手动排查。"
    done
    _SRV_STOPPED_CONTAINERS=()
}

# 统一锁定 /srv 关键目录与机密文件最小权限边界
_srv_enforce_permissions() {
    _ensure_service_uid 20010 svc_npmplus
    _ensure_service_uid 20030 svc_cpa
    _ensure_service_uid 20040 svc_komari
    _ensure_service_uid 20050 svc_vaultwarden
    _ensure_service_uid 20060 svc_filebrowser

    install -d -m 0750 -o root -g root "$SRV_ROOT"
    install -d -m 0750 -o root -g root "${SRV_ROOT}/stacks" "${SRV_ROOT}/data"
    install -d -m 0750 -o root -g adm "${SRV_ROOT}/logs"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/ops"
    install -d -m 0700 -o root -g root "${SRV_ROOT}/ops/nginx-snippets" "${SRV_ROOT}/ops/s-ui-snippets"

    # 锁定 01-npmplus 日志与证书挂载目录，避免 root 抢占写权限
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/data/npmplus"
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/data/npmplus/tls"
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/data/npmplus/tls/certbot"
    install -d -m 0750 -o 20010 -g 20010 "${SRV_ROOT}/logs/npmplus"
    local lf
    for lf in access.log error.log fallback_access.log fallback_error.log; do
        if [[ ! -f "${SRV_ROOT}/logs/npmplus/${lf}" ]]; then
            install -m 0640 -o 20010 -g 20010 /dev/null "${SRV_ROOT}/logs/npmplus/${lf}"
        else
            chown 20010:20010 "${SRV_ROOT}/logs/npmplus/${lf}"
            chmod 0640 "${SRV_ROOT}/logs/npmplus/${lf}"
        fi
    done

    # 锁定各服务数据卷属主
    [[ -d "${SRV_ROOT}/data/s-ui" ]] && chown -R root:root "${SRV_ROOT}/data/s-ui"
    [[ -d "${SRV_ROOT}/data/komari" ]] && chown -R 20040:20040 "${SRV_ROOT}/data/komari"
    [[ -d "${SRV_ROOT}/data/vaultwarden" ]] && chown -R 20050:20050 "${SRV_ROOT}/data/vaultwarden"
    [[ -d "${SRV_ROOT}/data/filebrowser" ]] && chown -R 20060:20060 "${SRV_ROOT}/data/filebrowser"
    if [[ -d "${SRV_ROOT}/data/subboost/db" ]]; then
        chown -R 70:70 "${SRV_ROOT}/data/subboost/db"
        chmod 0700 "${SRV_ROOT}/data/subboost/db"
    fi
    [[ -d "${SRV_ROOT}/data/vpskit-geoip" ]] && {
        chown -R root:root "${SRV_ROOT}/data/vpskit-geoip"
        chmod 0755 "${SRV_ROOT}/data/vpskit-geoip"
    }

    # 03-cpa：业务状态 20030 可写 + 原生插件与 collector 二进制锁死 root:20030 只读
    if [[ -d "${SRV_ROOT}/data/cpa" ]]; then
        local sub
        for sub in auths static plugin-data; do
            if [[ -d "${SRV_ROOT}/data/cpa/${sub}" ]]; then
                chown -R 20030:20030 "${SRV_ROOT}/data/cpa/${sub}"
            fi
        done
        if [[ -f "${SRV_ROOT}/data/cpa/config.yaml" ]]; then
            chown 20030:20030 "${SRV_ROOT}/data/cpa/config.yaml"
            chmod 0600 "${SRV_ROOT}/data/cpa/config.yaml"
        fi
        if [[ -f "${SRV_ROOT}/data/cpa/plugin-data/reductant/hmac.key" ]]; then
            chown 20030:20030 "${SRV_ROOT}/data/cpa/plugin-data/reductant/hmac.key"
            chmod 0600 "${SRV_ROOT}/data/cpa/plugin-data/reductant/hmac.key"
        fi
        if [[ -d "${SRV_ROOT}/data/cpa/plugins" ]]; then
            chown -R root:20030 "${SRV_ROOT}/data/cpa/plugins"
            find "${SRV_ROOT}/data/cpa/plugins" -type d -exec chmod 0750 {} +
            find "${SRV_ROOT}/data/cpa/plugins" -type f -exec chmod 0640 {} +
        fi
        if [[ -d "${SRV_ROOT}/data/cpa/bin" ]]; then
            chown -R root:20030 "${SRV_ROOT}/data/cpa/bin"
            find "${SRV_ROOT}/data/cpa/bin" -type d -exec chmod 0750 {} +
            find "${SRV_ROOT}/data/cpa/bin" -type f -exec chmod 0750 {} +
        fi
    fi

    # 锁定所有机密文件 0600 root:root
    local f
    shopt -s nullglob
    for f in \
        "${SRV_ROOT}/ops/ports.env" \
        "${SRV_ROOT}/ops/source-whitelist.conf" \
        "${SRV_ROOT}/ops/geo-deny-countries.conf" \
        "${SRV_ROOT}/ops/edge.json" \
        "${SRV_ROOT}/ops/edge.json.migrated-backup" \
        "${SRV_ROOT}/ops/Country.mmdb" \
        "${SRV_ROOT}/ops/nginx-snippets/"*.conf \
        "${SRV_ROOT}/ops/s-ui-snippets/"*.json \
        "${SRV_ROOT}/stacks/"*/.env; do
        [[ -e "$f" && ! -L "$f" ]] || continue
        chown root:root "$f"
        chmod 0600 "$f"
    done
    for f in "${SRV_ROOT}/stacks/"*/compose.yaml; do
        [[ -e "$f" && ! -L "$f" ]] || continue
        chown root:root "$f"
        chmod 0640 "$f"
    done
    shopt -u nullglob
}

# 更新 .env 中单个键值（保留 0600 权限）
_srv_upsert_env_file_kv() {
    local env_path="$1"
    local key="$2"
    local val="$3"
    [[ ! -f "$env_path" ]] && return 0
    local tmp_f
    tmp_f="$(mktemp)"
    awk -v k="$key" -v v="$val" '
        BEGIN { found=0 }
        $0 ~ "^" k "=" { print k "=" v; found=1; next }
        { print }
        END { if (!found) print k "=" v }
    ' "$env_path" > "$tmp_f"
    (
        umask 077
        cat "$tmp_f" > "$env_path"
    )
    rm -f "$tmp_f"
    chmod 0600 "$env_path"
    chown root:root "$env_path"
}

# 跨机打包备份 /srv 业务数据与配置 (vpskit --backup-srv)
srv_backup_archive() {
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
        install -d -m 0700 -o root -g root "${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}" \
            "${SRV_BACKUP_DIR:-/var/backups/vps-init-kit/archives}"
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
    out_dir="$(dirname "$out_path")"
    install -d -m 0700 -o root -g root "$out_dir"

    local include_items=()
    local sub
    for sub in stacks data ops; do
        [[ -e "${SRV_ROOT}/${sub}" ]] && include_items+=("srv/${sub}")
    done
    [[ "${#include_items[@]}" -eq 0 ]] && die "/srv 下无可备份的数据或配置目录。"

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

    local resume_needed="false"
    if command -v docker >/dev/null 2>&1 && [[ -n "$(docker ps -q 2>/dev/null || true)" ]]; then
        if [[ "${NON_INTERACTIVE:-false}" == "true" ]] || prompt_confirm "是否临时平滑停止运行中的 /srv 容器以确保 SQLite 数据库无损一致（打包后自动恢复）？" "y"; then
            _srv_stop_running_containers
            resume_needed="true"
        else
            log_warn "已选择热备，如正在写入 SQLite（NPMplus / s-ui / Keeper）可能产生锁或半写状态。"
        fi
    fi

    # 确保任何异常路径也会自动拉起之前停掉的容器
    local tmp_tar=""
    _cleanup_backup_srv() {
        [[ -n "$tmp_tar" && -f "$tmp_tar" ]] && rm -f "$tmp_tar"
        if [[ "$resume_needed" == "true" ]]; then
            _srv_resume_stopped_containers
            resume_needed="false"
        fi
    }
    trap '_cleanup_backup_srv' RETURN

    if [[ "$use_encrypt" == "true" ]]; then
        tmp_tar="$(mktemp "${out_dir}/.vpskit-srv-tmp.XXXXXXXX.tar.gz")"
        chmod 0600 "$tmp_tar"
        log_info "正在生成一致快照归档..."
        (
            umask 077
            tar -C / --numeric-owner "${tar_excludes[@]}" -czpf "$tmp_tar" "${include_items[@]}"
        )
        log_info "正在执行 GPG AES-256 对称加密（请在提示处设置强口令）..."
        (
            umask 077
            gpg --symmetric --cipher-algo AES256 --batch --yes -o "$out_path" "$tmp_tar"
        )
        rm -f "$tmp_tar"
        tmp_tar=""
    else
        log_info "正在生成一致快照归档..."
        (
            umask 077
            tar -C / --numeric-owner "${tar_excludes[@]}" -czpf "$out_path" "${include_items[@]}"
        )
    fi

    chmod 0600 "$out_path"
    chown root:root "$out_path"

    if [[ "$resume_needed" == "true" ]]; then
        _srv_resume_stopped_containers
        resume_needed="false"
    fi

    local arc_bytes arc_sha stacks_summary="无"
    arc_bytes="$(du -h "$out_path" 2>/dev/null | awk '{print $1}' || echo "未知")"
    arc_sha="$(sha256sum "$out_path" 2>/dev/null | awk '{print $1}' || echo "未知")"
    if [[ -d "${SRV_ROOT}/stacks" ]]; then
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
}

# 跨机无损恢复 /srv 业务数据与配置 (vpskit --restore-srv <archive>)
srv_restore_archive() {
    require_root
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

    local plain_tar="$arc_path"
    local tmp_plain=""
    _cleanup_restore_srv() {
        [[ -n "$tmp_plain" && -f "$tmp_plain" ]] && rm -f "$tmp_plain"
    }
    trap '_cleanup_restore_srv' RETURN

    if [[ "$arc_path" == *.gpg ]]; then
        command -v gpg >/dev/null 2>&1 || die "归档已加密但系统缺少 gpg，请先安装 gnupg。"
        tmp_plain="$(mktemp /tmp/.vpskit-restore.XXXXXXXX.tar.gz)"
        chmod 0600 "$tmp_plain"
        log_info "检测到 GPG 加密归档，请输入解密口令..."
        gpg --decrypt -o "$tmp_plain" "$arc_path"
        plain_tar="$tmp_plain"
    fi

    # 1. 安全校验归档内容，禁止绝对路径、父目录穿越与非 srv/ 越权路径
    log_info "正在校验归档目录结构与路径安全性..."
    local bad_entry
    bad_entry="$(tar -tzf "$plain_tar" | awk '
        $0 ~ "^/" || $0 ~ "(^|/)\\.\\.(/|$)" || ($0 != "srv" && $0 != "srv/" && $0 !~ "^srv/" && $0 !~ "^\\./srv(/|$)") {
            print $0; exit
        }
    ')"
    if [[ -n "$bad_entry" ]]; then
        die "归档存在越权或不安全路径条目 (${bad_entry})，已拒绝恢复！"
    fi

    if [[ -f "${SRV_ROOT}/ops/ports.env" || -d "${SRV_ROOT}/data" ]]; then
        log_warn "检测到本机已存在 /srv 数据或 ports.env，继续恢复将覆盖同路径文件。"
        if [[ "${NON_INTERACTIVE:-false}" != "true" ]]; then
            if ! prompt_confirm "确认继续将归档恢复覆盖到 /srv 吗？" "n"; then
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

    # 2. 若当前已有运行中容器先停止，确保写盘一致
    _srv_stop_running_containers
    if [[ "${#_SRV_STOPPED_CONTAINERS[@]}" -gt 0 ]]; then
        log_info "已停止本机原有容器，恢复完成后请按提示重新核验再启动。"
        _SRV_STOPPED_CONTAINERS=()
    fi

    # 3. 先确保 20010~20060 系统隔离用户就位，再用 --numeric-owner 原样还原权限
    _ensure_service_uid 20010 svc_npmplus
    _ensure_service_uid 20030 svc_cpa
    _ensure_service_uid 20040 svc_komari
    _ensure_service_uid 20050 svc_vaultwarden
    _ensure_service_uid 20060 svc_filebrowser

    log_info "正在保留数值 UID/GID 解压恢复 /srv 数据与编排栈..."
    tar -C / --numeric-owner --preserve-permissions -xzpf "$plain_tar"
    if [[ -n "$tmp_plain" && -f "$tmp_plain" ]]; then
        rm -f "$tmp_plain"
        tmp_plain=""
    fi

    # 4. 清理可能误带入的旧机状态标记并锁定全部权限
    rm -rf "${SRV_ROOT}/ops/edge-runtime/state" "${SRV_ROOT}/ops/edge-runtime/nft"
    _srv_enforce_permissions

    # 5. 读取恢复出的 ports.env 并同步 Docker 网桥、Tailscale 与 UFW 放行规则
    [[ ! -f "${SRV_ROOT}/ops/ports.env" ]] && die "恢复完成但缺失 /srv/ops/ports.env，归档不完整。"
    _init_or_load_srv_ports
    _ensure_docker_net_core
    _setup_tailscale_ufw_and_fail2ban
    _setup_warp_maintenance_timer

    # 6. 探测新机公网 IPv4 并自动更新 07-derper 的 DERP_HOST
    detect_network
    if [[ -n "${PUBLIC_IPV4:-}" && -f "${SRV_ROOT}/stacks/07-derper/.env" ]]; then
        _srv_upsert_env_file_kv "${SRV_ROOT}/stacks/07-derper/.env" "DERP_HOST" "$PUBLIC_IPV4"
        log_ok "已将 07-derper/.env 中的 DERP_HOST 更新为本机当前公网 IPv4。"
    fi

    # 7. 若归档带入了旧机 edge.json，备份为迁移参考并重新渲染基础 edge-runtime
    if [[ -f "${SRV_ROOT}/ops/edge.json" ]]; then
        mv -f "${SRV_ROOT}/ops/edge.json" "${SRV_ROOT}/ops/edge.json.migrated-backup"
        chmod 0600 "${SRV_ROOT}/ops/edge.json.migrated-backup"
        chown root:root "${SRV_ROOT}/ops/edge.json.migrated-backup"
        log_info "已将旧机 edge.json 保存为 /srv/ops/edge.json.migrated-backup（保留站点/保护段/探针偏好，稍后将自动按本机网卡与 IP 重建）。"
    fi
    edge_cli --edge-render --domain "${SRV_DOMAIN:-example.com}" >/dev/null

    # 8. 重新生成适配本机的 /srv/README.md (0600)
    _generate_srv_runbook

    echo ""
    log_ok "/srv 数据、密钥与编排栈已恢复至本机！（所有敏感凭据已保持 0600 锁定，未输出到日志）"
    echo "  --------------------------------------------------------------------"
    printf '  %b下一步迁移收尾（按顺序执行）：%b\n' "$C_CYAN" "$C_RESET"
    echo "    1) 登录 Tailscale 私网:           sudo tailscale up --accept-dns=false"
    echo "       保留宿主机 /etc/resolv.conf，避免 MagicDNS 改写后导致容器 DNS 返回 SERVFAIL。"
    echo "    2) 更新域名 DNS (A/AAAA) 指向本机新公网 IP，并在 Tailscale ACL 更新 derpMap IP"
    echo "    3) 一键按新机网卡/IP 重建边缘防护: sudo vpskit --edge-init-from-srv"
    echo "    4) 若需更新 CPA 原生 .so 插件:     sudo vpskit --cpa-plugins"
    echo "    5) 按需拉起各容器栈 (例如 01-npmplus / 02-s-ui / 03-cpa --profile archive)"
    echo "  --------------------------------------------------------------------"
}
