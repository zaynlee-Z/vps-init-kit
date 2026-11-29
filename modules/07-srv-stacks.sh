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

        # 处理可选域名 / s-ui 管理员账号 / 订阅路径前缀的持久化与 CLI 覆盖
        [[ -n "${CLI_SRV_DOMAIN:-}" ]] && SRV_DOMAIN="$CLI_SRV_DOMAIN"
        [[ -n "${CLI_SUI_ADMIN:-}" ]] && SUI_ADMIN_USER="$CLI_SUI_ADMIN"
        [[ -n "${CLI_SUI_SUB_PATH:-}" ]] && SUI_SUB_PATH="$(_normalize_sub_path "$CLI_SUI_SUB_PATH")"

        SRV_DOMAIN="${SRV_DOMAIN:-example.com}"
        SUI_ADMIN_USER="${SUI_ADMIN_USER:-YOUR_ADMIN_USER}"
        SUI_SUB_PATH="$(_normalize_sub_path "${SUI_SUB_PATH:-/sub/}")"

        _upsert_ports_env_var "SRV_DOMAIN" "$SRV_DOMAIN"
        _upsert_ports_env_var "SUI_ADMIN_USER" "$SUI_ADMIN_USER"
        _upsert_ports_env_var "SUI_SUB_PATH" "$SUI_SUB_PATH"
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
    CPA_OAUTH_LOCAL_PORT="$(_pick_unused_high_port)"
    KOMARI_LOCAL_PORT="$(_pick_unused_high_port)"
    VW_LOCAL_PORT="$(_pick_unused_high_port)"
    FB_PORT="$(_pick_unused_high_port)"
    DERP_PORT="$(_pick_unused_high_port)"
    DERP_STUN_PORT="$(_pick_unused_high_port)"
    WARP_LOCAL_PORT="$(_pick_unused_high_port)"

    NPM_NET_IP="${NET_CORE_PREFIX:-172.22.0}.10"
    SUI_NET_IP="${NET_CORE_PREFIX:-172.22.0}.20"
    WARP_NET_IP="${NET_CORE_PREFIX:-172.22.0}.80"

    SRV_DOMAIN="${CLI_SRV_DOMAIN:-example.com}"
    SUI_ADMIN_USER="${CLI_SUI_ADMIN:-YOUR_ADMIN_USER}"
    SUI_SUB_PATH="$(_normalize_sub_path "${CLI_SUI_SUB_PATH:-/sub/}")"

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
    VW_ADMIN_TOKEN="$(_gen_secret_hex 24)"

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

# [Docker net_core 固定内网 IP (双救援白名单与 WARP 内网解耦)]
NPM_NET_IP=${NPM_NET_IP}
SUI_NET_IP=${SUI_NET_IP}
WARP_NET_IP=${WARP_NET_IP}

# [业务域名与 s-ui 路由片段渲染参数]
SRV_DOMAIN="${SRV_DOMAIN}"
SUI_ADMIN_USER="${SUI_ADMIN_USER}"
SUI_SUB_PATH="${SUI_SUB_PATH}"

# [初始随机高强度密钥]
CPA_API_KEY="${CPA_API_KEY}"
CPA_MGMT_SECRET="${CPA_MGMT_SECRET}"
VW_ADMIN_TOKEN="${VW_ADMIN_TOKEN}"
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

    install -d -m 0755 -o root -g root "$SRV_ROOT"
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

    # 03-cpa (UID 20030)
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa"
    install -d -m 0700 -o 20030 -g 20030 "${SRV_ROOT}/data/cpa/auths"
    install -d -m 0750 -o 20030 -g 20030 "${SRV_ROOT}/logs/cpa"
    if [[ ! -f "${SRV_ROOT}/data/cpa/config.yaml" ]]; then
        cat > "${SRV_ROOT}/data/cpa/config.yaml" <<EOF
# CLIProxyAPI (CPA) 初始安全配置 (0600, UID 20030)
port: 8317
auth-dir: "/CLIProxyAPI/auths"
remote-management:
  allow-remote: true
  secret-key: "${CPA_MGMT_SECRET}"
disable-control-panel: false
api-keys:
  - "${CPA_API_KEY}"
request-retry: 3
debug: false
EOF
        chown 20030:20030 "${SRV_ROOT}/data/cpa/config.yaml"
        chmod 0600 "${SRV_ROOT}/data/cpa/config.yaml"
    fi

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

    # 剥离可能破坏 sed 分隔符的字符
    safe_domain="${safe_domain//[|&\\]/}"
    safe_admin="${safe_admin//[|&\\]/}"
    safe_sub="${safe_sub//[|&\\]/}"

    (
        umask 077
        sed \
            -e "s|__SUI_NET_IP__|${SUI_NET_IP}|g" \
            -e "s|__NPM_NET_IP__|${NPM_NET_IP}|g" \
            -e "s|__WARP_NET_IP__|${WARP_NET_IP}|g" \
            -e "s|__SRV_DOMAIN__|${safe_domain}|g" \
            -e "s|__SUI_ADMIN_USER__|${safe_admin}|g" \
            -e "s|__SUI_SUB_PATH__|${safe_sub}|g" \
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
CPA_ADMIN_PORT=${CPA_ADMIN_PORT}
CPA_OAUTH_LOCAL_PORT=${CPA_OAUTH_LOCAL_PORT}
EOF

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

    # 若旧机器已存在未绑定静态 IP 的 compose.yaml 且刚才未选择同步，给出明确提示
    if ! grep -q "ipv4_address:" "${SRV_ROOT}/stacks/01-npmplus/compose.yaml" 2>/dev/null || \
       ! grep -q "ipv4_address:" "${SRV_ROOT}/stacks/02-s-ui/compose.yaml" 2>/dev/null; then
        log_warn "检测到已有 01-npmplus 或 02-s-ui 的 compose.yaml 尚未包含固定内网 IP（双救援白名单必需）。"
        log_warn "可执行: sudo vpskit --init-srv --sync-srv-templates 自动备份旧文件并同步最新模板。"
    fi

    log_ok "9 个独立服务编排文件夹 (/srv/stacks/00~08) 与 0600 .env 已就绪。"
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
        log_ok "Tailscale 已安装并启动守护进程（稍后执行 'tailscale up' 登录即可组网）。"
    else
        systemctl enable --now tailscaled 2>/dev/null || true
        log_ok "检测到 Tailscale 已就绪。"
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
        log_ok "UFW 规则同步完成（IPv4/IPv6 DOCKER-USER 双栈防绕过已激活，所有后台高位端口对公网 100% 隐身）。"
    fi

    # 3. Fail2ban 注册 NPMplus 专用转发链封禁动作（精准掐断容器 80/443，绝不误锁宿主机 SSH）
    if command -v fail2ban-client >/dev/null 2>&1; then
        detect_network
        local self_ip="${PUBLIC_IPV4:-}"
        local self_ip6="${PUBLIC_IPV6:-}"
        install -m 0644 "${VPSKIT_ROOT}/templates/srv/fail2ban/filter-npmplus-scan.conf" \
            /etc/fail2ban/filter.d/npmplus-scan.conf
        install -m 0644 "${VPSKIT_ROOT}/templates/srv/fail2ban/action-vpskit-ufw-docker.conf" \
            /etc/fail2ban/action.d/vpskit-ufw-docker.conf

        # 平滑迁移：若旧版配置使用的是 banaction = ufw，先释放旧宿主机 INPUT 封禁项，防止升级后遗留孤儿规则
        if grep -q '^banaction = ufw$' /etc/fail2ban/jail.d/10-vpskit-npmplus.local 2>/dev/null; then
            fail2ban-client set npmplus-scan unban --all >/dev/null 2>&1 || true
        fi

        write_file_idempotent "/etc/fail2ban/jail.d/10-vpskit-npmplus.local" 0644 <<EOF || true
# Managed by vps-init-kit: Ban scanners on Docker 80/443 (ufw route) without locking host SSH
[npmplus-scan]
enabled = true
backend = auto
port = 80,443
filter = npmplus-scan
logpath = /srv/logs/npmplus/*access.log
banaction = vpskit-ufw-docker
banaction_allports = vpskit-ufw-docker
ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10 172.16.0.0/12 ${self_ip} ${self_ip6}
maxretry = 15
findtime = 5m
bantime = 12h
bantime.increment = true
bantime.maxtime = 4w
EOF
        systemctl restart fail2ban
        log_ok "Fail2ban 已启用 [npmplus-scan] 转发链精准封禁（真封容器 80/443，不连坐宿主机 SSH）。"
    fi
}

# 生成 /srv/README.md 本机专属速查档案 (0600)
_generate_srv_runbook() {
    local ts_ip="<执行 tailscale up 后获取的 100.x.y.z>"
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
   - **公网陌生人**：高位端口由 UFW 丢弃；管理域名由 NPMplus 返回 \`444\` 静默断连并触发 Fail2ban 转发链封禁。
   - **非管理员节点用户**：在 \`s-ui\` 路由层直接 \`reject\` 拦截，无法触达管理域与内网 IP。
2. **公开/共享业务服务（经 NPMplus 443 公网 HTTPS 暴露，外网可正常访问）**
   - **02-s-ui 订阅服务** (\`http://s-ui:2096\`)：配 \`sui-sub-guard.conf\` 仅放行订阅路径前缀。
   - **03-cpa 推理接口** (\`http://cpa:8317\`)：配 \`cpa-v1-guard.conf\` 仅放行带 Bearer Key 的 \`/v1/*\`。
   - **04-komari / 05-vaultwarden / 06-filebrowser 共享网盘** (\`http://filebrowser:8080\`)：通过 NPMplus 反代普通三级域名（如 \`pan.<你的域名>\`，**不贴**管理白名单），外网可直接访问与使用分享链接。
   - *(💡 提示：某个后端容器尚未启动前，请先在 NPMplus 中将其对应的 Proxy Host 设为 **Disabled**，避免 Nginx 每 35 秒刷 \`could not be resolved\` 日志；启动容器后再点 Enable 即可。)*
3. **纯内网隔离出口组件（零公网暴露）**
   - **08-warp**：固定内网地址 \`${WARP_NET_IP}:1080\`，容器内自带 Cloudflare WARP IPv6/IPv4 双栈出口，专供 \`02-s-ui\` 防送中分流与 \`03-cpa\` 按需调用，绝不接管宿主机路由。

---

## 二、 逐个手动启动顺序指南

1. **激活 Tailscale 私网底座**（救援通道 #1）：
   \`\`\`bash
   tailscale up && tailscale ip -4
   \`\`\`
2. **按需逐个启动容器栈**：
   \`\`\`bash
   cd /srv/stacks/00-dockge && docker compose up -d
   cd /srv/stacks/01-npmplus && docker compose up -d
   cd /srv/stacks/02-s-ui && docker compose up -d
   cd /srv/stacks/08-warp && docker compose up -d
   # 后续业务组件按需启动（启动后再在 NPMplus 中 Enable 对应反代站点）：
   # cd /srv/stacks/03-cpa && docker compose up -d
   # cd /srv/stacks/04-komari && docker compose up -d
   # cd /srv/stacks/05-vaultwarden && docker compose up -d
   # cd /srv/stacks/06-filebrowser && docker compose up -d
   # cd /srv/stacks/07-derper && docker compose up -d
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
   - \`ops-dg.<你的主域名>\` -> \`http://dockge:5001\` | Advanced 粘贴 \`admin-rescue-guard.conf\`
   - \`ops-npm.<你的主域名>\` -> \`https://npmplus:81\` | Advanced 粘贴 \`admin-rescue-guard.conf\`
   - \`ops-sui.<你的主域名>\` -> \`http://s-ui:2095\` | Advanced 粘贴 \`admin-sui-guard.conf\` (自动跳 \`/app/\`)
   - \`ops-cpa.<你的主域名>\` -> \`http://cpa:8317\` | Advanced 粘贴 \`admin-cpa-guard.conf\` (自动跳 \`/management.html\`, 开 Disable Response Buffering)
   - \`sub.<你的主域名>\` -> \`http://s-ui:2096\` | Advanced 粘贴 \`sui-sub-guard.conf\` *(⚠️ 务必与 s-ui 订阅路径前缀一致)*
   - \`api.<你的主域名>\` -> \`http://cpa:8317\` | Advanced 粘贴 \`cpa-v1-guard.conf\`
   - \`pan.<你的主域名>\` -> \`http://filebrowser:8080\` | **不贴**管理白名单（公网正常访问与分享；开 Disable Request Buffering）
3. **s-ui 路由一键导入**：
   - 【出站管理】新建 \`SOCKS\` 出站：标签 \`warp-out\`，地址 \`${WARP_NET_IP}\`，端口 \`1080\`，版本 \`5\`；
   - 查看 \`cat /srv/ops/s-ui-snippets/routing-and-warp.json\`，在【路由列表 -> 导入规则 -> JSON】选【替换】导入，最后点击**页面右上角总【保存】**。

---

## 四、 日常安全巡检与高频运维命令

\`\`\`bash
# 1. 封禁雷达：查看当前被封 IP、触发的具体域名与原因分析
sudo vpskit --bans

# 2. 一键解封当前 SSH 登录的本机 IP（调试误封秒救）或指定 IP
sudo vpskit --unban self
sudo vpskit --unban <IP>

# 3. 自动查出 NPMplus 管理员邮箱并无痕重置密码
sudo vpskit --npm-reset-pw

# 4. 深度安全与架构合规审计
sudo vpskit --audit

# 5. 验证 08-warp 隧道与 IPv6 出口状态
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
- **06-filebrowser 调试**: \`http://${ts_ip}:${FB_PORT}\` *(公网共享请走 NPMplus 443 反代)*

### 2. 公网已放行端口与内网固定地址
- **NPMplus HTTPS 网关** : \`443/tcp\` + \`443/udp\` (net_core: \`${NPM_NET_IP}\`)
- **s-ui 预放行节点端口**: Reality=\`${SUI_REALITY_PORT}/tcp\` | Hy2=\`${SUI_HY2_PORT}/udp\` | AnyTLS=\`${SUI_ANYTLS_PORT}/tcp\` (net_core: \`${SUI_NET_IP}\`)
- **07-derper 私有中转** : DERP=\`${DERP_PORT}/tcp\` | STUN=\`${DERP_STUN_PORT}/udp\`
- **08-warp 内网代理**   : 容器间调用 \`${WARP_NET_IP}:1080\` | 宿主机回环调试 \`127.0.0.1:${WARP_LOCAL_PORT}\`

### 3. 本机初始高强度随机密钥
- **CPA 调用 API Key**       : \`${CPA_API_KEY}\`
- **CPA 远程管理 Secret**    : \`${CPA_MGMT_SECRET}\`
- **Vaultwarden Admin Token**: \`${VW_ADMIN_TOKEN}\`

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
    _render_stack_files
    _setup_tailscale_ufw_and_fail2ban
    _generate_srv_runbook

    echo ""
    printf '%b┌────────────────────────────────────────────────────────────────────┐%b\n' "$C_GREEN" "$C_RESET"
    printf '%b│       /srv 企业级编排脚手架初始化完成（所有容器保持未启动状态）    │%b\n' "$C_GREEN" "$C_RESET"
    printf '%b└────────────────────────────────────────────────────────────────────┘%b\n' "$C_GREEN" "$C_RESET"
    printf '  %-24s : %s\n' "Stack 编排根目录" "/srv/stacks/ (00-dockge ~ 08-warp)"
    printf '  %-24s : %s\n' "专属速查与密钥手册" "/srv/README.md (chmod 0600)"
    echo "  --------------------------------------------------------------------"
    printf '  %-24s : %s/tcp (双救援: TS私网 + s-ui管理员域)\n' "00-dockge 面板端口" "$DOCKGE_PORT"
    printf '  %-24s : %s/tcp | net_core=%s (双救援)\n' "01-npmplus 后台端口" "$NPM_ADMIN_PORT" "$NPM_NET_IP"
    printf '  %-24s : %s/tcp | net_core=%s (双救援)\n' "02-s-ui 管理面板端口" "$SUI_PANEL_PORT" "$SUI_NET_IP"
    printf '  %-24s : Reality=%s/tcp | Hy2=%s/udp | AnyTLS=%s/tcp\n' "02-s-ui 预放行节点端口" "$SUI_REALITY_PORT" "$SUI_HY2_PORT" "$SUI_ANYTLS_PORT"
    printf '  %-24s : %s/tcp (双救援: TS私网 + s-ui管理员域)\n' "03-cpa 管理端口" "$CPA_ADMIN_PORT"
    printf '  %-24s : 公网经 NPMplus 443 反代共享 | TS直连=%s/tcp\n' "06-filebrowser 共享网盘" "$FB_PORT"
    printf '  %-24s : DERP=%s/tcp | STUN=%s/udp (防白嫖已开)\n' "07-derper 私有中转端口" "$DERP_PORT" "$DERP_STUN_PORT"
    printf '  %-24s : %s:1080 (内网) | 127.0.0.1:%s (调试)\n' "08-warp 独立出口代理" "$WARP_NET_IP" "$WARP_LOCAL_PORT"
    echo "  --------------------------------------------------------------------"
    printf '  下一步：1) 运行 %btailscale up%b 登录内网；\n' "$C_CYAN" "$C_RESET"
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
