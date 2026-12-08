#!/usr/bin/env bash
# ==============================================================================
# modules/03-docker.sh - 官方最新稳定版 Docker Engine (deb822) 部署模块
# 特性：
#   - 采用 Debian 13 标准 deb822 格式 (/etc/apt/sources.list.d/docker.sources)
#   - 自动感知国内外网络环境，支持切换国内镜像源 (阿里云/清华)
#   - 使用 jq 非破坏性合并 /etc/docker/daemon.json（限制日志大小 + live-restore）
# ==============================================================================

run_module_docker() {
    log_step "模块 [03/06]: 安装最新稳定版 Docker Engine 与 Compose 插件"
    backup_init_session "docker"

    # 1. 移除可能冲突的非官方旧包（不执行 purge /var/lib/docker 保护已有数据）
    local conflict_pkgs=(docker.io docker-compose docker-doc podman-docker)
    local to_remove=()
    local pkg
    for pkg in "${conflict_pkgs[@]}"; do
        if dpkg -l "$pkg" 2>/dev/null | grep -q '^ii'; then
            to_remove+=("$pkg")
        fi
    done
    if [[ "${#to_remove[@]}" -gt 0 ]]; then
        log_info "移除冲突的发行版自带旧包: ${to_remove[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 remove -y "${to_remove[@]}"
    fi

    # 2. 确定软件源地址（官方源 vs 国内镜像）
    detect_network
    local mirror_mode="${CLI_DOCKER_MIRROR:-${DOCKER_MIRROR_MODE:-auto}}"
    local repo_base="https://download.docker.com/linux/debian"

    if [[ "$mirror_mode" == "cn" ]] || [[ "$mirror_mode" == "auto" && "${IS_CN_NET:-false}" == "true" ]]; then
        repo_base="https://mirrors.aliyun.com/docker-ce/linux/debian"
        log_info "检测到中国大陆网络环境或指定国内模式，使用镜像源: ${repo_base}"
    else
        log_info "使用 Docker 官方软件源: ${repo_base}"
    fi

    # 3. 安装 GPG Keyring 与 deb822 源配置
    apt_install_safe ca-certificates curl gnupg jq
    install -d -m 0755 /etc/apt/keyrings

    local keyring_path="/etc/apt/keyrings/docker.asc"
    if [[ ! -s "$keyring_path" ]]; then
        backup_register_target "$keyring_path"
        log_info "正在拉取 Docker 官方 GPG 公钥..."
        if ! curl -fsSL --retry 3 "${repo_base}/gpg" -o "$keyring_path"; then
            curl -fsSL --retry 3 "https://mirrors.tuna.tsinghua.edu.cn/docker-ce/linux/debian/gpg" -o "$keyring_path"
        fi
        chmod a+r "$keyring_path"
    fi

    # 清理可能遗留的单行 docker.list 避免 Duplicate sources.list 警告
    if [[ -f /etc/apt/sources.list.d/docker.list ]]; then
        backup_register_target "/etc/apt/sources.list.d/docker.list"
        rm -f /etc/apt/sources.list.d/docker.list
    fi

    local suite="${OS_CODENAME:-trixie}"
    [[ "$suite" == "unknown" || -z "$suite" ]] && suite="trixie"
    local arch
    arch="$(dpkg --print-architecture)"

    write_file_idempotent "/etc/apt/sources.list.d/docker.sources" 0644 <<EOF || true
Types: deb
URIs: ${repo_base}
Suites: ${suite}
Components: stable
Architectures: ${arch}
Signed-By: ${keyring_path}
EOF

    # 4. 更新索引并安装最新稳定版套件
    apt_update_safe
    log_info "正在安装 docker-ce、containerd.io、buildx 与 compose 插件..."
    apt_install_safe \
        docker-ce \
        docker-ce-cli \
        containerd.io \
        docker-buildx-plugin \
        docker-compose-plugin

    # 5. 非破坏性合并 /etc/docker/daemon.json（防止容器日志撑满小硬盘）
    _configure_docker_daemon_json

    # 6. 启动并设置开机自启
    systemctl enable --now docker
    if [[ "$DOCKER_DAEMON_DNS_CHANGED" == "true" ]]; then
        if [[ -n "$(docker ps -q)" ]]; then
            log_warn '运行中的容器会沿用启动时的 /etc/resolv.conf。请在维护窗口重启受影响的容器；如需重启全部，可运行 docker restart $(docker ps -q)。'
        fi
        systemctl restart docker
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            ufw reload >/dev/null 2>&1 || true
        fi
    else
        if ! systemctl reload docker 2>/dev/null; then
            systemctl restart docker
            if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
                ufw reload >/dev/null 2>&1 || true
            fi
        fi
    fi

    local docker_ver compose_ver
    docker_ver="$(docker --version 2>/dev/null || echo "unknown")"
    compose_ver="$(docker compose version 2>/dev/null || echo "unknown")"
    log_ok "Docker 部署完成: ${docker_ver} | ${compose_ver}"
}

_configure_docker_daemon_json() {
    local daemon_file="${DOCKER_DAEMON_JSON_FILE:-/etc/docker/daemon.json}"
    local current_json="{}"
    DOCKER_DAEMON_DNS_CHANGED="false"

    if [[ -s "$daemon_file" ]]; then
        if jq -es 'length == 1 and (.[0] | type == "object")' "$daemon_file" >/dev/null 2>&1; then
            current_json="$(cat "$daemon_file")"
        else
            log_warn "${daemon_file} JSON 格式异常，将备份后重建标准配置。"
        fi
    fi

    local live_restore_bool="true"
    [[ "${DOCKER_LIVE_RESTORE:-true}" != "true" ]] && live_restore_bool="false"

    # 若容器环境（如 LXC 嵌套 Docker）下 live-restore 可能受限，保持兼容
    [[ "${IS_CONTAINER:-false}" == "true" ]] && live_restore_bool="false"

    local merged_json
    merged_json="$(printf '%s' "$current_json" | jq \
        --arg max_size "${DOCKER_LOG_MAX_SIZE:-10m}" \
        --arg max_file "${DOCKER_LOG_MAX_FILE:-3}" \
        --arg dns "${DOCKER_DNS_SERVERS-1.1.1.1,8.8.8.8}" \
        --argjson live_restore "$live_restore_bool" \
        '. * {
            "log-driver": (."log-driver" // "json-file"),
            "log-opts": ((."log-opts" // {}) + {
                "max-size": $max_size,
                "max-file": $max_file
            }),
            "live-restore": $live_restore
        } | [$dns | scan("[^,[:space:]]+")] as $servers
          | if ($servers | length > 0) and (.dns | type != "array" or length == 0)
            then .dns = $servers else . end')"

    write_file_idempotent "$daemon_file" 0644 --ok-if-unchanged <<< "$merged_json"
    DOCKER_DAEMON_DNS_CHANGED="$(jq -s '.[0].dns != .[1].dns' <<< "$current_json"$'\n'"$merged_json")"
}
