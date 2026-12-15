#!/usr/bin/env bash
# ==============================================================================
# modules/03-docker.sh - 官方最新稳定版 Docker Engine (deb822) 部署模块
# 特性：
#   - 采用 Debian 13 标准 deb822 格式 (/etc/apt/sources.list.d/docker.sources)
#   - 自动感知国内外网络环境，支持切换国内镜像源 (阿里云/清华)
#   - 非破坏性合并 /etc/docker/daemon.json（限制日志大小 + live-restore）
# ==============================================================================

run_module_docker() {
    log_step "模块 [03/06]: 安装最新稳定版 Docker Engine 与 Compose 插件"
    backup_init_session "docker"

    if [[ "${PKG_MANAGER:-apt}" == dnf ]]; then
        pkg_install dnf-plugins-core || return 1
        if [[ ! -s /etc/yum.repos.d/docker-ce.repo ]]; then
            backup_register_target /etc/yum.repos.d/docker-ce.repo || return 1
            dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo || return 1
        fi
        pkg_install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin || return 1
    else
        _docker_install_apt || return 1
    fi
    _docker_start_engine
}

_docker_install_apt() {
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
    local distro=debian
    [[ "${OS_ID:-}" != ubuntu ]] || distro=ubuntu
    local repo_base="https://download.docker.com/linux/${distro}"

    if [[ "$mirror_mode" == "cn" ]] || [[ "$mirror_mode" == "auto" && "${IS_CN_NET:-false}" == "true" ]]; then
        repo_base="https://mirrors.aliyun.com/docker-ce/linux/${distro}"
        log_info "检测到中国大陆网络环境或指定国内模式，使用镜像源: ${repo_base}"
    else
        log_info "使用 Docker 官方软件源: ${repo_base}"
    fi

    # 3. 安装 GPG Keyring 与 deb822 源配置
    apt_install_safe ca-certificates curl gnupg jq || return 1
    install -d -m 0755 /etc/apt/keyrings

    local keyring_path="/etc/apt/keyrings/docker.asc"
    if [[ -e "$keyring_path" || -L "$keyring_path" ]]; then
        if [[ ! -f "$keyring_path" || -L "$keyring_path" ||
              "$(stat -c '%u:%g' -- "$keyring_path")" != 0:0 ]]; then
            log_err "Docker APT 公钥必须是 root:root 所有的非软链普通文件：${keyring_path}"
            return 1
        fi
    fi
    if [[ ! -s "$keyring_path" ]]; then
        backup_register_target "$keyring_path" || return 1
        log_info "正在拉取 Docker 官方 GPG 公钥..."
        if ! curl -fsSL --retry 3 "${repo_base}/gpg" -o "$keyring_path"; then
            curl -fsSL --retry 3 "https://mirrors.tuna.tsinghua.edu.cn/docker-ce/linux/${distro}/gpg" -o "$keyring_path" || return 1
        fi
        [[ -f "$keyring_path" && ! -L "$keyring_path" && -s "$keyring_path" ]] || return 1
        chown root:root "$keyring_path" || return 1
    fi
    chmod 0644 "$keyring_path" || return 1

    # 清理可能遗留的单行 docker.list 避免 Duplicate sources.list 警告
    if [[ -f /etc/apt/sources.list.d/docker.list ]]; then
        backup_register_target "/etc/apt/sources.list.d/docker.list"
        rm -f /etc/apt/sources.list.d/docker.list
    fi

    local suite="${OS_CODENAME:-trixie}"
    if [[ "$suite" == unknown ]]; then
        case "${OS_ID:-}:${OS_VERSION_ID:-}" in
            debian:12) suite=bookworm ;;
            ubuntu:22.04) suite=jammy ;;
            ubuntu:24.04) suite=noble ;;
            ubuntu:26.04) suite=resolute ;;
            *) suite=trixie ;;
        esac
    fi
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
    apt_update_safe || return 1
    log_info "正在安装 docker-ce、containerd.io、buildx 与 compose 插件..."
    apt_install_safe \
        docker-ce \
        docker-ce-cli \
        containerd.io \
        docker-buildx-plugin \
        docker-compose-plugin
}

_docker_start_engine() {
    # 5. 非破坏性合并 /etc/docker/daemon.json（防止容器日志撑满小硬盘）
    _configure_docker_daemon_json || return 1

    # 6. 启动并设置开机自启
    systemctl enable --now docker || return 1
    if [[ "$DOCKER_DAEMON_DNS_CHANGED" == "true" ]]; then
        if [[ -n "$(docker ps -q)" ]]; then
            log_warn '运行中的容器会沿用启动时的 /etc/resolv.conf。请在维护窗口重启受影响的容器；如需重启全部，可运行 docker restart $(docker ps -q)。'
        fi
        _docker_restart_and_reload_ufw || return 1
    elif ! systemctl reload docker 2>/dev/null; then
        _docker_restart_and_reload_ufw || return 1
    fi

    local docker_ver compose_ver
    docker_ver="$(docker --version 2>/dev/null || echo "unknown")"
    compose_ver="$(docker compose version 2>/dev/null || echo "unknown")"
    log_ok "Docker 部署完成: ${docker_ver} | ${compose_ver}"
}

_docker_restart_and_reload_ufw() {
    systemctl restart docker || return 1
    command -v ufw >/dev/null || return 0
    local ufw_state
    if ! ufw_state="$(LC_ALL=C ufw status)"; then
        log_err "Docker 重启后无法核验 UFW 状态。请核查 IPv4/IPv6 的 DOCKER-USER 链。"
        return 1
    fi
    if grep -q '^Status: active$' <<< "$ufw_state"; then
        if ! ufw reload; then
            log_err "Docker 重启后 UFW 重载失败。请核查 IPv4/IPv6 的 DOCKER-USER 链，并运行 vpskit --audit 验证。"
            return 1
        fi
    fi
}

_configure_docker_daemon_json() {
    local daemon_file="${DOCKER_DAEMON_JSON_FILE:-/etc/docker/daemon.json}"
    local live_restore_bool="true"
    [[ "${DOCKER_LIVE_RESTORE:-true}" != "true" ]] && live_restore_bool="false"

    # 若容器环境（如 LXC 嵌套 Docker）下 live-restore 可能受限，保持兼容
    [[ "${IS_CONTAINER:-false}" == "true" ]] && live_restore_bool="false"

    local result dns_changed invalid
    result="$(python3 - "$daemon_file" "${DOCKER_LOG_MAX_SIZE:-10m}" "${DOCKER_LOG_MAX_FILE:-3}" \
        "${DOCKER_DNS_SERVERS-1.1.1.1,8.8.8.8}" "$live_restore_bool" <<'PY'
import json
from pathlib import Path
import re
import sys

path, max_size, max_file, dns, live_restore = sys.argv[1:]
config = {}
invalid = False
try:
    raw = Path(path).read_text(encoding="utf-8")
    if raw:
        config = json.loads(raw)
        if not isinstance(config, dict):
            raise ValueError("expected a JSON object")
except FileNotFoundError:
    pass
except ValueError:
    config = {}
    invalid = True

driver = config.get("log-driver")
if driver is None or driver is False:
    config["log-driver"] = driver = "json-file"
if driver in ("json-file", "local"):
    options = config.get("log-opts")
    if options is None or options is False:
        options = {}
    if not isinstance(options, dict):
        sys.exit("Docker log-opts must be a JSON object")
    config["log-opts"] = options | {"max-size": max_size, "max-file": max_file}
config["live-restore"] = live_restore == "true"
servers = re.findall(r"[^,\s]+", dns)
existing_dns = config.get("dns")
dns_changed = bool(servers) and not (isinstance(existing_dns, list) and existing_dns)
if dns_changed:
    config["dns"] = servers
print(str(dns_changed).lower(), str(invalid).lower())
print(json.dumps(config, indent=2, allow_nan=False))
PY
    )" || return 1
    read -r dns_changed invalid <<< "$result"
    if [[ "$invalid" == true ]]; then
        log_warn "${daemon_file} JSON 格式异常，将备份后重建标准配置。"
    fi
    write_file_idempotent "$daemon_file" 0644 --ok-if-unchanged <<< "${result#*$'\n'}" || return 1
    DOCKER_DAEMON_DNS_CHANGED="$dns_changed"
}
