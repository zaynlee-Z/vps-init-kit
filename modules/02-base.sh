#!/usr/bin/env bash
# ==============================================================================
# modules/02-base.sh - 必备软件安装、时区同步、BBR 加速与智能 Swap 模块
# 适配特性：
#   - 遵循 Debian 13 (Trixie) 规范写入 /etc/sysctl.d/99-vpskit-tune.conf
#   - 自动识别 LXC/OpenVZ 容器环境并优雅跳过无权限的内核/Swap 修改
#   - Swap 创建自动兼容 ext4/xfs 与 btrfs 文件系统
# ==============================================================================

run_module_base() {
    log_step "模块 [02/06]: 服务器必备工具安装与底层系统调优"
    backup_init_session "base"

    # 1. 更新索引并安装必备软件包
    if [[ "${PKG_MANAGER:-apt}" == dnf ]] && ! pkg_installed epel-release; then
        # htop, ncdu and Fail2ban are distributed through EPEL on EL.
        pkg_install epel-release || return 1
    fi
    pkg_refresh || return 1
    log_info "正在安装必备工具链: ${BASE_PACKAGES[*]} ..."
    if ! pkg_install "${BASE_PACKAGES[@]}"; then
        [[ "${PKG_MANAGER:-apt}" == apt ]] || return 1
        log_warn "部分包名安装重试（兼容过渡包 dnsutils）..."
        local fallback_pkgs=()
        local pkg
        for pkg in "${BASE_PACKAGES[@]}"; do
            [[ "$pkg" == "bind9-dnsutils" ]] && fallback_pkgs+=("dnsutils") || fallback_pkgs+=("$pkg")
        done
        pkg_install "${fallback_pkgs[@]}" || return 1
    fi
    log_ok "服务器必备基础软件安装完成。"

    # 2. 配置时区与 NTP 时间同步
    _configure_timezone_and_ntp || return 1
    _ensure_hosts_hostname

    # 3. 内核参数 (BBR) 与智能 Swap（容器虚拟化自动跳过）
    if [[ "${IS_CONTAINER:-false}" == "true" ]]; then
        log_warn "检测到容器虚拟化环境 (${VIRT_TYPE})，宿主机共享内核，自动跳过 BBR 与 Swap 配置。"
        return 0
    fi

    _configure_swap || return 1
    _configure_sysctl_bbr
}

_current_short_hostname() {
    local LC_ALL=C name="${HOSTNAME_OVERRIDE-}"
    if [[ ! -v HOSTNAME_OVERRIDE ]]; then
        name="$(hostname -s 2>/dev/null)" || {
            name="$(hostname 2>/dev/null || cat /etc/hostname)" || return 1
            name="${name%%.*}"
        }
    fi
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "${name,,}" != localhost ]] || return 1
    printf '%s\n' "$name"
}

_hosts_maps_hostname() {
    [[ -f "$1" ]] && awk -v name="$2" '
        { sub(/#.*/, ""); for (i=2; i<=NF; i++) if (($i "") == (name "")) found=1 }
        END { exit !found }
    ' "$1"
}

_ensure_hosts_hostname() {
    local hosts_file="${HOSTS_FILE:-/etc/hosts}" name
    name="$(_current_short_hostname)" || return 0
    if _hosts_maps_hostname "$hosts_file" "$name"; then
        return 0
    fi
    if declare -F backup_register_target >/dev/null; then
        backup_register_target "$hosts_file"
    fi
    if [[ -s "$hosts_file" && -n "$(tail -c 1 "$hosts_file")" ]]; then
        printf '\n' >> "$hosts_file"
    fi
    printf '127.0.1.1 %s\n' "$name" >> "$hosts_file"
    log_ok "已在 ${hosts_file} 添加本机映射 127.0.1.1 ${name}。"
}

_configure_timezone_and_ntp() {
    local target_tz="${CLI_TIMEZONE:-${DEFAULT_TIMEZONE:-}}"
    local current_tz="unknown"
    if command -v timedatectl >/dev/null 2>&1; then
        current_tz="$(timedatectl show -p Timezone --value 2>/dev/null || echo "unknown")"
    fi

    if [[ -n "$target_tz" ]]; then
        if command -v timedatectl >/dev/null 2>&1 && timedatectl list-timezones 2>/dev/null | grep -qx "$target_tz"; then
            timedatectl set-timezone "$target_tz" || return 1
            log_ok "系统时区已设置为: ${target_tz}"
        else
            log_warn "未识别的时区 '${target_tz}'，保持系统默认时区 (${current_tz}) 不变。"
        fi
    else
        log_info "保持系统默认时区不变 (当前时区: ${current_tz})。"
    fi

    local ntp="${NTP_SERVICE:-systemd-timesyncd}"
    if [[ "$ntp" == chrony ]] || pkg_installed chrony; then
        pkg_installed chrony || pkg_install chrony || return 1
        ntp=chrony
        [[ "${OS_FAMILY:-}" != rhel ]] || ntp=chronyd
    else
        pkg_installed systemd-timesyncd || pkg_install systemd-timesyncd || return 1
    fi
    systemctl enable --now "$ntp" || return 1
    log_ok "NTP 自动时间同步已启用 ($ntp)。"
}

_configure_swap() {
    if [[ "${AUTO_SWAP:-true}" != "true" ]]; then
        return 0
    fi

    local mem_total_mb swap_total_mb
    mem_total_mb="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
    swap_total_mb="$(awk '/^SwapTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"

    if (( swap_total_mb > 0 )); then
        log_info "当前已存在 Swap (${swap_total_mb} MB)，跳过新建。"
        return 0
    fi

    local threshold="${SWAP_THRESHOLD_MB:-4500}"
    local target_swap_mb="${CLI_SWAP_MB:-}"

    if [[ -z "$target_swap_mb" ]]; then
        if (( mem_total_mb < threshold )); then
            log_info "检测到物理内存较小 (${mem_total_mb} MB < ${threshold} MB) 且无 Swap。"
            if prompt_confirm "是否自动创建 ${SWAP_SIZE_MB:-2048} MB Swap 虚拟内存防止 OOM？" "y"; then
                target_swap_mb="${SWAP_SIZE_MB:-2048}"
            else
                return 0
            fi
        else
            log_info "物理内存充足 (${mem_total_mb} MB)，默认无需创建 Swap。"
            return 0
        fi
    fi

    if (( target_swap_mb <= 0 )); then
        return 0
    fi

    local swap_file="${SWAP_FILE:-/swapfile}"
    if [[ -f "$swap_file" ]]; then
        log_warn "${swap_file} 已存在但未挂载，跳过覆盖以防破坏现有文件。"
        return 0
    fi

    log_info "正在创建 ${target_swap_mb} MB Swap 文件 (${swap_file})..."
    local fs_type
    fs_type="$(stat -f -c %T "$(dirname "$swap_file")" 2>/dev/null || echo "unknown")"

    if [[ "$fs_type" == "btrfs" ]] && command -v btrfs >/dev/null 2>&1; then
        btrfs filesystem mkswapfile --size "${target_swap_mb}m" "$swap_file" || return 1
    else
        if ! fallocate -l "${target_swap_mb}M" "$swap_file" 2>/dev/null; then
            dd if=/dev/zero of="$swap_file" bs=1M count="$target_swap_mb" status=none || return 1
        fi
        chmod 0600 "$swap_file" || return 1
        mkswap "$swap_file" >/dev/null || return 1
    fi

    swapon "$swap_file" || return 1
    if ! grep -qE "^${swap_file}[[:space:]]+" /etc/fstab; then
        backup_register_target "/etc/fstab" || return 1
        printf '%s none swap sw 0 0\n' "$swap_file" >> /etc/fstab || return 1
    fi
    log_ok "Swap (${target_swap_mb} MB) 创建并启用成功。"
}

_configure_sysctl_bbr() {
    if [[ "${ENABLE_BBR:-true}" != true ]]; then
        log_info "ENABLE_BBR=${ENABLE_BBR}，跳过 BBR sysctl 配置与应用。"
        return 0
    fi
    local sysctl_file="/etc/sysctl.d/99-vpskit-tune.conf"
    modprobe tcp_bbr 2>/dev/null || true

    write_file_idempotent "$sysctl_file" 0644 <<EOF || true
# Managed by vps-init-kit (Debian 13 Trixie /etc/sysctl.d standard)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
vm.swappiness = ${VM_SWAPPINESS:-10}
EOF

    sysctl --system >/dev/null 2>&1 || sysctl -p "$sysctl_file" >/dev/null 2>&1 || true

    local current_cc
    current_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")"
    if [[ "$current_cc" == "bbr" ]]; then
        log_ok "TCP BBR 拥塞控制与内核调优已生效 (vm.swappiness=${VM_SWAPPINESS:-10})。"
    else
        log_warn "当前拥塞算法为 ${current_cc}（内核可能不支持 tcp_bbr），已保留其余优化项。"
    fi
}
