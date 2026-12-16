#!/usr/bin/env bash
# ==============================================================================
# modules/04-security.sh - SSH 密钥认证、端口变更、cloud-init 防重置与零失联门禁
# 核心铁律：
#   1. 未验证有效 SSH 公钥前，绝不关闭密码登录！
#   2. 完整保留 cloud-init 服务，但写入 99-vpskit-ssh.cfg 防止重启重置密码开关，
#      并用 00-vpskit-hardening.conf 压制 50-cloud-init.conf 的优先级！
#   3. 先开防火墙新旧双端口 -> 语法预检重载 ssh -> 人工新窗口实测确认 -> 撤旧端口 & 启 Fail2ban；
#      测试失败或中断立即原子回滚！
# ==============================================================================

ACTIVE_SSH_PORT=""

run_module_security() {
    if [[ ! -v VPSKIT_SSH_ALLOWLIST ]] &&
        { [[ "${VPSKIT_HOST_PROFILE:-}" == proxy ]] || { declare -F proxy_is_configured >/dev/null && proxy_is_configured; }; }; then
        local root="${VPSKIT_HOST_ROOT:-/}" loaded_plan loaded_sources loaded_mode
        local state="${root%/}/etc/vpskit/proxy"
        local -a args=(parse-config --root "$root")
        if [[ -f "$state/instance.json" ]]; then
            args+=(--plan "$state/instance.json")
        elif [[ -f "$state/config.conf" ]]; then
            args+=(--config "$state/config.conf")
        fi
        loaded_plan="$(_proxy_rt "${args[@]}")" || return 1
        loaded_mode="$("${VPSKIT_PYTHON:-python3}" -c 'import json,sys; print(json.load(sys.stdin).get("firewall_mode", "host-ufw"))' <<< "$loaded_plan")" || return 1
        if [[ "$loaded_mode" == cloud-sg ]]; then
            log_warn "当前代理实例采用 cloud-sg 模式，本机 SSH 与防火墙由云厂商安全组托管，已跳过 04-security。"
            return 0
        fi
        loaded_sources="$("${VPSKIT_PYTHON:-python3}" -c 'import json,sys; print(",".join(json.load(sys.stdin)["ssh_allowlist"]))' <<< "$loaded_plan")" || return 1
        local CLI_SSH_PORT=22 DEFAULT_SSH_PORT=22 ENABLE_UFW=true ENABLE_FAIL2BAN=false ENABLE_UFW_DOCKER_PROTECTION=true
        local VPSKIT_SSH_ALLOWLIST="${loaded_sources:-100.64.0.0/10,fd7a:115c:a1e0::/48}"
    fi
    _run_ssh_security_transaction "$@"
    local status=$?
    (( status == 0 )) || return "$status"
    detect_ssh_state
    ACTIVE_SSH_PORT="$CURRENT_SSH_PORT"
}

_run_ssh_security_transaction() (
    # Disable the caller's ERR handler here. The EXIT trap owns rollback and its exit status.
    trap - ERR
    local with_firewall="${1:-true}"
    log_step "模块 [04/06]: SSH 密钥加固、端口变更与零失联防护闭环"
    case "${CLI_PERMIT_ROOT:-${PERMIT_ROOT_LOGIN:-no}}" in
        no|prohibit-password) ;;
        *) die "--permit-root 仅接受 no 或 prohibit-password" ;;
    esac
    case "${SSH_ALLOW_TAILSCALE_ROOT:-true}" in
        true|false) ;;
        *) die "SSH_ALLOW_TAILSCALE_ROOT 仅接受 true 或 false" ;;
    esac
    if [[ -n "${VPSKIT_SSH_ALLOWLIST:-}" ]]; then
        [[ "${FIREWALL_BACKEND:-ufw}" == ufw ]] || die "SSH 白名单需要 UFW。"
        _ssh_allowlist_preflight "$VPSKIT_SSH_ALLOWLIST" || return 1
    fi
    if [[ "${NON_INTERACTIVE:-false}" == true && "${SKIP_SSH_CONFIRM:-false}" != true ]]; then
        die "非交互 SSH 加固需显式指定 --skip-ssh-confirm，或在交互终端测试新登录。"
    fi

    local ssh_tx_lock SSH_TX_DIR="" CURRENT_BACKUP_DIR="" parent_backup="${CURRENT_BACKUP_DIR:-}"
    local backup_root="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}"
    _ssh_tx_begin || return 1
    _ssh_security_exit() {
        local status=$?
        trap - EXIT ERR
        trap '' HUP INT TERM
        if ! flock -x "$ssh_tx_lock" || ! _ssh_tx_rollback_locked "$SSH_TX_DIR"; then
            status=1
        fi
        exit "$status"
    }
    trap _ssh_security_exit EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    detect_ssh_state
    detect_network
    local socket_active="$SSH_SOCKET_ACTIVE" socket_enabled="${SSH_SOCKET_ENABLED:-}"
    local service_active=false service_enabled ufw_state target_port configure_ufw=false
    local -a old_ports=("${CURRENT_SSH_PORTS[@]:-$CURRENT_SSH_PORT}")
    systemctl is-active --quiet "${SSH_SERVICE:-ssh.service}" && service_active=true
    service_enabled="$(systemctl is-enabled "${SSH_SERVICE:-ssh.service}" 2>/dev/null || true)"
    if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        ufw_state=unavailable
        os_firewall_is_active && ufw_state=active
    else
        ufw_state="$(_ssh_tx_ufw_state)" || return 1
    fi
    target_port="$(_select_target_ssh_port "$CURRENT_SSH_PORT")" || return 1
    local -a transition=()
    local port
    for port in "${old_ports[@]}"; do
        [[ "$port" == "$target_port" ]] || transition+=("$port")
    done
    local SKIP_SSH_CONFIRM="${SKIP_SSH_CONFIRM:-false}"
    if (( ${#transition[@]} > 0 )); then
        if [[ "${NON_INTERACTIVE:-false}" == true ]]; then
            die "迁移 SSH 监听端口必须在新窗口验证登录和 su -，请使用交互模式。"
        fi
        SKIP_SSH_CONFIRM=false
    fi
    if [[ "$with_firewall" == true && "${ENABLE_UFW:-true}" == true ]] || [[ "$ufw_state" == active ]]; then
        configure_ufw=true
    fi

    if [[ -n "${VPSKIT_SSH_ALLOWLIST:-}" ]]; then
        configure_ufw=true
        [[ "${NON_INTERACTIVE:-false}" == true ]] || SKIP_SSH_CONFIRM=false
    fi

    backup_init_session "security-${SSH_TX_DIR##*.}" || return 1
    printf '%s\n' "$CURRENT_BACKUP_DIR" "$backup_root" "$socket_active" "$socket_enabled" \
        "$service_active" "$service_enabled" "$ufw_state" \
        "${SSH_SERVICE:-ssh.service}" "${SSH_SOCKET:-ssh.socket}" "${SELINUX_MODE:-disabled}" \
        "${VPSKIT_PYTHON:-python3}" > "$SSH_TX_DIR/original" || return 1
    printf '%s\n' "${old_ports[*]}" > "$SSH_TX_DIR/ports" || return 1
    : > "$SSH_TX_DIR/directories" || return 1
    _ssh_backup_accounts || return 1
    local file
    for file in /etc/pam.d/su /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password \
        /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive \
        /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-vpskit-hardening.conf; do
        [[ ! -L "$file" ]] || die "SSH 事务无法安全快照符号链接: ${file}"
        backup_register_target "$file" || return 1
    done
    if [[ "${FIREWALL_BACKEND:-ufw}" == ufw && "$configure_ufw" == true && "$ufw_state" != unavailable ]]; then
        _ssh_tx_snapshot_ufw || return 1
    fi
    touch "$SSH_TX_DIR/armed" || return 1

    # Trixie moved login accounting out of util-linux; optional when offline.
    if [[ "${OS_ID:-}:${OS_VERSION_ID:-}" == debian:13 ]]; then
        local package
        for package in wtmpdb libpam-wtmpdb lastlog2 libpam-lastlog2; do
            pkg_installed "$package" || pkg_install "$package" || true
        done
    fi
    if [[ "${SELINUX_MODE:-disabled}" == enforcing ]]; then
        os_selinux_register_ssh_port "$target_port" || return 1
    fi
    _setup_ssh_jump_user || return 1

    if [[ "$configure_ufw" == true && "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
        firewall_setup_ufw "$target_port" "${old_ports[@]}" || return 1
    elif [[ "$configure_ufw" == true ]]; then
        touch "$SSH_TX_DIR/ufw-changed" || return 1
        if [[ "$ufw_state" == unavailable ]]; then
            pkg_install ufw || return 1
            _ssh_tx_snapshot_ufw || return 1
        fi
        if [[ -n "${VPSKIT_SSH_ALLOWLIST:-}" ]]; then
            _firewall_proxy_ipv6 || return 1
        fi
        if [[ -n "${VPSKIT_SSH_ALLOWLIST:-}" || ( "$with_firewall" == true && "${ENABLE_UFW:-true}" == true ) ]]; then
            firewall_setup_ufw "$target_port" "${old_ports[@]}" || return 1
        else
            for port in "$target_port" "${old_ports[@]}"; do
                ufw allow "${port}/tcp" comment 'VPSKit SSH' >/dev/null || return 1
            done
        fi
        LC_ALL=C ufw show added > "$SSH_TX_DIR/ufw-after" || return 1
        comm -13 <(sort -u "$SSH_TX_DIR/ufw-before") <(sort -u "$SSH_TX_DIR/ufw-after") \
            > "$SSH_TX_DIR/ufw-added" || return 1
    fi

    _harden_cloud_init_ssh_compat || return 1
    _clean_conflicting_sshd_dropins || return 1
    touch "$SSH_TX_DIR/ssh-changed" || return 1
    if [[ "$socket_active" == true ]]; then
        systemctl stop "${SSH_SOCKET:-ssh.socket}" || return 1
    fi
    case "$socket_enabled" in
        enabled) systemctl disable "${SSH_SOCKET:-ssh.socket}" || return 1 ;;
        enabled-runtime) systemctl disable --runtime "${SSH_SOCKET:-ssh.socket}" || return 1 ;;
    esac
    if [[ "$socket_active" == true || "$socket_enabled" == enabled* ]]; then
        if [[ "$service_enabled" == disabled || "$service_enabled" == enabled-runtime ]]; then
            systemctl enable "${SSH_SERVICE:-ssh.service}" || return 1
        fi
    fi

    install -d -m 0755 /run/sshd || return 1
    local ssh_reload=reload-or-restart
    # A socket-activated sshd can retain inherited listening descriptors on reload.
    [[ "$socket_active" == false ]] || ssh_reload=restart
    _ssh_apply_listener_config "$ssh_reload" "$target_port" "${transition[@]}" || return 1

    local timeout=180 gate_deadline
    gate_deadline=$((SECONDS + timeout))
    _ssh_tx_start_timer "$SSH_TX_DIR" "$timeout" || die "无法建立独立 SSH 超时回滚任务。"
    flock -u "$ssh_tx_lock" || return 1
    if ! _verify_ssh_safety_gate "$target_port" "$timeout"; then
        return 1
    fi
    flock -x "$ssh_tx_lock" || return 1
    if [[ ! -d "$SSH_TX_DIR" ]] || (( SECONDS >= gate_deadline )); then
        die "SSH 确认期限已过，已启动原配置恢复。"
    fi

    if (( ${#transition[@]} > 0 )); then
        _ssh_apply_listener_config reload-or-restart "$target_port" || return 1
    fi
    if [[ -n "${SSH_PREVIOUS_JUMP_USER:-}" && "$SSH_PREVIOUS_JUMP_USER" != "$SSH_JUMP_USER" ]]; then
        gpasswd -d "$SSH_PREVIOUS_JUMP_USER" "${SSH_SU_GROUP:-sshsu}" >/dev/null || return 1
    fi
    for port in "${transition[@]}"; do
        # Another SSH listener can legitimately remain active on the machine.
        if [[ " ${SSH_LISTENING_PORTS[*]} " != *" $port "* ]]; then
            firewall_cleanup_old_ssh_port "$port" "$target_port" || return 1
        fi
    done
    if [[ -n "${VPSKIT_SSH_ALLOWLIST:-}" ]]; then
        firewall_tighten_ssh_allowlist "$target_port" "$VPSKIT_SSH_ALLOWLIST" || return 1
        if [[ "$SKIP_SSH_CONFIRM" != true ]]; then
            # disarm removes its journal. Copy it to a fresh transaction identity
            # first, so neither cancellation nor an already queued old watchdog
            # can destroy the rollback state for the second login gate.
            local refreshed_tx previous_tx="$SSH_TX_DIR"
            refreshed_tx="$(mktemp -d -- "${SSH_TX_DIR%/*}/transaction.XXXXXXXX")" || return 1
            if ! cp -a -- "$SSH_TX_DIR/." "$refreshed_tx/"; then
                rm -rf -- "$refreshed_tx"
                return 1
            fi
            if ! rm -f -- "$refreshed_tx/cancel" "$refreshed_tx/systemd-timer"; then
                rm -rf -- "$refreshed_tx"
                return 1
            fi
            SSH_TX_DIR="$refreshed_tx"
            _ssh_tx_disarm "$previous_tx" || return 1
            gate_deadline=$((SECONDS + timeout))
            _ssh_tx_start_timer "$SSH_TX_DIR" "$timeout" || die "无法重新建立 SSH 白名单超时回滚任务。"
            log_warn "${target_port}/tcp 已收紧到 SSH 白名单。请从允许来源新建 SSH 登录并验证 su -，再次确认后才会提交。"
            flock -u "$ssh_tx_lock" || return 1
            _verify_ssh_safety_gate "$target_port" "$timeout" || return 1
            flock -x "$ssh_tx_lock" || return 1
            if [[ ! -d "$SSH_TX_DIR" ]] || (( SECONDS >= gate_deadline )); then
                die "SSH 白名单确认期限已过，已启动原配置恢复。"
            fi
        fi
    fi
    if [[ -n "$parent_backup" && -d "$parent_backup" ]]; then
        _ssh_include_snapshot "$parent_backup" || return 1
    fi

    touch "$SSH_TX_DIR/committed" || return 1
    _ssh_tx_disarm "$SSH_TX_DIR" || return 1
    trap - EXIT HUP INT TERM

    local guard_sync_status=0 host_root="${VPSKIT_HOST_ROOT:-/}"
    if { declare -F edge_managed >/dev/null && edge_managed; } ||
        [[ -f "${host_root%/}/var/lib/vpskit/guard/state/enabled" ]]; then
        if ! edge_cli --edge-sync-ssh "${SSH_LISTENING_PORTS[@]}"; then
            log_err "SSH 端口已提交，Guard 同步失败。请运行 sudo vpskit --edge-sync-ssh 重试。"
            guard_sync_status=1
        fi
    fi
    flock -u "$ssh_tx_lock" || return 1

    if [[ -n "${SSH_PREVIOUS_JUMP_USER:-}" && "$SSH_PREVIOUS_JUMP_USER" != "$SSH_JUMP_USER" ]]; then
        _ssh_cleanup_previous_account "$SSH_PREVIOUS_JUMP_USER" || return 1
    fi
    CURRENT_BACKUP_DIR="${parent_backup:-$CURRENT_BACKUP_DIR}"
    if [[ "$with_firewall" == true && "${ENABLE_FAIL2BAN:-true}" == true ]] ||
        { [[ -z "${VPSKIT_SSH_ALLOWLIST:-}" || "${ENABLE_FAIL2BAN:-true}" == true ]] &&
          systemctl is-active --quiet fail2ban 2>/dev/null; }; then
        firewall_setup_fail2ban "$target_port" || return 1
    fi
    _harden_sensitive_directories || return 1
    _harden_security_kernel || return 1
    (( guard_sync_status == 0 )) || return "$guard_sync_status"
    log_ok "SSH 密钥加固与端口迁移 (${target_port}) 已确认。"
)

_ssh_tx_snapshot_ufw() {
    # Preserve both address families and pre-existing rules for the new port.
    local file
    for file in /etc/default/ufw /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules \
        /etc/ufw/after.rules /etc/ufw/after6.rules; do
        [[ ! -L "$file" ]] || die "SSH 事务无法安全快照 UFW 符号链接: ${file}"
        backup_register_target "$file" || return 1
    done
    LC_ALL=C ufw show added > "$SSH_TX_DIR/ufw-before"
}

_ssh_apply_listener_config() {
    local reload_action="$1" target_port="$2"
    shift 2
    _render_sshd_hardening "$target_port" "$SSH_JUMP_USER" "$@" > "$SSH_TX_DIR/sshd.conf" || return 1
    write_file_idempotent /etc/ssh/sshd_config.d/00-vpskit-hardening.conf 0600 --ok-if-unchanged \
        < "$SSH_TX_DIR/sshd.conf" || return 1
    if [[ "${SELINUX_MODE:-disabled}" == enforcing ]]; then
        os_selinux_restorecon /etc/ssh/sshd_config.d/00-vpskit-hardening.conf || return 1
    fi
    if ! sshd -t || ! _check_ssh_effective_policy "$target_port" "$SSH_JUMP_USER"; then
        log_err "sshd 语法或有效策略预检未通过。"
        return 1
    fi
    systemctl daemon-reload && systemctl "$reload_action" "${SSH_SERVICE:-ssh.service}" || return 1
    local attempt
    for (( attempt=0; attempt<5; attempt++ )); do
        detect_ssh_state
        if [[ " ${SSH_LISTENING_PORTS[*]} " == *" $target_port "* ]]; then
            return 0
        fi
        sleep 1
    done
    log_err "未检测到 SSH 正在监听 ${target_port}/tcp。"
    return 1
}

# Preserve the pre-module versions in a surrounding full-init snapshot as well.
_ssh_include_snapshot() {
    local parent="$1" line state path payload
    while IFS= read -r line; do
        IFS=$'	' read -r state path payload _ <<< "$line"
        if awk -F '	' -v p="$path" '$2 == p {found=1; exit} END {exit !found}' "$parent/manifest.tsv"; then
            continue
        fi
        if [[ "$state" == EXISTS ]]; then
            cp -a -- "$CURRENT_BACKUP_DIR/files/$payload" "$parent/files/$payload" || return 1
        fi
        printf '%s\n' "$line" >> "$parent/manifest.tsv" || return 1
    done < "$CURRENT_BACKUP_DIR/manifest.tsv"
}

# 校验单行或多行公钥内容是否合法
_validate_pubkey_content() {
    local content="$1"
    local tmp_key
    tmp_key="$(mktemp)"
    printf '%s\n' "$content" | grep -vE '^[[:space:]]*(#|$)' > "$tmp_key" || true

    if [[ ! -s "$tmp_key" ]]; then
        rm -f "$tmp_key"
        return 1
    fi

    local line single
    single="$(mktemp)"
    while IFS= read -r line; do
        printf '%s\n' "$line" > "$single"
        if ! ssh-keygen -l -f "$single" >/dev/null 2>&1; then
            rm -f "$tmp_key" "$single"
            return 1
        fi
    done < "$tmp_key"
    rm -f "$tmp_key" "$single"
    return 0
}

_ssh_root_owned() {
    local path="$1" owner mode
    [[ ! -L "$path" ]] || return 1
    read -r owner mode < <(stat -c '%u %a' -- "$path") || return 1
    [[ "$owner" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 022) == 0 ))
}

_ssh_root_rescue_path_safe() {
    local auth_file="$1" ssh_dir="${1%/*}" root_home="${1%/.ssh/*}"
    [[ -d "$root_home" ]] && _ssh_root_owned "$root_home" || return 1
    if [[ -e "$ssh_dir" || -L "$ssh_dir" ]]; then
        [[ -d "$ssh_dir" ]] && _ssh_root_owned "$ssh_dir" || return 1
    fi
    if [[ -e "$auth_file" || -L "$auth_file" ]]; then
        [[ -f "$auth_file" ]] && _ssh_root_owned "$auth_file" &&
            [[ "$(stat -c %h -- "$auth_file")" == 1 ]] || return 1
    fi
}

_setup_ssh_root_rescue() {
    local jump_user="$1" jump_keys="$2"
    local auth_file=/root/.ssh/authorized_keys
    local ssh_dir="${auth_file%/*}"
    local key="${CLI_ROOT_RESCUE_PUBKEY:-}" staged fingerprint jump_fingerprints
    [[ "${SSH_ALLOW_TAILSCALE_ROOT:-true}" == true ]] || return 0

    if ! _ssh_root_rescue_path_safe "$auth_file"; then
        SSH_ALLOW_TAILSCALE_ROOT=false
        log_warn "root 救援密钥路径的所有权、权限或文件类型不安全，已关闭 Tailscale/回环 root 登录。"
        return 0
    fi
    if [[ -z "$key" && -s "$auth_file" ]] && _validate_pubkey_content "$(cat -- "$auth_file")"; then
        return 0
    fi
    if [[ -z "$key" && "${NON_INTERACTIVE:-false}" != true ]]; then
        prompt_input "粘贴独立的 root 救援公钥（回车关闭 Tailscale/回环 root 登录）" "" key
    fi
    if [[ -z "$key" ]]; then
        SSH_ALLOW_TAILSCALE_ROOT=false
        log_warn "缺少有效的 root 救援公钥，已关闭 Tailscale/回环 root 登录。可用 --root-rescue-pubkey 单独配置。"
        return 0
    fi

    [[ "$key" =~ ^(ssh-|ecdsa-|sk-)[^[:space:]]+[[:blank:]]+[^[:blank:]]+ && "$key" != *$'\n'* &&
       "$key" != *$'\r'* ]] || die "root 救援公钥必须是一行 OpenSSH 公钥。"
    staged="$(mktemp)"
    printf '%s\n' "$key" > "$staged"
    if ! fingerprint="$(ssh-keygen -l -E sha256 -f "$staged" | awk 'NR == 1 {print $2}')" ||
       [[ "$fingerprint" != SHA256:* ]]; then
        rm -f -- "$staged"
        die "无法核验 root 救援公钥指纹。"
    fi
    if ! jump_fingerprints="$(runuser -u "$jump_user" -- ssh-keygen -l -E sha256 -f "$jump_keys" | awk '{print $2}')" ||
       [[ -z "$jump_fingerprints" ]] || grep -qxF -- "$fingerprint" <<< "$jump_fingerprints"; then
        rm -f -- "$staged"
        die "root 救援公钥必须独立于跳板账号公钥，且必须能核验跳板公钥指纹。"
    fi
    log_info "root 救援公钥指纹 $fingerprint"
    if [[ -z "${CLI_ROOT_RESCUE_PUBKEY:-}" ]] && ! prompt_confirm "确认安装此 root 救援公钥？" n; then
        rm -f -- "$staged"
        SSH_ALLOW_TAILSCALE_ROOT=false
        log_warn "未确认 root 救援公钥，已关闭 Tailscale/回环 root 登录。"
        return 0
    fi
    if [[ -n "${SSH_TX_DIR:-}" ]]; then
        _ssh_tx_track_directory "$ssh_dir" || return 1
    fi
    install -d -m 0700 -o root -g root "$ssh_dir" || return 1
    backup_register_target "$auth_file" || return 1
    local replacement
    replacement="$(mktemp "$ssh_dir/.vpskit-authorized-keys.XXXXXXXX")"
    if [[ -s "$auth_file" ]] && _validate_pubkey_content "$(cat -- "$auth_file")"; then
        cat -- "$auth_file" > "$replacement"
        printf '\n' >> "$replacement"
    fi
    cat -- "$staged" >> "$replacement"
    rm -f -- "$staged"
    mv -T -- "$replacement" "$auth_file"
}

# 设置并逐行校验登录密钥；仅在目标无有效密钥时复用已有 root/跳板密钥。
_setup_ssh_keys() {
    local user_home="$1" owner="$2" fallback="$3" interactive="${4:-true}"
    local ssh_dir="${user_home}/.ssh"
    local auth_file="${ssh_dir}/authorized_keys"
    [[ ! -L "$ssh_dir" && ! -L "$auth_file" ]] || die "拒绝修改符号链接 SSH 密钥目录/文件: $auth_file"
    backup_register_target "$auth_file" || return 1
    if [[ -n "${SSH_TX_DIR:-}" ]]; then
        _ssh_tx_track_directory "$ssh_dir" || return 1
    fi
    install -d -m 0700 -o "$owner" -g "$owner" "$ssh_dir" || return 1

    local new_keys=""

    # 优先处理 CLI 传入的公钥或 GitHub 用户名
    if [[ -n "${CLI_PUBKEY:-}" ]]; then
        if ! _validate_pubkey_content "$CLI_PUBKEY"; then
            die "--pubkey 提供的公钥格式无效，无法通过 ssh-keygen 校验！"
        fi
        new_keys="$CLI_PUBKEY"
    elif [[ -n "${CLI_PUBKEY_GITHUB:-}" ]]; then
        log_info "正在从 GitHub (https://github.com/${CLI_PUBKEY_GITHUB}.keys) 拉取公钥..."
        new_keys="$(curl -fsSL --retry 3 "https://github.com/${CLI_PUBKEY_GITHUB}.keys" || true)"
        if ! _validate_pubkey_content "$new_keys"; then
            die "从 GitHub 用户 '${CLI_PUBKEY_GITHUB}' 拉取到的公钥为空或格式无效！"
        fi
    fi

    # 检查现有 authorized_keys 是否已有合法公钥
    local has_existing="false"
    if [[ -s "$auth_file" ]] && _validate_pubkey_content "$(cat "$auth_file")"; then
        has_existing="true"
        log_info "检测到 ${auth_file} 中已存在以下有效 SSH 公钥："
        ssh-keygen -l -f "$auth_file" | sed 's/^/    /'
    fi

    if [[ "$has_existing" != true && -z "$new_keys" && -s "$fallback" ]] && _validate_pubkey_content "$(cat "$fallback")"; then
        new_keys="$(cat "$fallback")"
    fi

    # 若尚未通过 CLI 指定新公钥，进入交互引导
    if [[ -z "$new_keys" && "$interactive" == true && "${NON_INTERACTIVE:-false}" != "true" ]]; then
        if [[ "$has_existing" == "true" ]]; then
            if prompt_confirm "是否额外追加新的 SSH 公钥？(选 n 将直接使用上方已有公钥)" "n"; then
                new_keys="$(_prompt_for_pubkey)" || return 1
            fi
        else
            log_warn "当前尚未配置任何有效 SSH 公钥！关闭密码登录前必须先导入公钥。"
            new_keys="$(_prompt_for_pubkey)" || return 1
        fi
    fi

    if [[ -n "$new_keys" ]]; then
        (umask 077; touch "$auth_file") || return 1
        chmod 0600 "$auth_file" || return 1
        # 逐行去重追加有效公钥
        local line
        while IFS= read -r line; do
            [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
            if ! grep -qxF "$line" "$auth_file" 2>/dev/null; then
                printf '%s\n' "$line" >> "$auth_file" || return 1
            fi
        done <<< "$new_keys"
        chown "$owner:$owner" "$auth_file" || return 1
        chmod 0600 "$auth_file" || return 1
        log_ok "SSH 公钥已成功写入并去重: ${auth_file}"
    fi

    # 最终底线防御：若此时 authorized_keys 仍无有效公钥，严禁继续关密码！
    if [[ ! -s "$auth_file" ]] || ! _validate_pubkey_content "$(cat "$auth_file")"; then
        die "安全拦截：${auth_file} 中没有任何合法的 SSH 公钥，拒绝关闭密码登录！"
    fi
    chmod 0600 "$auth_file" || return 1
    chown "$owner:$owner" "$auth_file" || return 1
}

_prompt_for_pubkey() {
    local mode="" key_input="" gh_user=""
    while true; do
        printf '\n  [1] 直接粘贴本地公钥内容 (ssh-ed25519 / ssh-rsa ...)\n' >&2
        printf '  [2] 从 GitHub 账号自动拉取 (https://github.com/<用户名>.keys)\n' >&2
        prompt_input "请选择公钥导入方式" "1" mode

        if [[ "$mode" == "2" ]]; then
            prompt_input "请输入你的 GitHub 用户名" "" gh_user
            if [[ -z "$gh_user" ]]; then
                log_warn "用户名不能为空，请重试。"
                continue
            fi
            key_input="$(curl -fsSL --retry 3 "https://github.com/${gh_user}.keys" 2>/dev/null || true)"
        else
            prompt_input "请粘贴完整的一行 SSH 公钥" "" key_input
        fi

        if _validate_pubkey_content "$key_input"; then
            printf '%s\n' "$key_input"
            return 0
        fi
        log_err "公钥格式校验未通过（需为标准 ssh-ed25519 / ecdsa / ssh-rsa 格式），请重新输入！"
    done
}

# Dedicated login identity; root remains the only administrative identity.
_ssh_valid_account_name() {
    [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || return 1
    case "$1" in
        root|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|_apt|nobody|nogroup|sshd|sudo|docker|adm|systemd-*|wheel|svc_*) return 1 ;;
    esac
}

# Only the global AllowUsers rule identifies the managed jump account.
_ssh_current_jump_user() {
    local config=/etc/ssh/sshd_config.d/00-vpskit-hardening.conf
    [[ -r "$config" ]] || return 0
    awk 'tolower($1) == "match" {exit}
         tolower($1) == "allowusers" {print $2; exit}' "$config"
}

_ssh_backup_accounts() {
    local file
    for file in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/subuid /etc/subgid; do
        [[ ! -L "$file" && ! -L "${file}-" ]] || die "SSH 事务无法安全快照账号文件符号链接: ${file}"
        backup_register_target "$file" || return 1
        backup_register_target "${file}-" || return 1
    done
}

ssh_change_root_password() {
    [[ "${NON_INTERACTIVE:-false}" != true ]] || die "修改 root 密码需要交互终端，请移除 --non-interactive。"
    log_info "SSH 公钥认证不受影响；su - 使用此 root 密码。"
    while true; do
        if passwd root && [[ "$(passwd -S root | awk '{print $2}')" =~ ^P(S)?$ ]]; then
            log_ok "root 密码已更新。"
            return 0
        fi
        log_warn "root 密码设置未成功或仍锁定，请重试。"
    done
}

ssh_passwd_jump_user() {
    local target_user="" lock="${CLI_SSH_PASSWORD_LOCK:-false}" arg choice=""
    for arg in "$@"; do
        case "$arg" in
            --lock) lock=true ;;
            *) [[ -z "$target_user" ]] || die "仅接受一个 SSH 用户名"; target_user="$arg" ;;
        esac
    done
    target_user="${target_user:-$(_ssh_current_jump_user)}"
    _ssh_valid_account_name "$target_user" || die "无效或保留的 SSH 用户名: $target_user"
    local entry
    entry="$(getent passwd "$target_user")" || die "SSH 用户不存在: $target_user"
    [[ "$(cut -d: -f3 <<< "$entry")" != 0 ]] || die "不能使用此命令修改 root 密码。"
    log_info "仅修改本地密码；公网 SSH 仍强制仅公钥认证。"
    if [[ "$lock" != true ]]; then
        [[ "${NON_INTERACTIVE:-false}" != true ]] || die "设置密码需要交互终端；锁定本地密码请使用 --lock。"
        prompt_input "[1] 设置/修改密码 [2] 锁定本地密码 [0] 取消" "1" choice
        case "$choice" in
            1) passwd "$target_user"; return ;;
            2) lock=true ;;
            0) return 0 ;;
            *) die "无效选项: $choice" ;;
        esac
    fi
    passwd -l "$target_user"
}

_ssh_cleanup_previous_account() {
    local old_user="$1"
    if [[ "${NON_INTERACTIVE:-false}" != true ]]; then
        if prompt_confirm "是否锁定旧 SSH 用户 ${old_user} 的本地密码？" n; then
            passwd -l "$old_user" || return 1
        fi
        if prompt_confirm_yes "删除旧 SSH 用户 ${old_user} 及其主目录"; then
            # Never force removal of a still-running login/session.
            if pgrep -u "$old_user" >/dev/null; then
                log_warn "旧用户仍有活动进程，保留账号及主目录；退出旧会话后可手动删除。"
            else
                userdel -r "$old_user" || return 1
            fi
        fi
    fi
}

_require_root_password() {
    local status
    while true; do
        status="$(passwd -S root 2>/dev/null | awk '{print $2}' || true)"
        [[ "$status" =~ ^P(S)?$ ]] && return 0
        if [[ "$status" == L || "$status" == LK ]]; then
            printf '%s\n' "root 密码已锁定 ($status)，Ubuntu 云镜像默认可能如此。请运行 passwd root 设置本地 su - 密码，SSH 仍使用公钥。" >&2
        fi
        [[ "${NON_INTERACTIVE:-false}" != true ]] || die "root 密码未设置或已锁定。请先运行 passwd root 设置可用密码，再配置 SSH 专用用户；su - 需要 root 密码以避免管理员失联。"
        prompt_confirm "root 密码未设置或已锁定，必须先设置密码以便 su -。现在运行 passwd root？" y || die "未设置 root 密码，SSH 配置尚未切换。"
        passwd root || log_warn "密码设置未成功，请重试。"
    done
}

# Transform only active wheel rules; pam_rootok must keep root's bypass.
_render_su_pam() {
    local group="$1"
    awk -v group="$group" '
        /^[[:space:]]*auth[[:space:]].*pam_wheel[.]so([[:space:]]|$)/ {next}
        {print}
        !done && /^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+([^[:space:]]*\/)?pam_rootok[.]so([[:space:]]|$)/ {
            print "auth required pam_wheel.so use_uid group=" group; done=1
        }
        END {if (!done) exit 1}
    '
}

_ssh_validate_jump_account() {
    local target_user="$1" su_group="${SSH_SU_GROUP:-sshsu}"
    _ssh_valid_account_name "$target_user" || die "无效或保留的 SSH 用户名: ${target_user}"
    _ssh_valid_account_name "$su_group" || die "无效或保留的 su 组名: ${su_group}"
    [[ "$target_user" != "$su_group" ]] || die "SSH 用户私有组与 su 授权组必须不同。"
    local entry uid user_home gid_min uid_min
    uid_min="$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs)"
    gid_min="$(awk '$1 == "GID_MIN" {print $2; exit}' /etc/login.defs)"
    uid_min="${uid_min:-1000}"; gid_min="${gid_min:-1000}"
    entry="$(getent passwd "$target_user" || true)"
    if [[ -n "$entry" ]]; then
        uid="$(cut -d: -f3 <<< "$entry")"
        (( uid >= uid_min && uid != 65534 )) || die "拒绝将系统账号改为 SSH 专用用户: ${target_user}"
        local primary_gid
        primary_gid="$(cut -d: -f4 <<< "$entry")"
        (( primary_gid >= gid_min && primary_gid != 65534 )) || die "拒绝复用系统主组: ${target_user}"
        user_home="$(cut -d: -f6 <<< "$entry")"
    else
        user_home="/home/${target_user}"
    fi
    # Never chown a system/shared tree supplied by a pre-existing account.
    [[ "$user_home" == /home/* && "$user_home" != *'/../'* && "$user_home" != */.. ]] || die "SSH 用户必须使用 /home 下的独立主目录: ${user_home}"
    [[ "$(realpath -m "$user_home")" == "$user_home" && ! -L "$user_home" ]] || die "SSH 用户主目录不能使用符号链接或非规范路径。"
    local group group_entry group_gid
    for group in "$target_user" "$su_group"; do
        group_entry="$(getent group "$group" || true)"
        if [[ -n "$group_entry" ]]; then
            group_gid="$(cut -d: -f3 <<< "$group_entry")"
            (( group_gid >= gid_min && group_gid != 65534 )) || die "拒绝复用系统组: ${group}"
            if getent passwd | awk -F: -v gid="$group_gid" -v user="$target_user" '$4 == gid && $1 != user {found=1} END {exit !found}'; then
                die "组 ${group} 是其他用户的主组，不能用作隔离组。"
            fi
        fi
    done
    printf '%s\n' "$user_home"
}

_setup_ssh_jump_user() {
    local target_user="${CLI_SSH_USER:-${CLI_CREATE_USER:-}}" su_group="${SSH_SU_GROUP:-sshsu}"
    local old_user
    old_user="$(_ssh_current_jump_user)"
    if [[ -z "$target_user" && "${NON_INTERACTIVE:-false}" != true ]]; then
        prompt_input "专用 SSH 登录用户名（登录后使用 su - 提权）" "${old_user:-${DEFAULT_SSH_USER:-sshgate}}" target_user
    fi
    target_user="${target_user:-${DEFAULT_SSH_USER:-sshgate}}"
    local user_home entry old_home=""
    user_home="$(_ssh_validate_jump_account "$target_user")" || return 1
    entry="$(getent passwd "$target_user" || true)"
    if [[ -n "$old_user" && "$old_user" != "$target_user" ]]; then
        getent passwd "$old_user" >/dev/null || die "原 SSH 用户不存在: $old_user"
        old_home="$(_ssh_validate_jump_account "$old_user")" || return 1
        [[ "$old_home" != "$user_home" ]] || die "新旧用户不能共享主目录。"
    fi
    _ssh_backup_accounts || return 1
    if [[ -n "${SSH_TX_DIR:-}" ]]; then
        _ssh_tx_track_directory "$user_home" || return 1
    fi
    if [[ "${NON_INTERACTIVE:-false}" != true && "$(passwd -S root 2>/dev/null | awk '{print $2}')" =~ ^P(S)?$ ]]; then
        if prompt_confirm '当前已设置 root 密码，是否需要修改 root 密码？' n; then
            ssh_change_root_password || return 1
        fi
    fi
    _require_root_password || return 1
    local pam_tmp
    pam_tmp="$(mktemp)" || return 1
    if ! _render_su_pam "$su_group" < /etc/pam.d/su > "$pam_tmp"; then
        rm -f "$pam_tmp"
        die "/etc/pam.d/su 缺少 auth sufficient pam_rootok.so，拒绝修改未知 PAM 栈。"
    fi
    getent group "$target_user" >/dev/null || groupadd "$target_user" || return 1
    getent group "$su_group" >/dev/null || groupadd "$su_group" || return 1
    if [[ -z "$entry" ]]; then
        [[ -e "$user_home" ]] || backup_register_target "$user_home" || return 1
        useradd -m -d "$user_home" -s /bin/bash -g "$target_user" "$target_user" || return 1
    fi
    # Replace supplementary groups: a jump account must not retain any privilege groups.
    usermod -s /bin/bash -g "$target_user" -G "$su_group" "$target_user" || return 1
    if [[ -n "$old_user" && "$old_user" != "$target_user" ]]; then
        # Keep the current login's su access until the new login is verified.
        gpasswd -a "$target_user" "$su_group" >/dev/null || return 1
    else
        gpasswd -M "$target_user" "$su_group" >/dev/null || return 1
    fi
    install -d -m 0700 -o "$target_user" -g "$target_user" "$user_home" || return 1
    local file
    for file in "$user_home/.profile" "$user_home/.bashrc"; do
        [[ ! -L "$file" ]] || die "拒绝修改符号链接: $file"
        backup_register_target "$file" || return 1
        if ! grep -qxF 'umask 077 # vpskit SSH isolation' "$file" 2>/dev/null; then
            printf '\numask 077 # vpskit SSH isolation\n' >> "$file" || return 1
        fi
        chown "$target_user:$target_user" "$file" || return 1
        chmod 0600 "$file" || return 1
    done
    file="/etc/sudoers.d/90-vpskit-${target_user}"
    [[ ! -L "$file" ]] || die "拒绝修改符号链接: $file"
    if [[ -e "$file" ]]; then
        backup_register_target "$file" || return 1
        rm -f "$file" || return 1
    fi
    backup_register_target /etc/pam.d/su || return 1
    write_file_idempotent /etc/pam.d/su 0644 --ok-if-unchanged < "$pam_tmp" || { rm -f "$pam_tmp"; return 1; }
    rm -f "$pam_tmp"
    local fallback=/root/.ssh/authorized_keys
    if [[ -n "$old_user" && "$old_user" != "$target_user" ]]; then
        [[ -z "$old_home" || ! -s "$old_home/.ssh/authorized_keys" ]] || fallback="$old_home/.ssh/authorized_keys"
    fi
    _setup_ssh_keys "$user_home" "$target_user" "$fallback" || return 1
    if [[ "${NON_INTERACTIVE:-false}" != true ]] && prompt_confirm "是否为 SSH 专用用户 ${target_user} 设置/修改本地密码？(公网 SSH 仍强制禁密码仅公钥)" n; then
        passwd "$target_user" || return 1
    fi
    _setup_ssh_root_rescue "$target_user" "$user_home/.ssh/authorized_keys" || return 1
    if [[ "${SELINUX_MODE:-disabled}" == enforcing ]]; then
        os_selinux_restorecon "$user_home/.ssh" || return 1
        [[ ! -d /root/.ssh ]] || os_selinux_restorecon /root/.ssh || return 1
    fi
    SSH_PREVIOUS_JUMP_USER="$old_user"
    SSH_JUMP_USER="$target_user"
    log_ok "SSH 专用用户 ${target_user} 已隔离（仅 ${su_group} 允许 su -，无 sudo/docker 权限）。"
}

# A subshell confines the rollback trap and CLI overrides to this transaction.
ssh_rename_jump_user() (
    set -Eeuo pipefail
    local new_name="${1:-}" old_user su_group="${SSH_SU_GROUP:-sshsu}"
    old_user="$(_ssh_current_jump_user)"
    [[ -n "$old_user" ]] || die "未找到受管 SSH 专用用户，请先运行 security 模块。"
    _ssh_valid_account_name "$new_name" || die "无效或保留的 SSH 用户名: $new_name"
    [[ "$new_name" != "$old_user" ]] || die "新旧 SSH 用户名相同。"
    getent passwd "$old_user" >/dev/null || die "原 SSH 用户不存在: $old_user"
    local old_home new_home new_entry old_group active=false direct=false
    old_home="$(_ssh_validate_jump_account "$old_user")"
    new_home="$(_ssh_validate_jump_account "$new_name")"
    new_entry="$(getent passwd "$new_name" || true)"
    [[ "$old_home" != "$new_home" ]] || die "新旧用户不能共享主目录。"
    if [[ -z "$new_entry" ]]; then
        ! getent group "$new_name" >/dev/null || die "新用户名与已有组冲突: $new_name"
        [[ ! -e "$new_home" && ! -L "$new_home" ]] || die "新主目录已存在，拒绝覆盖: $new_home"
    fi
    old_group="$(id -gn "$old_user")"
    # pgrep errors are not evidence that the account is idle.
    local process_status=0
    pgrep -u "$old_user" >/dev/null || process_status=$?
    case "$process_status" in
        0) active=true ;;
        1) ;;
        *) die "无法检查旧用户的活动进程，拒绝重命名。" ;;
    esac
    if [[ "$active" == false && -z "$new_entry" ]]; then
        direct=true
    elif [[ "${NON_INTERACTIVE:-false}" == true && "${SKIP_SSH_CONFIRM:-false}" != true ]]; then
        die "旧用户有活动进程或新用户已存在，必须通过新窗口确认后切换；非交互模式需显式指定 --skip-ssh-confirm。"
    fi
    detect_ssh_state
    local port="$CURRENT_SSH_PORT"
    local CURRENT_BACKUP_DIR="" committed=false config_tmp=""
    backup_init_session 'ssh-rename'
    _ssh_backup_accounts
    backup_register_target /etc/ssh/sshd_config.d/00-vpskit-hardening.conf

    _ssh_rename_exit() {
        local status=$?
        trap - EXIT
        if [[ "$committed" != true ]]; then
            # usermod may have moved the home before a later command failed.
            if [[ "$direct" == true && -d "$new_home" && ! -e "$old_home" ]]; then
                if ! mv -- "$new_home" "$old_home"; then
                    log_err "主目录恢复失败: $new_home -> $old_home，请保留当前终端并手动恢复。"
                fi
            fi
            backup_restore_snapshot "$CURRENT_BACKUP_DIR" || log_err "SSH 重命名快照恢复失败，请保留当前终端。"
            log_warn "SSH 重命名失败或未确认，已尝试恢复原账号及 SSH 配置。"
            [[ "$status" != 0 ]] || status=1
        fi
        [[ -z "$config_tmp" ]] || rm -f "$config_tmp"
        exit "$status"
    }
    trap _ssh_rename_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    # The enclosing CLI's ERR trap exits; EXIT still restores this transaction.
    if [[ "$direct" == true ]]; then
        usermod -l "$new_name" -d "/home/$new_name" -m "$old_user"
        if [[ "$old_group" == "$old_user" ]]; then
            groupmod -n "$new_name" "$old_user"
        fi
        usermod -G "$su_group" "$new_name"
        gpasswd -M "$new_name" "$su_group" >/dev/null
        SSH_JUMP_USER="$new_name"
    else
        # Register a newly created home so rollback also removes its keys.
        [[ -e "$new_home" ]] || backup_register_target "$new_home"
        local CLI_SSH_USER="$new_name" CLI_CREATE_USER=""
        _setup_ssh_jump_user
    fi
    config_tmp="$(mktemp)"
    _render_sshd_hardening "$port" "$new_name" > "$config_tmp"
    install -m 0600 "$config_tmp" /etc/ssh/sshd_config.d/00-vpskit-hardening.conf
    if [[ "${SELINUX_MODE:-disabled}" == enforcing ]]; then
        os_selinux_restorecon /etc/ssh/sshd_config.d/00-vpskit-hardening.conf
    fi
    sshd -t
    _check_ssh_effective_policy "$port" "$new_name"
    systemctl reload-or-restart "${SSH_SERVICE:-ssh.service}"
    if [[ "$direct" != true ]]; then
        _verify_ssh_safety_gate "$port"
        # Commit before optional destructive cleanup: an old home cannot be restored after deletion.
        gpasswd -M "$new_name" "$su_group" >/dev/null
    fi
    committed=true
    if [[ "$direct" != true ]]; then
        # Membership was already removed after the gate; only offer account cleanup.
        _ssh_cleanup_previous_account "$old_user"
    fi
    log_ok "SSH 专用用户已从 ${old_user} 切换为 ${new_name}，端口保持 ${port}。"
)

ssh_manage_users_menu() {
    [[ "${NON_INTERACTIVE:-false}" != true ]] || die "SSH 用户管理菜单需要交互模式。"
    local choice name cur_user
    while true; do
        detect_ssh_state
        cur_user="$(_ssh_current_jump_user 2>/dev/null || echo "未配置")"
        ui_screen_header "主菜单 > SSH 与账号" \
            "管理专用 SSH 登录用户、本地提权密码与近期登录审计日志。" \
            "vpskit --ssh-user-manage  |  --ssh-logs  |  --ssh-rollback"
        printf '  当前 SSH 端口: %b%s%b  |  受管用户: %b%s%b\n\n' \
            "$C_CYAN" "${CURRENT_SSH_PORTS[*]:-${CURRENT_SSH_PORT:-22}}" "$C_RESET" "$C_CYAN" "${cur_user:-未配置}" "$C_RESET"
        if _ssh_tx_pending; then
            echo "  SSH 加固事务待确认或回滚。"
        fi
        echo "  [1] 重命名 SSH 专用用户"
        echo "  [2] 修改或锁定 SSH 用户密码"
        echo "  [3] 修改 root 密码"
        echo "  [4] 查看 SSH 登录与提权日志"
        echo "  [5] 执行 SSH 加固（180 秒自动回滚门禁）"
        echo "  [6] 立即回滚待确认的 SSH 加固（需输入 YES）"
        echo "  [0] 返回上级"
        echo ""
        choice="" name=""
        prompt_input "请选择操作" "0" choice
        case "$choice" in
            1) prompt_input "新的 SSH 用户名（回车取消）" "" name; [[ -n "$name" ]] && ssh_rename_jump_user "$name" ;;
            2) ssh_passwd_jump_user ;;
            3) ssh_change_root_password ;;
            4) ssh_show_connection_logs ;;
            5)
                if _confirm_interactive_system_action "SSH 密钥与端口安全加固"; then
                    run_module_security true || log_warn "SSH 加固未完成，请查看上方结果。"
                fi
                ;;
            6)
                if prompt_confirm_yes "恢复上一次 SSH 加固前的账号、配置与监听状态"; then
                    ssh_rollback_pending || log_warn "SSH 回滚未完成，请查看上方结果。"
                fi
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: $choice" ;;
        esac
    done
}

_render_sshd_hardening() {
    local target_port="$1" ssh_user="$2" root_policy="${CLI_PERMIT_ROOT:-${PERMIT_ROOT_LOGIN:-no}}"
    case "$root_policy" in no|prohibit-password) ;; *) die "无效的 PermitRootLogin: ${root_policy}" ;; esac
    printf '# Managed by vps-init-kit (00- prefix ensures First-Match-Wins precedence)\n'
    printf 'Port %s\n' "${target_port}" "${@:3}"
    cat <<EOF
PermitRootLogin ${root_policy}
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
LogLevel VERBOSE
PrintLastLog yes
AllowTcpForwarding no
AllowAgentForwarding no
PermitTunnel no
X11Forwarding no
GatewayPorts no
MaxAuthTries ${SSH_MAX_AUTH_TRIES:-3}
ClientAliveInterval ${SSH_CLIENT_ALIVE_INTERVAL:-60}
ClientAliveCountMax ${SSH_CLIENT_ALIVE_COUNT_MAX:-3}
EOF
    if [[ "${SSH_ALLOW_TAILSCALE_ROOT:-true}" == true ]]; then
        cat <<EOF
AllowUsers ${ssh_user} root@100.64.0.0/10 root@fd7a:115c:a1e0::/48 root@127.0.0.1 root@::1
Match Address 100.64.0.0/10,fd7a:115c:a1e0::/48,127.0.0.1,::1
    PermitRootLogin prohibit-password
# Do not leak the address scope into subsequent included files.
Match all
EOF
    else
        printf 'AllowUsers %s\n' "$ssh_user"
    fi
}

# sshd -T may emit one AllowUsers value per line; normalize either form.
_ssh_effective_allowusers() {
    awk '$1 == "allowusers" {for (i=2; i<=NF; i++) value=value (value ? " " : "") $i} END {print value}'
}

# Check effective policy before reload, including overrides in the main config.
_check_ssh_effective_policy() {
    local port="$1" user="$2" addr effective actual expected allow
    expected="$user"
    if [[ "${SSH_ALLOW_TAILSCALE_ROOT:-true}" == true ]]; then
        expected+=" root@100.64.0.0/10 root@fd7a:115c:a1e0::/48 root@127.0.0.1 root@::1"
    fi
    for addr in 198.51.100.1 2001:db8::1 100.64.0.1 fd7a:115c:a1e0::1 127.0.0.1 ::1; do
        effective="$(sshd -T -C "user=root,addr=$addr,host=vpskit-check")" || return 1
        allow="$(printf '%s\n' "$effective" | _ssh_effective_allowusers)"
        [[ "$allow" == "$expected" ]] || { log_err "AllowUsers 被其他配置覆盖: $allow"; return 1; }
        actual="$(awk '$1 == "permitrootlogin" {print $2}' <<< "$effective")"
        local policy="${CLI_PERMIT_ROOT:-${PERMIT_ROOT_LOGIN:-no}}"
        if [[ "${SSH_ALLOW_TAILSCALE_ROOT:-true}" == true && "$addr" != 198.51.100.1 && "$addr" != 2001:db8::1 ]]; then
            policy=prohibit-password
        fi
        [[ "$actual" == without-password ]] && actual=prohibit-password
        [[ "$actual" == "$policy" ]] || { log_err "${addr} 的 root 策略未生效: ${actual}"; return 1; }
    done
    effective="$(sshd -T -C "user=$user,addr=198.51.100.1,host=vpskit-check")" || return 1
    local directive
    for directive in "port $port" 'pubkeyauthentication yes' 'passwordauthentication no' 'kbdinteractiveauthentication no' 'allowtcpforwarding no' 'allowagentforwarding no' 'permittunnel no' 'x11forwarding no' 'gatewayports no' 'loglevel VERBOSE' 'printlastlog yes'; do
        grep -qixF "$directive" <<< "$effective" || { log_err "SSH 专用用户的配置未生效: $directive"; return 1; }
    done
}

# 选择并检查目标 SSH 端口
_select_target_ssh_port() {
    local current_port="$1"
    local default_port="${CLI_SSH_PORT:-${DEFAULT_SSH_PORT:-22222}}"
    [[ "$current_port" != "22" && -z "${CLI_SSH_PORT:-}" ]] && default_port="$current_port"

    local chosen_port=""
    while true; do
        if [[ -n "${CLI_SSH_PORT:-}" ]]; then
            chosen_port="$CLI_SSH_PORT"
        else
            prompt_input "请输入新的 SSH 端口号 (建议 10000~65535)" "$default_port" chosen_port
        fi

        if [[ ! "$chosen_port" =~ ^[0-9]{1,5}$ ]] || (( 10#$chosen_port < 1 || 10#$chosen_port > 65535 )); then
            log_err "端口号 '${chosen_port}' 无效，必须在 1~65535 之间。"
            [[ -n "${CLI_SSH_PORT:-}" ]] && exit 1
            continue
        fi
        chosen_port=$((10#$chosen_port))

        # 检查是否被非 sshd 进程占用
        if [[ " ${CURRENT_SSH_PORTS[*]:-$current_port} " != *" $chosen_port "* ]] && command -v ss >/dev/null 2>&1; then
            local occupied_by=""
            occupied_by="$(ss -tlnp 2>/dev/null | awk -v p=":${chosen_port}$" '$4 ~ p && $0 !~ /sshd/ {print $0; exit}' || true)"
            if [[ -n "$occupied_by" ]]; then
                log_err "端口 ${chosen_port} 已被其他进程占用: ${occupied_by}"
                [[ -n "${CLI_SSH_PORT:-}" ]] && exit 1
                continue
            fi
        fi

        printf '%s' "$chosen_port"
        return 0
    done
}

# 保留 cloud-init 同时防止重启把密码登录改回开启
_harden_cloud_init_ssh_compat() {
    if [[ -d /etc/cloud/cloud.cfg.d ]]; then
        [[ ! -L /etc/cloud/cloud.cfg.d/99-vpskit-ssh.cfg ]] || return 1
        write_file_idempotent "/etc/cloud/cloud.cfg.d/99-vpskit-ssh.cfg" 0644 --ok-if-unchanged <<'EOF'
# Managed by vps-init-kit: keep cloud-init active while preventing SSH password re-enabling
ssh_pwauth: false
EOF
    fi
}

# 扫描并安全注释 /etc/ssh/sshd_config.d/ 下其他片段中的冲突项
_clean_conflicting_sshd_dropins() {
    local f directives
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [[ -f "$f" && "${f##*/}" != 00-vpskit-hardening.conf ]] || continue
        directives='Port'
        if [[ "${f##*/}" != sshd_config ]]; then
            directives='PasswordAuthentication|KbdInteractiveAuthentication|PermitRootLogin|Port|AllowUsers|AllowGroups|LogLevel|AllowTcpForwarding|AllowAgentForwarding|PermitTunnel|X11Forwarding|GatewayPorts|PrintLastLog'
        fi
        if grep -qiE "^[[:space:]]*(${directives})[[:space:]]+" "$f"; then
            [[ ! -L "$f" ]] || die "拒绝修改 SSH 配置符号链接: ${f}"
            backup_register_target "$f" || return 1
            sed -i -E "s/^[[:space:]]*(${directives})[[:space:]]+/# [vpskit-disabled] &/I" "$f" || return 1
            log_info "已注释冲突的 SSH 配置项: ${f}"
        fi
    done
}

# 零失联人工验证门禁
_ssh_allowlist_preflight() {
    local peer="${SSH_CONNECTION:-${SSH_CLIENT:-}}" rc
    peer="${peer%% *}"
    if declare -F firewall_detect_caller_ip >/dev/null; then
        peer="$(firewall_detect_caller_ip)" || return 1
    fi
    if [[ -z "$peer" ]]; then
        _firewall_ssh_sources "$1" >/dev/null || die "SSH 白名单无效，已中止。"
        if [[ "${NON_INTERACTIVE:-false}" == true ]]; then
            [[ "${VPSKIT_ALLOW_UNKNOWN_SSH_CALLER:-false}" == true ]] ||
                die "防失联拦截：无法识别当前 SSH 来源 IP（可能经 sudo/su 丢失环境）。请保留 SSH_CONNECTION，或在确认已有控制台/允许来源救援通道后设置 VPSKIT_ALLOW_UNKNOWN_SSH_CALLER=true。"
            log_warn "无法识别当前 SSH 来源 IP；已显式确认允许来源或控制台救援通道。"
            return 0
        fi
        log_warn "无法识别当前 SSH 来源 IP（可能经 sudo/su 丢失环境）。若白名单仅覆盖 Tailscale 救援网段，非 Tailscale SSH 将被阻断！"
        prompt_confirm_yes "未识别当前 SSH 来源 IP，确认已准备允许来源或控制台救援会话，继续收紧 SSH"
        return $?
    fi
    _firewall_ssh_sources "$1" "$peer" >/dev/null && return 0
    rc=$?
    if (( rc != 3 )); then
        die "SSH 白名单或当前连接来源无效，已中止。"
    fi
    if [[ "${NON_INTERACTIVE:-false}" == true ]]; then
        die "防失联拦截：当前 SSH 来源 ${peer} 不在白名单或救援网段内。"
    fi
    log_warn "当前 SSH 来源 ${peer} 不在白名单或救援网段内。收紧后必须从允许的网络登录！"
    prompt_confirm_yes "已准备允许来源的独立救援会话，继续收紧 SSH"
}

_verify_ssh_safety_gate() {
    local new_port="$1" timeout="${2:-0}"

    if [[ -n "${VPSKIT_SSH_ALLOWLIST:-}" ]]; then
        log_warn "请先在云安全组放行 SSH 白名单到 ${new_port}/tcp，并从允许的来源验证登录。"
    fi
    if [[ "${SKIP_SSH_CONFIRM:-false}" == "true" ]]; then
        log_warn "已启用 --skip-ssh-confirm，跳过人工新终端验证门禁。"
        return 0
    fi

    if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
        log_warn "非交互模式下未指定 --skip-ssh-confirm，为防止锁死服务器，拒绝在无人确认下切换 SSH 配置！"
        return 1
    fi

    local display_ip="${PUBLIC_IPV4:-<你的服务器IP>}"
    if [[ -z "${PUBLIC_IPV4:-}" && -n "${PUBLIC_IPV6:-}" ]]; then
        display_ip="${PUBLIC_IPV6}"
    fi

    echo ""
    printf '%b======================================================================%b\n' "$C_YELLOW" "$C_RESET"
    printf '%b[防失联安全门禁] 请勿关闭当前终端窗口！%b\n' "$C_BOLD" "$C_RESET"
    printf '现在请【新开一个本地终端窗口】，执行以下命令测试密钥登录是否畅通：\n\n'
    printf '    %bssh -p %s %s@%s%b\n\n' "$C_GREEN" "$new_port" "${SSH_JUMP_USER:-${DEFAULT_SSH_USER:-sshgate}}" "$display_ip" "$C_RESET"
    printf '登录后必须在新 SSH 会话中执行 su -，输入 root 密码并确认成功切换 root。\n'
    printf '提示：若你的云厂商后台有安全组/外部防火墙（如阿里云/腾讯云/AWS/甲骨文），\n'
    printf '      请同时确保已在云控制台安全组放行 TCP 端口: %b%s%b\n' "$C_CYAN" "$new_port" "$C_RESET"
    printf '%b======================================================================%b\n' "$C_YELLOW" "$C_RESET"

    local confirm_str="" deadline remaining input_fd
    deadline=$((SECONDS + timeout))
    if [[ -t 0 ]]; then
        input_fd=0
    elif ! { exec {input_fd}</dev/tty; } 2>/dev/null; then
        log_warn "无可用交互终端，正在恢复原 SSH 配置。"
        return 1
    fi
    while true; do
        printf '新窗口 SSH 登录及 su - 均成功后请输入 YES；输入 rollback 立即恢复: ' >&2
        if (( timeout > 0 )); then
            remaining=$((deadline - SECONDS))
            (( remaining > 0 )) && read -r -t "$remaining" -u "$input_fd" confirm_str || return 1
        else
            read -r -u "$input_fd" confirm_str || return 1
        fi
        case "$confirm_str" in
            YES) return 0 ;;
            no|rollback|n|r) return 1 ;;
            *) log_warn "请输入 YES 确认，或输入 rollback 恢复。" ;;
        esac
    done
}

_harden_directory_list() {
    local dir mode group
    while read -r dir mode group; do
        dir="${VPSKIT_HOST_ROOT%/}$dir"
        [[ -d "$dir" && ! -L "$dir" ]] || continue
        chown "root:$group" "$dir" && chmod "$mode" "$dir" || return 1
    done
}

_harden_core_directories() {
    local VPSKIT_HOST_ROOT="${VPSKIT_HOST_ROOT:-/}"
    _harden_directory_list <<'EOF' || return 1
/root 0700 root
/opt/vps-init-kit 0700 root
/var/backups/vps-init-kit 0700 root
EOF
    local log="${VPSKIT_HOST_ROOT%/}/var/log/vps-init-kit.log"
    if [[ -f "$log" && ! -L "$log" ]]; then
        chown root:root "$log" && chmod 0600 "$log"
    fi
}

_harden_srv_directories() {
    local VPSKIT_HOST_ROOT="${VPSKIT_HOST_ROOT:-/}"
    _harden_directory_list <<'EOF'
/srv 0750 root
/srv/stacks 0750 root
/srv/data 0750 root
/srv/logs 0750 adm
/srv/ops 0700 root
EOF
}

_harden_sensitive_directories() {
    _harden_core_directories || return 1
    if [[ "${1:-}" == srv ]] || { declare -F host_manages_srv >/dev/null && host_manages_srv; }; then
        _harden_srv_directories
    fi
}

_render_proc_fstab() {
    awk '
        /^[[:space:]]*#/ {print; next}
        $2 == "/proc" && $3 == "proc" {
            opts=""; n=split($4, a, ",")
            for (i=1; i<=n; i++) if (a[i] !~ /^hidepid=/) opts=opts (opts ? "," : "") a[i]
            $4=opts ",hidepid=2"; found=1
        }
        {print}
        END {if (!found) print "proc /proc proc defaults,hidepid=2 0 0"}
    '
}

_harden_security_kernel() {
    [[ "${IS_CONTAINER:-false}" != true ]] || { log_info "容器环境：跳过宿主内核及 /proc 加固。"; return 0; }
    write_file_idempotent /etc/sysctl.d/98-vpskit-security.conf 0644 <<'EOF' || true
# Managed by vps-init-kit
kernel.dmesg_restrict=1
kernel.kptr_restrict=2
fs.protected_hardlinks=1
fs.protected_symlinks=1
fs.suid_dumpable=0
EOF
    sysctl -p /etc/sysctl.d/98-vpskit-security.conf || log_warn "部分内核安全参数未能生效，请检查 --audit。"
    if mount -o remount,hidepid=2 /proc; then
        local tmp
        tmp="$(mktemp)"
        _render_proc_fstab < /etc/fstab > "$tmp"
        backup_register_target /etc/fstab
        write_file_idempotent /etc/fstab 0644 < "$tmp" || true
        rm -f "$tmp"
        log_ok "/proc hidepid=2 已测试并持久化。"
    else
        log_warn "内核不支持或不允许 /proc hidepid=2，未修改 fstab。"
    fi
}

ssh_show_connection_logs() {
    log_step "SSH 连接与 su/sudo 日志（最近 7 天，每类最多 50 条）"
    if command -v journalctl >/dev/null 2>&1; then
        local pattern title
        while IFS='|' read -r title pattern; do
            printf '\n%s\n' "$title"
            # sshd-session is used by newer OpenSSH; full messages preserve key fingerprints.
            journalctl --no-pager --since '7 days ago' -n 50 -o short-iso \
                -t sshd -t sshd-session -t su -t sudo --grep="$pattern" 2>/dev/null || true
        done <<'EOF'
成功公钥登录（用户、来源 IP/端口、密钥指纹）|Accepted publickey
失败登录 / 拒绝 / 扫描|Failed|Invalid user|not allowed|refused|Unable to negotiate|[Dd]isconnected|[Cc]onnection closed|maximum authentication|[Aa]uthentication failure
su / sudo 提权|pam_unix\((su|su-l|sudo):|COMMAND=|Successful su|FAILED SU|pam_wheel
EOF
    else
        log_warn "journalctl 不可用。"
    fi
    printf '\nlast — 最近记录\n'
    if command -v last >/dev/null 2>&1; then
        last -n 20 -i 2>/dev/null || true
    else
        log_info "last 不可用；可选安装 wtmpdb libpam-wtmpdb。"
    fi
    printf '\n失败登录记录\n'
    if command -v lastb >/dev/null 2>&1; then
        lastb -n 20 -i 2>/dev/null || true
    else
        log_info "Debian 13 已移除 lastb/btmp；请结合 journald 与 lslogins --failed 查看。"
        if command -v lslogins >/dev/null 2>&1; then
            lslogins --failed 2>/dev/null || true
        fi
    fi
    printf '\n最近登录记录\n'
    if command -v lastlog2 >/dev/null 2>&1; then
        lastlog2 --time 7 2>/dev/null || true
    else
        if command -v lslogins >/dev/null 2>&1; then
            lslogins -u 2>/dev/null || true
        fi
        log_info "可选执行 sudo apt install -y lastlog2 libpam-lastlog2，启用专用 lastlog2.db 跟踪。"
    fi
}
