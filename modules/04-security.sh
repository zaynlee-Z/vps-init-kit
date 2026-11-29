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
    local with_firewall="${1:-true}"
    log_step "模块 [04/06]: SSH 密钥加固、端口变更与零失联防护闭环"
    backup_init_session "security"

    detect_ssh_state
    detect_network
    local old_port="$CURRENT_SSH_PORT"
    local was_socket_active="$SSH_SOCKET_ACTIVE"

    # 1. 配置并严格校验 root 的 SSH 公钥
    _setup_root_ssh_keys

    # 2. 可选：创建普通 sudo (+docker) 用户并同步公钥
    _optional_create_sudo_user

    # 3. 确定目标 SSH 端口并检查端口占用
    local target_port
    target_port="$(_select_target_ssh_port "$old_port")"

    # 4. 若联动防火墙：先在 UFW 中同时放行新端口与旧过渡端口，确保不断连
    if [[ "$with_firewall" == "true" && "${ENABLE_UFW:-true}" == "true" ]]; then
        firewall_setup_ufw "$target_port" "$old_port" || true
    elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${target_port}/tcp" comment 'VPSKit SSH' >/dev/null
        log_ok "检测到 UFW 处于激活状态，已预先放行新端口: ${target_port}/tcp"
    fi

    # 5. 处理 cloud-init 密码登录防重置 & 清理 sshd_config.d 冲突项
    _harden_cloud_init_ssh_compat
    _clean_conflicting_sshd_dropins

    # 6. 处理 Debian 13 systemd ssh.socket 端口劫持问题
    if [[ "$was_socket_active" == "true" ]]; then
        log_info "检测到 systemd ssh.socket 已启用，正在切换为标准 ssh.service 以确保自定义端口稳定生效..."
        systemctl stop ssh.socket 2>/dev/null || true
        systemctl disable ssh.socket 2>/dev/null || true
        systemctl enable ssh.service 2>/dev/null || true
    fi

    # 7. 写入最高优先级 Drop-in 配置 00-vpskit-hardening.conf
    local root_policy="${CLI_PERMIT_ROOT:-${PERMIT_ROOT_LOGIN:-prohibit-password}}"
    write_file_idempotent "/etc/ssh/sshd_config.d/00-vpskit-hardening.conf" 0600 <<EOF || true
# Managed by vps-init-kit (00- prefix ensures First-Match-Wins precedence)
Port ${target_port}
PermitRootLogin ${root_policy}
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
X11Forwarding no
MaxAuthTries ${SSH_MAX_AUTH_TRIES:-3}
ClientAliveInterval ${SSH_CLIENT_ALIVE_INTERVAL:-60}
ClientAliveCountMax ${SSH_CLIENT_ALIVE_COUNT_MAX:-3}
EOF

    # 8. 语法校验与服务重载（不断开当前已连接会话）
    install -d -m 0755 /run/sshd
    if ! sshd -t; then
        log_err "sshd -t 语法预检未通过！立即触发自动回滚..."
        _rollback_ssh_changes "$was_socket_active" "$target_port" "$old_port"
        die "SSH 加固因配置语法校验失败已安全回滚，原登录方式不受影响。"
    fi

    systemctl daemon-reload
    if ! systemctl reload-or-restart ssh; then
        log_err "ssh 服务重载失败！立即触发自动回滚..."
        _rollback_ssh_changes "$was_socket_active" "$target_port" "$old_port"
        die "SSH 服务重载失败，已安全回滚。"
    fi

    # 校验新端口是否真正在监听
    sleep 1
    if command -v ss >/dev/null 2>&1 && ! ss -tln 2>/dev/null | awk '{print $4}' | grep -qE "(^|:)${target_port}$"; then
        log_err "未检测到新 SSH 端口 (${target_port}) 处于监听状态！立即触发自动回滚..."
        _rollback_ssh_changes "$was_socket_active" "$target_port" "$old_port"
        die "新端口监听校验未通过，已安全回滚。"
    fi
    log_ok "SSH 服务已平滑重载，正在监听新端口: ${target_port}/tcp（当前终端会话保持不断开）"

    # 9. 零失联人工验证门禁 (Safety Gate)
    if ! _verify_ssh_safety_gate "$target_port"; then
        _rollback_ssh_changes "$was_socket_active" "$target_port" "$old_port"
        log_warn "已按指令完成全量回滚，SSH 端口已恢复为 ${old_port}。"
        return 1
    fi

    # 10. 验证通过：清理旧 22 过渡端口，启动绑定新端口的 Fail2ban
    ACTIVE_SSH_PORT="$target_port"
    CURRENT_SSH_PORT="$target_port"
    firewall_cleanup_old_ssh_port "$old_port" "$target_port"

    if [[ "$with_firewall" == "true" && "${ENABLE_FAIL2BAN:-true}" == "true" ]]; then
        firewall_setup_fail2ban "$target_port"
    elif systemctl is-active --quiet fail2ban 2>/dev/null; then
        firewall_setup_fail2ban "$target_port"
    fi

    log_ok "SSH 密钥加固与端口迁移 (${target_port}) 已圆满锁定！"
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

    if ssh-keygen -l -f "$tmp_key" >/dev/null 2>&1; then
        rm -f "$tmp_key"
        return 0
    fi

    rm -f "$tmp_key"
    return 1
}

# 设置并校验 /root/.ssh/authorized_keys
_setup_root_ssh_keys() {
    local ssh_dir="/root/.ssh"
    local auth_file="${ssh_dir}/authorized_keys"
    install -d -m 0700 "$ssh_dir"
    chown root:root "$ssh_dir"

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
    if [[ -s "$auth_file" ]] && ssh-keygen -l -f "$auth_file" >/dev/null 2>&1; then
        has_existing="true"
        log_info "检测到 ${auth_file} 中已存在以下有效 SSH 公钥："
        ssh-keygen -l -f "$auth_file" | sed 's/^/    /'
    fi

    # 若尚未通过 CLI 指定新公钥，进入交互引导
    if [[ -z "$new_keys" && "${NON_INTERACTIVE:-false}" != "true" ]]; then
        if [[ "$has_existing" == "true" ]]; then
            if prompt_confirm "是否额外追加新的 SSH 公钥？(选 n 将直接使用上方已有公钥)" "n"; then
                new_keys="$(_prompt_for_pubkey)"
            fi
        else
            log_warn "当前尚未配置任何有效 SSH 公钥！关闭密码登录前必须先导入公钥。"
            new_keys="$(_prompt_for_pubkey)"
        fi
    fi

    if [[ -n "$new_keys" ]]; then
        backup_register_target "$auth_file"
        touch "$auth_file"
        chmod 0600 "$auth_file"
        # 逐行去重追加有效公钥
        local line
        while IFS= read -r line; do
            [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
            if ! grep -qxF "$line" "$auth_file" 2>/dev/null; then
                printf '%s\n' "$line" >> "$auth_file"
            fi
        done <<< "$new_keys"
        chown root:root "$auth_file"
        chmod 0600 "$auth_file"
        log_ok "SSH 公钥已成功写入并去重: ${auth_file}"
    fi

    # 最终底线防御：若此时 authorized_keys 仍无有效公钥，严禁继续关密码！
    if [[ ! -s "$auth_file" ]] || ! ssh-keygen -l -f "$auth_file" >/dev/null 2>&1; then
        die "安全拦截：${auth_file} 中没有任何合法的 SSH 公钥，拒绝关闭密码登录！"
    fi
    chmod 0600 "$auth_file"
    chown root:root "$auth_file"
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

# 可选创建普通 sudo 用户并同步公钥
_optional_create_sudo_user() {
    local target_user="${CLI_CREATE_USER:-}"

    if [[ -z "$target_user" && "${NON_INTERACTIVE:-false}" != "true" ]]; then
        if prompt_confirm "是否顺便创建一个普通 sudo 运维用户并同步该 SSH 公钥？(root 密钥登录仍保留)" "n"; then
            prompt_input "请输入新用户名 (小写字母开头)" "ops" target_user
        else
            return 0
        fi
    fi

    [[ -z "$target_user" ]] && return 0

    if [[ ! "$target_user" =~ ^[a-z_][a-z0-9_-]{0,30}$ ]]; then
        log_warn "用户名 '${target_user}' 不符合规范，已跳过创建。"
        return 0
    fi

    apt_install_safe sudo
    if ! id "$target_user" >/dev/null 2>&1; then
        useradd -m -s /bin/bash -G sudo "$target_user"
        log_ok "已创建普通用户: ${target_user} (已加入 sudo 组)"
    else
        usermod -aG sudo "$target_user"
        log_info "用户 ${target_user} 已存在，已确保加入 sudo 组。"
    fi

    if getent group docker >/dev/null 2>&1; then
        usermod -aG docker "$target_user"
        log_info "已将用户 ${target_user} 加入 docker 组。"
    fi

    # 配置免密 sudo 或按需设置密码（纯密钥登录场景下配置 NOPASSWD sudo 最实用）
    write_file_idempotent "/etc/sudoers.d/90-vpskit-${target_user}" 0440 <<EOF || true
${target_user} ALL=(ALL) NOPASSWD:ALL
EOF

    local user_home
    user_home="$(getent passwd "$target_user" | cut -d: -f6)"
    install -d -m 0700 -o "$target_user" -g "$target_user" "${user_home}/.ssh"
    cp -f /root/.ssh/authorized_keys "${user_home}/.ssh/authorized_keys"
    chown "${target_user}:${target_user}" "${user_home}/.ssh/authorized_keys"
    chmod 0600 "${user_home}/.ssh/authorized_keys"
    log_ok "已将 SSH 公钥同步至 ${user_home}/.ssh/authorized_keys。"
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

        if ! is_valid_port "$chosen_port"; then
            log_err "端口号 '${chosen_port}' 无效，必须在 1~65535 之间。"
            [[ -n "${CLI_SSH_PORT:-}" ]] && exit 1
            continue
        fi

        # 检查是否被非 sshd 进程占用
        if [[ "$chosen_port" != "$current_port" ]] && command -v ss >/dev/null 2>&1; then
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
        write_file_idempotent "/etc/cloud/cloud.cfg.d/99-vpskit-ssh.cfg" 0644 <<'EOF' || true
# Managed by vps-init-kit: keep cloud-init active while preventing SSH password re-enabling
ssh_pwauth: false
EOF
    fi
}

# 扫描并安全注释 /etc/ssh/sshd_config.d/ 下其他片段中的冲突项
_clean_conflicting_sshd_dropins() {
    local f
    shopt -s nullglob
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [[ "$(basename "$f")" == "00-vpskit-hardening.conf" ]] && continue
        if grep -qiE '^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication|PermitRootLogin|Port)[[:space:]]+' "$f"; then
            backup_register_target "$f"
            sed -i -E 's/^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication|PermitRootLogin|Port)[[:space:]]+/# [vpskit-disabled] &/I' "$f"
            log_info "已注释冲突的云镜像 SSH 片段项: ${f}"
        fi
    done
    shopt -u nullglob
}

# 零失联人工验证门禁
_verify_ssh_safety_gate() {
    local new_port="$1"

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
    printf '    %bssh -p %s root@%s%b\n\n' "$C_GREEN" "$new_port" "$display_ip" "$C_RESET"
    printf '提示：若你的云厂商后台有安全组/外部防火墙（如阿里云/腾讯云/AWS/甲骨文），\n'
    printf '      请同时确保已在云控制台安全组放行 TCP 端口: %b%s%b\n' "$C_CYAN" "$new_port" "$C_RESET"
    printf '%b======================================================================%b\n' "$C_YELLOW" "$C_RESET"

    local gate_interrupted="false"
    trap 'gate_interrupted="true"' INT TERM

    local confirm_str=""
    while true; do
        prompt_input "新窗口测试密钥登录成功请输入 yes 正式锁定；输入 rollback 立即还原" "" confirm_str
        if [[ "$gate_interrupted" == "true" ]]; then
            trap - INT TERM
            echo ""
            log_warn "捕获到中断信号，自动执行安全回滚..."
            return 1
        fi
        case "${confirm_str,,}" in
            yes)
                trap - INT TERM
                return 0
                ;;
            no|rollback|n|r)
                trap - INT TERM
                return 1
                ;;
            *)
                log_warn "请输入完整的 'yes' 确认登录成功，或输入 'rollback' 立即回滚！"
                ;;
        esac
    done
}

# SSH 变更失败或拒绝时的完整回滚
_rollback_ssh_changes() {
    local restore_socket="$1"
    local added_port="$2"
    local old_port="$3"

    backup_restore_snapshot "$CURRENT_BACKUP_DIR"

    if [[ "$restore_socket" == "true" ]]; then
        systemctl enable --now ssh.socket 2>/dev/null || true
    fi
    systemctl daemon-reload 2>/dev/null || true
    systemctl reload-or-restart ssh 2>/dev/null || true

    if [[ "$added_port" != "$old_port" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw delete allow "${added_port}/tcp" >/dev/null 2>&1 || true
    fi
}
