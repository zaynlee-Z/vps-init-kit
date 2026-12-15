#!/usr/bin/env bash
# ==============================================================================
# modules/01-clean.sh - 保守安全清理与日志限额模块
# 策略红线：
#   - 绝不卸载 cloud-init、qemu-guest-agent、rsyslog、dbus、unattended-upgrades
#   - 仅清理明确无业务依赖的默认冗余 MTA (如空转的 exim4*)、孤儿包与缓存
#   - 通过 Drop-in 限制 systemd-journald 最大磁盘占用
# ==============================================================================

run_module_clean() {
    log_step "模块 [01/06]: 保守安全清理与系统日志限额"
    backup_init_session "clean"

    # 1. 检测并安全清理默认冗余的 exim4 邮件传输代理（小内存鸡常见预装空转组件）
    if [[ "${OS_FAMILY:-debian}" == debian ]] && pkg_installed 'exim4*'; then
        log_info "检测到预装的 exim4 邮件服务组件。"
        if prompt_confirm "是否移除未使用的 exim4 邮件组件以释放内存？(不影响系统核心服务)" "y"; then
            if pkg_purge 'exim4*'; then
                log_ok "已清理冗余 exim4 邮件组件。"
            else
                log_warn "exim4 清理未完全执行，已跳过。"
            fi
        fi
    elif [[ "${OS_FAMILY:-debian}" == debian ]]; then
        log_info "未发现冗余 exim4 预装服务，无需清理。"
    fi

    # 2. EL 仅清理缓存，避免自动移除宿主机依赖。
    log_info "正在清理软件包缓存..."
    pkg_cleanup
    log_ok "软件包清理完成。"

    # 3. 通过 Drop-in 限制 systemd-journald 磁盘占用（不动主配置文件）
    local journal_dropin="/etc/systemd/journald.conf.d/00-vpskit-limit.conf"
    if write_file_idempotent "$journal_dropin" 0644 <<EOF
# Managed by vps-init-kit
[Journal]
SystemMaxUse=${JOURNAL_MAX_USE:-100M}
SystemMaxFileSize=${JOURNAL_MAX_FILE_SIZE:-20M}
MaxRetentionSec=${JOURNAL_MAX_RETENTION:-14day}
EOF
    then
        systemctl restart systemd-journald 2>/dev/null || true
    fi
    journalctl --vacuum-size="${JOURNAL_MAX_USE:-100M}" >/dev/null 2>&1 || true
    log_ok "systemd-journald 日志上限已设为 ${JOURNAL_MAX_USE:-100M}。"

    # 4. 只读检测云厂商监控 Agent（保守模式下仅提示，绝不擅自强杀）
    local agents=""
    agents="$(detect_cloud_agents)"
    if [[ -n "$agents" ]]; then
        log_warn "提示：检测到以下云厂商自带后台 Agent 正在运行: ${agents}"
        log_info "当前为【保守安全清理】策略，已按规范保留上述云平台服务及 cloud-init。"
    else
        log_ok "未检测到第三方云监控驻留进程；cloud-init 及系统后台服务均已安全保留。"
    fi
}
