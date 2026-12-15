#!/usr/bin/env bash
# Shared by the interactive SSH migration and its detached rollback service.

_SSH_TRANSACTION_HELPER="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/ssh_transaction.sh"
SSH_TRANSACTION_ROOT="${SSH_TRANSACTION_ROOT:-/run/vpskit-ssh}"

_ssh_tx_pending() {
    compgen -G "$SSH_TRANSACTION_ROOT/transaction.*" >/dev/null
}

_ssh_tx_begin() {
    if [[ ! -d "$SSH_TRANSACTION_ROOT" ]]; then
        (umask 077; mkdir -m 0700 -- "$SSH_TRANSACTION_ROOT") || return 1
    fi
    [[ -d "$SSH_TRANSACTION_ROOT" && ! -L "$SSH_TRANSACTION_ROOT" && -O "$SSH_TRANSACTION_ROOT" ]] || return 1
    [[ "$(stat -c '%a' -- "$SSH_TRANSACTION_ROOT")" == 700 ]] || return 1
    exec {ssh_tx_lock}>"$SSH_TRANSACTION_ROOT/lock" || return 1
    flock -n "$ssh_tx_lock" || die "另一个 SSH 配置事务正在处理。"
    if _ssh_tx_pending; then
        die "仍有 SSH 配置事务待确认或回滚，请查看安全审计及 ${SSH_TRANSACTION_ROOT}。"
    fi
    SSH_TX_DIR="$(mktemp -d -- "$SSH_TRANSACTION_ROOT/transaction.XXXXXXXX")"
}

_ssh_tx_timer_unit() {
    printf 'vpskit-ssh-rollback-%s' "${1##*.}"
}

_ssh_tx_start_timer() {
    local state="$1" seconds="$2" unit lib_dir="${_SSH_TRANSACTION_HELPER%/*}"
    # Pin the rollback code alongside the snapshot while the confirmation is pending.
    cp -- "$_SSH_TRANSACTION_HELPER" "$lib_dir"/{common.sh,os_compat.sh,backup.sh,backup_restore.py,py_compat.py,safe_paths.py} "$state/" || return 1
    unit="$(_ssh_tx_timer_unit "$state")"
    if command -v systemd-run >/dev/null 2>&1; then
        touch "$state/systemd-timer" || return 1
        if systemd-run --quiet --unit="$unit" --on-active="${seconds}s" --timer-property=AccuracySec=1s \
            /bin/bash "$state/ssh_transaction.sh" "$state"; then
            return 0
        fi
    fi
    mkfifo -m 0600 -- "$state/cancel" || return 1
    setsid --fork /bin/bash "$state/ssh_transaction.sh" "$state" "$seconds" \
        </dev/null >> "$state/watchdog.log" 2>&1 {ssh_tx_lock}>&-
}

_ssh_tx_disarm() {
    local state="$1"
    if [[ -f "$state/systemd-timer" ]]; then
        systemctl stop "$(_ssh_tx_timer_unit "$state").timer" 2>/dev/null || true
    fi
    if [[ -p "$state/cancel" ]]; then
        printf 'cancel\n' 1<> "$state/cancel" || true
    fi
    rm -rf -- "$state"
}

_ssh_tx_ufw_state() {
    local status
    if ! command -v ufw >/dev/null 2>&1; then
        printf '%s\n' unavailable
        return 0
    fi
    status="$(LC_ALL=C ufw status)" || return 1
    case "$status" in
        "Status: active"*) printf '%s\n' active ;;
        "Status: inactive"*) printf '%s\n' inactive ;;
        *) return 1 ;;
    esac
}

_ssh_tx_restore_unit_enabled() {
    local unit="$1" original="$2" current
    current="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
    [[ "$current" != "$original" ]] || return 0
    case "$original" in
        enabled) systemctl enable "$unit" ;;
        enabled-runtime) systemctl disable "$unit" && systemctl enable --runtime "$unit" ;;
        disabled) systemctl disable "$unit" ;;
        *) return 1 ;; # Static, generated and masked units should never have been changed.
    esac
}

# The foreground and watchdog both call this while holding the transaction lock.
_ssh_tx_rollback_locked() {
    local state="$1"
    [[ -d "$state" ]] || return 0
    if [[ ! -f "$state/armed" || -f "$state/committed" ]]; then
        _ssh_tx_disarm "$state"
        return
    fi
    local snapshot root socket_active socket_enabled service_active service_enabled firewall status=0 listener_failed=0
    local -a saved=()
    readarray -t saved < "$state/original" || return 1
    snapshot="${saved[0]}"
    root="${saved[1]}"
    socket_active="${saved[2]}"
    socket_enabled="${saved[3]}"
    service_active="${saved[4]}"
    service_enabled="${saved[5]}"
    firewall="${saved[6]}"
    local SSH_SERVICE="${saved[7]:-ssh.service}" SSH_SOCKET="${saved[8]:-ssh.socket}"
    local SELINUX_MODE="${saved[9]:-disabled}" VPSKIT_PYTHON="${saved[10]:-python3}"
    log_warn "正在恢复 SSH 事务，原监听端口 $(<"$state/ports")/tcp。"

    if [[ -f "$state/ufw-changed" && "$firewall" != active ]] &&
        [[ "$(_ssh_tx_ufw_state)" == active ]]; then
        ufw --force disable || status=1
    fi
    # Firewalld zones are restored by the rule journal after SSH is healthy.
    BACKUP_ROOT_DIR="$root" backup_restore_snapshot "$snapshot" --files-only --keep-firewalld-zones || status=1
    local mode owner group path
    while IFS=$'\t' read -r mode owner group path; do
        [[ -d "$path" && ! -L "$path" ]] || continue
        chown -- "$owner:$group" "$path" && chmod -- "$mode" "$path" || status=1
    done < "$state/directories"

    if [[ -f "$state/ssh-changed" ]] && (( status == 0 )); then
        if ! sshd -t; then
            status=1
        fi
    fi
    if [[ -f "$state/ssh-changed" ]] && (( status == 0 )); then
        # Release the standalone listener before reactivating an original socket.
        if [[ "$socket_active" == true ]] || [[ "$service_active" == false ]]; then
            systemctl stop "${SSH_SERVICE:-ssh.service}" || status=1
        fi
        _ssh_tx_restore_unit_enabled "${SSH_SOCKET:-ssh.socket}" "$socket_enabled" || status=1
        _ssh_tx_restore_unit_enabled "${SSH_SERVICE:-ssh.service}" "$service_enabled" || status=1
        systemctl daemon-reload || status=1
        if [[ "$socket_active" == true ]]; then
            systemctl start "${SSH_SOCKET:-ssh.socket}" || status=1
        fi
        if [[ "$service_active" == true ]]; then
            systemctl reload-or-restart "${SSH_SERVICE:-ssh.service}" || status=1
        fi
    fi
    if (( status == 0 )) && [[ -f "$state/ssh-changed" || -f "$state/firewalld-undo" ||
        -f "$state/offline-added" || -f "$state/selinux-added" ]] && command -v ss >/dev/null 2>&1; then
        local listeners
        if ! listeners="$(ss -Hltnp 2>/dev/null)" || ! awk -v old_ports="$(<"$state/ports")" \
            -v socket_active="$socket_active" '
            BEGIN { count=split(old_ports, ports); for (i=1; i<=count; i++) old[ports[i]]=1 }
            $1 == "LISTEN" {
                port=$4; sub(/^.*:/, "", port)
                if (port in old && (NF == 5 || /"sshd(-session)?"/ ||
                    (socket_active == "true" && /"systemd"/))) found=1
            }
            END { exit !found }
        ' <<< "$listeners"; then
            status=1
        fi
    fi
    if (( status != 0 )); then
        listener_failed=1
        log_err "未能恢复原 SSH 监听，已保留救援端口及 SELinux 标签。快照 ${snapshot}，事务状态 ${state}。"
    fi
    # Restore the saved unit and only undo rules created or removed in this transaction.
    if [[ -f "$state/firewalld-undo" ]]; then
        local scope action rule zone
        local -a flags
        while read -r scope action rule zone; do
            # If the old listener is unavailable, restore its firewall grants
            # but keep the rescue port grants and SELinux label in place.
            (( status == 0 )) || [[ "$action" == add ]] || continue
            flags=()
            [[ -z "$zone" ]] || flags+=("--zone=$zone")
            [[ "$scope" != permanent ]] || flags+=(--permanent)
            firewall-cmd "${flags[@]}" "--$action-$rule" || status=1
        done < <(tac "$state/firewalld-undo")
    fi
    if (( listener_failed != 0 )); then
        return "$status"
    fi
    if [[ -f "$state/firewalld-started" ]]; then
        systemctl stop firewalld || status=1
    fi
    if [[ -f "$state/offline-added" ]]; then
        local port offline_zone
        local -a offline_flags
        while read -r port offline_zone; do
            offline_flags=()
            [[ -z "$offline_zone" ]] || offline_flags+=("--zone=$offline_zone")
            firewall-offline-cmd "${offline_flags[@]}" --remove-port="$port/tcp" || status=1
        done < "$state/offline-added"
    fi
    if [[ -f "$state/firewalld-enabled" ]]; then
        systemctl disable firewalld || status=1
    fi
    if (( status == 0 )) && [[ -f "$state/selinux-added" ]]; then
        if os_selinux_remove_ssh_port "$(<"$state/selinux-added")"; then
            rm -f "$state/selinux-added"
        else
            status=1
        fi
    fi
    if [[ -f "$state/ufw-changed" && "$firewall" == active ]]; then
        if [[ "$(_ssh_tx_ufw_state)" == active ]]; then
            ufw reload || status=1
        else
            ufw --force enable || status=1
        fi
    fi
    if (( status != 0 )); then
        log_err "SSH 事务部分恢复失败，已保留快照 ${snapshot} 和状态 ${state}。"
        return "$status"
    fi
    _ssh_tx_disarm "$state"
}

_ssh_tx_track_directory() {
    local path="$1"
    [[ -n "${SSH_TX_DIR:-}" ]] || return 0
    if [[ -d "$path" && ! -L "$path" ]]; then
        stat -c $'%a\t%u\t%g\t%n' -- "$path" >> "$SSH_TX_DIR/directories"
    elif [[ ! -e "$path" && ! -L "$path" ]]; then
        backup_register_target "$path"
    fi
}

ssh_rollback_pending() (
    local ssh_tx_lock state
    [[ -e "$SSH_TRANSACTION_ROOT/lock" ]] || { log_info "没有待回滚的 SSH 事务。"; return 0; }
    exec {ssh_tx_lock}<"$SSH_TRANSACTION_ROOT/lock" || return 1
    flock -x "$ssh_tx_lock" || return 1
    local -a pending=("$SSH_TRANSACTION_ROOT"/transaction.*)
    state="${pending[0]}"
    if [[ ! -d "$state" ]]; then
        log_info "没有待回滚的 SSH 事务。"
        return 0
    fi
    _ssh_tx_rollback_locked "$state"
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    umask 077
    state="$1"
    if [[ -n "${2:-}" ]]; then
        # Opening both ends makes cancellation nonblocking even if either side exits.
        [[ -p "$state/cancel" ]] || exit 0
        exec {cancel}<>"$state/cancel" || exit 0
        if read -r -t "$2" -u "$cancel"; then
            exit 0
        fi
    fi
    exec {ssh_tx_lock}<"${state%/*}/lock" || exit 1
    flock "$ssh_tx_lock"
    # A simultaneous confirmation or foreground trap may already have resolved it.
    [[ -d "$state" ]] || exit 0
    source "${_SSH_TRANSACTION_HELPER%/*}/common.sh"
    source "${_SSH_TRANSACTION_HELPER%/*}/os_compat.sh"
    source "${_SSH_TRANSACTION_HELPER%/*}/backup.sh"
    _ssh_tx_rollback_locked "$state"
fi
