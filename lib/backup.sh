#!/usr/bin/env bash
# ==============================================================================
# lib/backup.sh - 配置快照备份与原子回滚引擎
# 记录两类变更：
#   EXISTS  - 修改前已存在的文件（回滚时恢复原文件及权限）
#   CREATED - 本次新创建的 Drop-in 文件（回滚时安全移除）
# ==============================================================================

[[ -n "${_VPSKIT_BACKUP_LOADED:-}" ]] && return 0
readonly _VPSKIT_BACKUP_LOADED=1

CURRENT_BACKUP_DIR="${CURRENT_BACKUP_DIR:-}"
VPSKIT_SCAN_ROOT="${VPSKIT_SCAN_ROOT:-/}"
VPSKIT_ROOT_HOME="${VPSKIT_ROOT_HOME:-/root}"
VPSKIT_TMP_DIRS="${VPSKIT_TMP_DIRS:-/tmp:/var/tmp}"
VPSKIT_VAR_BACKUPS="${VPSKIT_VAR_BACKUPS:-/var/backups}"
VPSKIT_VAR_LOG="${VPSKIT_VAR_LOG:-/var/log}"
VPSKIT_CPA_CONFIG="${VPSKIT_CPA_CONFIG:-/srv/data/cpa/config.yaml}"
_BACKUP_POLICY_PY="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/backup_policy.py"

_backup_is_snapshot_dir() {
    local dir resolved
    dir="$(realpath -ms -- "$1")" || return 1
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    resolved="$(realpath -e -- "$dir")" || return 1
    [[ "$(basename -- "$resolved")" != archives ]] || return 1
    [[ "$(basename -- "$dir")" =~ ^[0-9]{8}-[0-9]{6}- || -f "$dir/manifest.tsv" ]]
}

_backup_policy() (
    export VPSKIT_SCAN_ROOT VPSKIT_ROOT_HOME VPSKIT_TMP_DIRS VPSKIT_VAR_BACKUPS VPSKIT_VAR_LOG VPSKIT_CPA_CONFIG
    export CURRENT_BACKUP_DIR
    [[ -z "${TMPDIR:-}" ]] || export TMPDIR
    export BACKUP_ROOT_DIR="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}"
    export SRV_BACKUP_DIR="${SRV_BACKUP_DIR:-/var/backups/vps-init-kit/archives}"
    export BACKUP_KEEP_SNAPSHOTS="${BACKUP_KEEP_SNAPSHOTS:-10}"
    export BACKUP_KEEP_SRV_ARCHIVES="${BACKUP_KEEP_SRV_ARCHIVES:-3}"
    export BACKUP_KEEP_FILE_BAKS="${BACKUP_KEEP_FILE_BAKS:-3}"
    export BACKUP_KEEP_SYS_ROTATIONS="${BACKUP_KEEP_SYS_ROTATIONS:-1}"
    export NON_INTERACTIVE="${NON_INTERACTIVE:-false}"
    "${VPSKIT_PYTHON:-python3}" "$_BACKUP_POLICY_PY" "$@"
)

# This helper uses the same conservative mount/protected-path checks as pruning.
_backup_docker_mount_protected() {
    if _backup_policy protected "$1"; then
        return 0
    else
        local status=$?
        # Unknown Docker state is protected too (1 alone means unprotected).
        [[ "$status" != 1 ]]
    fi
}

backup_prune() {
    local mode=prune
    if declare -F host_is_managed_manifest >/dev/null && host_is_managed_manifest &&
        { ! cap_enabled srv || ! cap_enabled docker; }; then
        mode=prune-snapshots
    fi
    _backup_policy "$mode" "${1:-${BACKUP_KEEP_SNAPSHOTS:-10}}" \
        "${2:-${BACKUP_KEEP_SRV_ARCHIVES:-3}}" "${3:-${BACKUP_KEEP_FILE_BAKS:-3}}" "${4:-false}"
}

# Empty snapshots use the same numbered preview and selection protocol.
backup_prune_empty_snapshots() {
    _backup_policy empty 0 0 0 false "${1:-}"
}


# 初始化本次会话的快照目录
backup_init_session() {
    local label="${1:-session}"
    local root_dir="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}" ts snapshot
    if [[ -n "$CURRENT_BACKUP_DIR" ]]; then
        _backup_is_snapshot_dir "$CURRENT_BACKUP_DIR" &&
            [[ -f "$CURRENT_BACKUP_DIR/manifest.tsv" && ! -L "$CURRENT_BACKUP_DIR/manifest.tsv" &&
               -d "$CURRENT_BACKUP_DIR/files" && ! -L "$CURRENT_BACKUP_DIR/files" ]] || return 1
        return 0
    fi

    [[ "$label" =~ ^[[:alnum:]_.-]+$ ]] || return 1
    root_dir="$(realpath -ms -- "$root_dir")" || return 1
    [[ "$(realpath -m -- "$root_dir")" == "$root_dir" ]] || return 1
    install -d -m 0700 -o root -g root -- "$root_dir" || return 1
    ts="$(date '+%Y%m%d-%H%M%S')" || return 1
    snapshot="$(mktemp -d -- "${root_dir}/${ts}-${label}.XXXXXX")" || return 1
    _backup_is_snapshot_dir "$snapshot" && chmod 0700 "$snapshot" || return 1
    if ! (umask 077; mkdir -m 0700 -- "$snapshot/files" && : > "$snapshot/manifest.tsv" &&
        chmod 0600 "$snapshot/manifest.tsv"); then
        rm -f -- "$snapshot/manifest.tsv"
        rmdir -- "$snapshot/files" "$snapshot" 2>/dev/null || true
        return 1
    fi
    CURRENT_BACKUP_DIR="$snapshot"
    log_info "已创建配置备份快照点: ${CURRENT_BACKUP_DIR}"
}

# 在修改/新建目标文件前注册备份（同一会话同一路径仅记录最初状态）
backup_register_target() {
    local target_path="$1"
    backup_init_session "auto" || return 1

    # 若已在当前快照 manifest 中登记过，绝不二次覆盖初始备份
    if awk -F'\t' -v p="$target_path" '
        $2 == p || ($1 == "CREATED" && index(p, $2 "/") == 1) {found=1; exit}
        END {exit !found}
    ' "$CURRENT_BACKUP_DIR/manifest.tsv"; then
        return 0
    fi

    if [[ -e "$target_path" || -L "$target_path" ]]; then
        local safe_name
        safe_name="$(printf '%s' "$target_path" | sed 's|^/||; s|/|__|g')"
        cp -a -- "$target_path" "$CURRENT_BACKUP_DIR/files/$safe_name" || return 1
        local original_mode="-" original_uid="-" original_gid="-"
        if [[ -f "$target_path" && ! -L "$target_path" ]]; then
            read -r original_mode original_uid original_gid < <(stat -c '%a %u %g' -- "$target_path") || return 1
            chmod 0600 "$CURRENT_BACKUP_DIR/files/$safe_name" || return 1
            chown root:root "$CURRENT_BACKUP_DIR/files/$safe_name" || return 1
        fi
        printf 'EXISTS\t%s\t%s\t%s\t%s\t%s\n' "$target_path" "$safe_name" "$original_mode" "$original_uid" "$original_gid" >> "$CURRENT_BACKUP_DIR/manifest.tsv"
    else
        printf 'CREATED\t%s\t-\n' "$target_path" >> "$CURRENT_BACKUP_DIR/manifest.tsv"
    fi
}

# 根据指定快照目录执行回滚（默认回滚最新一次快照）
backup_restore_snapshot() {
    local snap_dir="${1:-}"
    local root_dir="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}"

    local restore_helper="${_BACKUP_POLICY_PY%/*}/backup_restore.py"
    local -a restore_args=()
    if [[ "${3:-}" == --keep-firewalld-zones ]]; then
        restore_args+=(--keep-firewalld-zones)
    fi

    if [[ -z "$snap_dir" ]]; then
        if [[ -n "$CURRENT_BACKUP_DIR" ]] && _backup_is_snapshot_dir "$CURRENT_BACKUP_DIR"; then
            snap_dir="$CURRENT_BACKUP_DIR"
        elif [[ -d "$root_dir" ]]; then
            local candidate
            while IFS= read -r -d '' candidate; do
                candidate="${candidate#*$'\t'}"
                if _backup_is_snapshot_dir "$candidate" &&
                    [[ -f "$candidate/manifest.tsv" && ! -L "$candidate/manifest.tsv" ]]; then
                    snap_dir="$candidate"
                    break
                fi
            done < <(find "$root_dir" -mindepth 1 -maxdepth 1 -type d -printf '%T@\t%p\0' | LC_ALL=C sort -z -nr)
        fi
    fi
    if [[ -z "$snap_dir" ]]; then
        log_err "未找到可用的备份快照目录。"
        return 1
    fi

    log_step "正在从快照回滚配置: ${snap_dir}"
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "$restore_helper" "$root_dir" "$snap_dir" "${restore_args[@]}" || return 1

    [[ "${2:-}" != --files-only ]] || return 0

    # 回滚后自动刷新相关守护进程
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
        if command -v sshd >/dev/null 2>&1 && sshd -t 2>/dev/null; then
            systemctl reload-or-restart "${SSH_SERVICE:-ssh.service}" 2>/dev/null || true
        fi
        if [[ "${FIREWALL_BACKEND:-ufw}" == firewalld ]]; then
            if grep -q $'\t/etc/firewalld/' "$snap_dir/manifest.tsv" && os_firewall_is_active; then
                firewall-cmd --reload || return 1
            fi
        elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            ufw reload >/dev/null 2>&1 || true
        fi
    fi

    log_ok "快照回滚执行完毕。"
}

# 配置快照、跨机归档和受管 .bak 文件分组展示。
backup_list_snapshots() {
    if declare -F host_is_managed_manifest >/dev/null && host_is_managed_manifest &&
        { ! cap_enabled srv || ! cap_enabled docker; }; then
        _backup_policy snapshots
    else
        _backup_policy list
    fi
}
