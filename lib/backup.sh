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
    python3 "$_BACKUP_POLICY_PY" "$@"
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
    _backup_policy prune "${1:-${BACKUP_KEEP_SNAPSHOTS:-10}}" \
        "${2:-${BACKUP_KEEP_SRV_ARCHIVES:-3}}" "${3:-${BACKUP_KEEP_FILE_BAKS:-3}}" "${4:-false}"
}

# Empty snapshots use the same numbered preview and selection protocol.
backup_prune_empty_snapshots() {
    _backup_policy empty 0 0 0 false "${1:-}"
}


# 初始化本次会话的快照目录
backup_init_session() {
    local label="${1:-session}"
    install -d -m 0700 -o root -g root "${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}"
    if [[ -n "$CURRENT_BACKUP_DIR" && -d "$CURRENT_BACKUP_DIR" ]]; then
        return 0
    fi

    local ts
    ts="$(date '+%Y%m%d-%H%M%S')"
    CURRENT_BACKUP_DIR="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}/${ts}-${label}"
    install -d -m 0700 -o root -g root "$CURRENT_BACKUP_DIR" "$CURRENT_BACKUP_DIR/files"
    : > "$CURRENT_BACKUP_DIR/manifest.tsv"
    chmod 0600 "$CURRENT_BACKUP_DIR/manifest.tsv"
    log_info "已创建配置备份快照点: ${CURRENT_BACKUP_DIR}"
}

# 在修改/新建目标文件前注册备份（同一会话同一路径仅记录最初状态）
backup_register_target() {
    local target_path="$1"
    backup_init_session "auto"

    # 若已在当前快照 manifest 中登记过，绝不二次覆盖初始备份
    if awk -F'\t' -v p="$target_path" '$2 == p {found=1; exit} END {exit !found}' "$CURRENT_BACKUP_DIR/manifest.tsv" 2>/dev/null; then
        return 0
    fi

    if [[ -e "$target_path" || -L "$target_path" ]]; then
        local safe_name
        safe_name="$(printf '%s' "$target_path" | sed 's|^/||; s|/|__|g')"
        cp -a "$target_path" "$CURRENT_BACKUP_DIR/files/$safe_name"
        local original_mode="-" original_uid="-" original_gid="-"
        if [[ -f "$target_path" && ! -L "$target_path" ]]; then
            read -r original_mode original_uid original_gid < <(stat -c '%a %u %g' -- "$target_path")
            chmod 0600 "$CURRENT_BACKUP_DIR/files/$safe_name"
            chown root:root "$CURRENT_BACKUP_DIR/files/$safe_name"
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

    if [[ -z "$snap_dir" ]]; then
        if [[ -n "$CURRENT_BACKUP_DIR" ]] && _backup_is_snapshot_dir "$CURRENT_BACKUP_DIR"; then
            snap_dir="$CURRENT_BACKUP_DIR"
        elif [[ -d "$root_dir" ]]; then
            local candidate
            while IFS= read -r -d '' candidate; do
                if _backup_is_snapshot_dir "$candidate" && [[ -f "$candidate/manifest.tsv" ]]; then
                    snap_dir="$candidate"
                    break
                fi
            done < <(find "$root_dir" -mindepth 1 -maxdepth 1 -type d -print0 | sort -zr)
        fi
    fi

    if [[ -z "$snap_dir" || ! -f "$snap_dir/manifest.tsv" ]] || ! _backup_is_snapshot_dir "$snap_dir"; then
        log_err "未找到可用的备份快照目录。"
        return 1
    fi

    log_step "正在从快照回滚配置: ${snap_dir}"

    local state target_path backup_name original_mode original_uid original_gid
    while IFS=$'\t' read -r state target_path backup_name original_mode original_uid original_gid; do
        [[ -z "$state" ]] && continue
        case "$state" in
            EXISTS)
                if [[ -e "$snap_dir/files/$backup_name" || -L "$snap_dir/files/$backup_name" ]]; then
                    [[ -d "$(dirname "$target_path")" ]] || install -d -m 0755 "$(dirname "$target_path")"
                    cp -a "$snap_dir/files/$backup_name" "$target_path"
                    if [[ "${original_mode:-}" =~ ^[0-7]{1,4}$ && "${original_uid:-}" =~ ^[0-9]+$ && "${original_gid:-}" =~ ^[0-9]+$ ]]; then
                        chown "$original_uid:$original_gid" "$target_path"
                        chmod "$original_mode" "$target_path"
                    fi
                    log_ok "已恢复原文件: ${target_path}"
                fi
                ;;
            CREATED)
                if [[ -e "$target_path" || -L "$target_path" ]]; then
                    rm -rf "$target_path"
                    log_ok "已移除新增文件: ${target_path}"
                fi
                ;;
        esac
    done < "$snap_dir/manifest.tsv"

    # 回滚后自动刷新相关守护进程
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
        if command -v sshd >/dev/null 2>&1 && sshd -t 2>/dev/null; then
            systemctl reload-or-restart ssh 2>/dev/null || true
        fi
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            ufw reload >/dev/null 2>&1 || true
        fi
    fi

    log_ok "快照回滚执行完毕。"
}

# 配置快照、跨机归档和受管 .bak 文件分组展示。
backup_list_snapshots() {
    _backup_policy list
}
