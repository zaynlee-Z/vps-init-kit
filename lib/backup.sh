#!/usr/bin/env bash
# ==============================================================================
# lib/backup.sh - 配置快照备份与原子回滚引擎
# 记录两类变更：
#   EXISTS  - 修改前已存在的文件（回滚时恢复原文件及权限）
#   CREATED - 本次新创建的 Drop-in 文件（回滚时安全移除）
# ==============================================================================

[[ -n "${_VPSKIT_BACKUP_LOADED:-}" ]] && return 0
readonly _VPSKIT_BACKUP_LOADED=1

CURRENT_BACKUP_DIR=""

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
    install -d -m 0700 "$CURRENT_BACKUP_DIR" "$CURRENT_BACKUP_DIR/files"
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
        printf 'EXISTS\t%s\t%s\n' "$target_path" "$safe_name" >> "$CURRENT_BACKUP_DIR/manifest.tsv"
    else
        printf 'CREATED\t%s\t-\n' "$target_path" >> "$CURRENT_BACKUP_DIR/manifest.tsv"
    fi
}

# 根据指定快照目录执行回滚（默认回滚最新一次快照）
backup_restore_snapshot() {
    local snap_dir="${1:-}"
    local root_dir="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}"

    if [[ -z "$snap_dir" ]]; then
        if [[ -n "$CURRENT_BACKUP_DIR" && -d "$CURRENT_BACKUP_DIR" ]]; then
            snap_dir="$CURRENT_BACKUP_DIR"
        elif [[ -d "$root_dir" ]]; then
            snap_dir="$(find "$root_dir" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
        fi
    fi

    if [[ -z "$snap_dir" || ! -f "$snap_dir/manifest.tsv" ]]; then
        log_err "未找到可用的备份快照目录。"
        return 1
    fi

    log_step "正在从快照回滚配置: ${snap_dir}"

    local state target_path backup_name
    while IFS=$'\t' read -r state target_path backup_name; do
        [[ -z "$state" ]] && continue
        case "$state" in
            EXISTS)
                if [[ -e "$snap_dir/files/$backup_name" || -L "$snap_dir/files/$backup_name" ]]; then
                    [[ -d "$(dirname "$target_path")" ]] || install -d -m 0755 "$(dirname "$target_path")"
                    cp -a "$snap_dir/files/$backup_name" "$target_path"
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

# 列出历史快照
backup_list_snapshots() {
    local root_dir="${BACKUP_ROOT_DIR:-/var/backups/vps-init-kit}"
    if [[ ! -d "$root_dir" ]]; then
        log_info "当前尚无备份快照记录 (${root_dir})。"
        return 0
    fi
    local snaps=()
    mapfile -t snaps < <(find "$root_dir" -mindepth 1 -maxdepth 1 -type d | sort -r)
    if [[ "${#snaps[@]}" -eq 0 ]]; then
        log_info "当前尚无备份快照记录。"
        return 0
    fi
    log_info "可用备份快照列表（按时间倒序）："
    local i=1 s count
    for s in "${snaps[@]}"; do
        count="$(wc -l < "$s/manifest.tsv" 2>/dev/null || echo 0)"
        printf '  [%d] %s (%s 项变更记录)\n' "$i" "$s" "$count"
        ((i++))
    done
}
