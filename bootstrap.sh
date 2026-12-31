#!/usr/bin/env bash
# ==============================================================================
# bootstrap.sh - 远程一键拉取安装引导脚本
# 在新 VPS 上一条命令即可拉起：
#   sudo bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/zaynlee-Z/vps-init-kit/main/bootstrap.sh)'
# ==============================================================================
# 该函数也由 vpskit --self-update 调用。
bootstrap_check_checkout() {
    local target="$1" top dirty indexed ignored_config
    [[ -e "$target" || -L "$target" ]] || return 0
    if [[ -d "$target/.git" && ! -L "$target" && ! -L "$target/.git" ]] &&
        top="$(git -C "$target" rev-parse --show-toplevel 2>/dev/null)" &&
        [[ "$top" == "$target" ]] &&
        dirty="$(git -C "$target" status --porcelain --untracked-files=all --ignore-submodules=none)" &&
        indexed="$(git -C "$target" ls-files -v)" &&
        ignored_config="$(git -C "$target" ls-files --others --ignored --exclude-standard -- config)" &&
        [[ -z "$dirty" && -z "$ignored_config" && ! "$indexed" =~ (^|$'\n')[a-zS]' ' ]] &&
        { [[ ! -e "$target/config/local.conf" && ! -L "$target/config/local.conf" ]] ||
          git -C "$target" ls-files --error-unmatch config/local.conf >/dev/null 2>&1; }; then
        return 0
    fi
    printf '[ERR ] %s 不是可安全切换的干净 Git 安装。原目录已保留。\n' "$target" >&2
    printf '请先备份整个目录及 config/local.conf，在独立路径检出并验证新版，再手动迁移配置和切换命令链接。\n' >&2
    return 1
}

bootstrap_check_platform() {
    local release="${OS_RELEASE_FILE:-/etc/os-release}"
    if grep -Eq "^ID=[\"']?centos[\"']?$" "$release" &&
        grep -Eq "^VERSION_ID=[\"']?7([.][0-9]+)*[\"']?$" "$release"; then
        echo "[ERR ] CentOS 7 已 EOL，不支持原子发布。请升级到 EL 9/10、Debian 12/13 或 Ubuntu 22/24/26。" >&2
        return 1
    fi
}

bootstrap_sync_checkout() (
    bootstrap_check_platform || return 1
    local target="$1" repo="$2" branch="$3"
    local parent="${target%/*}" stage previous="" candidate deploy_lock
    local -a clone_opts=(--branch "$branch")
    exec {deploy_lock}<"$parent" || return 1
    flock -x "$deploy_lock" || return 1
    bootstrap_check_checkout "$target" || return 1
    if [[ -d "$target" ]]; then
        previous="$(git -C "$target" rev-parse --verify HEAD)" || return 1
    else
        clone_opts+=(--depth 1)
    fi

    stage="$(mktemp -d -- "${target}.prev.XXXXXXXX")" || return 1
    local keep_stage=false
    trap 'if [[ "$keep_stage" == false ]]; then rm -rf -- "$stage"; fi' EXIT
    git clone "${clone_opts[@]}" -- "$repo" "$stage" || return 1
    if [[ "$(git -C "$stage" symbolic-ref --short -q HEAD)" != "$branch" ]]; then
        printf '[ERR ] 候选检出不是目标分支 %s。原安装已保留。\n' "$branch" >&2
        return 1
    fi
    if [[ ! -f "$stage/vpskit.sh" || -L "$stage/vpskit.sh" ]] || ! bash -n "$stage/vpskit.sh"; then
        echo "[ERR ] 候选 vpskit.sh 缺失或语法检查失败，原安装已保留。" >&2
        return 1
    fi
    chmod 0700 "$stage" && chmod +x "$stage/vpskit.sh" || return 1
    bootstrap_check_checkout "$target" || return 1
    if [[ -n "$previous" ]]; then
        candidate="$(git -C "$stage" rev-parse HEAD)" || return 1
        if [[ "$(git -C "$target" rev-parse HEAD)" != "$previous" ]] ||
            ! git -C "$stage" merge-base --is-ancestor "$previous" HEAD; then
            echo "[ERR ] 当前版本无法快进到候选版本。请保留原安装并手动处理分支或本地提交。" >&2
            return 1
        fi
        if [[ "$previous" == "$candidate" && "$(git -C "$target" symbolic-ref --short -q HEAD)" == "$branch" ]]; then
            echo "[ OK ] 当前安装已是候选版本。"
            return 0
        fi
    fi

    # 单次 renameat2 发布，交换时旧安装留在同级 .prev 路径。
    # 进入发布阶段后保留候选路径，避免信号中断时清理到已交换的旧目录。
    keep_stage=true
    if ! python3 - "$stage" "$target" "${previous:+exchange}" <<'PYTHON'
import ctypes
import os
import sys

source, target, exchange = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
rename = libc.renameat2
rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
flags = 2 if exchange else 1  # RENAME_EXCHANGE or RENAME_NOREPLACE
if rename(-100, os.fsencode(source), -100, os.fsencode(target), flags):
    sys.exit(f"原子发布失败: {os.strerror(ctypes.get_errno())}")
PYTHON
    then
        printf '[ERR ] 原安装未切换。候选保留在 %s。\n' "$stage" >&2
        return 1
    fi
    [[ -z "$previous" ]] || printf '[ OK ] 升级前版本保留在 %s\n' "$stage"
)

bootstrap_main() {
    local repo="${VPSKIT_REPO:-https://github.com/zaynlee-Z/vps-init-kit.git}"
    local branch="${VPSKIT_BRANCH:-main}"
    local target="/opt/vps-init-kit"

    if [[ "$EUID" -ne 0 ]]; then
        echo "[ERR ] 请以 root 身份运行此引导脚本 (sudo bash bootstrap.sh)。" >&2
        return 1
    fi
    bootstrap_check_platform || return 1
    # 非 Git 目录直接拒绝，安装依赖前也不会改动该目录。
    if [[ -e "$target" || -L "$target" ]]; then
        bootstrap_check_checkout "$target" || return 1
    fi
    if ! command -v git >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 ||
        [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then
        echo "[INFO] 正在安装引导所需组件 (git, python3, ca-certificates)..."
        if command -v apt-get >/dev/null; then
            DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -y || return 1
            DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends git python3 ca-certificates || return 1
        elif command -v dnf >/dev/null; then
            dnf install -y git python3 ca-certificates || return 1
        else
            echo '[ERR ] 需要 apt-get 或 dnf。' >&2
            return 1
        fi
    fi
    # EL 9 ships Python 3.9 as its system interpreter. Keep it intact.
    if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' && command -v dnf >/dev/null; then
        [[ -x /usr/bin/python3.11 || -x /usr/bin/python3.12 ]] || dnf install -y python3.11 || return 1
    fi
    bootstrap_sync_checkout "$target" "$repo" "$branch" || return 1
    ln -sfnT "$target/vpskit.sh" /usr/local/bin/vpskit
    echo "[ OK ] 工具箱已就绪，正在启动 vpskit..."
    exec "$target/vpskit.sh" "$@"
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -Eeuo pipefail
    bootstrap_main "$@"
fi
