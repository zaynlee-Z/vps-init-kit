#!/usr/bin/env bash
# ==============================================================================
# lib/common.sh - 通用日志、交互输入、权限校验与幂等文件操作工具库
# ==============================================================================

# 防止重复加载
[[ -n "${_VPSKIT_COMMON_LOADED:-}" ]] && return 0
readonly _VPSKIT_COMMON_LOADED=1

# 颜色定义（非终端输出时自动降级为无色）
if [[ -t 1 ]]; then
    readonly C_RESET=$'\033[0m'
    readonly C_BOLD=$'\033[1m'
    readonly C_DIM=$'\033[2m'
    readonly C_RED=$'\033[31m'
    readonly C_GREEN=$'\033[32m'
    readonly C_YELLOW=$'\033[33m'
    readonly C_BLUE=$'\033[34m'
    readonly C_CYAN=$'\033[36m'
else
    readonly C_RESET=""
    readonly C_BOLD=""
    readonly C_DIM=""
    readonly C_RED=""
    readonly C_GREEN=""
    readonly C_YELLOW=""
    readonly C_BLUE=""
    readonly C_CYAN=""
fi

# 运行时日志文件
VPSKIT_LOG_FILE="${VPSKIT_LOG_FILE:-/var/log/vps-init-kit.log}"

_write_log_file() {
    local level="$1"
    shift
    local ts
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    if [[ -w "$(dirname "$VPSKIT_LOG_FILE")" ]] || [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        (umask 077; touch "$VPSKIT_LOG_FILE") 2>/dev/null || return 0
        chmod 0600 "$VPSKIT_LOG_FILE" 2>/dev/null || return 0
        if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            chown root:root "$VPSKIT_LOG_FILE" || return 0
        fi
        printf '[%s] [%s] %s\n' "$ts" "$level" "$*" >> "$VPSKIT_LOG_FILE" 2>/dev/null || true
    fi
}

log_info() {
    printf '%b[INFO]%b  %s\n' "$C_BLUE" "$C_RESET" "$*"
    _write_log_file "INFO" "$*"
}

log_ok() {
    printf '%b[ OK ]%b  %s\n' "$C_GREEN" "$C_RESET" "$*"
    _write_log_file "OK" "$*"
}

log_warn() {
    printf '%b[WARN]%b  %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2
    _write_log_file "WARN" "$*"
}

log_err() {
    printf '%b[ERR ]%b  %s\n' "$C_RED" "$C_RESET" "$*" >&2
    _write_log_file "ERROR" "$*"
}

log_step() {
    printf '\n%b%b==> %s%b\n' "$C_BOLD" "$C_CYAN" "$*" "$C_RESET"
    _write_log_file "STEP" "$*"
}

die() {
    log_err "$*"
    exit 1
}

# 校验 Root 权限
require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "此操作需要 root 权限，请使用 sudo bash vpskit.sh 或切换至 root 用户运行。"
    fi
}

# 安全读取终端输入（兼容管道调用场景）
prompt_input() {
    local prompt_text="$1"
    local default_val="${2:-}"
    local __result_var="$3"
    local input=""

    if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
        printf -v "$__result_var" '%s' "$default_val"
        return 0
    fi

    local display_prompt="$prompt_text"
    if [[ -n "$default_val" ]]; then
        display_prompt="${prompt_text} [${C_CYAN}${default_val}${C_RESET}]: "
    else
        display_prompt="${prompt_text}: "
    fi

    if [[ -t 0 ]]; then
        read -r -p "$display_prompt" input
    elif [[ -r /dev/tty ]]; then
        printf '%s' "$display_prompt" > /dev/tty
        read -r input < /dev/tty
    else
        input="$default_val"
    fi

    if [[ -z "$input" ]]; then
        input="$default_val"
    fi
    printf -v "$__result_var" '%s' "$input"
}

# 交互确认（返回 0=是，1=否）
prompt_confirm() {
    local prompt_text="$1"
    local default_ans="${2:-y}" # y 或 n
    local hint="[Y/n]"
    [[ "${default_ans,,}" == "n" ]] && hint="[y/N]"

    if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
        [[ "${default_ans,,}" == "y" ]] && return 0 || return 1
    fi

    local ans=""
    local full_prompt="${prompt_text} ${hint}: "
    if [[ -t 0 ]]; then
        read -r -p "$full_prompt" ans
    elif [[ -r /dev/tty ]]; then
        printf '%s' "$full_prompt" > /dev/tty
        read -r ans < /dev/tty
    else
        ans="$default_ans"
    fi

    ans="${ans:-$default_ans}"
    case "${ans,,}" in
        y|yes) return 0 ;;
        *)     return 1 ;;
    esac
}

# 高危操作确认：必须显式输入指定大写确认词（默认 YES，直接回车取消）
prompt_confirm_yes() {
    local prompt_text="$1"
    local confirm_word="${2:-YES}"
    if [[ "${NON_INTERACTIVE:-false}" == "true" ]]; then
        return 1
    fi
    local ans=""
    prompt_input "${prompt_text}（输入大写 ${confirm_word} 确认，回车取消）" "" ans
    [[ "$ans" == "$confirm_word" ]]
}

# 统一功能页头部（面包屑 + 首行说明注释 + 可选 CLI 提示）
ui_screen_header() {
    local breadcrumb="$1"
    local note="${2:-}"
    local cli_hint="${3:-}"
    echo ""
    printf '%b==> %s%b\n' "${C_BOLD}${C_CYAN}" "$breadcrumb" "$C_RESET"
    if [[ -n "$note" ]]; then
        printf '  %b说明: %s%b\n' "$C_DIM" "$note" "$C_RESET"
    fi
    if [[ -n "$cli_hint" ]]; then
        printf '  %b命令: %s%b\n' "$C_DIM" "$cli_hint" "$C_RESET"
    fi
    echo "  ------------------------------------------------------------------"
}

# 带锁等待与非交互参数的 APT 封装
apt_update_safe() {
    log_info "正在更新 APT 软件包索引..."
    DEBIAN_FRONTEND=noninteractive apt-get \
        -o DPkg::Lock::Timeout=120 \
        -o Acquire::Retries=3 \
        update -y
}

apt_install_safe() {
    DEBIAN_FRONTEND=noninteractive apt-get \
        -o DPkg::Lock::Timeout=120 \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" \
        install -y --no-install-recommends "$@"
}

apt_purge_safe() {
    DEBIAN_FRONTEND=noninteractive apt-get \
        -o DPkg::Lock::Timeout=120 \
        purge -y "$@"
}

# 幂等写入配置文件。内容相同默认返回 1，传入 --ok-if-unchanged 时返回成功。
write_file_idempotent() {
    local target_path="$1"
    local mode="${2:-0644}"
    local tmp_file
    tmp_file="$(mktemp)" || return 1

    cat > "$tmp_file" || { rm -f "$tmp_file"; return 1; }

    if [[ -f "$target_path" ]] && cmp -s "$tmp_file" "$target_path"; then
        rm -f "$tmp_file"
        chmod "$mode" "$target_path" || return 1
        log_info "配置无变化，跳过写入: ${target_path}"
        if [[ "${3:-}" == --ok-if-unchanged ]]; then
            return 0
        fi
        return 1
    fi

    # 若 backup_register_target 函数已加载，自动记录备份
    if declare -F backup_register_target >/dev/null 2>&1; then
        backup_register_target "$target_path" || { rm -f "$tmp_file"; return 1; }
    fi

    if [[ ! -d "$(dirname "$target_path")" ]]; then
        install -d -m 0755 "$(dirname "$target_path")" || { rm -f "$tmp_file"; return 1; }
    fi
    install -m "$mode" "$tmp_file" "$target_path" || { rm -f "$tmp_file"; return 1; }
    rm -f "$tmp_file"
    log_ok "已写入配置: ${target_path}"
    return 0
}

# 校验端口号合法性 (1~65535)
is_valid_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 ))
}
