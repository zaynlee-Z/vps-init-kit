#!/usr/bin/env bash
# ==============================================================================
# vpskit.sh - Debian 13 (Trixie) VPS 模块化开荒与安全加固工具箱主入口
# 支持双模式：
#   1. 交互式向导菜单：直接运行 sudo ./vpskit.sh
#   2. 无头命令行模式：sudo ./vpskit.sh --all --ssh-port 22222 --pubkey-github <user>
# ==============================================================================
set -Eeuo pipefail

# 解析真实项目根目录（兼容 /usr/local/bin/vpskit 软链接调用）
_resolve_root_dir() {
    local src="${BASH_SOURCE[0]}"
    while [[ -L "$src" ]]; do
        local dir
        dir="$(cd -P "$(dirname "$src")" && pwd)"
        src="$(readlink "$src")"
        [[ "$src" != /* ]] && src="${dir}/${src}"
    done
    cd -P "$(dirname "$src")" && pwd
}

readonly VPSKIT_ROOT="$(_resolve_root_dir)"
readonly VPSKIT_VERSION="1.5.0"

# 优先加载本地私有覆盖配置（被 .gitignore 忽略，可安全存放 Token 等敏感参数）
if [[ -f "${VPSKIT_ROOT}/config/local.conf" ]]; then
    # shellcheck disable=SC1091
    source "${VPSKIT_ROOT}/config/local.conf"
fi
# 加载全局默认配置与核心函数库
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/config/defaults.conf"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/lib/common.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/lib/detect.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/lib/backup.sh"

# 加载业务模块
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/01-clean.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/02-base.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/03-docker.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/05-firewall.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/04-security.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/06-komari.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/07-srv-stacks.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/modules/99-status.sh"
source "${VPSKIT_ROOT}/modules/08-edge.sh"

# 全局异常捕获提示
_on_unexpected_error() {
    local exit_code="$?"
    local line_no="${1:-unknown}"
    log_err "执行在行号 ${line_no} 处异常退出 (退出码: ${exit_code})。请查看日志: ${VPSKIT_LOG_FILE}"
    if [[ -n "${CURRENT_BACKUP_DIR:-}" && -d "${CURRENT_BACKUP_DIR:-}" ]]; then
        log_warn "如需还原本次已变更的配置文件，可执行: sudo bash ${VPSKIT_ROOT}/vpskit.sh --rollback ${CURRENT_BACKUP_DIR}"
    fi
    exit "$exit_code"
}
trap '_on_unexpected_error $LINENO' ERR

# CLI 参数状态变量
ACTION_MODE=""
TARGET_MODULE=""
ROLLBACK_TARGET=""
DOCKER_PORT_SPEC=""
UNBAN_TARGET=""
NON_INTERACTIVE="false"
SKIP_SSH_CONFIRM="false"
FORCE_OS="false"
SYNC_SRV_TEMPLATES="false"

CLI_SSH_PORT=""
CLI_PUBKEY=""
CLI_PUBKEY_GITHUB=""
CLI_CREATE_USER=""
CLI_SSH_USER=""
CLI_SSH_MANAGE_USER=""
CLI_SSH_PASSWORD_LOCK="false"
CLI_PERMIT_ROOT=""
CLI_TIMEZONE=""
CLI_SWAP_MB=""
CLI_DOCKER_MIRROR=""
CLI_KOMARI_ENDPOINT=""
CLI_KOMARI_TOKEN=""
CLI_KOMARI_DISABLE_WEB_SSH=""
CLI_KOMARI_IGNORE_CERT=""
CLI_SRV_DOMAIN=""
CLI_SUI_ADMIN=""
CLI_SUI_SUB_PATH=""
CLI_N100_TS_IP=""
CLI_BACKUP_SRV_PATH=""
CLI_RESTORE_SRV_PATH=""
CLI_EXCLUDE_CPA_ARCHIVE="false"
CLI_BACKUP_ENCRYPT="false"
CLI_BACKUP_KEEP_SNAPSHOTS=""
CLI_BACKUP_KEEP_SRV_ARCHIVES=""
CLI_DRY_RUN="false"
CLI_NPM_REBUILD="false"
CLI_LIVE_SOURCES=""
CLI_LIVE_IP=""
CLI_LIVE_DENY_ONLY="false"
CLI_LIVE_RAW="false"
CLI_LIVE_NO_COLOR="false"

show_help() {
    cat <<EOF
vps-init-kit v${VPSKIT_VERSION} — Debian 13 (Trixie) 模块化 VPS 开荒与安全加固工具箱

用法:
  sudo ./vpskit.sh                          进入交互式可视化菜单（推荐首次开荒使用）
  sudo ./vpskit.sh [动作选项] [参数选项]    命令行直接执行指定流程

动作选项:
  --all                                     一键顺序执行完整开荒全流程 (01->02->03->04+05->06->99)
  --edge-render [--root DIR] [--config JSON]  只渲染边缘组件，可在空目录预览
  --edge-restore | --sync-drop | --sync-whitelist
  --edge-migrate [--commit] | --edge-rollback [--finish | --force]
  --edge-probe | --edge-check-ports | --edge-check-logs
                                              C2 候选探针、容器端口与脱敏日志覆盖核验
  --site list | add HOST [--role api|sub|status] | del HOST
                                              登记 NPMplus 域名日志分类与封禁策略
  --wl <list|add|del> ...                     管理手工白名单并自动校验同步生效
  --bl <list|add|del|sync|suggest|auto> ...   管理手工黑名单、高危 /24 建议与每天定时自动拉黑（内核 prerouting 静默丢弃）
  --geo <list|allow-only|deny|allow|reset>    管理地区放行/封禁策略并自动校验同步生效
  --edge-audit | --edge-bans | --edge-unban [self|<IP>|all]
                                              独立运行态审计、按集合查封禁与解封
  --edge-upgrade                              在线运行态无损升级 nftables 封禁集与 Fail2ban 规则 (如接入 Reality 防扫描)
  --diagnose [self|<IP>] | --edge-diagnose [self|<IP>]
                                              一键排查 451 地区拒绝/444 断连/DROP 超时与五层 IP 拦截诊断
  --anomalies [--hours 24] [--top 20]         查看近 24 小时全链路异常访问全景统计（SSH/NPM/TLS/UFW/Reality/高危 /24）
  --init-srv                                初始化 /srv 企业级容器编排目录树、随机高位端口与独立 Stack (不自动拉起容器)
  --sync-srv-templates                      配合 --init-srv 使用：先快照备份旧 compose.yaml 再同步仓库最新标准模板
  --backup-srv [output.tar.gz]              脱敏打包 /srv/{stacks,data,ops} 供跨机迁移（强制 0600，支持 --encrypt / --exclude-cpa-archive）
  --restore-srv <archive>                   从跨机备份恢复 /srv，自动保留 UID/GID、锁定 0600 权限并更新 DERP_HOST 与防火墙规则
  --edge-init-from-srv                      向导：自动探测主机公网网卡/IP 与 /srv/ops/ports.env 生成 edge.json 并安装 systemd 单元
  --cpa-plugins                             宿主机安全拉取、SHA256 强校验并只读锁定 03-cpa 全套原生 .so 插件与归档器
  -m, --module <name>                       单独运行指定模块:
                                              clean | base | docker | security | firewall | komari | srv | edge | status | audit
  --bans                                    封禁雷达：查看当前被封禁 IP、具体触发的网站域名与拦截原因分析
  --unban [self|<IP>|all]                   一键解封 IP（默认或不填参数等同于 self，自动解封你当前 SSH 登录的本机 IP）
  --npm-reset-pw                            自动查询 NPMplus 管理员邮箱并无痕重置密码（可选同时关闭 2FA）
  --npm-repair [--rebuild]                  NPMplus 异常自愈：清理残留 Socket 并重启（--rebuild 重建边缘加固镜像并同步策略）
  --live [sources] [--ip IP] [--deny-only] [--raw]
                                            实时入站请求监控：从进入时刻起捕获 ssh/npm/sui/f2b/fw/cpa/derp 等新事件
  --passwd-root                            交互式修改 root 密码（su - 使用，SSH 公钥认证不变）
  --passwd-ssh-user [username] [--lock]      设置/修改/锁定本地密码（默认受管 SSH 用户）
  --rename-ssh-user <username>              安全重命名或切换 SSH 专用用户
  --ssh-user-manage                        SSH 用户与密码管理菜单
  --audit                                   运行深度安全与 /srv 架构合规审计（检测野生监听进程、双栈防绕过、权限与内网 IP）
  --allow-docker-port <port[/tcp|/udp]>     通过 UFW 放行 Docker 容器内部目标端口公网访问 (如 80/tcp)
  --deny-docker-port <port[/tcp|/udp]>      撤销 Docker 容器内部目标端口公网访问放行
  --list-backups                            查看快照、归档、.bak 与留存配额
  --prune-backups                           扫描并编号确认清理；--yes 仅清理 safe 项
  --keep <N>                               配合 --prune-backups：保留 N 个配置快照
  --keep-archives <M>                      配合 --prune-backups：保留 M 个 /srv 归档
  --dry-run                                配合 --prune-backups：仅打印清理清单
  --rollback [snapshot_dir]                 回滚配置快照（不填路径则回滚最新一次快照）
  --install-cli                             将工具箱安装至 /opt/vps-init-kit 并注册全局命令 'vpskit'
  -h, --help                                显示本帮助信息

参数选项:
  --ssh-port <1-65535>                      指定新的 SSH 端口 (默认: ${DEFAULT_SSH_PORT})
  --pubkey "<ssh-ed25519 ...>"              直接传入 SSH 公钥字符串
  --pubkey-github <username>                从 https://github.com/<username>.keys 自动拉取公钥
  --ssh-user <username>                     专用 SSH 用户 (默认: ${DEFAULT_SSH_USER})，仅可通过 su - 提权
  --create-user <username>                  --ssh-user 的兼容别名
  --ssh-logs                                查看 SSH 连接、拒绝探测与 su/sudo 日志
  --permit-root <prohibit-password|no>      Root SSH 登录策略 (默认: ${PERMIT_ROOT_LOGIN})
  --timezone <TZ>                           按需修改系统时区（默认不改，保留系统当前默认时区）
  --swap-mb <MB>                            强制指定要创建的 Swap 大小 (单位 MB，0 表示不创建)
  --docker-mirror <auto|official|cn>        Docker 软件源模式 (默认: auto 自动探测国内外)
  --komari-endpoint <https://...>           Komari 主控面板地址（传入后自动部署 Komari Zig Agent）
  --komari-token <TOKEN>                    Komari 节点鉴权 Token
  --komari-enable-web-ssh                   允许 Komari 探针开启 Web SSH（默认自动禁用以保证安全）
  --komari-ignore-cert                      允许 Komari 探针忽略自签名/不安全证书
  --srv-domain <example.com>                预渲染 /srv Nginx 与 s-ui 片段所用的主域名
  --sui-admin <username>                    预渲染 s-ui 管理域单账号放行规则所用的唯一管理员用户名
  --sui-sub-path </sub/>                    预渲染订阅防扫片段所用的订阅路径前缀 (默认: /sub/)
  --n100-ts-ip <100.x.y.z>                  预渲染 N100 Prometheus 跨节点采集只读白名单的 Tailscale IP
  --exclude-cpa-archive                     配合 --backup-srv 使用：排除大体积 03-cpa 会话归档库 (archive.sqlite*)
  --encrypt                                 配合 --backup-srv 使用：使用 GPG AES-256 对称密码加密归档包
  -y, --yes, --non-interactive              非交互模式运行（使用默认值/CLI参数）
  --skip-ssh-confirm                        跳过改 SSH 端口后的人工新窗口确认门禁（仅限确信安全组已放行时使用）
  --force-os                                在非 Debian 13 (trixie) 系统上强制放行运行

示例:
  # 交互式开荒（最安全直观）
  sudo ./vpskit.sh

  # 半自动开荒 + 接入 Komari Zig Agent（保持系统默认时区，最后一步人工新窗口验证 SSH）
  sudo ./vpskit.sh --all --ssh-port 22222 --pubkey-github yourname \\
    --komari-endpoint https://status.example.com --komari-token <TOKEN>

  # 单独接入或更新 Komari Zig Agent
  sudo vpskit -m komari --komari-endpoint https://status.example.com --komari-token <TOKEN>
EOF
}

parse_args() {
    local prune_requested=false action_count=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --all|--init-srv|--backup-srv|--restore-srv|--bans|--unban|--npm-reset-pw|--npm-repair|--npm-fix|--live|--live-inbound|--watch-inbound|--cpa-plugins|--cpa-sync-plugins|--audit|-m|--module|--allow-docker-port|--deny-docker-port|--list-backups|--rollback|--install-cli|--passwd-root|--passwd-ssh-user|--rename-ssh-user|--ssh-user-manage|--ssh-logs|--prune-backups)
                action_count=$((action_count + 1)) ;;
        esac
        case "$1" in
            --prune-backups)
                ACTION_MODE="prune-backups"
                prune_requested=true
                shift
                ;;
            --keep|--keep-archives)
                [[ "${2:-}" =~ ^[0-9]+$ ]] || die "$1 需要非负整数"
                if [[ "$1" == --keep ]]; then
                    CLI_BACKUP_KEEP_SNAPSHOTS="$2"
                else
                    CLI_BACKUP_KEEP_SRV_ARCHIVES="$2"
                fi
                shift 2
                ;;
            --dry-run)
                CLI_DRY_RUN="true"
                shift
                ;;
            --all)
                ACTION_MODE="all"
                shift
                ;;
            --init-srv)
                ACTION_MODE="module"
                TARGET_MODULE="srv"
                shift
                ;;
            --sync-srv-templates)
                SYNC_SRV_TEMPLATES="true"
                shift
                ;;
            --backup-srv)
                ACTION_MODE="backup-srv"
                if [[ $# -gt 1 && "${2:-}" != --* ]]; then
                    CLI_BACKUP_SRV_PATH="$2"
                    shift 2
                else
                    shift
                fi
                ;;
            --restore-srv)
                ACTION_MODE="restore-srv"
                CLI_RESTORE_SRV_PATH="${2:-}"
                [[ -z "$CLI_RESTORE_SRV_PATH" ]] && die "--restore-srv 需要指定备份归档路径"
                shift 2
                ;;
            --exclude-cpa-archive)
                CLI_EXCLUDE_CPA_ARCHIVE="true"
                shift
                ;;
            --encrypt)
                CLI_BACKUP_ENCRYPT="true"
                shift
                ;;
            --bans)
                ACTION_MODE="bans"
                shift
                ;;
            --unban)
                ACTION_MODE="unban"
                if [[ $# -gt 1 && "${2:-}" != --* ]]; then
                    UNBAN_TARGET="$2"
                    shift 2
                else
                    UNBAN_TARGET="self"
                    shift
                fi
                ;;
            --npm-reset-pw)
                ACTION_MODE="npm-reset-pw"
                shift
                ;;
            --npm-repair|--npm-fix)
                ACTION_MODE="npm-repair"
                shift
                ;;
            --rebuild)
                CLI_NPM_REBUILD="true"
                shift
                ;;
            --live|--live-inbound|--watch-inbound)
                ACTION_MODE="live-inbound"
                if [[ $# -gt 1 && "${2:-}" != -* ]]; then
                    CLI_LIVE_SOURCES="$2"
                    shift 2
                else
                    shift
                fi
                ;;
            --sources)
                CLI_LIVE_SOURCES="${2:-}"
                [[ -n "$CLI_LIVE_SOURCES" && "$CLI_LIVE_SOURCES" != -* ]] || die "--sources 需要指定监控来源列表 (如 ssh,npm,sui 或 all)"
                shift 2
                ;;
            --ip)
                CLI_LIVE_IP="${2:-}"
                [[ -n "$CLI_LIVE_IP" && "$CLI_LIVE_IP" != -* ]] || die "--ip 需要指定目标 IP 或关键字"
                shift 2
                ;;
            --deny-only)
                CLI_LIVE_DENY_ONLY="true"
                shift
                ;;
            --raw)
                CLI_LIVE_RAW="true"
                shift
                ;;
            --no-color)
                CLI_LIVE_NO_COLOR="true"
                shift
                ;;
            --cpa-plugins|--cpa-sync-plugins)
                ACTION_MODE="cpa-plugins"
                shift
                ;;
            --audit)
                ACTION_MODE="audit"
                shift
                ;;
            -m|--module)
                ACTION_MODE="module"
                TARGET_MODULE="${2:-}"
                [[ -z "$TARGET_MODULE" ]] && die "--module 需要指定模块名称 (clean|base|docker|security|firewall|komari|srv|edge|status|audit)"
                shift 2
                ;;
            --allow-docker-port)
                ACTION_MODE="allow-docker-port"
                DOCKER_PORT_SPEC="${2:-}"
                [[ -z "$DOCKER_PORT_SPEC" ]] && die "--allow-docker-port 需要指定端口 (如 80/tcp)"
                shift 2
                ;;
            --deny-docker-port)
                ACTION_MODE="deny-docker-port"
                DOCKER_PORT_SPEC="${2:-}"
                [[ -z "$DOCKER_PORT_SPEC" ]] && die "--deny-docker-port 需要指定端口 (如 80/tcp)"
                shift 2
                ;;
            --list-backups)
                ACTION_MODE="list-backups"
                shift
                ;;
            --rollback)
                ACTION_MODE="rollback"
                if [[ $# -gt 1 && "${2:-}" != --* ]]; then
                    ROLLBACK_TARGET="$2"
                    shift 2
                else
                    shift
                fi
                ;;
            --install-cli)
                ACTION_MODE="install-cli"
                shift
                ;;
            --ssh-port)
                CLI_SSH_PORT="${2:-}"
                shift 2
                ;;
            --pubkey)
                CLI_PUBKEY="${2:-}"
                shift 2
                ;;
            --pubkey-github)
                CLI_PUBKEY_GITHUB="${2:-}"
                shift 2
                ;;
            --passwd-root)
                ACTION_MODE="passwd-root"
                shift
                ;;
            --passwd-ssh-user)
                ACTION_MODE="passwd-ssh-user"
                CLI_SSH_MANAGE_USER=""
                if [[ $# -gt 1 && "$2" != -* ]]; then
                    CLI_SSH_MANAGE_USER="$2"
                    shift 2
                else
                    shift
                fi
                ;;
            --lock)
                CLI_SSH_PASSWORD_LOCK="true"
                shift
                ;;
            --rename-ssh-user)
                ACTION_MODE="rename-ssh-user"
                CLI_SSH_MANAGE_USER="${2:-}"
                [[ -n "$CLI_SSH_MANAGE_USER" && "$CLI_SSH_MANAGE_USER" != -* ]] || die "--rename-ssh-user 需要指定用户名"
                shift 2
                ;;
            --ssh-user-manage)
                ACTION_MODE="ssh-user-manage"
                shift
                ;;
            --ssh-logs)
                ACTION_MODE="ssh-logs"
                shift
                ;;
            --ssh-user)
                CLI_SSH_USER="${2:-}"
                [[ -n "$CLI_SSH_USER" && "$CLI_SSH_USER" != --* ]] || die "--ssh-user 需要指定用户名"
                shift 2
                ;;
            --create-user)
                CLI_CREATE_USER="${2:-}"
                [[ -n "$CLI_CREATE_USER" && "$CLI_CREATE_USER" != --* ]] || die "--create-user 需要指定用户名"
                shift 2
                ;;
            --permit-root)
                CLI_PERMIT_ROOT="${2:-}"
                shift 2
                ;;
            --timezone)
                CLI_TIMEZONE="${2:-}"
                shift 2
                ;;
            --swap-mb)
                CLI_SWAP_MB="${2:-}"
                shift 2
                ;;
            --docker-mirror)
                CLI_DOCKER_MIRROR="${2:-}"
                shift 2
                ;;
            --komari-endpoint)
                CLI_KOMARI_ENDPOINT="${2:-}"
                shift 2
                ;;
            --komari-token)
                CLI_KOMARI_TOKEN="${2:-}"
                shift 2
                ;;
            --komari-enable-web-ssh)
                CLI_KOMARI_DISABLE_WEB_SSH="false"
                shift
                ;;
            --komari-ignore-cert)
                CLI_KOMARI_IGNORE_CERT="true"
                shift
                ;;
            --srv-domain)
                CLI_SRV_DOMAIN="${2:-}"
                shift 2
                ;;
            --sui-admin)
                CLI_SUI_ADMIN="${2:-}"
                shift 2
                ;;
            --sui-sub-path)
                CLI_SUI_SUB_PATH="${2:-}"
                shift 2
                ;;
            --n100-ts-ip)
                CLI_N100_TS_IP="${2:-}"
                shift 2
                ;;
            -y|--yes|--non-interactive)
                NON_INTERACTIVE="true"
                shift
                ;;
            --skip-ssh-confirm)
                SKIP_SSH_CONFIRM="true"
                shift
                ;;
            --force-os)
                FORCE_OS="true"
                shift
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                die "未知参数: $1（请使用 --help 查看支持的选项）"
                ;;
        esac
    done
    if [[ "$prune_requested" == true && "$action_count" -ne 1 ]]; then
        die "--prune-backups 不可与其他操作模式混用"
    fi
    if [[ -n "$CLI_BACKUP_KEEP_SNAPSHOTS$CLI_BACKUP_KEEP_SRV_ARCHIVES" || "$CLI_DRY_RUN" == true ]] && [[ "$ACTION_MODE" != prune-backups ]]; then
        die "--keep / --keep-archives / --dry-run 仅用于 --prune-backups"
    fi
    if [[ "$CLI_SSH_PASSWORD_LOCK" == true && "$ACTION_MODE" != passwd-ssh-user ]]; then
        die "--lock 仅用于 --passwd-ssh-user"
    fi
    if [[ "$CLI_NPM_REBUILD" == true && "$ACTION_MODE" != npm-repair ]]; then
        die "--rebuild 仅用于 --npm-repair"
    fi
    if [[ -n "$CLI_LIVE_SOURCES$CLI_LIVE_IP" || "$CLI_LIVE_DENY_ONLY" == true || "$CLI_LIVE_RAW" == true || "$CLI_LIVE_NO_COLOR" == true ]] && [[ "$ACTION_MODE" != live-inbound ]]; then
        die "--sources / --ip / --deny-only / --raw / --no-color 仅用于 --live"
    fi
}

# 一键标准开荒全流程（使用统一会话快照点，支持整体回滚）
run_full_init() {
    require_root
    run_all_detections
    backup_init_session "full-init"

    log_info "即将开始 Debian 13 标准开荒全流程（保守清理 -> 基础环境/BBR/Swap -> Docker -> SSH & UFW/Fail2ban -> Komari Zig Agent）"
    run_module_clean
    run_module_base
    run_module_docker
    # 模块 04 内部已协同调度模块 05（先开 UFW 新旧端口 -> 重载 SSH -> 新终端门禁验证 -> 撤旧端口 & 启 Fail2ban）
    run_module_security "true"
    run_module_komari_init
    run_module_status
    log_ok "恭喜！Debian 13 VPS 一键开荒与满配安全加固已全部完成。"
}

# 安装全局命令 vpskit
install_global_cli() {
    require_root
    local target_dir="/opt/vps-init-kit"
    if [[ "$VPSKIT_ROOT" != "$target_dir" ]]; then
        install -d -m 0700 -o root -g root "$target_dir"
        cp -a "${VPSKIT_ROOT}/." "$target_dir/"
    fi
    chown root:root "$target_dir"
    chmod 0700 "$target_dir"
    chmod +x "${target_dir}/vpskit.sh"
    ln -sfn "${target_dir}/vpskit.sh" /usr/local/bin/vpskit
    log_ok "已安装至 ${target_dir}，现在你可以在任意位置直接输入 'sudo vpskit' 启动工具箱！"
}

# 检测本机是否已完成过开荒/加固初始化（用于主菜单防误触二次确认）
_vpskit_is_initialized() {
    [[ -f /etc/ssh/sshd_config.d/00-vpskit-hardening.conf ]] \
        || [[ -f /srv/ops/ports.env ]] \
        || [[ -e /srv/ops/edge-runtime/state/enabled ]]
}

# 交互式主菜单高影响操作防呆确认
_confirm_interactive_system_action() {
    local label="$1"
    local require_yes_word="${2:-false}"
    if _vpskit_is_initialized; then
        log_warn "检测到本机已完成初始化；重新执行「${label}」可能触发 Docker 重启、UFW/Fail2ban 重载或 SSH 配置变更。"
        if [[ "$require_yes_word" == "true" ]]; then
            local confirm_word=""
            prompt_input "如确需继续执行，请输入大写 YES（直接回车取消）" "" confirm_word
            if [[ "$confirm_word" != "YES" ]]; then
                log_info "已取消「${label}」。"
                return 1
            fi
            return 0
        fi
        if ! prompt_confirm "确认仍要执行「${label}」吗？" "n"; then
            log_info "已取消「${label}」。"
            return 1
        fi
        return 0
    fi
    if [[ "$require_yes_word" == "true" ]]; then
        if ! prompt_confirm "确认开始执行「${label}」吗？" "n"; then
            log_info "已取消「${label}」。"
            return 1
        fi
    fi
    return 0
}

# 交互式 TUI 主菜单
run_interactive_menu() {
    require_root
    detect_os
    detect_virt

    while true; do
        detect_ssh_state
        echo ""
        printf '%b╔══════════════════════════════════════════════════════════════════╗%b\n' "$C_CYAN" "$C_RESET"
        printf '%b║     vps-init-kit v%-6s | Debian 13 (Trixie) 开荒与安全工具箱   ║%b\n' "$C_CYAN" "$VPSKIT_VERSION" "$C_RESET"
        printf '%b╠══════════════════════════════════════════════════════════════════╣%b\n' "$C_CYAN" "$C_RESET"
        printf '║  系统: %-18s 架构: %-8s 虚拟化: %-15s ║\n' "${OS_ID}-${OS_VERSION_ID}" "$CPU_ARCH" "$VIRT_TYPE"
        printf '║  当前 SSH 端口: %-9s                                        ║\n' "$CURRENT_SSH_PORT"
        printf '%b╚══════════════════════════════════════════════════════════════════╝%b\n' "$C_CYAN" "$C_RESET"
        echo ""
        printf '  %b[1]%b 一键标准开荒全流程 %b(推荐新机首次执行: 01 -> 02 -> 03 -> 04+05 -> 06)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        echo "  ------------------------------------------------------------------"
        printf '  %b[2]%b 保守安全清理与日志限额 %b(01-clean: 保留 cloud-init 与系统服务)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[3]%b 必备工具与底层调优     %b(02-base: vim/git/wget + NTP + BBR + Swap)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[4]%b 安装最新稳定版 Docker  %b(03-docker: 官方 deb822 源 + 日志防撑盘)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[5]%b SSH 密钥与端口安全加固 %b(04-security: 禁密码 + 防重置 + 零失联门禁)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[6]%b UFW 防火墙与 Fail2ban  %b(05-firewall: DOCKER-USER 防绕过 + systemd 封禁)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[7]%b Komari + Zig Agent 探针 %b(06-komari: 约 1.2MB 内存探针接入 / 主控部署)%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[8]%b 初始化 /srv 容器编排栈  %b(07-srv: 00~08 独立目录 + 双救援白名单 + WARP 隔离)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[m]%b /srv 跨机打包迁移与恢复 %b(--backup-srv / --restore-srv: 0600脱敏打包 + GPG加密)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[e]%b 公网边缘防护与黑白名单  %b(08-edge: 地区 451 / 白名单放行 / DROP 情报 / 边缘审计)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        echo "  ------------------------------------------------------------------"
        printf '  %b[b]%b 封禁雷达与一键解封      %b(查被封 IP 命中站点/原因 + 一键解封自己)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[d]%b 异常请求排障与 IP 诊断  %b(--diagnose: 查 451 地区限制 / 444 断连 / DROP 超时)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[a]%b 深度安全与架构合规审计  %b(--audit: 野生端口/双栈防绕过/0600 权限巡检)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[n]%b NPMplus 自愈修复与密码重置 %b(--npm-repair / --npm-reset-pw)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[v]%b 实时入站请求监控        %b(--live: 从进入起实时看 ssh/npm/sui/f2b/fw/cpa 等)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[c]%b CPA 只读插件同步与校验  %b(--cpa-plugins: SHA256 强校验拉取并锁死 root:20030)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[w]%b 网站域名防护            %b(查看、添加或移除 NPMplus 域名)%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[p]%b 端口放行与撤销          %b(UFW 规则 / Docker 端口映射)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[u]%b SSH 用户与密码管理    %b(--ssh-user-manage / --passwd-root / --rename-ssh-user)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[l]%b SSH 连接与提权日志    %b(--ssh-logs: 密钥指纹/失败探测/su/wtmpdb)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[9]%b 查看服务器全景状态看板  %b(99-status)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[r]%b 备份规范、快照管理与系统清理  %b(backup & rollback)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[i]%b 注册全局快捷命令 (vpskit)%b(/usr/local/bin/vpskit)%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[0]%b 退出工具箱\n' "$C_RED" "$C_RESET"
        echo ""

        local choice=""
        prompt_input "请输入菜单编号 (直接回车不执行，输入 0 退出)" "" choice
        CURRENT_BACKUP_DIR=""
        [[ -z "$choice" ]] && continue

        case "$choice" in
            1) _confirm_interactive_system_action "一键标准开荒全流程" "true" && run_full_init ;;
            2) run_module_clean ;;
            3) run_module_base ;;
            4) _confirm_interactive_system_action "安装/重配 Docker" && run_module_docker ;;
            5) _confirm_interactive_system_action "SSH 密钥与端口安全加固" && run_module_security "true" ;;
            6) _confirm_interactive_system_action "UFW 防火墙与 Fail2ban" && run_module_firewall ;;
            7) run_module_komari ;;
            8|s|S) run_module_srv_stacks ;;
            m|M)
                echo ""
                echo "  [1] 打包备份本机 /srv 数据与配置 (--backup-srv)"
                echo "  [2] 从跨机备份归档恢复 /srv     (--restore-srv)"
                echo "  [0] 返回主菜单"
                local m_choice=""
                prompt_input "请选择 /srv 迁移操作" "0" m_choice
                case "$m_choice" in
                    1) srv_backup_archive ;;
                    2) srv_restore_archive ;;
                    *) ;;
                esac
                ;;
            e|E|08) run_module_edge_menu ;;
            b|B) firewall_bans_interactive_menu ;;
            d|D) edge_menu_troubleshoot ;;
            a|A) run_module_security_audit ;;
            n|N) srv_npmplus_menu ;;
            v|V) live_inbound_menu ;;
            c|C) srv_cpa_sync_plugins ;;
            w|W) edge_menu_sites ;;
            p|P) firewall_manage_docker_ports_menu ;;
            u|U) ssh_manage_users_menu ;;
            l|L) ssh_show_connection_logs ;;
            9) run_module_status ;;
            r|R)
                backup_policy_menu
                ;;
            i|I) install_global_cli ;;
            0|q|Q)
                log_info "已退出 vps-init-kit。"
                exit 0
                ;;
            *)
                log_warn "无效选项: ${choice}"
                ;;
        esac
    done
}

backup_policy_menu() {
    local choice
    while true; do
        echo "备份规范、快照管理与系统清理 (docs/backup-policy.md)"
        echo "  [1] 查看快照、归档与留存配额 (--list-backups)"
        echo "  [2] 扫描并列表确认清理 (工具快照 + 系统冗余 + 根目录异常)"
        echo "  [3] 仅预览清理清单 (--prune-backups --dry-run)"
        echo "  [4] 回滚配置快照 (--rollback)"
        echo "  [0] 返回主菜单"
        read -r -p "请选择: " choice || return 0
        case "$choice" in
            1) backup_list_snapshots ;;
            2) backup_prune ;;
            3) backup_prune "" "" "" true ;;
            4)
                backup_list_snapshots
                if prompt_confirm "是否立即回滚最新一次配置快照？" "n"; then
                    backup_restore_snapshot ""
                fi
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${choice}" ;;
        esac
    done
}

main() {
    case "${1:-}" in
        --diagnose)
            trap - ERR
            shift
            edge_cli --edge-diagnose "$@"
            return
            ;;
        --anomalies)
            trap - ERR
            shift
            edge_cli --edge-anomalies "$@"
            return
            ;;
        --edge-init-from-srv)
            shift
            edge_init_from_srv_wizard "$@"
            return
            ;;
        --edge-probe|--edge-check-ports|--edge-check-logs|--edge-render|--edge-restore|--edge-migrate|--edge-upgrade|--edge-rollback|--edge-ticket|--edge-audit|--edge-bans|--edge-unban|--edge-diagnose|--edge-anomalies|--sync-whitelist|--sync-drop|--wl|--bl|--geo|--site)
            trap - ERR
            edge_cli "$@"
            return
            ;;
    esac
    parse_args "$@"

    case "$ACTION_MODE" in
        "")
            run_interactive_menu
            ;;
        all)
            run_full_init
            ;;
        module)
            require_root
            run_all_detections
            case "$TARGET_MODULE" in
                clean|01)    run_module_clean ;;
                base|02)     run_module_base ;;
                docker|03)   run_module_docker ;;
                security|04) run_module_security "true" ;;
                firewall|05) run_module_firewall ;;
                komari|06)   run_module_komari ;;
                srv|07)      run_module_srv_stacks ;;
                edge|08)     run_module_edge_menu ;;
                status|99)   run_module_status ;;
                audit)       run_module_security_audit ;;
                *) die "未知模块名: '${TARGET_MODULE}' (可选: clean|base|docker|security|firewall|komari|srv|edge|status|audit)" ;;
            esac
            ;;
        passwd-root)
            require_root
            ssh_change_root_password
            ;;
        passwd-ssh-user)
            require_root
            ssh_passwd_jump_user "$CLI_SSH_MANAGE_USER"
            ;;
        rename-ssh-user)
            require_root
            ssh_rename_jump_user "$CLI_SSH_MANAGE_USER"
            ;;
        ssh-user-manage)
            require_root
            ssh_manage_users_menu
            ;;
        ssh-logs)
            require_root
            ssh_show_connection_logs
            ;;
        bans)
            require_root
            firewall_show_bans
            ;;
        unban)
            require_root
            firewall_unban_ip "$UNBAN_TARGET"
            ;;
        npm-reset-pw)
            require_root
            srv_npmplus_reset_password
            ;;
        npm-repair)
            require_root
            srv_npmplus_repair "$CLI_NPM_REBUILD"
            ;;
        live-inbound)
            trap - ERR
            local -a live_args=()
            [[ -n "$CLI_LIVE_SOURCES" ]] && live_args+=(--sources "$CLI_LIVE_SOURCES")
            [[ -n "$CLI_LIVE_IP" ]] && live_args+=(--ip "$CLI_LIVE_IP")
            [[ "$CLI_LIVE_DENY_ONLY" == "true" ]] && live_args+=(--deny-only)
            [[ "$CLI_LIVE_RAW" == "true" ]] && live_args+=(--raw)
            [[ "$CLI_LIVE_NO_COLOR" == "true" ]] && live_args+=(--no-color)
            live_inbound_run "${live_args[@]}"
            ;;
        cpa-plugins)
            require_root
            srv_cpa_sync_plugins
            ;;
        backup-srv)
            require_root
            srv_backup_archive
            ;;
        restore-srv)
            require_root
            srv_restore_archive "$CLI_RESTORE_SRV_PATH"
            ;;
        audit)
            require_root
            run_module_security_audit
            ;;
        allow-docker-port)
            require_root
            firewall_allow_docker_port "$DOCKER_PORT_SPEC"
            ;;
        deny-docker-port)
            require_root
            firewall_deny_docker_port "$DOCKER_PORT_SPEC"
            ;;
        prune-backups)
            require_root
            backup_prune "$CLI_BACKUP_KEEP_SNAPSHOTS" "$CLI_BACKUP_KEEP_SRV_ARCHIVES" "" "$CLI_DRY_RUN"
            ;;
        list-backups)
            require_root
            backup_list_snapshots
            ;;
        rollback)
            require_root
            backup_restore_snapshot "$ROLLBACK_TARGET"
            ;;
        install-cli)
            install_global_cli
            ;;
    esac
}

main "$@"
