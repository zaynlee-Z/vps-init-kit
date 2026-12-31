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
source "${VPSKIT_ROOT}/lib/os_compat.sh"
source "${VPSKIT_ROOT}/lib/capabilities.sh"
source "${VPSKIT_ROOT}/lib/profiles.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/lib/detect.sh"
# shellcheck disable=SC1091
source "${VPSKIT_ROOT}/lib/backup.sh"
source "${VPSKIT_ROOT}/lib/ssh_transaction.sh"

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
source "${VPSKIT_ROOT}/modules/09-proxy.sh"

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

PROFILE_ACTION=""
PROFILE_NAME=""
PROFILE_OPTIONS=()
PROXY_ACTION=""
PROXY_ACTION_ARG=""
CLI_PROXY_CONFIG=""
CLI_PROXY_SECRETS=""
CLI_PROXY_FIREWALL_MODE=""
CLI_SSH_ALLOWLIST=""
CLI_SUI_ALLOWLIST=""
CLI_REALITY_ALLOWLIST=""
CLI_REALITY_SNI=""
CLI_SUI_IMAGE=""
CLI_SUI_SHA256=""
CLI_PROXY_RUNTIME=""
CLI_PROXY_REALITY_PORT=""
CLI_PROXY_PANEL_PORT=""
CLI_PROXY_WITH_GUARD="false"
CLI_NODE_REMARK=""
CLI_PROXY_SHOW_SECRETS="false"
CLI_PROXY_PURGE_DATA="false"
CLI_PROXY_SKIP_SNI_CHECK="false"
STACK_ACTION=""
STACK_IDS=()
CLI_SRV_STACKS=""
CLI_BRANCH=""
CLI_SSH_PORT=""
CLI_PUBKEY=""
CLI_PUBKEY_GITHUB=""
CLI_CREATE_USER=""
CLI_SSH_USER=""
CLI_ROOT_RESCUE_PUBKEY=""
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
CLI_LIVE_WHITELIST_ONLY="false"
CLI_LIVE_RAW="false"
CLI_LIVE_NO_COLOR="false"

show_help() {
    cat <<EOF
vps-init-kit v${VPSKIT_VERSION} — Debian / Ubuntu / EL 模块化 VPS 开荒与安全加固工具箱

用法:
  sudo ./vpskit.sh                          进入交互式可视化菜单（推荐首次开荒使用）
  sudo ./vpskit.sh [动作选项] [参数选项]    命令行直接执行指定流程

动作选项:
  --profile list | show | detect             列出预设、查看当前声明、只读探测安装模式
  --capabilities                             显示主机模式和能力（等同 --profile show）
  --profile plan <PROFILE>                   预览 full / no-panel / guard-only / bootstrap-only / proxy / custom
  --profile apply full|no-panel [--stacks CSV]   首次开荒并初始化选中栈，full 降级 no-panel 需交互 YES
  --profile apply guard-only                 新机或 bootstrap-only 增量接入 Host-Guard，保留业务端口需确认
  --profile plan proxy | --profile apply proxy [--runtime docker|native]
                                              预览或部署临时代理 S-UI VLESS + REALITY + Vision
                                              --runtime native 使用本机 S-UI，默认 docker；--swap-mb 接受 512/1024/2048/4096
                                              native 自定义版本必须提供 --sui-sha256 <64-hex>
  --proxy <init-config|status|verify|report|sync-firewall|enable-guard|adopt|set-reality-port|backup|restore|upgrade|uninstall>
                                              生成配置、查看状态、核验或维护临时代理
                                              init-config 和 backup 可选输出路径，restore 接收备份路径
                                              adopt 只读发现已有 Native S-UI，可用 --reality-port / --panel-port / --with-guard
                                              set-reality-port <PORT> 修改已部署的 REALITY 端口
                                              新部署默认 18475/tcp，可通过工具箱 [p] -> [14] 或 --proxy set-reality-port <PORT> 修改
  --guard-layout standalone|srv              指定防护布局，独立 Guard 演进后自动保留
  --edge-init [--root DIR] [--wan IFACE]     按 host.json 探测拓扑，初始化独立 Guard 或 Web-Edge
                                              EL 9/10 独立 Guard 使用 firewalld 与内核拒绝日志
                                              可设置 VPSKIT_PYTHON 指向 Python 3.10+ 解释器
  --upgrade                                  只升级已声明的防护、管理绑定与片段，不升级系统和 Docker
  --backup-host [output.tar.gz]              备份主机声明与独立 Guard 策略（0600）
  --restore-host <archive>                   校验并恢复策略，之后用 --edge-init 重探测
  --wl add IP --exempt [--target ssh|public-web|host-global]  独立 Guard 默认为 SSH，代理主机默认为 host-global
  --profile apply bootstrap-only             仅系统开荒，确认后执行并写入 /etc/vpskit/host.json
                                              新机非交互需 -y --skip-ssh-confirm 并保留现有 SSH 端口
  --with-docker                              计划或应用时追加 Docker 与转发防护
  --with-komari-agent                        追加 Zig Agent，使用 --komari-endpoint 和 --komari-token
  --with-bootstrap                           在 guard-only / custom 计划中追加系统开荒
  --with-guard                               为 proxy 启用独立 Host-Guard，无 Web 面板
  --stacks <csv>                             配合 --init-srv 或 --profile plan/apply 指定栈（如 01-npmplus,03-cpa）
  --stacks list                              查看全部栈、分类、启用状态与容器状态（仅启用 /srv 的主机）
  --stacks plan [STACK_ID...]                预览当前选择或新增栈所需资源
  --stacks add|enable STACK_ID...            在当前模式内补齐栈资源，不自动启动容器
  --stacks disable STACK_ID...               交互输入 YES 后停用受管容器并保留数据，可用 enable 恢复管理
  --all                                     一键顺序执行完整开荒全流程 (01->02->03->04+05->06->99)
  --edge-render [--root DIR] [--config JSON]  渲染边缘组件，按目标目录的 host.json 决定是否安装 Shield
  --edge-restore | --sync-drop | --sync-whitelist | --sync-cn
  --cn-allow <on|off|status|sync> [--v4-file PATH] [--v6-file PATH] [--force-console]
  --edge-sync-ssh [PORT ...]                同步 Guard SSH 端口至内核与启动规则，默认探测活跃监听
  --edge-migrate [--commit] | --edge-rollback [--finish | --force]
                                              收尾前按清单使用 --edge-unban IP 解封永久票据
                                              --force 可在原始清单损坏时应急卸表，独立 Guard 同时清理运行票据
  --edge-probe | --edge-check-ports | --edge-check-logs
                                              C2 候选探针、容器端口与脱敏日志覆盖核验
  --site list | add HOST [--role api|sub|status] [--stack STACK_ID] | del HOST
      --stack 关联已受管的 /srv 栈（例如 04-komari）或 vpskit-shield
                                              登记 NPMplus 域名日志分类与封禁策略
  --wl <list|add|edit|del> ...                管理手工白名单并自动校验同步生效
  --wl add SOURCE [--target ssh|public-web|host-global] [--days N|--expires UTC|--permanent] [--exempt] [--note TEXT]
  --wl edit OLD_SOURCE [--source NEW_SOURCE] [--old-target ssh|public-web|host-global] [--target ssh|public-web|host-global]
                                              可选与 add 相同的有效期、豁免和备注。默认保留原目标和行位置
  --wl del SOURCE [--target ssh|public-web]   指定目标时只删该条目，省略时移除该来源的全部条目
  --bl <list|add|del|sync|suggest|auto|clear-auto> ...
                                              管理内核来源黑名单。del <IP> 可移除覆盖该地址的条目
                                              删除的 IP 或网段 24 小时内免于自动拉黑，手工 add 可覆盖冷却期
  --bl suggest [--hours 24] [--min-ips 4] [--json]
                                              建议高危 IPv4 /24 与 IPv6 /64 网段
  --bl auto [--hours 24] [--min-ips 4] [--days 30] [--max-add 20] [--repeat-bans 3] [--dry-run] [--no-single-ip]
                                              单 IP 与网段各限 --max-add 条。--no-single-ip 仅拉黑网段
                                              7 天内累计 3 次封禁可永久拉黑单 IP，--repeat-bans 0 关闭本次升级
                                              核验保护清单和日志，排除正常 Web 访问、SSH 成功登录和在线 SSH 来源
  --geo <list|allow-only|deny|allow|reset>    管理地区放行与封禁策略并校验同步
  --geo set-deny CC [CC...]                  整体替换地区黑名单并运行探针
  --edge-audit | --edge-bans | --edge-unban [self|<IP>|all]
                                              查看或解除动态封禁。指定 IP 时同时清理单 IP 和覆盖它的自动网段条目
                                              解封的 IP 及其所属自动聚合网段 24 小时内免于自动拉黑
  --edge-unban IP --whitelist [--days 7] [--note TEXT] [--exempt]
                                              发布并核验白名单后解封；--exempt 同时豁免公网 Web 的 DROP 情报
  --edge-ticket ban KIND IP SECONDS [START] [--source fail2ban|shield|reality] [--jail NAME]
  --edge-ticket unban KIND IP [--source fail2ban|shield|reality] [--jail NAME]
                                              KIND 支持 proxy_perm，REALITY 票据仅管理 proxy/proxy_perm
  --reality-guard <run|status|strikes|reset>  管理 s-ui REALITY 三层握手守护状态
  --edge-upgrade                              预检并升级边缘规则、NPMplus、可选 Shield 和同步定时器，失败后可重跑
                                              同步受管管理端口绑定。维护窗口重建容器后应用
  --shield <start|stop|status|audit>          管理 Shield 本地 Unix socket 控制台与权限审计
                                              start 归位已有 NPMplus 日志与本地 GeoIP 数据库的读取权限
                                              status / audit 显示 NPMplus 日志采集缺口
  --shield proxy-config [--origin https://ops-kit.<domain>] [--proxy-uid 20010] [--proxy-gid GID]
                                              手工配置受信代理；省略 origin 时读取 /srv 主域名
                                              GID 默认同 UID，自定义 GID 自动加入服务附加组
  --shield <stacks|compliance|audit-log>      查看服务栈、结构化合规体检与最近 50 条脱敏流水
  --shield clear-unparsed | --panel clear-unparsed
                                              清零 NPMplus 累计未解析日志计数，刷新采集状态并记录本地审计
  --shield rollback --yes                    停用并移除 Shield 服务，保留数据与审计链
  --shield ssh <enroll|status|reset-password|reset-2fa|revoke-sessions|unlock [IP]>
                                              在 root SSH 终端注册、轮换或恢复 Shield 凭据
  --shield <serve|broker> --help              查看前台服务及 Unix socket 参数
  --panel <init|reset-pw|reset-2fa|unlock [IP]>
                                              快捷执行 Shield SSH 注册、重置密码、重置双因素或解锁
                                              已注册时，init/enroll 默认沿用现有密码与 2FA
  --panel <status|start|stop|audit|proxy-config|rollback --yes>
                                              透传 Shield 服务管理命令；交互入口为主菜单 [s]
  --diagnose [self|<IP>] | --edge-diagnose [self|<IP>]
                                              一键排查 451 地区拒绝/444 断连/DROP 超时与五层 IP 拦截诊断
  --anomalies [--hours 24] [--top 20]         查看 SSH、NPMplus、UFW、Reality 与高危 /24 或 /64 网段
  --init-srv                                初始化 /srv 企业级容器编排目录树、随机高位端口与独立 Stack (不自动拉起容器)
  --sync-srv-templates                      配合 --init-srv 使用：先快照备份旧 compose.yaml 再同步仓库最新标准模板
  --backup-srv [output.tar.gz]              一致性备份 /srv，恢复容器后原子发布 0600 归档（支持 --encrypt / --exclude-cpa-archive）
  --restore-srv <archive>                   预检归档和 net_core 后恢复 /srv，验收失败自动恢复原目录
  --edge-init-from-srv [--root DIR] [--domain DOMAIN] [--wan IFACE] [--web IFACE=IP] [--no-units]
                                              从网卡与 ports.env 生成 edge.json，可跳过 systemd 单元安装
                                              两个 --root 入口均读取 DIR 下的能力声明，未声明时沿用 Legacy（含 Shield）
  --cpa-plugins                             校验 SHA-256、文件名与 ELF 架构，整批发布 03-cpa 插件与归档器
  -m, --module <name>                       单独运行指定模块:
                                              clean | base | docker | security | firewall | komari | srv | edge | proxy (09) | status | audit
  --bans                                    封禁雷达：查看当前被封禁 IP、具体触发的网站域名与拦截原因分析
  --unban [self|<IP>|all]                   一键解封 IP（默认或不填参数等同于 self，自动解封你当前 SSH 登录的本机 IP）
                                              受管边缘启用时，单 IP 解封与 --edge-unban 使用相同的 24 小时冷却期
  --npm-reset-pw                            自动查询 NPMplus 管理员邮箱并无痕重置密码（可选同时关闭 2FA）
  --npm-repair [--rebuild]                  NPMplus 异常自愈：清理残留 Socket 并重启（--rebuild 重建边缘加固镜像并同步策略）
  --live [sources] [--ip IP] [--deny-only] [--whitelist-only] [--raw]
                                            实时入站请求监控：从进入时刻起捕获 ssh/npm/sui/f2b/fw/cpa/derp 等新事件
                                            NPMplus 始终仅显示脱敏字段；Shield → 实时访问也可按需查看
  --passwd-root                            交互式修改 root 密码（su - 使用，SSH 公钥认证不变）
  --passwd-ssh-user [username] [--lock]      设置/修改/锁定本地密码（默认受管 SSH 用户）
  --rename-ssh-user <username>              安全重命名或切换 SSH 专用用户
  --ssh-user-manage                        SSH 用户与密码管理菜单
  --ssh-rollback                           立即回滚当前待确认的 SSH 加固事务（默认 180 秒自动回滚）
  --audit                                   运行深度安全与 /srv 架构合规审计（检测野生监听进程、双栈防绕过、权限与内网 IP）
                                            EL 检查 firewalld、LogDenied 和 SELinux
                                            审计出现 FAIL 时退出码为 1
  --allow-docker-port <port[/tcp|/udp]>     通过 UFW 放行 Docker 容器内部目标端口公网访问 (如 80/tcp)
  --deny-docker-port <port[/tcp|/udp]>      撤销 Docker 容器内部目标端口公网访问放行
  --list-backups                            查看快照、归档、.bak 与留存配额
  --prune-backups                           扫描并编号确认清理；--yes 仅清理 safe 项
                                              显式禁用 /srv 或 Docker 时仅清理宿主机配置快照
  --keep <N>                               配合 --prune-backups：保留 N 个配置快照
  --keep-archives <M>                      配合 --prune-backups：保留 M 个 /srv 归档
  --dry-run                                配合 --prune-backups：仅打印清理清单
  --rollback [snapshot_dir]                 回滚受管备份根目录内的配置快照（不填路径则回滚最新快照）
  --install-cli                             首次安装到 /opt/vps-init-kit，或从该目录注册全局命令
  --self-update [--branch <name>]           快进校验后原子更新，保留上一版
  --self-update --branch feat/modular-arch   指定分支，优先于 VPSKIT_BRANCH。非 main 或 detached HEAD 必须显式指定
  -h, --help                                显示本帮助信息

参数选项:
  --proxy-config <file>                     临时代理共享配置文件
  --proxy-secrets <file>                    单机机密文件（权限 0600）
  --firewall-mode <host-ufw|cloud-sg>       代理防火墙与 SSH 模式（默认 host-ufw；cloud-sg 跳过本机 SSH/UFW，由云安全组托管）
  --ssh-allowlist <csv>                     SSH 管理入口允许的 IP 或 CIDR
  --sui-allowlist <csv>                     S-UI 面板允许的 IP 或 CIDR
  --reality-allowlist <csv>                 REALITY 允许的 IP 或 CIDR，可显式指定 any
  --reality-sni <host>                      REALITY TLS 目标域名
  --sui-image <image>                       固定版本的 S-UI 镜像
  --node-remark <text>                      客户端节点备注
  --show-secrets                            在终端显式显示代理交付机密
  --purge-data                              代理卸载时请求清理数据
  --skip-sni-check                          跳过 REALITY SNI 探测
  --ssh-port <1-65535>                      指定新的 SSH 端口 (默认: ${DEFAULT_SSH_PORT})
  --pubkey "<ssh-ed25519 ...>"              直接传入 SSH 公钥字符串
  --pubkey-github <username>                从 https://github.com/<username>.keys 自动拉取公钥
  --root-rescue-pubkey "<ssh-ed25519 ...>"   为 Tailscale/回环 root 登录提供独立救援公钥（输出 SHA256 指纹）
  --ssh-user <username>                     专用 SSH 用户 (默认: ${DEFAULT_SSH_USER})，仅可通过 su - 提权
  --create-user <username>                  --ssh-user 的兼容别名
  --ssh-logs                                查看 SSH 连接、拒绝探测与 su/sudo 日志
  --permit-root <prohibit-password|no>      Root SSH 登录策略 (默认: ${PERMIT_ROOT_LOGIN})
  --timezone <TZ>                           按需修改系统时区（默认不改，保留系统当前默认时区）
  --swap-mb <MB>                            代理仅接受 1024（1G）或 2048（2G）的 Swap 大小
  --docker-mirror <auto|official|cn>        Docker 软件源模式 (默认: auto 自动探测国内外)
  --komari-endpoint <https://...>           Komari 主控面板地址（传入后自动部署 Komari Zig Agent）
  --komari-token <TOKEN>                    Komari 节点鉴权 Token
                                            固定版本使用 KOMARI_ZIG_INSTALL_REF 和 KOMARI_ZIG_INSTALL_SHA256
                                            Go 探针替换使用同一版本及 KOMARI_ZIG_REPLACE_SHA256
  --komari-enable-web-ssh                   允许 Komari 探针开启 Web SSH（默认自动禁用以保证安全）
  --komari-ignore-cert                      允许 Komari 探针忽略自签名/不安全证书
  --srv-domain <example.com>                预渲染 /srv Nginx 与 s-ui 片段所用的主域名
  --sui-admin <username>                    预渲染 s-ui 管理域单账号放行规则所用的唯一管理员用户名
  --sui-sub-path </sub/>                    预渲染订阅防扫片段所用的订阅路径前缀 (默认: /sub/)
  --n100-ts-ip <100.x.y.z>                  预渲染 N100 Prometheus 跨节点采集只读白名单的 Tailscale IP
  --exclude-cpa-archive                     配合 --backup-srv 使用：排除大体积 03-cpa 会话归档库 (archive.sqlite*)
  --encrypt                                 配合 --backup-srv 使用：使用 GPG AES-256 对称密码加密归档包
  -y, --yes, --non-interactive              非交互模式运行（使用默认值/CLI参数）
  --skip-ssh-confirm                        保留监听端口时跳过人工门禁；SSH 端口迁移必须交互确认
  --force-os                                对未知平台告警后继续，CentOS 7 已 EOL 且不可强制

示例:
  # 交互式开荒（最安全直观）
  sudo ./vpskit.sh

  # 半自动开荒 + 接入 Komari Zig Agent（保持系统默认时区，最后一步人工新窗口验证 SSH）
  sudo ./vpskit.sh --all --ssh-port 22222 --pubkey-github yourname \\
    --komari-endpoint https://status.example.com --komari-token <TOKEN>

  # 单独接入或更新 Komari Zig Agent
  sudo vpskit -m komari --komari-endpoint https://status.example.com --komari-token <TOKEN>

  # 编辑 proxy.conf 填入管理员公钥、来源白名单与 REALITY 设置后预览并部署
  sudo ./vpskit.sh --profile plan proxy --proxy-config ./proxy.conf
  sudo ./vpskit.sh --profile apply proxy --proxy-config ./proxy.conf

  # 云安全组托管模式（不改动本机 SSH / UFW，一步到底部署 S-UI）
  sudo ./vpskit.sh --profile apply proxy --firewall-mode cloud-sg -y
EOF
}

parse_args() {
    local prune_requested=false action_count=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --profile|--proxy|--capabilities|--all|--init-srv|--backup-srv|--restore-srv|--bans|--unban|--npm-reset-pw|--npm-repair|--npm-fix|--live|--live-inbound|--watch-inbound|--cpa-plugins|--cpa-sync-plugins|--audit|-m|--module|--allow-docker-port|--deny-docker-port|--list-backups|--rollback|--install-cli|--self-update|--passwd-root|--passwd-ssh-user|--rename-ssh-user|--ssh-user-manage|--ssh-rollback|--ssh-logs|--prune-backups)
                action_count=$((action_count + 1)) ;;
        esac
        case "$1" in
            --profile)
                ACTION_MODE=profile
                PROFILE_ACTION="${2:-}"
                [[ -n "$PROFILE_ACTION" ]] || die "--profile 缺少子命令"
                shift 2
                if [[ "$PROFILE_ACTION" == plan || "$PROFILE_ACTION" == apply ]]; then
                    [[ -n "${1:-}" && "$1" != -* ]] || die "--profile $PROFILE_ACTION 缺少模式"
                    PROFILE_NAME="$1"
                    shift
                fi
                ;;
            --capabilities) ACTION_MODE=profile; PROFILE_ACTION=show; shift ;;
            --proxy)
                ACTION_MODE=proxy
                PROXY_ACTION="${2:-}"
                [[ -n "$PROXY_ACTION" && "$PROXY_ACTION" != -* ]] || die "--proxy 缺少子命令"
                PROXY_ACTION_ARG=""
                shift 2
                case "$PROXY_ACTION" in
                    init-config|backup|restore|set-reality-port)
                        if [[ -n "${1:-}" && "$1" != -* ]]; then
                            PROXY_ACTION_ARG="$1"
                            shift
                        fi ;;
                    status|verify|report|sync-firewall|enable-guard|upgrade|uninstall|adopt) ;;
                    *) die "未知 --proxy 子命令: $PROXY_ACTION（请使用 --help 查看支持的选项）" ;;
                esac
                ;;
            --proxy-config|--proxy-secrets|--firewall-mode|--ssh-allowlist|--sui-allowlist|--reality-allowlist|--reality-sni|--sui-image|--sui-sha256|--runtime|--node-remark)
                [[ -n "${2:-}" && "$2" != -* ]] || die "$1 缺少参数"
                case "$1" in
                    --proxy-config) CLI_PROXY_CONFIG="$2" ;;
                    --proxy-secrets) CLI_PROXY_SECRETS="$2" ;;
                    --firewall-mode) CLI_PROXY_FIREWALL_MODE="$2" ;;
                    --ssh-allowlist) CLI_SSH_ALLOWLIST="$2" ;;
                    --sui-allowlist) CLI_SUI_ALLOWLIST="$2" ;;
                    --reality-allowlist) CLI_REALITY_ALLOWLIST="$2" ;;
                    --reality-sni) CLI_REALITY_SNI="$2" ;;
                    --sui-image) CLI_SUI_IMAGE="$2" ;;
                    --sui-sha256) CLI_SUI_SHA256="$2" ;;
                    --runtime) CLI_PROXY_RUNTIME="$2" ;;
                    --node-remark) CLI_NODE_REMARK="$2" ;;
                esac
                shift 2 ;;
            --show-secrets) CLI_PROXY_SHOW_SECRETS="true"; shift ;;
            --reality-port)
                CLI_PROXY_REALITY_PORT="${2:-}"; [[ "$CLI_PROXY_REALITY_PORT" =~ ^[0-9]+$ ]] || die "--reality-port 需要端口"; shift 2 ;;
            --panel-port)
                CLI_PROXY_PANEL_PORT="${2:-}"; [[ "$CLI_PROXY_PANEL_PORT" =~ ^[0-9]+$ ]] || die "--panel-port 需要端口"; shift 2 ;;
            --with-guard)
                if [[ "$ACTION_MODE" == proxy ]]; then CLI_PROXY_WITH_GUARD="true"; else PROFILE_OPTIONS+=(--with-guard); fi
                shift ;;
            --purge-data) CLI_PROXY_PURGE_DATA="true"; shift ;;
            --skip-sni-check) CLI_PROXY_SKIP_SNI_CHECK="true"; shift ;;
            --guard-layout)
                [[ -n "${2:-}" ]] || die "--guard-layout 缺少参数"
                PROFILE_OPTIONS+=("$1" "$2"); shift 2 ;;
            --with-docker|--with-komari-agent|--with-bootstrap)
                PROFILE_OPTIONS+=("$1"); shift ;;
            --stacks)
                [[ -n "${2:-}" && "$2" != -* && -z "$CLI_SRV_STACKS$STACK_ACTION" ]] || die "--stacks 需要唯一的操作或栈 ID 列表"
                case "$2" in
                    list|plan|add|enable|disable)
                        ACTION_MODE=stacks
                        action_count=$((action_count + 1))
                        STACK_ACTION="$2"
                        shift 2
                        while [[ -n "${1:-}" && "$1" != -* ]]; do STACK_IDS+=("$1"); shift; done ;;
                    *) CLI_SRV_STACKS="$2"; shift 2 ;;
                esac ;;
            --branch)
                [[ -n "${2:-}" && "$2" != -* ]] || die "--branch 需要分支名"
                CLI_BRANCH="$2"; shift 2 ;;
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
            --whitelist-only)
                CLI_LIVE_WHITELIST_ONLY="true"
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
                [[ -z "$TARGET_MODULE" ]] && die "--module 需要指定模块名称 (clean|base|docker|security|firewall|komari|srv|edge|proxy|09|status|audit)"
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
            --self-update)
                ACTION_MODE="self-update"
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
            --root-rescue-pubkey)
                CLI_ROOT_RESCUE_PUBKEY="${2:-}"
                [[ -n "$CLI_ROOT_RESCUE_PUBKEY" && "$CLI_ROOT_RESCUE_PUBKEY" != -* ]] ||
                    die "--root-rescue-pubkey 需要提供独立的 OpenSSH 公钥"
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
            --ssh-rollback)
                ACTION_MODE="ssh-rollback"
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
    if [[ -n "$PROXY_ACTION" && "$action_count" != 1 ]]; then
        die "--proxy 不可混用其他动作"
    fi
    if [[ -n "$CLI_PROXY_FIREWALL_MODE$CLI_PROXY_RUNTIME$CLI_SUI_SHA256" || "$CLI_PROXY_SHOW_SECRETS" == true || "$CLI_PROXY_PURGE_DATA" == true || "$CLI_PROXY_SKIP_SNI_CHECK" == true ]]; then
        case "$ACTION_MODE:$PROFILE_ACTION:$PROFILE_NAME" in
            proxy:*|profile:plan:proxy|profile:apply:proxy) ;;
            *) die "--firewall-mode / --runtime / --sui-sha256 / --show-secrets / --purge-data / --skip-sni-check 仅用于 --proxy 或 --profile plan/apply proxy" ;;
        esac
    fi
    case "$CLI_PROXY_RUNTIME" in
        ""|docker|native) ;;
        *) die "--runtime 仅接受 docker 或 native" ;;
    esac
    if [[ -n "$CLI_PROXY_RUNTIME" && ( "$PROFILE_ACTION" == plan || "$PROFILE_ACTION" == apply ) ]]; then
        PROFILE_OPTIONS+=(--runtime "$CLI_PROXY_RUNTIME")
    fi
    case "$CLI_PROXY_FIREWALL_MODE" in
        ""|host-ufw|cloud-sg) ;;
        *) die "--firewall-mode 仅接受 host-ufw 或 cloud-sg" ;;
    esac
    if [[ -n "$CLI_PROXY_REALITY_PORT$CLI_PROXY_PANEL_PORT" ]]; then
        [[ "$ACTION_MODE:$PROXY_ACTION" == proxy:adopt ]] || die "--reality-port / --panel-port 仅用于 --proxy adopt"
    fi
    if [[ -n "$STACK_ACTION" && "$action_count" != 1 ]]; then die "--stacks 不可混用其他动作"; fi
    if [[ -n "$CLI_SRV_STACKS" ]]; then
        if [[ "$PROFILE_ACTION" == plan || "$PROFILE_ACTION" == apply ]]; then
            PROFILE_OPTIONS+=(--stacks "$CLI_SRV_STACKS")
        elif [[ "$ACTION_MODE:$TARGET_MODULE" != module:srv || "$action_count" != 1 ]]; then
            die "--stacks CSV 仅用于 --init-srv 或 --profile plan/apply"
        fi
    fi
    if [[ -n "$PROFILE_ACTION" && "$action_count" != 1 ]]; then
        die "--profile 或 --capabilities 不可混用其他动作"
    fi
    if (( ${#PROFILE_OPTIONS[@]} )) && [[ "$PROFILE_ACTION" != plan && "$PROFILE_ACTION" != apply ]]; then
        die "模式参数仅用于 --profile plan 或 apply"
    fi
    if [[ -n "$CLI_BRANCH" && "$ACTION_MODE" != self-update ]]; then
        die "--branch 仅用于 --self-update"
    fi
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
    if [[ -n "$CLI_LIVE_SOURCES$CLI_LIVE_IP" || "$CLI_LIVE_DENY_ONLY" == true || "$CLI_LIVE_WHITELIST_ONLY" == true || "$CLI_LIVE_RAW" == true || "$CLI_LIVE_NO_COLOR" == true ]] && [[ "$ACTION_MODE" != live-inbound ]]; then
        die "--sources / --ip / --deny-only / --whitelist-only / --raw / --no-color 仅用于 --live"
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
    run_module_docker || return 1
    # 模块 04 内部已协同调度模块 05（先开 UFW 新旧端口 -> 重载 SSH -> 新终端门禁验证 -> 撤旧端口 & 启 Fail2ban）
    run_module_security "true"
    run_module_komari_init
    run_module_status
    log_ok "恭喜！Debian 13 VPS 一键开荒与满配安全加固已全部完成。"
}

# 安装全局命令 vpskit
install_global_cli() (
    require_root
    local target_dir="/opt/vps-init-kit" stage=""
    if [[ "$VPSKIT_ROOT" != "$target_dir" ]]; then
        if [[ -e "$target_dir" || -L "$target_dir" ]]; then
            die "安装目录 ${target_dir} 已存在。请从该目录注册命令，或先备份原目录与 config/local.conf 后手动迁移。"
        fi
        stage="$(mktemp -d -- "${target_dir}.install.XXXXXXXX")" || return 1
        trap 'rm -rf -- "$stage"' EXIT
        cp -a "${VPSKIT_ROOT}/." "$stage/" &&
            bash -n "$stage/vpskit.sh" &&
            chmod 0700 "$stage" && chmod +x "$stage/vpskit.sh" || return 1
        mv --no-clobber -T -- "$stage" "$target_dir" || return 1
        [[ ! -d "$stage" ]] || die "安装目录已由其他进程创建，请检查后重试。"
    fi
    ln -sfnT "$target_dir/vpskit.sh" /usr/local/bin/vpskit || return 1
    log_ok "已注册 ${target_dir}/vpskit.sh，可通过 sudo vpskit 启动。"
)

# 一键自更新工具箱代码并刷新全局命令 (--self-update)
self_update_toolbox() {
    require_root
    log_step "更新 vps-init-kit 工具箱与全局命令"
    local repo current branch="${CLI_BRANCH:-${VPSKIT_BRANCH:-}}"
    current="$(git -C "$VPSKIT_ROOT" symbolic-ref --quiet --short HEAD)" || current=""
    if [[ -z "$branch" && "$current" != main ]]; then
        log_err "当前检出 ${current:-detached HEAD}，拒绝自动切换到 main。请明确选择目标分支。"
        printf '  sudo vpskit --self-update --branch %q\n' "${current:-feat/modular-arch}" >&2
        printf '  sudo vpskit --self-update --branch main\n' >&2
        return 1
    fi
    branch="${branch:-main}"
    [[ "$branch" != -* ]] && git check-ref-format "refs/heads/$branch" || die "无效分支名"
    source "${VPSKIT_ROOT}/bootstrap.sh"
    bootstrap_check_checkout "$VPSKIT_ROOT" || return 1
    repo="$(git -C "$VPSKIT_ROOT" remote get-url origin)" || return 1
    bootstrap_sync_checkout "$VPSKIT_ROOT" "$repo" "$branch" || return 1
    ln -sfnT "$VPSKIT_ROOT/vpskit.sh" /usr/local/bin/vpskit || return 1
    log_ok "工具箱已更新至 $(git -C "$VPSKIT_ROOT" log -1 --oneline)"
    log_info "若本次更新包含边缘防护变更，可运行 sudo vpskit --edge-upgrade。"
}

# 检测本机是否已完成过开荒/加固初始化（用于主菜单防误触二次确认）
_vpskit_is_initialized() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    host_is_managed_manifest || host_is_legacy || [[ -f "${root%/}/etc/ssh/sshd_config.d/00-vpskit-hardening.conf" ]] \
        || [[ -f "${root%/}/srv/ops/ports.env" ]] \
        || [[ -e "${root%/}/srv/ops/edge-runtime/state/enabled" ]]
}

# 交互式高影响操作防呆确认（已初始化主机一律强制输入大写 YES）
_confirm_interactive_system_action() {
    local label="$1"
    local require_yes_word="${2:-false}"
    if _vpskit_is_initialized; then
        log_warn "检测到本机已完成初始化；重新执行「${label}」可能触发 Docker 重启、UFW/Fail2ban 重载或 SSH 配置变更。"
        if ! prompt_confirm_yes "确认仍要执行「${label}」"; then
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

# 主菜单 [5]: 域名与端口
domain_and_port_menu() {
    if ! cap_enabled web_edge; then
        firewall_manage_docker_ports_menu
        return
    fi
    local d_choice=""
    while true; do
        ui_screen_header "主菜单 > 域名与端口" \
            "管理 NPMplus 站点防护角色及宿主机 / Docker 容器端口放行规则。"
        printf '  %b[1]%b 网站域名防护\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2]%b 端口放行与撤销\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        d_choice=""
        prompt_input "请选择操作" "0" d_choice
        case "$d_choice" in
            1) edge_menu_sites ;;
            2) firewall_manage_docker_ports_menu ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${d_choice}" ;;
        esac
    done
}

# 主菜单 [8]: 状态与审计
status_and_audit_menu() {
    local s_choice=""
    while true; do
        ui_screen_header "主菜单 > 状态与审计" \
            "查看主机实时资源与组件状态，或执行端口、双栈防火墙与目录权限合规审计。" \
            "vpskit -m status  |  vpskit --audit"
        printf '  %b[1]%b 服务器全景状态看板\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2]%b 深度安全与合规审计\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        s_choice=""
        prompt_input "请选择操作" "0" s_choice
        case "$s_choice" in
            1) run_module_status || true ;;
            2) run_module_security_audit || true ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${s_choice}" ;;
        esac
    done
}

# 主菜单 [9]: 备份与清理
backup_and_migration_menu() {
    local b_choice=""
    while true; do
        if cap_enabled srv; then
            ui_screen_header "主菜单 > 备份与清理" \
                "管理 /srv 业务栈跨机打包恢复、配置快照留存配额与冗余清理（规范见 docs/backup-policy.md）。" \
                "vpskit --backup-srv  |  --restore-srv  |  --list-backups  |  --prune-backups  |  --rollback"
            printf '  %b[1]%b 打包备份 /srv 业务栈\n' "$C_GREEN" "$C_RESET"
            printf '  %b[2]%b 从备份恢复 /srv 业务栈\n' "$C_CYAN" "$C_RESET"
        else
            ui_screen_header "主菜单 > 配置快照与回滚" "查看、清理或恢复宿主机配置快照。" \
                "vpskit --list-backups | --prune-backups | --rollback"
        fi
        host_is_managed_manifest && echo "  [h] 宿主机配置备份、恢复和受控回滚"
        printf '  %b[3]%b 查看快照与留存配额\n' "$C_YELLOW" "$C_RESET"
        _menu_allowed backup 4 && printf '  %b[4]%b 扫描并选择清理冗余\n' "$C_YELLOW" "$C_RESET"
        _menu_allowed backup 5 && printf '  %b[5]%b 预览可清理清单\n' "$C_CYAN" "$C_RESET"
        printf '  %b[6]%b 回滚配置快照 (需输入 YES)\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        b_choice=""
        prompt_input "请选择操作" "0" b_choice
        _menu_check backup "$b_choice" || continue
        case "$b_choice" in
            1) srv_backup_archive || log_warn "/srv 备份未完成，请查看上方错误。" ;;
            2) srv_restore_archive || log_warn "/srv 恢复未完成，请查看上方错误。" ;;
            h|H) if host_is_managed_manifest; then guard_backup_menu; fi ;;
            3) backup_list_snapshots ;;
            4) backup_prune ;;
            5) backup_prune "" "" "" true ;;
            6)
                backup_list_snapshots
                if prompt_confirm_yes "确认回滚最新一次配置快照"; then
                    backup_restore_snapshot ""
                    vpskit_load_capabilities || die "回滚后无法读取主机能力"
                    return 0
                else
                    log_info "已取消回滚。"
                fi
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${b_choice}" ;;
        esac
    done
}

# 主菜单 [i]: 新机初始化（低频/高影响）
new_server_init_menu() {
    local init_choice=""
    while true; do
        ui_screen_header "主菜单 > 新机初始化" \
            "仅推荐新机首次开荒或单模块重配使用；已初始化主机执行高影响变更需二次确认。" \
            "vpskit --profile show  |  vpskit --profile plan bootstrap-only"
        printf '  %b[p]%b 主机模式与能力管理\n' "$C_GREEN" "$C_RESET"
        _menu_allowed init 1 && printf '  %b[1]%b 一键标准开荒全流程 (已初始化需输入 YES)\n' "$C_GREEN" "$C_RESET"
        echo "  ------------------------------------------------------------------"
        _menu_allowed init 2 && printf '  %b[2]%b 系统保守清理与日志限额\n' "$C_CYAN" "$C_RESET"
        _menu_allowed init 3 && printf '  %b[3]%b 基础工具、BBR 与 Swap 调优\n' "$C_CYAN" "$C_RESET"
        _menu_allowed init 4 && printf '  %b[4]%b 安装并配置 Docker\n' "$C_CYAN" "$C_RESET"
        _menu_allowed init 5 && printf '  %b[5]%b SSH 密钥与端口安全加固\n' "$C_CYAN" "$C_RESET"
        _menu_allowed init 6 && printf '  %b[6]%b %s 防火墙与 Fail2ban 底座\n' "$C_CYAN" "$C_RESET" "${FIREWALL_BACKEND:-ufw}"
        _menu_allowed init 7 && echo "  [s] 业务栈清单与按需启停"
        _menu_allowed init 7 && printf '  %b[7]%b 部署 /srv 容器编排栈\n' "$C_GREEN" "$C_RESET"
        _menu_allowed init 8 && printf '  %b[8]%b 边缘防护新机初始化向导\n' "$C_GREEN" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        init_choice=""
        prompt_input "请输入选项 (回车不执行，0 返回)" "" init_choice
        [[ -z "$init_choice" ]] && continue
        _menu_check init "$init_choice" || continue
        case "$init_choice" in
            p|P) _profile_select false ;;
            1) _confirm_interactive_system_action "一键标准开荒全流程" "true" && run_full_init ;;
            2) run_module_clean ;;
            3) run_module_base ;;
            4) _confirm_interactive_system_action "安装/重配 Docker" && run_module_docker ;;
            5) _confirm_interactive_system_action "SSH 密钥与端口安全加固" && run_module_security "true" ;;
            6) _confirm_interactive_system_action "${FIREWALL_BACKEND:-ufw} 防火墙与 Fail2ban" && run_module_firewall ;;
            s|S) srv_stacks_menu ;;
            7) _confirm_interactive_system_action "初始化业务栈与 UFW 放行" && run_module_srv_stacks ;;
            8)
                if ! edge_init_from_srv_wizard; then
                    log_warn "边缘初始化未完成，请查看上方提示。"
                fi
                ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${init_choice}" ;;
        esac
    done
}

# 主菜单 [u]: 更新工具箱
toolbox_update_menu() {
    local u_choice=""
    while true; do
        ui_screen_header "主菜单 > 更新工具箱" \
            "从远程仓库拉取最新稳定代码并刷新 /usr/local/bin/vpskit 全局命令。" \
            "vpskit --self-update  |  vpskit --install-cli"
        printf '  %b[1]%b 拉取最新代码并刷新命令\n' "$C_GREEN" "$C_RESET"
        echo "  [3] 按已声明能力升级防护与业务配置"
        printf '  %b[2]%b 仅注册全局命令 vpskit\n' "$C_CYAN" "$C_RESET"
        printf '  %b[0]%b 返回主菜单\n' "$C_RED" "$C_RESET"
        echo ""
        u_choice=""
        prompt_input "请选择操作" "0" u_choice
        case "$u_choice" in
            1) self_update_toolbox || true ;;
            2) install_global_cli || true ;;
            3) if prompt_confirm_yes "确认升级受管配置"; then _edge_run_ui --upgrade || true; fi ;;
            0|q|Q) return 0 ;;
            *) log_warn "无效选项: ${u_choice}" ;;
        esac
    done
}

# 主菜单顶部边缘安全速览（轻量纯本地读取，不暴露任何端口或 IP）
_main_menu_edge_brief() {
    local edge_st="未启用" bl_cnt=0 wl_cnt=0
    if [[ -f $GUARD_RUNTIME_DIR/state/rollback.json ]]; then
        edge_st="回滚中"
    elif edge_managed; then
        edge_st="运行中"
    elif [[ -d $GUARD_RUNTIME_DIR ]]; then
        edge_st="待启用"
    fi
    if [[ -f $GUARD_CONFIG_DIR/source-blacklist.conf ]]; then
        bl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' "$GUARD_CONFIG_DIR/source-blacklist.conf" 2>/dev/null || echo 0)"
    fi
    if [[ -f $GUARD_CONFIG_DIR/source-whitelist.conf ]]; then
        wl_cnt="$(awk '{sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 != "") c++} END {print c+0}' "$GUARD_CONFIG_DIR/source-whitelist.conf" 2>/dev/null || echo 0)"
    fi
    printf '边缘防护: %-8s 黑名单: %-6s 白名单: %s 条' "$edge_st" "${bl_cnt} 条" "$wl_cnt"
}

# 交互式 TUI 主菜单
run_interactive_menu() {
    require_root
    detect_os
    detect_virt
    if [[ "${1:-true}" == true && ( -t 0 || "${VPSKIT_TEST_TTY:-false}" == true ) ]] && host_is_uninitialized; then
        _profile_select true
    fi

    while true; do
        local edge_brief
        edge_brief="防火墙: ${FIREWALL_BACKEND:-ufw}"
        if cap_enabled host_guard; then edge_brief="$(_main_menu_edge_brief)"; fi
        echo ""
        printf '%b╔══════════════════════════════════════════════════════════════════╗%b\n' "$C_CYAN" "$C_RESET"
        printf '%b║     vps-init-kit v%-6s | %s 运维与安全工具箱   ║%b\n' "$C_CYAN" "$VPSKIT_VERSION" "$(_host_label)" "$C_RESET"
        printf '%b╠══════════════════════════════════════════════════════════════════╣%b\n' "$C_CYAN" "$C_RESET"
        printf '║  系统: %-18s 架构: %-8s 虚拟化: %-15s ║\n' "${OS_ID}-${OS_VERSION_ID}" "$CPU_ARCH" "$VIRT_TYPE"
        printf '║  %s\n' "$edge_brief"
        printf '%b╚══════════════════════════════════════════════════════════════════╝%b\n' "$C_CYAN" "$C_RESET"
        echo ""
        printf '  %b安全防护%b\n' "$C_BOLD" "$C_RESET"
        _menu_allowed main s && printf '  %b[s]%b VPSKit Shield 安全管控面板与急救箱\n' "$C_YELLOW" "$C_RESET"
        if _menu_allowed main 1; then
            if cap_enabled web_edge; then
                printf '  %b[1]%b 封禁管理         %b查看动态封禁、解封或转永久黑名单%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
            else
                echo "  [1] 封禁管理与快速解封"
            fi
        fi
        _menu_allowed main 2 && printf '  %b[2]%b 异常处置         %b24h 异常排行、强拉黑、解封与加白%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[3]%b 实时监控         %b实时追踪入站请求与拦截事件%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        _menu_allowed main 4 && printf '  %b[4]%b 访问控制         %b黑白名单与防护规则%b\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$C_RESET"
        echo ""
        printf '  %b主机与业务%b\n' "$C_BOLD" "$C_RESET"
        if _menu_allowed main 5; then
            if cap_enabled web_edge; then
                printf '  %b[5]%b 域名与端口       %b站点防护列表与防火墙端口放行%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
            elif cap_enabled docker_firewall; then
                echo "  [5] 宿主机与 Docker 端口管理"
            else
                echo "  [5] 宿主机端口管理"
            fi
        fi
        if _menu_allowed main 6; then
            if cap_enabled srv; then
                printf '  %b[6]%b 容器与服务       %b容器总控、NPMplus、CPA 与 Komari%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
            elif ! cap_enabled docker; then
                echo "  [6] Komari 探针管理"
            elif cap_enabled komari_agent; then
                echo "  [6] 容器与 Komari 探针管理"
            else
                echo "  [6] 容器管理"
            fi
        fi
        _menu_allowed main p && printf '  %b[p]%b 临时代理管理     %bS-UI / REALITY 状态、同步、备份与卸载%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        _menu_allowed main 7 && printf '  %b[7]%b SSH 与账号       %b专用用户、密码策略与登录日志%b\n' "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[8]%b 状态与审计       %b主机状态看板与安全合规体检%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        echo ""
        printf '  %b维护与初始化%b\n' "$C_BOLD" "$C_RESET"
        if cap_enabled srv; then
            printf '  %b[9]%b 备份与清理       %b/srv 跨机迁移、快照清理与回滚%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        else
            echo "  [9] 配置快照与回滚"
        fi
        if cap_enabled srv; then
            printf '  %b[i]%b 新机初始化       %b开荒全流程、基础组件与边缘向导%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        else
            echo "  [i] 新机初始化与主机模式"
        fi
        printf '  %b[u]%b 更新工具箱       %b拉取最新代码与刷新全局命令%b\n' "$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
        printf '  %b[0]%b 退出\n' "$C_RED" "$C_RESET"
        echo ""

        local choice=""
        prompt_input "请输入选项 (回车或 0 退出)" "0" choice
        CURRENT_BACKUP_DIR=""
        [[ -z "$choice" ]] && continue

        _menu_check main "$choice" || continue
        case "$choice" in
            1) firewall_bans_interactive_menu ;;
            2) edge_menu_troubleshoot ;;
            3) live_inbound_menu ;;
            4) run_module_edge_menu ;;
            5) domain_and_port_menu ;;
            6)
                if cap_enabled docker; then srv_services_menu
                else run_module_komari
                fi ;;
            7) ssh_manage_users_menu ;;
            8) status_and_audit_menu ;;
            9) backup_and_migration_menu ;;
            s|S) _edge_menu_shield ;;
            p|P) proxy_manage_menu || true ;;
            i|I) new_server_init_menu ;;
            u|U) toolbox_update_menu ;;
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
    backup_and_migration_menu
}

main() {
    local no_args=false
    (( $# )) || no_args=true
    case "${1:-}" in
        -h|--help) show_help; return ;;
        --ssh-rollback) if (( $# == 1 )); then require_root; ssh_rollback_pending; return; fi ;;
    esac
    os_detect_platform
    [[ "$OS_ID:$OS_MAJOR_VERSION" != centos:7 ]] || die "$(os_tier_reason)"
    # Offline Edge previews must use the same root for the shell gate and Python.
    if [[ "${1:-}" == --edge-* || "${1:-}" =~ ^--(wl|bl|site|geo|upgrade|sync-drop|sync-whitelist|sync-cn|cn-allow|backup-host|restore-host)$ ]]; then
        local -a args=("$@")
        local i preview_root=""
        for ((i=1; i<${#args[@]}; i++)); do
            case "${args[i]}" in
                --root)
                    preview_root="${args[i+1]:-}"
                    [[ -n "$preview_root" && "$preview_root" != --* ]] || die "--root 需要目标目录"
                    ;;
                --root=*) preview_root="${args[i]#--root=}"; [[ -n "$preview_root" ]] || die "--root 需要目标目录" ;;
            esac
        done
        if [[ -n "$preview_root" ]]; then
            local VPSKIT_HOST_ROOT
            VPSKIT_HOST_ROOT="$(realpath -m -- "$preview_root")" || die "无法解析预览目录"
            [[ -d "$VPSKIT_HOST_ROOT" ]] || mkdir -p -- "$VPSKIT_HOST_ROOT"
        fi
    fi
    vpskit_load_capabilities || die "无法安全解析 host.json，已停止。"
    if [[ $# -eq 3 && "$1" == --panel && "$2" == rollback && "$3" == --yes &&
          "${VPSKIT_HOST_ROOT:-/}" == / ]] && host_is_managed_manifest && ! cap_enabled shield; then
        trap - ERR
        shield_cli rollback --yes
        return
    fi
    case "${1:-}" in
        --upgrade|--backup-host|--restore-host|--shield|--panel|--edge-*|--diagnose|--anomalies|--sync-*|--cn-allow|--wl|--bl|--geo|--site)
            local arg
            for arg in "${@:2}"; do
                case "$arg" in
                    --proxy) die "--proxy 不可混用其他动作" ;;
                    --firewall-mode|--firewall-mode=*|--show-secrets|--purge-data|--skip-sni-check)
                        die "$arg 仅用于 --proxy 或 --profile plan/apply proxy" ;;
                esac
            done
            _check_host_action "$1" ;;
    esac
    case "${1:-}" in
        --shield|--panel)
            trap - ERR
            local shield_entry="$1"
            shift
            if [[ "$shield_entry" == "--panel" ]]; then
                case "${1:-}" in
                    init) shift; set -- ssh enroll "$@" ;;
                    reset-pw) shift; set -- ssh reset-password "$@" ;;
                    reset-2fa|unlock) set -- ssh "$@" ;;
                esac
            fi
            shield_cli "$@"
            return
            ;;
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
        --upgrade|--backup-host|--restore-host|--edge-init|--edge-probe|--edge-check-ports|--edge-check-logs|--edge-render|--edge-restore|--edge-sync-ssh|--edge-migrate|--edge-upgrade|--edge-rollback|--edge-ticket|--reality-guard|--edge-audit|--edge-bans|--edge-unban|--edge-diagnose|--edge-anomalies|--sync-whitelist|--sync-drop|--sync-cn|--cn-allow|--wl|--bl|--geo|--site)
            trap - ERR
            edge_cli "$@"
            return
            ;;
    esac
    parse_args "$@"
    if [[ "$ACTION_MODE" == module ]]; then
        _check_host_action "$TARGET_MODULE"
    else
        _check_host_action "$ACTION_MODE"
    fi
    case "$ACTION_MODE" in
        "")
            run_interactive_menu "$no_args"
            ;;
        profile) profile_command ;;
        proxy) proxy_command "$PROXY_ACTION" "$PROXY_ACTION_ARG" ;;
        stacks) srv_stacks_command "$STACK_ACTION" "${STACK_IDS[@]}" ;;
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
                srv|07)
                    if host_is_managed_manifest && [[ -n "$CLI_SRV_STACKS" ]]; then
                        srv_stacks_command replace "$CLI_SRV_STACKS"
                    else
                        run_module_srv_stacks
                    fi ;;
                edge|08)     run_module_edge_menu ;;
                proxy|09)    proxy_manage_menu ;;
                status|99)   run_module_status ;;
                audit)       trap - ERR; run_module_security_audit ;;
                *) die "未知模块名: '${TARGET_MODULE}' (可选: clean|base|docker|security|firewall|komari|srv|edge|proxy|09|status|audit)" ;;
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
        ssh-rollback)
            require_root
            ssh_rollback_pending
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
            [[ "$CLI_LIVE_WHITELIST_ONLY" == "true" ]] && live_args+=(--whitelist-only)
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
            trap - ERR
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
        self-update)
            self_update_toolbox
            ;;
    esac
}

main "$@"
