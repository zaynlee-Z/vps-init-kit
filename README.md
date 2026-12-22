# vps-init-kit (Debian 13 Trixie 专属开荒与安全工具箱)

> [!WARNING]
> **副机专属独立分支（`feat/proxy-quick-deploy`）**：本分支仅用于临时/副机代理节点（纯 Docker + S-UI）的一键快速部署，保持完全独立，**严禁合并至 `main`、`feat/modular-arch` 或其他生产分支**，以免污染主线配置。

专为 **Debian 13 (Trixie)** 设计的 **L2 模块化** VPS 初始化与安全加固脚本工具箱，吸收了 `mariusdjen/vpskit` 的模块化架构与 `maodeyu180/vps_first` 的零失联安全哲学。

## 核心特性

1. **保守安全瘦身 (`01-clean.sh`)**
   - 仅移除无业务依赖的空转冗余包（如预装未使用的 `exim4*`）、孤儿依赖与 APT 缓存。
   - **完整保留 `cloud-init`、`qemu-guest-agent`、`rsyslog` 等系统与云平台服务**。
   - 通过 Drop-in (`/etc/systemd/journald.conf.d/00-vpskit-limit.conf`) 限制日志体积上限（默认 `100M`）。
2. **服务器必备环境与底层调优 (`02-base.sh`)**
   - 一键安装 `vim`、`wget`、`curl`、`git`、`jq`、`htop`、`tmux`、`rsync`、`ncdu`、`lsof`、`bind9-dnsutils` 等工具。
   - **默认保留系统当前默认时区不变**（仅开启 NTP 自动时间同步；如确需指定时区可通过 `--timezone` 传入）。
   - 遵循 Debian 13 规范写入 `/etc/sysctl.d/99-vpskit-tune.conf` 开启 **BBR (`fq` + `bbr`)**（LXC 容器自动跳过）。
   - 无 **Swap** 且内存低于 4500 MB（含 4 GB 机型）时，默认提示创建 2048 MB Swap，兼容 `ext4`/`xfs` 与 `btrfs`，并调优 `vm.swappiness=10`。
3. **官方最新稳定版 Docker (`03-docker.sh`)**
   - 采用 Debian 13 标准 **deb822** 格式（`/etc/apt/sources.list.d/docker.sources`）安装最新稳定版 `docker-ce` 与 `docker-compose-plugin`（支持国内外源自动探测切换）。
   - 使用 `jq` 合并 `/etc/docker/daemon.json`，配置日志大小上限（`10m` x `3`）与 `live-restore`。DNS 数组缺失或为空时补入 `1.1.1.1,8.8.8.8`，可通过 `DOCKER_DNS_SERVERS` 自定义或留空跳过。DNS 变更会重启 Docker，已有容器需重启以刷新解析配置。
4. **SSH 零失联加固与满配防火墙 (`04-security.sh` + `05-firewall.sh`)**
   - **专用 SSH 用户隔离**：默认使用 `sshgate`（`--ssh-user` 可指定，`--create-user` 为兼容别名），不授予 sudo/docker 等特权组；登录后通过 `su -` 和 root 密码提权，PAM 仅允许 `sshsu` 组。公网默认 `PermitRootLogin no`，Tailscale/回环保留 root 密钥救援；详见 [SSH 隔离与救援](docs/ssh-isolation.md)。
   - **用户/密码管理与连接审计**：菜单 `[u]`（`--ssh-user-manage`）及 `--passwd-root` / `--passwd-ssh-user` / `--rename-ssh-user` 支持随时改密或零失联切换登录名；`vpskit --ssh-logs` 或菜单 `[l]` 查看 SSH 密钥指纹、失败探测与 su/sudo 日志（兼容 Debian 13 `wtmpdb`/`lslogins`/`lastlog2`）；收紧机密目录权限并启用内核防泄露、`/proc hidepid=2`（容器跳过内核设置）。
   - **兼容保留 `cloud-init`**：通过 `00-vpskit-hardening.conf` 最高优先级覆盖及 `/etc/cloud/cloud.cfg.d/99-vpskit-ssh.cfg`（`ssh_pwauth: false`）防止云平台重启重置密码开关；自动处理 `ssh.socket` 端口劫持。
   - **UFW + Docker 双栈防绕过**：向 `/etc/ufw/after.rules` 与 `/etc/ufw/after6.rules` 幂等注入 IPv4/IPv6 `DOCKER-USER` 链防护规则，彻底解决 `docker run -p` 绕过 UFW 裸奔公网的问题。
   - **Fail2ban 分层封禁**：基础 SSH jail 使用 systemd；按 C1–C3 切换后，guard、auth-scan、sshd 分别使用独立的 nft 超时集合。迁移工具接管旧 vpskit-ufw-docker 和 sshd UFW 封禁。
   - **零失联安全门禁**：先放行防火墙新旧双端口 -> `sshd -t` 语法校验并平滑重载 -> **暂停等待你新开终端窗口实测登录确认** -> 确认成功后再撤除旧 22 端口；测试失败或中断一键原子回滚！
5. **Komari + Zig Agent 极轻量监控探针 (`06-komari.sh`)**
   - 原生集成 [`luodaoyi/komari-zig-agent`](https://github.com/luodaoyi/komari-zig-agent)（内存仅约 ~1.2MB RSS），支持国内外网络自动切换 jsDelivr 加速拉取，默认开启 `--disable-web-ssh` 强化被控端安全。
   - 同时支持将已有官方 Go 版 Agent 一键平滑替换为 Zig Agent，以及在主控机上通过 Docker Compose 快速拉起 [`komari-monitor/komari`](https://github.com/komari-monitor/komari) 服务端面板。
   - 状态分别显示安装状态、进程运行状态与主控在线状态；进程存活不等于主控在线。Agent 的 systemd 单元文件权限锁定为 `0600`。
6. **企业级 `/srv` 容器编排、双救援管理白名单与隔离 WARP 防送中 (`07-srv-stacks.sh`)**
   - 按关注点分离构建 `/srv/{stacks,data,logs,ops}` 与服务级无登录 UID (`20010~20060`)，自动分配随机高位端口并锁定全套 `.env` 为 `0600`。
   - **管理后台双救援**：Dockge / NPMplus / s-ui / CPA / VPSKit Shield 支持 **Tailscale 私网直连** 与 **经本机 `s-ui` 唯一管理员账号访问 HTTPS 反代域名**（公网陌生人一律 `444` 静默掐断，普通节点用户由 `s-ui` 路由层直接 `reject`）。
   - **公开共享服务正常外网访问**：网盘（FileBrowser）、密码库（Vaultwarden）、监控（Komari）、订阅与 CPA `/v1/`（含 `/v1beta/` 多协议防扫防漏）接口均通过 NPMplus `443` 标准 HTTPS 安全对外提供服务，Fail2ban 短窗口精准猎杀异常探测并自动豁免 `429/499`。
   - **`03-cpa` 只读插件防篡改与低开销协同**：内置宿主机 SHA-256 强校验插件同步器（`--cpa-plugins`），将精简严选的 8 款官方插件（`cpa-secret-manager` / `codex-fleet-manager` / `codex-switch-guard` / `antigravity-proactive-refresh` / `lamplighter` / `keeper` / `cpa-session-archive`〔默认停用〕/ `request-viewer`）锁死为 `root:20030` 只读挂载；同栈集成非特权旁路容器 `cpa-keeper`（`cpa-usage-keeper`，同源挂载于 `ops-cpa.<主域名>/keeper/`）与 `15GiB` 归档容量红线守护。
   - **`08-warp` 纯内网隔离出口**：在容器内提供 Cloudflare WARP IPv6/IPv4 双栈 SOCKS5/HTTP 出口解决 Google/YouTube 送中与 AI/流媒体限制，零宿主机路由污染。内存上限 512 MiB，预留 128 MiB。默认每周日 04:30 起随机延迟最多 10 分钟，仅重启运行中的 warp；`WARP_RESTART_CALENDAR` 留空可跳过定时器安装。
   - **`09-subboost` 可视化订阅转换与私有模板库**：集成 [`SubBoost/subboost`](https://github.com/SubBoost/subboost) 官方镜像栈，将 PostgreSQL 数据库与定时刷新器锁死在无外网私有网桥 `net_subboost_internal`；对外通过 NPMplus + `subboost-guard.conf` 承载，兼顾**游客纯前端无状态转换**与**管理员加密多套模板库 + 托管订阅自动刷新**。
7. **公网边缘防护、地区 `451` 准入、手工白名单与 Spamhaus DROP 情报 (`08-edge.sh` + `lib/edge_*.py`)**
   - **独立内核前置表 (`inet vpskit_edge`)**：在 `prerouting`（conntrack 之后、Docker DNAT 之前）拦截公网直连后台高位端口、加载双栈 Spamhaus DROP/DROPv6 恶意网段，并维护 `f2b_guard`（`444` 边界扫描）、`f2b_scan`（`401/403` 凭证探测）、`f2b_proxy`（`s-ui` Reality 高频扫段脚本永久黑名单，保留 SSH 逃生）、`f2b_ssh`（SSH 爆破）四组独立动态封禁集。
   - **一键地区策略与高优先级白名单**：支持一键设为「仅开放中国大陆 `CN` + 白名单」（`--geo allow-only CN`）或按国家码灵活拉黑/解封（`--geo deny/allow`），受限及未知地区统一返回无缓存 `451`；手工来源白名单（`--wl add/del/list`，支持单 IP、规范 CIDR、DDNS 与 `--days` 自动到期撤权）**优先级高于地区限制**，可选 `--exempt` 额外豁免公网 Web 新连接的 DROP 情报。
   - **容器内三点探针熔断与隐私脱敏日志**：每次地区/白名单或 `Country.mmdb` 变更均先在容器内临时 Unix Socket 实测 `allow + deny + unknown` 三点探针（内置非 Anycast 探针池自动适配），探针通过才热切换生效；HTTP `alog` 仅落盘脱敏五元组（彻底剥离 URL 路径、Query、订阅后缀与凭证头），`451/429/499` 零误封。
   - **全集成交互式控制台**：直接运行 `sudo vpskit` 输入 `[e]`（或 `sudo vpskit -m edge`）即可通过可视化菜单完成地区开关、白名单增删、DROP 同步、封禁雷达解封、边缘审计及 C1–C3 迁移回滚，无需死记复杂命令。

---

## 目录结构

```text
vps-init-kit/
├── bootstrap.sh              # 远程一键拉取与全局命令注册脚本
├── vpskit.sh                 # 主入口（支持交互式 TUI 菜单 + CLI 命令行模式）
├── config/
│   ├── defaults.conf         # 全局默认参数配置模板
│   └── local.conf            # (可选, 已加入 .gitignore) 本地私有敏感配置覆盖
├── lib/
│   ├── common.sh             # 日志、交互输入、APT 锁等待与幂等文件写入库
│   ├── detect.sh             # 系统版本、CPU架构、KVM/LXC虚拟化、网络与 SSH 状态探测
│   ├── backup.sh             # 时间戳快照备份与原子回滚引擎 (/var/backups/vps-init-kit/)
│   ├── edge_cli.py           # 08-edge 命令行解析、文件锁与错误审计日志入口
│   ├── edge_policy.py        # nftables 规则生成、名单/DDNS/ISO 国家码校验与 DROP 区间合并引擎
│   ├── edge_runtime.py       # 容器内三点探针、原子版本切换、Fail2ban 票据交接与运行态审计
│   └── proxy_runtime.py      # 代理配置、实例、交付与验收
├── modules/
│   ├── 01-clean.sh           # 保守安全清理与 journald 限额
│   ├── 02-base.sh            # 必备软件、NTP 时间同步、BBR 与智能 Swap
│   ├── 03-docker.sh          # 官方 deb822 源 Docker CE + daemon.json 配置
│   ├── 04-security.sh        # SSH 密钥校验、端口迁移、cloud-init 兼容与零失联门禁
│   ├── 05-firewall.sh        # UFW 防火墙、DOCKER-USER 防绕过与封禁雷达
│   ├── 06-komari.sh          # Komari Zig Agent 探针接入与主控端 Docker 部署
│   ├── 07-srv-stacks.sh      # /srv 企业级容器编排目录树、随机高位端口与独立 Stack 生成器
│   ├── 08-edge.sh            # 公网边缘安全交互式控制台（地区策略/白名单/DROP/探针/迁移回滚）
│   ├── 09-proxy.sh           # 临时代理部署与维护
│   └── 99-status.sh          # 全景体检面板与深度架构安全合规审计 (--audit)
├── templates/
│   ├── edge/                 # 08-edge 配置样例 (edge.example.json)、NPMplus 镜像适配层与 systemd 定时单元
│   ├── proxy/                # 临时代理模板
│   │   ├── proxy.conf.example
│   │   └── s-ui/compose.yaml
│   └── srv/                  # 10 大容器编排模板 + Fail2ban 过滤器/动作 + Nginx 444/鉴权片段 + s-ui 分流模板
├── docs/
│   ├── edge-manual-migration.md   # 存量 VPS C1–C3 边缘防护平滑接入、避坑指南与回滚手册
│   └── edge-offline-validation.md # 离线沙盒验证记录与复现方法
└── tests/
    └── edge/                 # 零宿主机副作用的离线单元测试与 nft 命名空间校验套件
```

---

## 快速上手

### 方式一：远程一键拉起（推荐新机开荒直接使用）

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/zaynlee-Z/vps-init-kit/main/bootstrap.sh)
```

### 方式二：本地上传 / Git 克隆运行（交互式菜单）

```bash
git clone https://github.com/zaynlee-Z/vps-init-kit.git
cd vps-init-kit
chmod +x vpskit.sh bootstrap.sh
sudo ./vpskit.sh
```

安装为系统全局快捷命令后，日常随时输入 `sudo vpskit` 即可打开管理面板：

```bash
sudo ./vpskit.sh --install-cli
sudo vpskit
```

### 方式三：命令行参数半自动开荒（含接入 Komari Zig Agent）

```bash
sudo ./vpskit.sh --all \
  --ssh-port 22222 \
  --pubkey-github <你的GitHub用户名> \
  --komari-endpoint https://status.example.com \
  --komari-token <你的节点Token>
```

### 选择主机模式和业务栈

首次运行向导可选 `[1] full`、`[2] no-panel`、`[3] guard-only` 或 `[4] bootstrap-only`。Debian、Ubuntu 上的业务节点可只部署 NPMplus 与 CPA。

```bash
sudo vpskit --profile plan no-panel --stacks 01-npmplus,03-cpa
sudo vpskit --profile apply no-panel --stacks 01-npmplus,03-cpa --srv-domain example.org
sudo vpskit --stacks list
sudo vpskit --stacks plan 06-filebrowser
sudo vpskit --stacks add 06-filebrowser
sudo vpskit --stacks disable 06-filebrowser
sudo vpskit --stacks enable 06-filebrowser
```

`apply` 会先预览并确认系统开荒计划。`full` 包含 Shield，`no-panel` 排除 Shield、Dockge 和 Komari 主控。两种预设的 Web 防护都依赖 `01-npmplus`。已有 Docker 的主机也可单独运行 `sudo vpskit --init-srv --stacks 01-npmplus,03-cpa`。没有 `host.json` 且未指定栈时，`--init-srv` 沿用全量 10 栈。

在已声明主机模式的机器上，可从 `[6] → [5]` 或 `[i] → [s]` 管理所选栈。初始化和启用只生成配置。请检查 `/srv/README.md` 与各栈 `.env`，再按需启动容器。停用需要输入大写 `YES`，保留数据、端口和密钥。备份按 `/srv/ops/stack-manifest.json` 收录启用栈，归档含密钥，请加密保管。

`full` 降级前先用 `sudo vpskit --profile plan no-panel` 查看清单，再执行 `sudo vpskit --profile apply no-panel` 并输入 `YES`。降级保留 `/var/lib/vpskit-shield*` 和 `/srv/data/*`。请在 NPMplus 删除旧 Shield Proxy Host，维护窗口内重建 npmplus 以应用挂载变更。

未选择 `02-s-ui` 时，管理域只允许 Tailscale 双栈和本机回环。已复制到 NPMplus 的 Advanced 配置需要手动更新，请用对应的新片段替换旧放行规则，再执行 `sudo vpskit --audit` 检查。

### 临时代理服务器一键部署 (`proxy` Profile)

本分支 `feat/proxy-quick-deploy` 是副机专属独立分支，使用 `git clone -b feat/proxy-quick-deploy --single-branch` 拉取，切勿合入 `main`。

适用于 Debian 12（1C1G 及以上）等 Tier 1 临时 VPS，用于代理、线路和 IP 质量测试。该模式复用 `01-clean`、`02-base`（默认 1G Swap，交互式可选 1G/2G，保留已有 Swap）、`03-docker`、`04-security`（保留 SSH 22 端口、仅密钥登录、管理员白名单及 180 秒确认超时回滚）、`05-firewall`（IPv4/IPv6 UFW 和 `DOCKER-USER`）及可选的 `06-komari` Zig Agent。部署固定版本 `docker.io/alireza7/s-ui:v1.6.11` 和 VLESS + REALITY + Vision，默认不安装 NPMplus、Shield、CPA、Fail2ban 或 CrowdSec；首次交互部署会按物理内存提示 Host-Guard 取舍，低于 768 MB 建议关闭，1C1G 及以上可按需开启独立 Host-Guard（含 Fail2ban）。

新部署默认使用 **18475/tcp** 作为 REALITY 端口，多台临时 VPS 可共用同一云安全组模板，无需开放大范围端口；S-UI 面板端口仍随机生成。如果默认端口已被占用，REALITY 端口会改用随机可用端口。

部署后可通过交互工具箱 `sudo vpskit` → `[p]` 临时代理管理 → `[14] 修改 REALITY 端口`，或执行 `sudo vpskit --proxy set-reality-port <端口>` 修改。操作会自动备份、更新 S-UI 和交付链接、同步防火墙或 Host-Guard，失败时自动回滚；使用云安全组时还需同步修改云端规则。

#### 首次交互式部署

```bash
sudo vpskit --profile plan proxy
sudo vpskit --profile apply proxy
```

也可在首次运行向导选择 `[6]`，或从主菜单 `[p]`、`[6] → [p]` 进入代理管理。按提示检查计划、来源白名单和 SSH 登录，并在新会话验证后确认；交互式 SSH 加固在最终白名单下确认完成前始终保留 180 秒回滚看门狗。通过 `sudo`/`su` 运行且没有 `SSH_CONNECTION` 时，请保留 SSH 环境或明确确认救援入口可用；非交互模式仅在验证带外控制台或白名单救援可用后设置 `VPSKIT_ALLOW_UNKNOWN_SSH_CALLER=true`。

#### 云安全组一步到底模式（cloud-sg）

默认仍为 `host-ufw`：本机双栈 UFW、`DOCKER-USER` 和 `04-security` SSH 加固。若访问控制全部由云厂商安全组处理，且云机已自带 SSH 密钥，可选择 `cloud-sg`，一步完成开荒、网络和 Swap 优化、Docker 及 S-UI（VLESS + REALITY + Vision）部署，不改动本机 SSH，也不启用本机 UFW / `DOCKER-USER`。如果本机 UFW 已启用，Docker 重启后仍会重新加载 UFW 以同步容器转发链。

```bash
# 预览计划
sudo vpskit --profile plan proxy --firewall-mode cloud-sg
# 一步到底无人值守部署（跳过本机 SSH/UFW 改动，输出云安全组端口清单与交付路径）
sudo vpskit --profile apply proxy --firewall-mode cloud-sg -y
# 多机复用时可在 proxy.conf 中写 PROXY_FIREWALL_MODE="cloud-sg"
sudo vpskit --profile apply proxy --proxy-config /root/proxy.conf -y
```

此模式下未配置 Komari 时自动跳过；配置主控地址和权限为 `0600` 的 Token 文件后自动接入。未开启独立 Host-Guard 时，`status`、`sync-firewall`、`restore`、`uninstall` 和 `--audit` 均不依赖或修改本机 UFW，云安全组访问控制与 SSH 项标记为 `MANUAL_CONFIRM`，请在云控制台核对。

#### 在代理主机开启独立 Host-Guard

已部署的代理主机可通过 `sudo vpskit` → `[p]` 临时代理管理 → `[13]` 开启独立安全防护；开启后主菜单自动解锁 `[1] 封禁管理`、`[2] 异常处置`、`[4] 访问控制`。也可使用命令：

```bash
# 已部署机器
sudo vpskit --proxy enable-guard
# 新机部署时一步开启；也可将 cloud-sg 换成 host-ufw
sudo vpskit --profile apply proxy --firewall-mode cloud-sg --with-guard
# 回滚防护
sudo vpskit --edge-rollback && sudo vpskit --edge-rollback --finish
```

该功能复用现有独立 Host-Guard 规则（`inet vpskit_edge`、6 个宿主机 Fail2ban 规则和 3 个同步定时器），不改规则，不安装 Web 面板、NPMplus 或 Shield。`cloud-sg` 模式会先放行当前 SSH、S-UI 和 REALITY 端口，再启用本机 UFW 日志与防护；云安全组白名单不受影响。

#### 多机复用配置

将 `templates/proxy/proxy.conf.example` 复制为共享配置，或运行 `sudo vpskit --proxy init-config` 生成默认的 `/etc/vpskit/proxy/config.conf`。编辑其中的 SSH 公钥、SSH / S-UI / REALITY 来源白名单、Komari 主控地址及 Swap、BBR、SNI 策略，即可跨机复用。`PROXY_SUI_ADMIN_ALLOWLIST` 留空默认不开放 S-UI 管理面板公网端口，仅保留回环与 Tailscale；如需显式复用 SSH 白名单可填 `same-as-ssh`。其他空白名单不开放对应公网入口；REALITY 可显式使用 `any`。密码、Komari Token、UUID 和 REALITY 私钥绝不可写入共享模板；实例端口和凭据由每台机器独立生成。

S-UI 管理面板默认提供 HTTP 接口，公网直连未加密；优先通过 Tailscale 或 SSH 端口转发（`ssh -L <panel_port>:127.0.0.1:<panel_port> <ssh_user>@<server>`）访问。

每台新机先在云安全组放行管理员白名单的 TCP 22，再 SSH 登录并验证新的 SSH 会话；随后按交付报告为面板和 REALITY 端口放行相应来源。Komari Agent 仅需出站连接主控，无需入站端口。将共享配置和该节点独立 Token 安全送到服务器后，例如：

```bash
# 登录新机后，为单机 Token 文件设置 0600；内容只有 KOMARI_TOKEN="该节点的Token"
sudo install -m 600 /dev/null /root/proxy-secrets.conf
sudoedit /root/proxy-secrets.conf
sudo chmod 600 /root/proxy-secrets.conf
sudo vpskit --profile plan proxy --proxy-config /root/proxy.conf
sudo vpskit --profile apply proxy --proxy-config /root/proxy.conf --proxy-secrets /root/proxy-secrets.conf
```

推荐使用 `--proxy-secrets` 指定权限为 `0600` 的私有文件，位于 `/tmp` 时同样校验 `0600`；避免使用命令行 `--komari-token <TOKEN>`，以免 Token 暴露在 shell 历史或进程参数中。未配置 Komari 主控地址时可省略 Token。

#### 交付、验收与日常维护

敏感交付信息保存在权限 `0600` 的 `/etc/vpskit/proxy/delivery.txt`，相关文件还有同目录下的 `delivery.json` 和 `instance.json`；机密不写入普通日志。显式显示机密需在终端执行：

```bash
sudo vpskit --proxy status
sudo vpskit --proxy verify
sudo vpskit --proxy report
sudo vpskit --proxy report --show-secrets
sudo vpskit --audit
```

重复执行 `--profile apply proxy` 会保留已有 S-UI 数据、端口、UUID、密钥和密码，并可从失败步骤继续。修改白名单后，执行 `sudo vpskit --proxy sync-firewall` 会自动读取 `/etc/vpskit/proxy/config.conf`（也可用 `--proxy-config` 指定配置），预览有效规则并同步校验双栈 UFW 与 IPv4/IPv6 `DOCKER-USER`。使用 `--skip-sni-check` 跳过 SNI 握手校验时，验收报告将 REALITY 节点标记为 `MANUAL_CONFIRM`，不会虚报通过。Komari 状态区分安装状态、进程状态和主控在线状态：仅当前服务周期日志确认连接或上报成功才报告在线，仅检测到 TCP 连接则提示待核实。

#### 升级、备份、恢复与卸载

```bash
sudo vpskit --proxy upgrade --sui-image docker.io/alireza7/s-ui:<version>
sudo vpskit --proxy backup
sudo vpskit --proxy restore <archive>
sudo vpskit --proxy uninstall
# 如需同时删除 S-UI 数据和交付凭据：
sudo vpskit --proxy uninstall --purge-data
```

升级要求固定镜像版本，拒绝 `:latest`；升级前自动备份，健康检查失败自动回滚。备份会停启容器以保证 SQLite 一致性，归档以 `0600` 保存在 `/var/backups/vps-init-kit/proxy/`。恢复在停服前校验归档权限、校验和、清单及 SQLite 完整性，始终基于可信仓库模板重新生成 Compose 与 `.env`，并在防火墙校验、健康检查和鉴权 API 均通过后提交；失败自动回滚。卸载须输入大写 `YES`，先备份并恢复 `22/tcp` 访问，默认保留 `/srv/data/s-ui`；`--purge-data` 会删除数据和交付凭据。

### 独立 Host-Guard 与原地扩展

只需要宿主机防护时，选择首次向导的 `[3]`，或进入 `[i] → [p] → [3]`。空白主机会先列出监听端口和未纳管 Docker，允许输入要保留的端口，例如 `443/tcp 53/udp`。核对 SSH 登录方式和业务端口后输入 `YES`。已有 `bootstrap-only` 的机器跳过系统开荒和 SSH 重配。已有 Web 边缘防护的机器保留原入口。

```bash
sudo vpskit --profile plan guard-only
sudo vpskit --profile apply guard-only
sudo vpskit --wl add 203.0.113.8 --exempt --days 7
sudo vpskit --sync-whitelist
sudo vpskit --sync-drop
sudo vpskit --bl auto --dry-run
sudo vpskit --bans
sudo vpskit --unban self
sudo vpskit --audit
```

B 机的 `[4]` 可新增能力、更新规则、审计、管理封禁与名单、备份和回滚。独立配置在 `/etc/vpskit/guard/`，运行态与锁在 `/var/lib/vpskit/guard/`。六个宿主机 jail 使用 SSH、端口扫描和累犯三类封禁集。三个定时器负责白名单、DROP 和自动黑名单。UFW 日志关闭时初始化会开启 low，保留已有较高等级。自动拉黑依赖 SSH 日志、内核日志和 Fail2ban 记录，启用 Web 后还要求可核验的正常访问日志。

`--wl add IP --exempt` 在独立 Guard 上写入 `target=ssh`，只豁免发往本机 SSH 端口的新连接的 DROP 检查。Web 主机默认 `public-web`，可显式指定 `--target ssh`。旧记录缺省按 `public-web` 处理。可用 `--wl del IP` 撤销豁免，或用 `--bl del IP` 解除黑名单。

从 B 原地升级为 A 或 Full 时可直接选择所需的栈。也可从 A 追加 Full 的面板能力。

```bash
sudo vpskit --profile apply no-panel --stacks 01-npmplus,03-cpa --srv-domain example.org
sudo vpskit --profile plan full
sudo vpskit --profile apply full
sudo vpskit --upgrade
```

升级继承 `guard_layout=standalone`。主机名单、票据、DROP 和发布锁留在原处，Web 配置、Nginx 与 GeoIP 放在 `/srv`，共享 `inet vpskit_edge`。新装的业务栈需按原流程审核并启动。若提示 Web 日志待核验，先准备 `/srv/ops/Country.mmdb`、启动 NPMplus 并检查日志，再依次运行 `--edge-probe`、`--edge-check-ports`、`--edge-migrate --commit`、`--sync-whitelist` 和 `--edge-audit`。待接入期间保留宿主机防护。遇到未完成的迁移或回滚，先按菜单恢复该事务。

`--upgrade` 按现有声明升级防护、管理端口绑定和配置片段，Shield 仅在已声明时更新。Legacy 沿用 `--edge-upgrade`。此命令不会升级系统或 Docker 大版本。原生 Web 与 Legacy 继续使用 `/srv/ops/edge-runtime` 和原有编号备份。

#### 备份、恢复与回滚

```bash
sudo vpskit --backup-host /root/vpskit-host.tar.gz
sudo vpskit --restore-host /root/vpskit-host.tar.gz
sudo vpskit --edge-init --wan ens7
sudo vpskit --edge-audit
```

请按目标机实际网卡替换 `ens7`。归档权限为 `0600`，只包含 `host.json` 和独立布局的 `guard.json`、黑白名单。运行态 WAN、锁、票据及 DDNS 缓存不随归档恢复。恢复仅写入策略，需重新探测网卡和 SSH 端口。业务数据另用 `--backup-srv`。使用 `--edge-init --root DIR --wan IFACE` 可在已有主机声明的目录中离线生成 Guard 配置，离线审计只检查文件。

受控回滚先执行 `--edge-rollback`，按 v2 清单校验并还原原始配置。核对 SSH 防护接管、处理剩余封禁后执行 `--edge-rollback --finish`。独立 Guard 的策略文件继续保留，可通过 `--edge-init` 重新接入。

### 方式四：初始化 `/srv` 企业级容器编排栈（仅生成编排与防护片段，不自动拉起容器）

```bash
git -C /opt/vps-init-kit pull
sudo vpskit --init-srv
sudo cat /srv/README.md
```

---

## 日常运维常用命令

### 1. 单独管理 Komari + Zig Agent 探针
```bash
# 打开 Komari 交互管理子菜单（安装/替换 Go 版/部署主控/查看日志/卸载）
sudo vpskit -m komari

# 直接通过命令行接入或更新被控端 Zig Agent
sudo vpskit -m komari --komari-endpoint https://status.example.com --komari-token <TOKEN>
```

### 2. 初始化或升级 `/srv` 企业级业务栈（含双救援白名单与 `08-warp` 防送中）
```bash
# 新机初始化或老机器安全升级（先快照备份旧 compose.yaml 再同步最新模板，并预渲染 Nginx 与 s-ui 规则片段）
git -C /opt/vps-init-kit pull
sudo vpskit --init-srv --sync-srv-templates \
  --srv-domain example.com \
  --sui-admin your_admin_user \
  --sui-sub-path /sub/ \
  --n100-ts-ip 100.64.0.254

# 宿主机一键拉取、SHA-256 强校验并只读锁权安装 03-cpa 全套原生插件与归档器
sudo vpskit --cpa-plugins

# 跨机迁移打包（自动暂停容器保 SQLite 一致性、排除日志与宿主运行态、强制 0600，支持 GPG 加密）
sudo vpskit --backup-srv --encrypt --exclude-cpa-archive

# 新机器先跑完基础开荒 (--all) 后，一键无损恢复 /srv 数据/密钥并适配新机 IP、UID 与 UFW
sudo vpskit --restore-srv /root/vpskit-srv-backup-YYYYMMDD-HHMMSS.tar.gz.gpg
```

> **💡 换新机 vs 老机重配 `08-edge` 提示**：
> - **换新机器**：新机无旧内核表，跑完 `--restore-srv` 后直接执行 `sudo vpskit --edge-init-from-srv` 即可自动探测新网卡与新公网 IP 并重建配置。
> - **已激活 `08-edge` 的老机器**：若要修改网卡、公网 IP、后台高位端口或原地执行 `--restore-srv` 回档，须先执行 `sudo vpskit --edge-rollback && sudo vpskit --edge-rollback --finish` 卸表，再重新运行 `--edge-init-from-srv` 或恢复操作（交互模式下工具箱也会自动检测并提示引导卸表）。

#### VPSKit Shield 面板与 SSH 急救

主菜单 `[s]` 打开 Shield，`[i]` 进入新机初始化。桌面和 H5 共用 `https://ops-kit.<主域名>`。NPMplus 复用现有 HTTPS 443，后端走 Unix Socket，Shield 无需新增公网监听端口。

1. 新机运行 `--init-srv` 或 `--edge-init-from-srv` 时，已知主域名会预填代理配置。存量 edge 主机运行 `sudo vpskit --edge-upgrade` 更新后台分类、代理配置和模板。升级会为标准 NPMplus 编排补上 Socket 目录挂载；自定义编排在 `volumes` 中加入 `/run/vpskit-shield-http:/run/vpskit-shield-http`。现有容器在维护时从 `/srv/stacks/01-npmplus` 执行 `sudo docker compose up -d --no-deps npmplus` 应用挂载。
2. 在 NPMplus 新建 `ops-kit.<主域名>`，Forward 填 `http://127.0.0.1:80` 占位，绑定对应的泛域名 SSL 证书，Access List 使用 `Publicly Accessible`，Custom Locations 留空。Advanced 完整粘贴 `/srv/ops/nginx-snippets/admin-shield-guard.conf`。
3. 在 s-ui 导入 `/srv/ops/s-ui-snippets/routing-and-warp.json`，或将其中三条管理域规则合并到现有自定义路由，再保存生效。使用 s-ui 唯一管理员节点访问面板域名。走 Tailscale 时，用私网 DNS 或客户端 hosts 将同一域名解析到 VPS 的 Tailscale IPv4，并让流量直连 Tailscale。两条通道均使用相同 HTTPS 域名和证书。
4. 通过 root SSH 终端执行 `sudo vpskit --panel init && sudo vpskit --panel start`，使用主密码和 TOTP 登录。通过 `sudo vpskit --panel audit` 核验服务与 Socket 权限。

| CLI 用法 | 功能 |
|---|---|
| `--panel init` | SSH 注册主密码和双因素，对应 `--shield ssh enroll` |
| `--panel reset-pw` / `--panel reset-2fa` | SSH 重置密码或双因素，对应 `--shield ssh reset-password` / `--shield ssh reset-2fa` |
| `--panel unlock [IP]` | SSH 清除登录锁定，对应 `--shield ssh unlock [IP]` |
| `--panel status` / `--panel start` / `--panel stop` / `--panel audit` | 查看、启动、停用或审计 Shield |
| `--panel proxy-config [--origin https://ops-kit.<主域名>] [--proxy-uid 20010] [--proxy-gid GID]` | 写入手工代理配置。省略域名时依次读取 `edge.json` 和 `ports.env`。菜单入口为 `[s] → [p]` |
| `--panel rollback --yes` | 停用并移除 Shield 服务和代理配置，可在 NPMplus 禁用该 Proxy Host |

### 3. 公网边缘防护：地区放行/封禁、手工白名单与封禁雷达 (`08-edge`)

运行 `sudo vpskit` 打开工具箱。各菜单中的 `[0]` 返回上一级。

| 常用操作 | 从主菜单进入 |
|---|---|
| 查看、添加或移除 NPMplus 域名 | `[w] 网站域名防护` |
| 查看 UFW 规则和 Docker 端口映射，放行或撤销端口 | `[p] 端口放行与撤销` |
| 为已启用 edge 的主机加载新版站点和封禁规则 | `[e] 公网边缘防护` → `[u] 升级已启用的边缘防护` |
| 查看封禁 IP / 诊断连接异常 / 整机审计 | `[b]` / `[d]` / `[a]` |

在边缘控制台内也可以按 `[d]` 管理域名，按 `[p]` 管理端口。以下命令供脚本或直接调用：

```bash
# 0. 新机或迁移后一键向导：自动探测本机公网网卡/IP、SSH 端口与 /srv/ops/ports.env 生成 edge.json 并安装 systemd 单元
sudo vpskit --edge-init-from-srv

# 1. 地区策略管理（手工白名单优先级始终高于地区黑名单，修改后自动跑三点探针热切换）
sudo vpskit --geo allow-only CN         # 一键设为：仅开放中国大陆 CN + 手工白名单（其余返回 451）
sudo vpskit --geo deny JP SG            # 拉黑指定国家/地区（支持同时传多个 2 位 ISO 国家码）
sudo vpskit --geo allow JP              # 解封/追加放行指定国家/地区
sudo vpskit --geo reset                 # 重置为空黑名单（开放所有已知国家，仅拦截未知地区）
sudo vpskit --geo list                  # 查看当前地区模式

# 2. 手工来源白名单（支持单 IP、规范 CIDR 或 DDNS 域名）
sudo vpskit --wl add 203.0.113.8 --note "常用出口"
sudo vpskit --wl add home.example.com --exempt --days 30 --note "家里DDNS(同时豁免Web DROP)"
sudo vpskit --wl list                   # 查看白名单列表
sudo vpskit --wl del 203.0.113.8        # 撤除白名单条目

# 3. 异常拦截排障、封禁雷达、一键解封与全盘安全合规审计
sudo vpskit --diagnose                  # 一键扫描近期 451/444/401 异常日志并自动给出根因与放行命令
sudo vpskit --diagnose <IP>             # 对指定 IP 执行五层全链路诊断 (Fail2ban/DROP/白名单/GeoIP 451/日志)
sudo vpskit --bans                      # 可读化查看当前封禁集合 (guard/scan/proxy/ssh) 与剩余 TTL
sudo vpskit --unban self                # 一键解封当前 SSH 登录的本机 IP（或传指定 IP / all）
sudo vpskit --edge-upgrade              # 在线运行态无损升级边缘 nftables 集合与 Fail2ban 规则
sudo vpskit --edge-audit                # 单独执行边缘运行态审计（内核表/挂载隔离/探针/网关洗白）
sudo vpskit --audit                     # 执行整机深度安全与 /srv + 08-edge 联合合规审计

# 4. 免装 sqlite3 自动查出 NPMplus 管理员邮箱并无痕重置密码
sudo vpskit --npm-reset-pw
```

**添加网站域名**。从主菜单选 `[w] → [1]`，输入 Proxy Host 的域名（如 `pan` 或 `vw.example.org`），再选 `[1] 普通站点`、`[2] API` 或 `[3] 订阅`。保存后列表会刷新，可以继续添加。选 `[2] 移除域名` 并输入域名即可撤销登记。前缀按 `edge.json` 的主域名补全，同一 Nginx server 的别名共享日志分类。对应 CLI 示例：

```bash
sudo vpskit --site add pan --role status
sudo vpskit --site add vw.example.org --role status
sudo vpskit --site add feed --role sub
sudo vpskit --site list
sudo vpskit --site del feed
```

普通站点 `status` 的 444 计入扫描封禁，`api` 和 `sub` 的 401/403 还计入凭证失败封禁。启用地区限制时，在该 Proxy Host 的 Advanced 中加入 `include /etc/vpskit-edge/ordinary.conf;`。删除登记后，需在面板移除这个 include 才会撤销该站地区限制。

**存量主机升级**。更新并安装工具箱后，从主菜单选 `[e] → [u]`（CLI 为 `sudo vpskit --edge-upgrade`）热加载站点分类和受管 jail。旧默认订阅列表会补上 `boost`，自定义列表沿用原配置。NPMplus Default Site 选 444，`boost.<主域名>` 的上游为 `http://subboost:3000`，在 Advanced 中更新仓库的 `subboost-guard.conf`。首次管理员建号完成后，可将 `/srv/stacks/09-subboost/.env` 和 `/srv/ops/ports.env` 中的 `SUBBOOST_SETUP_TOKEN` 都设为空值，在栈目录执行 `sudo docker compose up -d --no-deps subboost`，并删除 `/srv/README.md` 里的旧建号链接。

受管的四个 jail 对回环、Tailscale 双栈及 `172.16.0.0/12` 豁免封禁。用 `sudo fail2ban-client get sshd ignoreip` 核对实际列表。Docker 转发规则从主菜单 `[6] UFW 防火墙与 Fail2ban` 更新，公网 UDP 服务须先按**容器内目标端口**配置 UFW route allow。默认栈已由 `--init-srv` 放行 HY2、443/udp 和容器内的 STUN 3478/udp。第三方 ufw-docker 规则块继续由其所有者管理。上线后执行 `sudo vpskit --edge-audit`、`sudo vpskit --diagnose` 和 `sudo vpskit --audit` 核对实际端口、日志和内核规则。

**存量主机接入 s-ui 扫描封禁**。已完成边缘迁移的 VPS 可以直接升级。在修复版仓库目录运行 `sudo ./vpskit.sh --install-cli`，再打开工具箱选 `[e] → [u]`。升级会补齐 IPv4、IPv6 封禁集合并加载 `sui-reality-scan` jail。若旧容器仍在写 `json-file`，需将 02-s-ui 模板中整个 `logging` 段合入现有 Compose，再执行以下命令应用日志驱动。重建 s-ui 时已有代理连接会短暂中断。

```bash
sudo docker inspect -f '{{.HostConfig.LogConfig.Type}}' s-ui
# 旧驱动切换到 journald 后，应用 Compose 变更
sudo docker compose -f /srv/stacks/02-s-ui/compose.yaml up -d --no-deps s-ui
sudo journalctl CONTAINER_NAME=s-ui -n 5 --no-pager
sudo fail2ban-client status sui-reality-scan
sudo vpskit --edge-bans
```

同一来源 IP 在 20 秒内累计 15 次 `REALITY: processed invalid connection` 会进入永久 `proxy` 封禁集，SSH 端口保留。普通连接断开或 EOF 不计数。

> **💡 双救援通道本地代理避坑提示**：若你的本地电脑开启了系统全局代理（连接本机 `s-ui` 节点），直接访问 Tailscale 私网地址（`100.64.0.0/10`）会被发往远端 `s-ui` 并触发 `ip_is_private -> reject`。请在本地代理客户端的分流规则中将 `100.64.0.0/10` 设为 `DIRECT` 直连。

### 4. 管理 Docker 容器端口公网暴露
从主菜单选 **`[p] 端口放行与撤销`**。面板展示 UFW 规则及运行中容器的端口映射。对 `8080->80/tcp`，Docker 目标端口填 `80/tcp`；对映射到容器内 STUN 的高位 UDP 端口，填 `3478/udp`。

| 目标 | 放行 | 撤销放行 |
|---|---|---|
| VPS 宿主机监听的端口 | `[1]` | `[4]` |
| Docker 容器内的目标端口 | `[2]` | `[3]` |

输入端口后面板会刷新。Docker 转发规则对同一目标端口和协议的转发流量生效。仅通过 NPMplus 提供访问的服务可继续绑定回环地址。脚本中可使用 `sudo vpskit --allow-docker-port 80/tcp` 和 `sudo vpskit --deny-docker-port 80/tcp`。

### 5. `03-cpa` NPMplus 反代鉴权与插件开荒指南

`03-cpa` 容器启动后，按以下规范在 NPMplus 中配置反代与下游分发（详细本机密钥与预渲染代码见服务器 `/srv/README.md` 及 `/srv/ops/nginx-snippets/`）：

1. **NPMplus 站点与鉴权避坑（关键）**：
   - **切勿启用 NPMplus Access List (HTTP Basic Auth)**：两个站点的 `Access List` 均须保持 `Publicly Accessible`。开启 Basic Auth 会占用 `Authorization` 请求头，导致 CPA 管理后台 JS 无限弹 `401` 密码框、AI 客户端 Bearer/API-Key 鉴权全部失效！真实白名单与鉴权由 `[Advanced]` 代码块强制接管。
   - **管理端 `ops-cpa.<主域名>` -> `http://cpa:8317`**：勾选 `WebSockets Support`、开启 `Disable Response Buffering`、绑定泛域名 SSL 证书，在 `[Advanced]` 完整粘贴 `/srv/ops/nginx-snippets/admin-cpa-guard.conf`（仅 Tailscale 与本机 `s-ui` 唯一管理员账号可达，陌生人静默 `444`；内置同源 `/keeper/` 转发至 `cpa-keeper` 供 `keeper` 侧边栏内嵌）。
   - **推理口 `api.<主域名>` -> `http://cpa:8317`**：**同时开启 `Disable Crowdsec Appsec`、`Disable Request Buffering`、`Disable Response Buffering`**（防大上下文 `500` 与 SSE 流式卡顿），**切勿勾选 `Block Common Exploits`**（防止熟人代码 Prompt 中的 SQL/Shell 触发误杀 `403`），在 `[Advanced]` 完整粘贴 `/srv/ops/nginx-snippets/cpa-v1-guard.conf`（仅放行带合法凭证头的 `/v1/*` 与 `/v1beta/*`）。
2. **后台绑号、8 插件精简协同与多用途 Key 分发**：
   - 使用 `/srv/ops/ports.env` 中的 `CPA_MGMT_SECRET` 登录 `https://ops-cpa.<主域名>/management.html`，在 `OAuth Providers` 中通过粘贴回调 URL 添加 Antigravity / Claude / Codex 账号。
   - **启动与归档开关**：因默认开启了 `cpa-session-archive`（已收敛缓冲为 `32/4MB` 降低内存峰值），启动 `03-cpa` 请用 `cd /srv/stacks/03-cpa && sudo docker compose --profile archive up -d`（同时拉起 `cpa`、`cpa-keeper` 与私网隔离的 `cpa-session-collector`，并受每日 `15GiB` 红线 GC 守护）；后续如需停用归档，将 `/srv/data/cpa/config.yaml` 中 `cpa-session-archive.enabled` 改为 `false` 并执行 `sudo docker compose --profile archive stop cpa-session-collector && sudo docker restart cpa`。
   - **日常运维与插件配合**：
     - **API Key Manager (`cpa-secret-manager`) & Keeper**：侧栏点 `API Key Manager` 创建官方原生 `sk-...` 密钥，按用途/熟人设中文备注、过期时间、Token/金额预算及**单 Key 模型白名单**——**`Keeper` 100% 识别每把 Key**（使用 `/srv/ops/ports.env` 中的 `KEEPER_LOGIN_PASSWORD` 登录 `/keeper/` 查看账单与生成单 Key 分享页）。
     - **Fleet Manager 只显示一个 Codex 账号时**，先在 CPA 的认证文件列表核对 Codex 凭据数量和各自的账号优先级。Fleet Manager 只列出最高 CPA 优先级组。要让多个账号一起调度，把希望纳入的账号设为相同的最高优先级（例如全部为 `0`），再到 Fleet Manager 刷新额度并核对账号数。插件配置中的 `priority: 80` 控制插件执行顺序。
     - **10% 额度保护**需要在每个账号的 **Edit → Protection mode** 开启。**Settings** 中 5 小时和周额度的默认阈值均为 10%。读到任一适用窗口剩余 ≤10% 时，插件会优先选其他可用账号。全部候选都不可用时，CPA 的 `fill-first` 回退仍可能选中受保护账号。两次额度读取之间也可能用穿阈值。若要停止向某个账号派发新请求，可在 CPA 认证文件列表中停用该凭据，窗口重置后再启用。已发出的请求仍可能消耗额度。[Fleet Manager 账号保护与调度说明](https://github.com/doer-ee/cpa-plugin-codex-fleet-manager/blob/v0.5.0/README.zh-CN.md)
     - `codex-switch-guard` 采用 `strip` 策略清洗 Codex 跨号加密状态防 `400`；`antigravity-proactive-refresh` 提前续期防 `401`；`lamplighter` 可配 Bark/Telegram 告警与 5h 点火。

### 6. 备份规范、快照管理与系统清理
每次运行修改系统文件前，工具箱都会在 `/var/backups/vps-init-kit/` 下自动生成快照：

```bash
# 查看历史快照
sudo vpskit --list-backups

# 预览四层清理清单（零删除）
sudo vpskit --prune-backups --keep 5 --keep-archives 2 --dry-run

# 打印完整编号清单后选择 safe、编号/区间或 all；风险项需再次输入 yes
sudo vpskit --prune-backups

# 一键回滚最新一次变更
sudo vpskit --rollback
```

`/srv` 归档默认存入 `/var/backups/vps-init-kit/archives/`，不会作为配置快照回滚。
默认保留 10 个配置快照、3 个迁移归档、3 个受管 `.bak`，系统轮转按系列保留 1 个。
`--non-interactive` 仅清理 safe 项；Docker 挂载与边缘防护状态始终受保护。
完整位置、权限、四层范围与确认规则见 [备份与清理规范](docs/backup-policy.md)，交互菜单入口为 `[r]`。

## 存量 VPS 边缘防护平滑迁移 (C1–C3)

- `vpskit --edge-render --root <预览目录> --config <配置.json>` 支持在任意隔离目录无副作用预览 NPMplus、logrotate 与 nftables 派生配置。
- 存量服务器无需重跑 `--all` 或 `--init-srv`，按 **C1 盘点与快照备份 -> C2 容器适配、脱敏日志与双救援管理路径核验 -> C3 内核表加载、Spamhaus DROP 与 Fail2ban 无缝票据交接** 三阶段渐进切流；切换完成后日常即可通过 `sudo vpskit` -> `[e]` 面板管理。
- 完整操作步骤、实测避坑清单、交接核验与受控/应急回滚流程见 [存量服务器接入与回滚手册](docs/edge-manual-migration.md) 与 [离线验证记录](docs/edge-offline-validation.md)。
