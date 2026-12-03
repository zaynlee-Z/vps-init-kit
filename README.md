# vps-init-kit (Debian 13 Trixie 专属开荒与安全工具箱)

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
   - 小内存机器自动按需配置 **Swap**（同时兼容 `ext4`/`xfs` 与 `btrfs`）并调优 `vm.swappiness=10`。
3. **官方最新稳定版 Docker (`03-docker.sh`)**
   - 采用 Debian 13 标准 **deb822** 格式（`/etc/apt/sources.list.d/docker.sources`）安装最新稳定版 `docker-ce` 与 `docker-compose-plugin`（支持国内外源自动探测切换）。
   - 使用 `jq` 非破坏性合并 `/etc/docker/daemon.json`，自动注入容器日志大小上限（`10m` x `3`）与 `live-restore`。
4. **SSH 零失联加固与满配防火墙 (`04-security.sh` + `05-firewall.sh`)**
   - **保留 `root` 仅密钥登录**（`PermitRootLogin prohibit-password`），支持粘贴公钥或从 GitHub (`github.com/<user>.keys`) 自动拉取并严格校验格式；可选创建普通 `sudo`（含 `docker` 组）用户。
   - **兼容保留 `cloud-init`**：通过 `00-vpskit-hardening.conf` 最高优先级覆盖及 `/etc/cloud/cloud.cfg.d/99-vpskit-ssh.cfg`（`ssh_pwauth: false`）防止云平台重启重置密码开关；自动处理 `ssh.socket` 端口劫持。
   - **UFW + Docker 双栈防绕过**：向 `/etc/ufw/after.rules` 与 `/etc/ufw/after6.rules` 幂等注入 IPv4/IPv6 `DOCKER-USER` 链防护规则，彻底解决 `docker run -p` 绕过 UFW 裸奔公网的问题。
   - **Fail2ban 职责分离联动封禁**：SSH 采用 `systemd` + 宿主机 `ufw` 入站封禁；Web 容器网关采用专用 `vpskit-ufw-docker`（`ufw route` 转发链精准掐断容器 `80/443`，真封公网扫描器且永不误锁宿主机 SSH），内置封禁溯源雷达与一键解封自己工具。
   - **零失联安全门禁**：先放行防火墙新旧双端口 -> `sshd -t` 语法校验并平滑重载 -> **暂停等待你新开终端窗口实测登录确认** -> 确认成功后再撤除旧 22 端口；测试失败或中断一键原子回滚！
5. **Komari + Zig Agent 极轻量监控探针 (`06-komari.sh`)**
   - 原生集成 [`luodaoyi/komari-zig-agent`](https://github.com/luodaoyi/komari-zig-agent)（内存仅约 ~1.2MB RSS），支持国内外网络自动切换 jsDelivr 加速拉取，默认开启 `--disable-web-ssh` 强化被控端安全。
   - 同时支持将已有官方 Go 版 Agent 一键平滑替换为 Zig Agent，以及在主控机上通过 Docker Compose 快速拉起 [`komari-monitor/komari`](https://github.com/komari-monitor/komari) 服务端面板。
6. **企业级 `/srv` 容器编排、双救援管理白名单与隔离 WARP 防送中 (`07-srv-stacks.sh`)**
   - 按关注点分离构建 `/srv/{stacks,data,logs,ops}` 与服务级无登录 UID (`20010~20060`)，自动分配随机高位端口并锁定全套 `.env` 为 `0600`。
   - **管理后台双救援（零单点故障）**：4 大管理后台（Dockge / NPMplus / s-ui / CPA）同时支持 **Tailscale 私网直连** 与 **经本机 `s-ui` 唯一管理员账号访问 HTTPS 反代域名**（公网陌生人一律 `444` 静默掐断，普通节点用户由 `s-ui` 路由层直接 `reject`）。
   - **公开共享服务正常外网访问**：网盘（FileBrowser）、密码库（Vaultwarden）、监控（Komari）、订阅与 CPA `/v1/`（含 `/v1beta/` 多协议防扫防漏）接口均通过 NPMplus `443` 标准 HTTPS 安全对外提供服务，Fail2ban 短窗口精准猎杀异常探测并自动豁免 `429/499`。
   - **`03-cpa` 只读插件防篡改与低开销协同**：内置宿主机 SHA-256 强校验插件同步器（`--cpa-plugins`），将精简严选的 8 款官方插件（`cpa-secret-manager` / `codex-fleet-manager` / `codex-switch-guard` / `antigravity-proactive-refresh` / `lamplighter` / `keeper` / `cpa-session-archive`〔默认停用〕/ `request-viewer`）锁死为 `root:20030` 只读挂载；同栈集成非特权旁路容器 `cpa-keeper`（`cpa-usage-keeper`，同源挂载于 `ops-cpa.<主域名>/keeper/`）与 `15GiB` 归档容量红线守护。
   - **`08-warp` 纯内网隔离出口**：在容器内提供 Cloudflare WARP IPv6/IPv4 双栈 SOCKS5/HTTP 出口解决 Google/YouTube 送中与 AI/流媒体限制，零宿主机路由污染。
   - **`09-subboost` 可视化订阅转换与私有模板库**：集成 [`SubBoost/subboost`](https://github.com/SubBoost/subboost) 官方镜像栈，将 PostgreSQL 数据库与定时刷新器锁死在无外网私有网桥 `net_subboost_internal`；对外通过 NPMplus + `subboost-guard.conf` 承载，兼顾**游客纯前端无状态转换**与**管理员加密多套模板库 + 托管订阅自动刷新**。

---

## 目录结构

```text
vps-init-kit/
├── bootstrap.sh              # 远程一键拉取与全局命令注册脚本
├── vpskit.sh                 # 主入口（支持交互式菜单 + CLI 命令行模式）
├── config/
│   ├── defaults.conf         # 全局默认参数配置模板
│   └── local.conf            # (可选, 已加入 .gitignore) 本地私有敏感配置覆盖
├── lib/
│   ├── common.sh             # 日志、交互输入、APT 锁等待与幂等文件写入库
│   ├── detect.sh             # 系统版本、CPU架构、KVM/LXC虚拟化、网络与 SSH 状态探测
│   └── backup.sh             # 时间戳快照备份与原子回滚引擎 (/var/backups/vps-init-kit/)
└── modules/
    ├── 01-clean.sh           # 保守安全清理与 journald 限额
    ├── 02-base.sh            # 必备软件、NTP 时间同步、BBR 与智能 Swap
    ├── 03-docker.sh          # 官方 deb822 源 Docker CE + daemon.json 配置
    ├── 04-security.sh        # SSH 密钥校验、端口迁移、cloud-init 兼容与零失联门禁
    ├── 05-firewall.sh        # UFW 防火墙、DOCKER-USER 防绕过与 Fail2ban
    ├── 06-komari.sh          # Komari Zig Agent 探针接入与主控端 Docker 部署
    ├── 07-srv-stacks.sh      # /srv 企业级容器编排目录树、随机高位端口与独立 Stack 生成器
    └── 99-status.sh          # 全景体检与安全状态看板
└── templates/
    └── srv/                  # 独立容器编排模板 (Dockge/NPMplus/s-ui/CPA/Komari/Vaultwarden/FileBrowser/DERPer/WARP/SubBoost) + Fail2ban/Nginx/s-ui 防护与分流片段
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
```

### 3. 封禁溯源雷达、一键解封自己与全盘安全合规审计
```bash
# 查看当前被封禁的 IP、具体触发了哪个网站域名、什么原因被封
sudo vpskit --bans

# 调试误封时一键自动识别并解封当前 SSH 登录的本机 IP（也可传指定 IP 或 all）
sudo vpskit --unban self

# 免装 sqlite3 自动查出 NPMplus 管理员邮箱并无痕重置密码
sudo vpskit --npm-reset-pw

# 运行深度安全与 /srv 架构合规审计（野生监听端口、双栈防绕过、0600 权限与内网固定 IP 校验）
sudo vpskit --audit
```

### 4. 管理 Docker 容器端口公网暴露
开启 `DOCKER-USER` 防护后：
- **推荐做法**：容器绑定本地回环 `-p 127.0.0.1:8080:80`，由 NPMplus 反代（仅开放公网 `443`）。
- **公网直连容器**：若需让外部直接访问 `-p 8080:80` 映射的容器（注意填写**容器内部目标端口** `80`）：
  ```bash
  # 放行容器目标端口 80/tcp
  sudo vpskit --allow-docker-port 80/tcp

  # 撤销放行
  sudo vpskit --deny-docker-port 80/tcp
  ```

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
     - **Codex Fleet Manager（10% 保护防干崩）与多号保护**：侧栏点 `Codex Fleet Manager`，【Settings】5h/周保护阈值默认 10%，并在每个账号【Edit】勾选 **Protection mode**（到线即跳过该号；基于最近一次额度读数，非绝对硬底线；不拦截 Fast）；`codex-switch-guard` 采用 `strip` 策略清洗 Codex 跨号加密状态防 `400`；`antigravity-proactive-refresh` 提前续期防 `401`；`lamplighter` 可配 Bark/Telegram 告警与 5h 点火。

### 6. 配置快照查看与一键回滚
每次运行修改系统文件前，工具箱都会在 `/var/backups/vps-init-kit/` 下自动生成快照：

```bash
# 查看历史快照
sudo vpskit --list-backups

# 一键回滚最新一次变更
sudo vpskit --rollback
```
