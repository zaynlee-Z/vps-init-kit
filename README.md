# vps-init-kit · Secondary Proxy VPS

这是 `feat/proxy-quick-deploy` 的独立说明，用于临时或副机代理 VPS，部署 Docker、S-UI、VLESS + REALITY + Vision，并可选 Komari 与 Host-Guard。

> [!WARNING]
> **`feat/proxy-quick-deploy` 是独立分支，仅供 secondary/temporary proxy VPS 节点使用。** 本分支的范围是 Docker + S-UI VLESS + REALITY + Vision，**MUST NEVER be merged into `main`**。

## Quickstart

### 一键交互式部署（推荐）

自动检查 RAM，提示选择 1G/2G Swap，按内存提示是否启用 Fail2ban/Host-Guard，最后一次完成部署。

```bash
sudo VPSKIT_BRANCH=feat/proxy-quick-deploy bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/zaynlee-Z/vps-init-kit/feat/proxy-quick-deploy/bootstrap.sh) "$@"' _ --profile apply proxy
```

### 一键 cloud-sg 无人值守部署

适合由云安全组负责访问控制的 512M/1C1G 主机。该模式跳过本机 SSH/UFW 修改，默认使用 1G Swap。

```bash
sudo VPSKIT_BRANCH=feat/proxy-quick-deploy bash -c 'bash <(curl -fsSL https://raw.githubusercontent.com/zaynlee-Z/vps-init-kit/feat/proxy-quick-deploy/bootstrap.sh) "$@"' _ --profile apply proxy --firewall-mode cloud-sg -y
```

### Git 单分支克隆并安装 CLI

```bash
git clone -b feat/proxy-quick-deploy --single-branch https://github.com/zaynlee-Z/vps-init-kit.git /opt/vps-init-kit
sudo /opt/vps-init-kit/vpskit.sh --install-cli
sudo vpskit --profile apply proxy
```

### 固定本分支自更新

```bash
sudo vpskit --self-update --branch feat/proxy-quick-deploy
```

## 适用规格与内存

| 主机规格 | 建议模式 | 说明 |
| --- | --- | --- |
| 1C512M | `cloud-sg` + 1G–2G Swap | 最低可用配置。跳过本机 SSH/UFW 与 Host-Guard，交给云安全组管理访问控制。 |
| 1C1G 及以上 | `host-ufw` 或 `cloud-sg` + 1G/2G Swap | 舒适运行完整 S-UI，并可按需启用 Komari 与 Host-Guard。 |
| 2C2G 及以上 | 任一模式 + 2G Swap | 适合多节点并行维护、启用监控和 Host-Guard 的余量配置。 |

代理服务常驻约 **260–430 MB resident RAM**，实际值取决于 Docker、sing-box、Komari 与系统服务。Swap 支持 **512/1024/2048/4096 MB**，并要求至少 **3 GiB** 可用磁盘空间。

本分支同时支持 Docker 与裸机 Native 部署：`sudo vpskit --profile apply proxy --runtime native`。已有 S-UI 可用非破坏性接入：`sudo vpskit --proxy adopt [--reality-port PORT] [--panel-port PORT] [--firewall-mode cloud-sg|host-ufw] [--swap-mb N] [--with-guard]`。

Host-Guard 之外，代理主机提供主机级 CN IPv4+IPv6 allow-only：`sudo vpskit --cn-allow on|off|status|sync`（或 `--sync-cn`）。启用前请先完成海外固定管理员 IP 的 host-global 白名单预检。Native REALITY Guard 提供三层升级（10 分钟 → 1 小时 → 永久），2 秒突发合并；已认证会话可重置并享有 24 小时永久封禁豁免：`sudo vpskit --reality-guard status|strikes|reset`。

白名单默认 TTL 为 7 天：`sudo vpskit --wl add <IP>`；永久条目须显式 `--permanent`，或在 TUI 输入 `YES`。完整解封会立即生效并支持手工 CIDR carve，条目过期后不会再次自动封禁。

## 部署模式与 REALITY 端口

| 模式 | 本机行为 | 适用场景 |
| --- | --- | --- |
| `host-ufw`（默认） | 配置双栈 UFW、Docker `DOCKER-USER` 与 SSH 白名单 | 希望由主机本地防火墙负责入口控制 |
| `cloud-sg` | 跳过本机 SSH/UFW 修改，由云厂商安全组控制入口 | 云平台已维护安全组，或 512M 最低配主机 |

新部署默认使用 **18475/tcp** 作为 REALITY 端口。S-UI 面板端口由工具箱分配并写入状态文件。修改 REALITY 端口时，工具箱会先备份，再更新 S-UI、交付文件和防火墙规则。

```bash
sudo vpskit --proxy set-reality-port <PORT>
```

`<PORT>` 必须在 `10000–60000`。交互菜单入口是主菜单 `[p]`，或 `[6]` → `[p]`，再选 `[14] 修改 REALITY 端口`。

## 可选 Host-Guard

Host-Guard 是独立的 nftables + Fail2ban 防护，不安装 Web 面板。低内存主机可以保持关闭。

```bash
# 新机部署时启用
sudo vpskit --profile apply proxy --with-guard

# 已部署代理启用
sudo vpskit --proxy enable-guard

# 受控回滚 Host-Guard
sudo vpskit --edge-rollback
sudo vpskit --edge-rollback --finish
```

`cloud-sg --with-guard` 仍由云安全组承担外部入口控制，本机 Host-Guard 负责已启用的本地防护。回滚前按提示处理封禁票据，避免把当前 SSH 来源锁在门外。

## 多主机共享配置

共享模板是 [`templates/proxy/proxy.conf.example`](templates/proxy/proxy.conf.example)，只包含可复用的非机密设置。运行下面的命令会生成默认配置 `/etc/vpskit/proxy/config.conf`。

```bash
sudo vpskit --proxy init-config
```

可用 `--proxy-config <file>` 指定共享配置。密码、UUID、REALITY 私钥和 Komari Token 不应写入共享模板。Komari Token 放在单机私有文件中，文件权限必须是 `0600`，再用 `--proxy-secrets` 传入。

```bash
sudo install -m 600 /dev/null /root/proxy-secrets.conf
sudoedit /root/proxy-secrets.conf
# 文件内容示例：KOMARI_TOKEN="该节点的Token"
sudo vpskit --profile apply proxy \
  --proxy-config /root/proxy.conf \
  --proxy-secrets /root/proxy-secrets.conf
```

S-UI 管理面板默认是 HTTP。优先通过 Tailscale 私网访问，或使用 SSH 本地端口转发，避免直接暴露面板端口。

```bash
ssh -L <local_port>:127.0.0.1:<panel_port> <ssh_user>@<server>
```

代理状态、交付信息与实例配置保存在 `/etc/vpskit/proxy/`，其中 `delivery.txt`、`delivery.json` 和 `instance.json` 为权限受限文件。Compose 文件位于 `/srv/proxy/s-ui/compose.yaml`，S-UI 数据位于 `/srv/data/s-ui/`，代理备份位于 `/var/backups/vps-init-kit/proxy/`。

## 日常运维

### CLI 速查

```bash
# 状态、验收与交付报告
sudo vpskit --proxy status
sudo vpskit --proxy verify
sudo vpskit --proxy report
sudo vpskit --proxy report --show-secrets       # 仅在可信终端显示密码和链接

# 白名单或端口变化后同步防火墙
sudo vpskit --proxy sync-firewall

# 修改 REALITY 端口（自动备份并验收）
sudo vpskit --proxy set-reality-port <PORT>

# 备份、恢复、升级和卸载
sudo vpskit --proxy backup
sudo vpskit --proxy restore <archive>
sudo vpskit --proxy upgrade --sui-image docker.io/alireza7/s-ui:<version>
sudo vpskit --proxy uninstall
sudo vpskit --proxy uninstall --purge-data

# 主机与安全审计
sudo vpskit --audit
```

升级只接受固定版本的 S-UI 镜像，不使用 `:latest`。恢复前会校验归档并在失败时回滚。卸载默认保留 `/srv/data/s-ui`，`--purge-data` 会同时删除 S-UI 数据与交付凭据。`--proxy report --show-secrets` 只在交互终端输出机密。

### TUI

- 主菜单 `[p]` 进入“临时代理管理”。
- 主菜单 `[6]` 进入“容器与服务”，再按 `[p]` 进入代理管理。
- 代理菜单提供状态、验证、报告、防火墙同步、备份、恢复、升级、卸载、Host-Guard 和 REALITY 端口修改。

## 相关文件

- `vpskit.sh`：CLI 入口、帮助文档与 TUI 主菜单。
- `modules/09-proxy.sh`：代理部署、维护和代理 TUI。
- `lib/proxy_runtime.py`：配置解析、实例状态、验收、备份与恢复。
- `templates/proxy/proxy.conf.example`：多主机共享配置样例。

主分支提供完整的生产全栈套件，包括 NPMplus、Shield、CPA、SubBoost、WARP 等能力。本分支保持独立，禁止合并到 `main`。
