# 存量手工 VPS 的边缘防护接入与回滚

本手册由服务器所有者在 Debian 13 上执行。保留当前 SSH 会话、第二个已登录的 SSH 窗口、VNC、Tailscale 和唯一 s-ui 管理员账号。先记录这两条管理路径的登录结果和实际目标端口，再改变任何发布地址。下文命令在 root shell 中执行，仓库工作目录记为 `kit`。本次 B 的测试记录见 [离线验证](edge-offline-validation.md)。

## C1　盘点和保留恢复材料

1. 记录云安全组、`ip -br addr`、`ip -4 route`、`ip -6 route`、实际 DNS 和 SSH 端口。已知公网接口为 `ens7`，IPv6 默认网关是链路本地 RA 地址。记录 Docker 29.10.1 的 iptables 后端、iptables-nft、IPv4 DOCKER-USER 中 ufw-docker 跳转、各族实际规则及计数。新表使用独立的 inet prerouting，在 conntrack 后、Docker DNAT 前检查来包。
2. 用下表补全**宿主机**端口、协议、绑定地址、云规则和可达性。检查 `docker ps --format '{{.Names}} {{.Ports}}'`、`ss -lntup`、`docker network inspect net_core`。双栈发布可以出现在 IPv4-only 的桥上。
3. 在 0700 的 C1 目录内保存有效配置、镜像标识和可恢复的 NPMplus 应用备份（含站点 Advanced、证书、持久化数据库的一致备份）、Compose 与 .env、s-ui 路由、原 Fail2ban 配置、UFW 状态及规则。保持原镜像可用。以下命令保存部分证据，导出物只在本机查看。运行中的 SQLite 使用其备份接口。

```bash
umask 077
kit=/opt/vps-init-kit
backup=$(mktemp -d /root/vpskit-edge-C1.XXXXXXXX)
docker inspect -f '{{.Image}}' npmplus > "$backup/npm-container-image"
docker image inspect --format '{{.Id}} {{json .RepoDigests}}' "$(cat "$backup/npm-container-image")" > "$backup/npm-image"
docker exec npmplus nginx -T > "$backup/nginx-T" 2>&1
nft -a list ruleset > "$backup/nft"
LC_ALL=C ufw status numbered > "$backup/ufw.status"
cp -a /etc/fail2ban "$backup/etc-fail2ban"
cp -a /etc/ufw "$backup/etc-ufw"
cp -a /srv/stacks/01-npmplus "$backup/stack-01-npmplus"
tar -C /srv/data -czf "$backup/npmplus-data.tgz" npmplus
python3 - "$backup/fail2ban.sqlite3" <<'PY'
import sqlite3, sys
src = sqlite3.connect("/var/lib/fail2ban/fail2ban.sqlite3")
dst = sqlite3.connect(sys.argv[1])
src.backup(dst)
dst.close()
src.close()
PY
systemctl cat fail2ban > "$backup/fail2ban-unit"
for jail in npmplus-scan sshd; do
    fail2ban-client get "$jail" actions > "$backup/$jail.actions"
    fail2ban-client get "$jail" ignoreip > "$backup/$jail.ignoreip"
    fail2ban-client get "$jail" banip --with-time > "$backup/$jail.expiry"
done
```

| 入口 | 已知现网情况 | 所有者填写与复验 |
|---|---|---|
| SSH | 高位 TCP，sshd jail 读 journal | 云→本机端口，新连接，服务时区 |
| api、sub、status | NPMplus 在 443 TCP/UDP 双栈发布，DISABLE_HTTP=true | 各公网目的地址＋接口＋协议＋端口，80 入站关闭 |
| NPMplus 81、s-ui 面板、CPA 8317、Keeper 8080、Dockge、FileBrowser | 后台宿主端口双栈；FileBrowser 仍在运行 | 每一个高位宿主端口加入 `admin_tcp`。记录 TS 直连和桥内反代的目标 |
| s-ui 节点、DERP/STUN | 节点三组、DERP TCP/UDP 对公网服务 | 核实实际发布值，与 admin_tcp 无重叠 |
| CPA OAuth、s-ui 订阅辅助、Komari、WARP | 部分发布只在 127.0.0.1 | 核对无额外 IPv6 或非预期公网绑定 |
| net_core / net_cpa_internal | IPv6 均关闭；net_core 的网关为 172.22.0.1 | 记录经 s-ui 的 .20 → NPM .10 及回程，与外部双栈对端分开测 |

在备份的 `nginx-T` 中定位 HTTP、每个目标 server、location 和兜底站的 `access_log`、`server_name`、HTTP/stream real-IP 模块与 `http_top.conf`。保留含端口 Host、IPv4/IPv6 来源及时间偏移的脱敏样本。当前只知道原 HTTP 格式包含 `$request`、Referer 与 UA。摘要、逐站配置和日志样本在提供的证据中仍是占位符。不要把包含 query、订阅路径、密钥的原文复制到工单。

确认 `npmplus-scan` 的唯一 action 为 `vpskit-ufw-docker`，`sshd` 的为 `ufw`。比对当前每条活动 ticket 和单 IP UFW 规则。所给编号 [1]–[6] 和 [7]–[28] 仅是取证时刻的编号。手工同形规则无法由 UFW 自证所有权；如果现场与“无手工单 IP 封禁”的盘点有差异，先保留旧动作并独立确认归属。确认 Fail2ban 服务与命令行使用同一时区。NPMplus 的 America/New_York 并不决定宿主机 Fail2ban 的时区。

已完成 C3 迁移的主机，更新工具箱后可运行 `sudo vpskit`，选 `[e] → [u]` 加载新版边缘规则。日常域名登记从主菜单 `[w]` 进入，端口放行与撤销从 `[p]` 进入。Docker 规则使用容器内目标端口，例如 STUN 填 `3478/udp`。

## C2　分别渲染、观察日志和管理路径

### 生成候选配置

使用已审核版本的仓库注册全局 CLI，`--install-cli` 会复制仓库到 /opt/vps-init-kit 并更新 /usr/local/bin/vpskit。现有服务器无需运行 `--all` 或 `--init-srv`。准备 Python 3.11+、nft、iproute2、dig、Fail2ban、logrotate，核实固定版容器内有 nginx 和 curl。将 `templates/edge/edge.example.json` 复制到 C1 私有目录，并替换所有示例值：

- `domain`、`admin_sites`、`fallback_names` 使用实际 Nginx `server_name`；若公开业务子域使用了自定义前缀（例如监控站为 `kom.<主域名>` 而非默认 `status.<主域名>`），通过可选字段 `api_sites`、`sub_sites`、`status_sites` 显式列出前缀或完整主机名，确保 `http-base.conf` 准确归类五类安全日志。核对 s-ui 对全部管理域的唯一管理员路由和通用拒绝规则。
- `web` 逐条填写公网网卡、本机目的地址、实际 Web TCP 和 QUIC UDP 列表。若 `ip -6 addr show dev <公网网卡> scope global` 为空（如纯 IPv4 机器仅存在 `fe80::` 链路本地地址），`web` 数组只填 IPv4 条目。关闭 QUIC 的条目用空 UDP 列表。闭合的 80 只在行为 ban 集中兜底。地址共享同一监听的站点共享内核情报例外。
- `admin_tcp` 填实际高位映射，包括在线 FileBrowser、Dockge。保留原绑定即可，由 WAN 本机原始目的规则拦截；TS 和普通 Docker 桥不经过 WAN 入站规则。若原来直接依赖 TS 地址发布，应保留该地址。确认正常节点/DERP/SSH 与后台端口无重叠。
- `protected` 补齐实际 DNS 上游（含本机 stub 背后的递归服务器）、公网 NAT 地址及其他必保地址。程序同时读取本机地址、默认网关和 resolv.conf 的 nameserver。
- 为 `allow_probe`、`deny_probe` 填该版本 Country MMDB 中已验证的**非 Anycast 单播 IP** 和预期大写国家码（如 `["223.5.5.5", "CN"]` 与 `["8.8.8.8", "US"]`；切勿使用 `1.1.1.1` 等新版 MaxMind 库无国家定位的 Anycast 地址）。`unknown_probe` 选库内查不到且未获豁免的地址（如 `192.0.2.1`）。后续使用 `--geo` 切换国家策略时，运行态内置 `PROBE_POOL` 会自动匹配允许/拒绝样本，无需反复手改 `edge.json`。

```bash
preview=$(mktemp -d /tmp/vpskit-edge-preview.XXXXXXXX)
vpskit --edge-render --root "$preview" --config "$backup/edge.json"
# 核对 preview/srv/ops/edge-runtime/nft/edge.nft 内的接口、集合、端口和 hook
nft -c -f "$preview/srv/ops/edge-runtime/nft/edge.nft"
vpskit --edge-render --config "$backup/edge.json"
vpskit --edge-check-ports
```

现网有效的两个手工文件均为 root:root 0600。初始空名单有效。地区文件 `/srv/ops/geo-deny-countries.conf` 每行一个 ISO 国家码。来源文件 `/srv/ops/source-whitelist.conf` 每行格式为 `IP、规范 CIDR 或 DDNS [scope=geo|source-exempt] [target=public-web] [expires=YYYY-MM-DDTHH:MM:SSZ]`，可加行尾注释。入站裁决优先级固定为 `@admin_tcp` 硬隔离、显式可信白名单、自动或普通手工黑名单、动态行为封禁 `@f2b_*`、威胁情报 `@drop_v4/v6`。可信白名单覆盖 Web 443 以及配置中的 s-ui、Reality、AnyTLS、Hy2、DERP 等精确公网业务端点，白名单规则不受 `ct state new` 限制，新增白名单会自动清理已存在的 `f2b_*` 封禁。自动与普通手工黑名单按最长前缀匹配，`mode=hard` 的显式硬封优先于白名单。两者仍受后端鉴权。把经过来源校验的 Country MMDB 安装为 `/srv/ops/Country.mmdb`（0600）。后续更新用同目录临时文件加 rename，然后运行探针与同步。

### 切换日志与站点片段

1. 在原 `npmplus-scan` 仍运行时，备份并把 `templates/srv/fail2ban/filter-npmplus-transition.conf` 安装为 `/etc/fail2ban/filter.d/npmplus-scan.conf`。该过渡过滤器同时识别原时间格式和新安全日志。先 `fail2ban-client -t`，再 `fail2ban-client reload npmplus-scan`。核对原 ban 和 UFW 仍在。首次部署没有旧 Web jail 时跳过这一步。
2. 在现有 NPMplus Compose 上单独合并仓库 01-npmplus 模板中的 **build、image 和只读挂载**。保留原时区、UID/GID、端口、持久卷和环境。固定基座是 `2026-11-18-r1@sha256:de97158ec24f463ce2b7fe6bbac58afe0ee9f4e2eb6beed380b9af041b1abcf6`。这是阶段 A 的上游候选。比较 C1 的现网 digest 和该发行版的迁移说明，涉及 NPMplus 数据库升级时先验证应用备份可还原。镜像适配脚本匹配固定版配置与 rotation loop 后才构建。保留 `LOGROTATE=true` 以启用原落盘路径，移除镜像内的轮转循环，GOA 保持 false。从 /srv/ops **只挂** `/srv/ops/edge-runtime/nginx:/etc/vpskit-edge:ro`，里面只有派生配置。活动 Country 库单独只读映射 `/srv/data/vpskit-geoip:/etc/vpskit-geoip:ro`（置于 `/data` 之外，避免启动脚本对只读卷执行 chown 刷错，也不覆盖 NPMplus 自有 GeoIP 文件）。手工名单、state、nft 和含管理密钥的私有片段留在宿主机。
3. 在该栈目录运行 `docker compose build npmplus`，核对 `docker compose config --quiet` 后用 `docker compose up -d --no-deps npmplus`（刚启动的前 5–25 秒容器正在初始化证书环境与 `npmplus.conf`，待容器日志出现 `Backend PID` / 443 监听就绪后再执行 `nginx -t`，避免启动瞬间报 `ssl_certificate` 参数为空）。先验证高位 SSH 和两条管理路径（若本地电脑开启了系统代理，务必在本地代理规则中将 Tailscale 网段 `100.64.0.0/10` 设为 `DIRECT`，否则会被远端 `s-ui` 私有地址防回环规则拦截）。执行 `docker exec npmplus sh -c 'su-exec "${PUID:-0}:${PGID:-0}" nginx -e /dev/null -t'` 核验配置语法。新版 `alog` 在 HTTP 级接管，显式使用 `alog` 的兜底站自动采用相同格式。审查旧自定义 server/location 有无覆盖为 off、其他文件或其他格式，有则在它的共同配置源修正。无需为各 Proxy Host 粘贴 access_log。
4. 核对 `/srv/logs/npmplus` 目录未开放组或全局写权限（`0750` 或 `0700`）；`npmplus.logrotate` 使用无参 `create` 自动继承原日志文件的权限与数值 UID/GID，无需在宿主机 `/etc/passwd` 额外建号。安装下方 logrotate service/timer，保留独立 state，每 15 分钟检查 maxsize 25M 并按天或大小轮转，仅该 timer 管理这些文件。Docker 的 json-file 独立限额。检查宿主机已有 logrotate.d、cron 和其他 timer 均无相同路径。
5. 在 **admin-rescue、admin-sui、admin-cpa** 合入新版 server 级检查：先核对 `if ($http_host = "") { return 444; }`，再用真实对端 `$vpskit_peer` 判断管理来源（把存量站点 Advanced 中遗留的 `$remote_addr` 全量替换为 `$vpskit_peer`；注意泛域名证书下现代浏览器会对同隧道多管理后台复用 HTTP/2 连接，因此不强制校验 `$ssl_server_name != $host`，避免触发 `ERR_HTTP2_PROTOCOL_ERROR`，非白名单来源仍由 `$vpskit_peer` 100% 静默 `444` 拦截）。保留自己的固定 .20 地址、N100 及凭证置换配置。私有片段使用现网真实参数；仓库中的双下划线标记需要替换。NPMplus 默认信任 172.16/12 等 XFF 上游，此处取 real-IP 改写前对端，空时回退 remote_addr。TS 备用入口和 s-ui 管理员入口各登录一次；用普通节点账号确认管理后台被拒。
6. **api. 的线上旧片段也要更新**。同步当前 `cpa-v1-guard.conf`，保留三种凭证的 `\S{6,}`、注释态 OPTIONS、`proxy_request_buffering off;` 和 `proxy_buffering off;`。核对普通站入口在“# 1. 仅放行”之前。sub. 合并新版片段并保留实际订阅前缀。status.（或自定义监控域）只接入 ordinary.conf。C2 的 observation 版入口为空，不改变地区裁决。管理站、pan. 和 DERP 不引用 ordinary.conf。
7. **从外部客户端或另一台设备**给 api/sub/status、每个 ops 站和未知域兜底各发一个已知时间的无敏感标记请求（⚠️ **切勿在 VPS 宿主机本机执行 `curl` 访问本机 `127.0.0.1:443`、`172.22.0.10:443` 或本机 TS IP 高位端口**，否则流量经宿主网桥呈现 `peer=172.22.0.1`，会触发防网关洗白门禁告警；若不慎在本机请求污染了当前日志，可执行 `logrotate -f -s /var/lib/logrotate/vpskit-npmplus.status /srv/ops/edge-runtime/npmplus.logrotate` 轮转归档后重测。另外，当 `DISABLE_HTTP=true` 且 Default Site 设为 `444` 时，未知 TLS SNI 会在握手阶段被 `ssl_reject_handshake on;` 直接拒绝而不写 HTTP `access.log`；兜底 `444` 实测请从外部客户端复用已有泛域名证书 SNI 并携带未知 `Host` 头，如 `curl -sk --resolve api.<主域名>:443:<VPS_IP> -H 'Host: unknown.invalid' https://api.<主域名>/`）。核对日志文件最后的新记录与入口一一对应，记录 peer/site/status（存量手工机仅需 `access.log`，若同时存在 `fallback_access.log` 一并扫描）。原始请求、查询、订阅路径和凭证头均不应出现在新记录。抽查错误日志和 Docker 输出是否仍旁写假标记，发现泄露先修对应来源。运行 `vpskit --edge-check-logs` 与 `vpskit --edge-probe`。前者在 C2 校验全部五类站点日志覆盖，日常 `--edge-audit` 则仅校验 `alog` 定义和网关洗白而不强求近期同时出现全部五类流量；后者启动临时容器内 Unix socket 探针，同步校验 `region.conf` 语法、候选库、国家表、名单响应及 no-store。初次失败继续使用 observation。
8. **IPv6 洗白门禁**。分别从已知外部公网 IPv4、IPv6 新连接访问，包括启用的 QUIC，逐条对照安全日志 peer 和真实测试地址。若公网 IPv6 在 NPMplus 呈现 172.22.0.1，停止启用该族：撤掉相应 AAAA 和公网 v6 发布/云侧监听，保留已经验证的 IPv4 和 TS 路径；或先修复原生 IPv6 转发并重测。仅撤 DNS 不能阻断 IP 直连。不得把 .1、整个桥、TS 或 XFF 自动列为例外。工具拒绝包含网关的手工授权并报告近期网关日志。

```bash
units="$kit/templates/edge/systemd"
install -m 0644 "$units"/vpskit-npmplus-logrotate.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now vpskit-npmplus-logrotate.timer
logrotate -d -s /var/lib/logrotate/vpskit-npmplus.status /srv/ops/edge-runtime/npmplus.logrotate
```

## C3　逐层启用与核验

1. 安装还原单元与两个同步 timer 的文件，先启动还原单元。检查 `inet vpskit_edge` 与 Docker、UFW 自有表并存。若 C1 已有同名表，先确认归属，不在其上重复建表。

```bash
install -m 0644 "$units"/vpskit-edge-nft.service /etc/systemd/system/
install -m 0644 "$units"/vpskit-{whitelist,drop}-sync.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now vpskit-edge-nft.service
vpskit --sync-drop
systemctl enable --now vpskit-drop-sync.timer
```

从外部双栈核对所有后台高位映射已被 WAN 原始目的规则截住；立刻复验 TS、s-ui 唯一管理员、SSH 和节点。日常 DROP 更新只在一个 nft 事务里替换双族静态集。首次门槛 1382/72，更新按去重前计数拒绝缩水超过 20%。v4 /8…/24、v6 /19…/48 外整批拒载；v4 /8…/11、v6 /19…/28 只触发宽前缀 WARN，受保护地址相交仍拒载。检查 `state/drop-status.json` 的 attempt、两族时间、归属、SHA、source_records、distinct_cidrs 和实际 kernel_elements。首次失败保留既有防护，更新失败核对上一成功版本。

2. 执行 `vpskit --edge-migrate`。在 `/srv/ops/edge-runtime/state/handoff.json` 检查旧 jail/action、IP、起止与绝对到期。旧 Web ticket 一次交给 guard，SSH 交给 ssh；从到期减去当前时间写 timeout。失败、无法识别或永久的旧票据保留旧防护。用独立受控来源、独立测试连接和 `nft -a list chain inet vpskit_edge prerouting` 前后计数验证新表确实接管。使用非管理来源，分别验证新表与旧 UFW 动作；同时存在两套阻断时只看连接超时无法归因。复查 `vpskit --edge-bans` 与旧票据剩余期限。
3. 归属和计数均一致后执行 `vpskit --edge-migrate --commit`。短暂暂停旧 jail 写入，保留 UFW 拦截，最后复读活动 ban，保存精确规则和原配置覆盖文件；重启 Fail2ban、核验三项动作与新集合后才清理已归属的旧规则。过程支持重试。保留用户的全局 ignoreip，检查三个新 jail 的生效 ignoreip，记录与 C1 的差异。名单工具从不写入 ignoreip。Web 使用文件后端 `auto`（优先 `pyinotify`，缺失自动回退 `polling`）并监听 `/srv/logs/npmplus/*access.log`，sshd 保持 `systemd`。用 `LC_ALL=C ufw status numbered` 对照静态规则内容，自动识别 Debian 13 `sshd` 默认 `# by Fail2Ban ...` 注释且不误删管理员手工注释规则，不按旧编号删规则。
4. 执行 `vpskit --sync-whitelist`，核对 `vpskit --edge-audit`、`state/publish.json` 以及 api/sub/status 的真实结果。**再次核对 api. 的现网已由旧八字符预检换为六字符，且两行 buffering off 生效**。按 `@admin_tcp`、可信白名单、黑名单、`@f2b_*`、`@drop_v4/v6` 的顺序核对裁决。黑名单和未知来源在路径和凭证判断之前收到 451/no-store；合法地区继续认证。通过后运行 `systemctl enable --now vpskit-whitelist-sync.timer`。此后每 15 分钟或手动同步处理 expires；DDNS 临时失败最多保留上次成功地址 4 小时，NXDOMAIN 当次撤权。开机先以零地区白名单和零内核情报例外恢复，再同步。显式 `mode=hard` 黑名单优先于白名单，动态行为 ban 仍先于威胁情报例外。
5. 用下表记录每项的时间、策略版本、来源、入口/协议、预期、实测、计数前后值和判定。遇到异常停在当前层，保留 C1 快照和仍工作的管理入口。

| 验收 | C 阶段须取得的证据 |
|---|---|
| T01–T02 | 两条 API 路径、三类假测试凭证、并发 SSE 首包和中断；黑名单/未知先 451/no-store；401 来自预检或后端，429/499/451 在两个 Web jail 的该测试来源增量均为零。候选坏 MMDB 被拒，活动版本不变。 |
| T03–T04 | 零名单，手填 geo 仍需凭证；可信白名单覆盖 Web 443 和已配置的 s-ui/DERP 公网业务端点并绕过 DROP，`@admin_tcp` 仍硬隔离，显式 `mode=hard` 黑名单仍优先于白名单，同一来源的行为 ban 仍生效。 |
| T05–T06 | 两条管理路径变更前后均可登录，普通用户和公网高位直连均失败；同一 IP 的 guard、scan TTL 独立，Web ban 不连坐 SSH。观察新连接和已建立连接后续匹配的入站包计数，定点解封。 |
| T07–T09 | 直连双栈与 s-ui 至 api/sub/status 的“路径、真实 peer、规则、鉴权”；普通/管理站均不受转发头改写，空 Host 或非白名单对端访问后台一律 `444` 拒绝（泛域名证书下保留浏览器 HTTP/2 连接复用），含端口或 IP 的 Host 不影响入 ban 的来源。验证出站测速 sh-ct-v4.ip.zstaticcdn.com:80。 |
| T10–T11 | 双族源记录和内核区间覆盖；坏候选、过期、临时 DNS 失败及 NXDOMAIN；在同一宿主机 logrotate state 下受控轮转，reopen 后再次发测试请求，每个新事件只被消费一次。 |
| T12–T14 | 重启、UFW reload、Docker restart 后比较 TTL（含迁入项），已到期不复活。确认新旧 canary 分别命中、静态 UFW 完整；检查容器只读挂载、日志与审计输出无测试敏感标记。 |

若经节点一律呈现 .20，给 .20/32 的 geo 例外会影响同源的全部节点用户。零例外导致原正常 IPv4 变为 451 时，先保持旧站行为，记录访问四元信息，由所有者决定是否增加这一行。公网自检只有实测 peer 为本机公网 IP 才考虑手填；优先使用内部探测路径。不要根据后一跳 NPM → CPA 的来源 .10 推断前一跳来源。

### 日常地区策略与白名单管理（工具箱菜单 & CLI）

C3 完成后，日常调整地区策略、白名单或查看封禁无需手动编辑配置文件，可直接运行 `sudo vpskit` 进入 **`[e]` 公网边缘防护与黑白名单** 交互面板，或使用以下命令（手工白名单优先级始终高于地区黑名单，修改后自动执行三点探针并热切换）：

```bash
# 仅开放中国大陆 CN + 手工白名单（其余国家与未知地区返回 451）
vpskit --geo allow-only CN

# 黑名单模式下追加封禁 / 解除封禁国家（支持多个 ISO 2 位国家码）
vpskit --geo deny JP SG
vpskit --geo allow JP
vpskit --geo reset

# 管理手工白名单（支持 IP / 规范 CIDR / DDNS，可选 --exempt 豁免 Web DROP，可选 --days 自动到期）
vpskit --wl add 203.0.113.8 --note "常用出口"
vpskit --wl add home.example.com --exempt --days 30 --note "家里宽带"
vpskit --wl list
vpskit --wl del 203.0.113.8

# 遇到 451 / 444 / 连接超时（且 --bans 无封禁记录）时一键排障与五层 IP 诊断
vpskit --diagnose
vpskit --diagnose <IP>
```

## 回滚与应急卸表

1. 执行 `vpskit --edge-rollback`。它停止名单和情报 timer，保留每条活动 guard/scan/ssh 的绝对到期和剩余期限，切回 observation，验证 Nginx 配置并 reload，恢复被迁移覆盖的 Fail2ban 文件，删除专属 systemd drop-in，daemon-reload 并重启旧 jail。首次返回后，新表仍在；清单在 `state/rollback.json`，重复运行可继续。
2. 对照 C1 的旧 jail/action 和日志输入。C2 的过渡过滤器可在脱敏日志阶段继续读；完整退回原镜像时，先还原原站 Advanced，再恢复 Compose、旧配置和日志轮转负责人。优先使用 C1 保存的精确镜像，涉及数据库版本倒退时用与它配套的 C1 应用备份。停止 `vpskit-npmplus-logrotate.timer` 后再恢复内置轮转。恢复 C1 原 filter 后运行 `fail2ban-client -t` 并 reload 对应 jail。分别复测两个管理入口。
3. 将 guard、scan 归到旧 npmplus-scan，同 IP 取最晚到期；ssh 归到旧 sshd。核对旧票据和 UFW 规则是否覆盖清单中仍有效的来源。旧 jail 恢复票据或由管理员用 `fail2ban-client set <旧jail> banip <IP>` 接管后，以 `get <旧jail> banip --with-time` **实读**期限。手工 ban 会使用旧 jail 的规则，不会自动继承每个原 TTL。保留清单由管理员按原到期复核/定点解封；也可让新表保护剩余时长直至到期。没有 UFW 到期守护进程。独立 canary 验证旧侧生效，检查原高位映射的云侧/宿主保护已恢复。
4. `vpskit --edge-rollback --finish` 校验旧 jail 的实读期限和 UFW 规则。若清单有永久票据，可对准许恢复访问的地址执行 `vpskit --edge-unban IP`，再执行收尾。解封会同步清除回滚清单中的对应记录，并读回内核确认，历史记录归档到 `state/last-rollback.json` 的 `released`。收尾成功后，核验新的 SSH 会话、TS 与 s-ui 管理登录、CPA SSE、出站 80/443，以及入站 80 关闭。
5. 管理员紧急恢复使用 **`vpskit --edge-rollback --force`**。它尽力导出清单、停同步、恢复旧配置和移除依赖，允许在旧 jail 异常、清单核对失败时直接卸自有表。此时可能失去尚未被旧 UFW 接管的封禁及后台高位 WAN 拦截；从 VNC/TS 核对云安全组、两个管理入口和清单，检查 `state/last-rollback.json` 中的 warnings。手工维护的 UFW 规则不由该命令删除。

### 在目标版 Fail2ban 上复验日期和地址提取

C2 在离线样本和从本次窗口截取的**新版安全日志**上分别运行原生解析器。随仓库的五行样本预期 guard 只输出 `192.0.2.17`，auth-scan 只输出 `2001:db8::15`。另外三行在两个过滤器各零命中。再用真实测试来源核对轮转后第一条事件。

```bash
for filter in guard auth-scan; do
    fail2ban-regex -o ip "$kit/tests/edge/security-samples.txt" \
        "$kit/templates/srv/fail2ban/filter-npmplus-$filter.conf"
done
```
