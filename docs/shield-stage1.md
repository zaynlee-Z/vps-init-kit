# VPSKit Shield

Shield 使用 Python 标准库。初始化和边缘升级会安装服务定义，Shield 由管理员通过工具箱按需启动。首次注册使用 root SSH TTY，输入至少 8 位的主密码并扫描 TOTP 二维码。注册后请离线保存终端显示的 8 组恢复码。

```text
sudo vpskit --shield ssh enroll
sudo vpskit --shield start
sudo vpskit --shield status
sudo vpskit --shield audit
```

主菜单 `[s]` 提供同样的入口。SSH 急救命令支持 `status`、`reset-password`、`reset-2fa`、`revoke-sessions` 和 `unlock [IP]`。重置凭据或成功使用恢复码后，现有会话会失效。TOTP 在登录和 Step-Up 之间共用重放校验，刚用动态码登录时，需等待下一码再解锁写权限。

HTTP 监听 `/run/vpskit-shield-http/http.sock`。Root Broker 由 systemd 在 `/run/vpskit-shield/broker.sock` 激活，并用 Linux `SO_PEERCRED` 核验 Shield 进程的 UID。默认服务使用本地 Unix 通道，并从发布包内的 `templates/shield/web` 提供桌面及移动端控制台。

NPMplus 通过 `ops-kit.<主域名>` 提供 HTTPS 入口，使用 `admin-shield-guard.conf` 覆盖代理头并转发 `/api/events`、`/api/stream` 与 `/api/live-inbound` 的 SSE。已有 Proxy Host 的 Advanced 内容为手工配置时，升级后从 `/srv/ops/nginx-snippets/admin-shield-guard.conf` 同步新增的实时流 location，保留自定义域名和 ACL。注册后可从主菜单 `[s]` 查看合规和最近审计流水。双救援部署见 [README](../README.md#vpskit-shield-面板与-ssh-急救)。

控制台默认使用深色主题。登录页和控制台右上角都能切换到白天模式，浏览器会记住选择。切换主题不会刷新页面、重连实时流或改变双因素授权窗口。异常提醒来自当前页面读取的防护、采集、服务和审计状态，以及实时流推送的采集缺口。提示自动收起后，可用右上角铃铛查看尚未恢复的异常。提醒仅保存在当前页面的内存中，退出登录时清除。

态势总览的指标包含当前时段，变化幅度只比较两期中对应的完整小时或天。上期数据不足、基数为零或选择 90 天归档时，相关指标保留说明。点击趋势图或峰值可按时段查看近 30 天的访问明细。网段排名排除 451，点击网段后可查看该网段的全部拦截类型，包括 451。

实时访问页可以切换核心入站实时流和 30 天访问记录。核心入站流从打开时开始监听，最多允许三个并发连接，事件不落库。暂停、切换页面或关闭浏览器标签页会释放监听。30 天查询和 90 天态势统计由已有采集器提供。

`sudo vpskit --shield proxy-config --origin https://ops-kit.<主域名> --proxy-uid 20010` 将代理设置写入 root 所有的 `/etc/vpskit-shield/proxy.env`。配置代理后目录权限为 `0750`，Socket 为 `0660`，默认组为代理 UID 对应的 GID `20010`。纯本地模式使用 `0700` 和 `0600`。已有 systemd drop-in 中显式的 `serve` 参数优先于环境文件。

自定义 NPMplus PUID/PGID 时，在主菜单 `[s] → [p]` 输入代理 UID/GID，或在 `proxy-config` 中传入 `--proxy-uid` 和 `--proxy-gid`。Shield 为非默认 GID 安装受管的 systemd 附加组配置，权限审计会核对配置与已加载的附加组。自动生成的 `proxy.env` 标记为 `auto`，随主域名更新。`proxy-config` 写入 `manual`，保留手工地址。升级时也会保留尚无标记的存量代理地址。

## HTTP API

JSON 响应包含 `ok`，成功时返回 `data`，失败时返回 `error.code` 和 `error.message`。下列路径均以 `/api/` 开头。时间参数使用 Unix 秒。POST 请求使用 `application/json`。

| 方法 | 路径 | 请求或用途 |
| --- | --- | --- |
| GET | `auth/status` | 查看是否完成注册 |
| POST | `auth/login` | 提交 `password`，获取第二因素挑战 |
| POST | `auth/2fa` | 提交 `challenge` 与 `code`。恢复码须附 `recovery: true` |
| GET | `auth/session`、`step-up` | 会话与 Step-Up 到期时间 |
| POST | `step-up/unlock` | 提交当前 `code`，获取 300 秒的写入令牌 |
| POST | `step-up/lock`、`auth/logout` | 提交空 JSON 对象，提前上锁或退出 |
| GET | `status`、`overview` | 边缘和采集状态。总览支持 `window=24h\|7d\|30d\|90d`，包含时序、拦截分类、IPv4 /24 排名及存储配额 |
| GET | `stacks`、`compliance` | 10 个受管服务栈的安装状态、可用时的容器状态、合规检查与配额水位 |
| GET | `audit-log` | 最近 50 条脱敏审计流水，含流水号、操作编号、时间、动作和结果 |
| GET | `analytics` | `start`、`end`、`interval=hour|day`、`group`、`limit`。维度支持 `service`、`site_role`、`status_class`、`reason`、`country` 和 `total` |
| GET | `search` | `ip` 可用单 IP 或 CIDR。另支持 `service`、`status`、`blocked`、`start`、`end`、`limit` 和 `before`。续页将响应 `next` 数组用逗号拼接 |
| GET | `top` | `group`、`days`、`limit`。IP 排名覆盖最近 30 天明细 |
| GET | `events` | SSE。提交后推送 `access` 事件。订阅积压时发送 `reset`，客户端可重新查询明细 |
| GET | `bans`、`whitelist`、`blacklist`、`geo`、`sites` | 查看现行封禁、放行和站点策略 |
| GET | `diagnose`、`suggestions` | 按 `ip` 诊断，或查看候选风险网段 |
| GET | `history`、`priors`、`audit` | 操作历史、按 `target` 查询前科次数、核验审计链 |
| POST | `operations/<method>` | 访问控制写操作 |

写操作要求当前会话、`X-CSRF-Token` 和 `X-Shield-Step-Up` 请求头。退出与 Step-Up 解锁、上锁仅需当前会话与 CSRF。会话 cookie 使用 Secure、HttpOnly 和 SameSite=Strict。

`ban` 需要 `ip`，可指定 `seconds` 和 `kind`。`unban` 需要单个 `ip`。黑白名单对应 `blacklist.add`、`blacklist.del`、`whitelist.add`、`whitelist.del`，均需要 `source`。新增时可传 `days`，新增白名单可传 `exempt`。地区操作为 `geo.deny`、`geo.allow`、`geo.allow-only` 和 `geo.reset`，除重置外均需要 `countries` 数组。`policy.sync` 和 `drop.sync` 接受空对象。

`unban.whitelist` 按 `ip` 解封并加白，可传 `days`（默认 7）、`note` 和 `exempt`。`site.add` 使用 `host` 和 `role`（status、api、sub），`site.del` 使用 `host` 并可传 `role` 进行一致性校验。`blacklist.auto` 可接受单个建议 `source`，默认批量重新核验并添加最多 20 个 IPv4 /24 网段，保留 30 天。`blacklist.clear_auto` 接受空对象。`geo.set-deny` 以 `countries` 数组整体替换地区黑名单。全球开放模式允许所有已知地区，未知地区与网桥网关继续执行 451 保护。

## 保留、升级与回滚

事件 WAL 库在 `/var/lib/vpskit-shield/events.sqlite3`。相同 IP、服务、站点角色、状态与原因的访问按 10 秒折叠。事件明细与小时汇总保留 30 天，日汇总和操作历史保留 90 天。升级时用尚存的 30 天明细回填 /24 排名，之后按天保留 90 天聚合。8 GiB 开始回收过期明细，10 GiB 为配置上限。Root Broker 将凭据与 180 天审计链存放在 `/var/lib/vpskit-shield-broker`。日志 cursor 与事件同事务提交。访问日志没有服务字段时返回 `unknown` 或 `fallback`。

Fail2ban 的无偏移日志使用宿主机时区，NPMplus 错误日志优先使用 `01-npmplus/.env` 的 `TZ`。Shield 安装和升级时会提取经校验的时区值供采集服务读取。审计保留签名覆盖链头和裁剪锚点。旧签名可以继续验证仍保有完整前缀的审计链。已经按旧格式裁剪的账本会报告校验失败，需要从受信备份恢复完整前缀后才能继续写入。

`--edge-upgrade` 会更新兼容过滤器、热重载 NPMplus 的受管日志设置，并为 Shield 补齐默认代理配置。`--edge-rollback` 停用 Shield，`--edge-rollback --finish` 移除服务定义、受管附加组和 Shield 环境文件。可单独用 `--shield stop` 停用 Shield，或用 `--shield rollback --yes` 移除服务与代理配置。回滚保留数据库、凭据和审计历史。
