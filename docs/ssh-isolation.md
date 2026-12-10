# SSH 专用用户、su 提权与救援

模块 `security` 默认创建 `sshgate`，使用 SSH 公钥登录，然后执行 `su -` 并输入 **root 密码**。迁移已有账号时，会移除全部附加组并删除旧的 `/etc/sudoers.d/90-vpskit-<user>` 授权，仅保留 `sshsu` 附加组。PAM 的 `pam_rootok.so` 保留 root 自身运行 su 的能力，其后通过 `pam_wheel.so use_uid group=sshsu` 限制其他账号。

在已有 root 管理会话中运行：

```bash
passwd root  # root 密码必须可用；非交互模式遇到锁定/未设置密码会停止
bash vpskit.sh -m security --ssh-user sshgate --pubkey-github YOUR_GITHUB_USER
```

保留当前终端。在另一个终端按门禁提示测试 SSH 登录并执行 `su -`，成功取得 root 后在原终端输入 `YES`。门禁期间保留原监听端口。中断或超过 180 秒未确认时，工具会恢复原账号、PAM、SSH 监听与 UFW。可输入 `rollback`，或从另一个 root 会话运行 `vpskit --ssh-rollback` 立即恢复。`--skip-ssh-confirm` 仅适用于保留 SSH 监听端口的操作。

配置可在 `config/local.conf` 中覆盖：

```bash
DEFAULT_SSH_USER=sshgate
SSH_SU_GROUP=sshsu
PERMIT_ROOT_LOGIN=no
SSH_ALLOW_TAILSCALE_ROOT=true
```

默认公网拒绝 root；`AllowUsers` 只允许专用 SSH 用户及来自 `100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`127.0.0.1`、`::1` 的 root。救援地址上的 root 只允许公钥认证。关闭 `SSH_ALLOW_TAILSCALE_ROOT` 后 `AllowUsers` 中也移除 root。`--permit-root` 覆盖全局认证策略，但不会扩展 `AllowUsers` 的地址范围。这里的 Tailscale 救援是基于来源地址的普通 OpenSSH 规则。

专用账号的 home 为 `0700`，shell 默认 `umask 077`。禁用 SSH TCP/agent/X11 转发、隧道及 GatewayPorts；保留原有 SFTP/SCP 子系统。脚本检查每一条公钥；若新账号没有公钥，优先复用原受管 SSH 用户的公钥，其次使用 root 公钥（均逐行验证）。救援启用需要有效的 `/root/.ssh/authorized_keys`。文件及其目录必须由 root 所有，禁止符号链接和组/其他用户写入。可用 `vpskit -m security --root-rescue-pubkey "$(cat ~/.ssh/vps-root-rescue.pub)"` 提供独立公钥，或在「SSH 密钥与端口安全加固」菜单中粘贴公钥并核对 SHA256 指纹。没有有效救援公钥时，工具会关闭 Tailscale 和回环来源的 root 登录并给出提示。

`/root`、`/opt/vps-init-kit`、备份根目录、`/srv/ops` 为 `0700`，工具日志为 `0600`。`/srv`、`stacks`、`data` 为 `0750 root:root`，`logs` 为 `0750 root:adm`，不递归修改容器数据目录的 UID。非容器主机应用安全 sysctl；只有 `/proc` 重挂载测试成功后，才在 fstab 持久化 `hidepid=2`。

在 root shell 使用：

```bash
vpskit --ssh-logs   # 最近 7 天 SSH/su/sudo 日志与登录汇总
vpskit --audit      # 账户、救援、PAM、权限、内核与 Fail2ban 白名单审计
vpskit -m firewall # 重新构建 sshd ignoreip 并重启 Fail2ban
```

用户与本地密码管理（在 root shell 中执行）：

```bash
vpskit --passwd-root                   # 交互式修改并检查 root 密码可用，su - 使用此密码
vpskit --passwd-ssh-user               # 默认读取受管 SSH 用户，选择设置密码或锁定本地密码
vpskit --passwd-ssh-user sshgate        # 显式指定非 root 账号
vpskit --passwd-ssh-user sshgate --lock # 锁定本地密码，也可配合 -y 无人值守执行
vpskit --rename-ssh-user ops           # 重命名或迁移至 ops，保留当前 SSH 端口
vpskit --ssh-user-manage               # 主菜单 [7] SSH 与账号，含加固、日志和回滚
```

这些密码操作不改变 SSH 策略：公网 SSH 始终仅允许公钥认证。root 密码用于 `su -`；专用用户的本地密码可用于本地认证。设置密码需要交互终端，`--lock` 仅用于 `--passwd-ssh-user`。重新运行交互式 security 配置时，用户名默认采用当前受管用户；已有 root 密码也会询问是否修改，并可选设置专用用户的本地密码。

重命名读取 `/etc/ssh/sshd_config.d/00-vpskit-hardening.conf` 中第一个 `Match` 前的 `AllowUsers` 主用户。旧用户没有活动进程且新账号不存在时，直接重命名账号、移动 home，并在同名主组存在时重命名该组。若旧用户仍有进程（包括 SSH 登录后执行了 `su -`）或新账号已经存在，则保留旧账号，准备新账号及公钥后切换 SSH 配置；通过新窗口 SSH 登录和 `su -` 门禁后，才撤销旧账号的 `sshsu` 资格。交互模式还可选择锁定或删除旧账号；有活动进程时不会删除。

迁移路径在 `-y` 下必须显式提供 `--skip-ssh-confirm`；这表示你自行承担跳过新窗口验证的决定。两条路径都会检查账号名、系统 UID/GID 冲突，创建 `ssh-rename` 快照，执行 `sshd -t` 和有效策略检查后重载。校验、重载或门禁失败会自动恢复账号记录与 SSH 配置；直接重命名还会移回原 home。成功迁移后保留的旧账号默认不锁定、不删除。手动使用通用 `--rollback` 恢复已成功的直接重命名快照时，仍须在恢复账号记录前手动把新 home 移回原路径；通用快照不记录目录移动操作。

Debian 13 Trixie 登录记录：security 模块会尽力安装缺少的 `wtmpdb`、`libpam-wtmpdb`、`lastlog2` 和 `libpam-lastlog2`，安装失败不会阻止 SSH 加固。`--ssh-logs` 以最近 7 天的 journald SSH/su/sudo 日志为主要来源，兼容新的 `sshd-session` 标识。安装可用时，`last -n 20 -i` 显示登录历史。Debian 13 移除了传统 `lastb`/`btmp`；有 `lastb` 的系统仍运行 `lastb -n 20 -i`，否则使用 `lslogins --failed` 并结合 journald 查看失败认证。存在 `lastlog2` 时运行 `lastlog2 --time 7`，否则回退到 `lslogins -u`。可选执行 `sudo apt install -y lastlog2 libpam-lastlog2` 启用独立 `lastlog2.db` 记录；未配置记录后端或新安装时可能没有历史数据。

SSH jail 使用 `aggressive` 模式。`ignoreip` 包括回环、Tailscale、`172.16.0.0/12`，以及 `/srv/ops/source-whitelist.conf` 中未过期的 IP/CIDR；DDNS 只使用该文件中仍有效域名的缓存地址，不主动查询 DNS，并沿用边缘模块的 24 小时缓存期限。每次运行 firewall/security 模块时重新计算；白名单或 DDNS 变化后重新运行 firewall 模块同步，审计会报告缺少的覆盖。边缘受管环境保留原有 action，只更新 sshd 的过滤策略。

离线检查（普通用户即可）：

```bash
for file in vpskit.sh lib/*.sh modules/*.sh; do bash -n "$file"; done
python3 tests/security/test_security.py
```
