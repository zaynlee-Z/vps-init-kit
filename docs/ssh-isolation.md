# SSH 专用用户、su 提权与救援

模块 `security` 默认创建 `sshgate`，使用 SSH 公钥登录，然后执行 `su -` 并输入 **root 密码**。迁移已有账号时，会移除全部附加组并删除旧的 `/etc/sudoers.d/90-vpskit-<user>` 授权，仅保留 `sshsu` 附加组。PAM 的 `pam_rootok.so` 保留 root 自身运行 su 的能力，其后通过 `pam_wheel.so use_uid group=sshsu` 限制其他账号。

在已有 root 管理会话中运行：

```bash
passwd root  # root 密码必须可用；非交互模式遇到锁定/未设置密码会停止
bash vpskit.sh -m security --ssh-user sshgate --pubkey-github YOUR_GITHUB_USER
```

保留当前终端。按安全门禁提示，在另一个终端执行 `ssh -p 22222 sshgate@SERVER_IP`，在新会话里执行 `su -`，确认切换到 root 后再输入 `yes`。`--skip-ssh-confirm` 显式跳过这两项人工验证；不会跳过 root 密码和公钥检查。

配置可在 `config/local.conf` 中覆盖：

```bash
DEFAULT_SSH_USER=sshgate
SSH_SU_GROUP=sshsu
PERMIT_ROOT_LOGIN=no
SSH_ALLOW_TAILSCALE_ROOT=true
```

默认公网拒绝 root；`AllowUsers` 只允许专用 SSH 用户及来自 `100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`127.0.0.1`、`::1` 的 root。救援地址上的 root 只允许公钥认证。关闭 `SSH_ALLOW_TAILSCALE_ROOT` 后 `AllowUsers` 中也移除 root。`--permit-root` 覆盖全局认证策略，但不会扩展 `AllowUsers` 的地址范围。这里的 Tailscale 救援是基于来源地址的普通 OpenSSH 规则。

专用账号的 home 为 `0700`，shell 默认 `umask 077`。禁用 SSH TCP/agent/X11 转发、隧道及 GatewayPorts；保留原有 SFTP/SCP 子系统。脚本检查每一条公钥；若新账号没有公钥，可复用已验证的 root 公钥。救援启用时也验证 root 的密钥。

`/root`、`/opt/vps-init-kit`、备份根目录、`/srv/ops` 为 `0700`，工具日志为 `0600`。`/srv`、`stacks`、`data` 为 `0750 root:root`，`logs` 为 `0750 root:adm`，不递归修改容器数据目录的 UID。非容器主机应用安全 sysctl；只有 `/proc` 重挂载测试成功后，才在 fstab 持久化 `hidepid=2`。

在 root shell 使用：

```bash
vpskit --ssh-logs   # 最近 7 天 SSH/su/sudo 日志与登录汇总
vpskit --audit      # 账户、救援、PAM、权限、内核与 Fail2ban 白名单审计
vpskit -m firewall # 重新构建 sshd ignoreip 并重启 Fail2ban
```

SSH jail 使用 `aggressive` 模式。`ignoreip` 包括回环、Tailscale、`172.16.0.0/12`，以及 `/srv/ops/source-whitelist.conf` 中未过期的 IP/CIDR；DDNS 只使用该文件中仍有效域名的缓存地址，不主动查询 DNS，并沿用边缘模块的 24 小时缓存期限。每次运行 firewall/security 模块时重新计算；白名单或 DDNS 变化后重新运行 firewall 模块同步，审计会报告缺少的覆盖。边缘受管环境保留原有 action，只更新 sshd 的过滤策略。

离线检查（普通用户即可）：

```bash
for file in vpskit.sh lib/*.sh modules/*.sh; do bash -n "$file"; done
python3 tests/security/test_security.py
```
