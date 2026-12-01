# 离线验证与现网回哺记录

基于工作区 `e787ba8` 的 CPA 模板及 Debian 13 现网 C1–C3 实测回哺，在 `/tmp` 的独立仓库副本渲染和执行。离线测试不访问外部网络、不安装系统包、不启动宿主 Docker/Fail2ban、不加载宿主机防火墙规则、不改写宿主服务目录。阶段 A 的官方 DROP 记录、摘要和真实结构单条样例见 [基线夹具](../tests/edge/phase-a.json)。

| 检查 | 结果和边界 |
|---|---|
| CLI、交互菜单与语法 | 通过真实 `vpskit.sh --edge-render --root … --config …` 入口渲染。包含 `08-edge.sh` 交互式边缘安全控制台在内的全部 Bash 脚本语法、Python `compileall`、Ruff F/E9、9 份 Compose 的 YAML 解析全部通过。systemd-analyze 在临时根和占位依赖单元下 verify 返回 0。 |
| 业务、探针池与管理后台 | T01 验证 region include 在原路径规则前、/v1 与 /v1beta、三类头在 5/6 字符边界、注释 OPTIONS 和双向 buffering off。T02 验证空/非空国家表、`!CN` 仅开放语法、`PROBE_POOL` 非 Anycast 探针自动匹配、探针配置（`error_log /dev/null` 关闭管道、`/tmp` 临时目录隔离与 `region.conf` 语法预包含）、预期状态与失败熔断。T05/T08 校验管理片段（`$http_host` 空值拦截 + `$vpskit_peer` 白名单且兼容泛域名证书 HTTP/2 连接复用）、自定义 `api_sites`/`sub_sites`/`status_sites` 分类映射和 s-ui 路由顺序。 |
| 访问日志和 Fail2ban | T07/T09/T14 按部署用 datepattern 识别并剥离带偏移时间，再用部署 failregex 提取具体 IPv4/IPv6；两个过滤器分别检查 451、429、499 零命中；Web jail 配置 `backend = auto` 与 `*access.log`。T11 把镜像适配脚本应用于上游配置行并在 `/tmp` 用原生 `logrotate` 实测无参 `create` 保留属主与权限。验证了 C2 全类覆盖与日常 `audit` 解耦、缺失 `fallback_access.log` 兼容及桥网关 .1 失败分支。 |
| 名单、地区命令与 DROP | T03/T10 覆盖 `--wl <list\|add\|del>`、`--geo <list\|allow-only\|deny\|allow\|reset>`、空名单、非法项、UTC 到期、NXDOMAIN、24 小时过时、与网关相交、双族一次提交、去重前计数、相邻区间合并、异常输入保留两族旧版、宽前缀 WARN、超过 20% 拒载和撤权后候选失败。 |
| 迁移、回滚与隔离审计 | T06/T12/T13/T14 使用受控时钟或固定到期行、模拟 Fail2ban/UFW/nft/Docker 输出，覆盖跨 jail 独立期限、原期限迁入、已过期不复活、`fail2ban.sock` 重启后就绪重试、`--edge-unban self` 与守护进程停机兜底解封、正常迁移、识别 Debian 13 `sshd` `# by Fail2Ban` 注释并保留 `# manual` 手工规则、drop-in 移除、旧覆盖不足保留表、强制卸表及运行态容器 `:ro`（`/etc/vpskit-geoip:ro`）与 `0600` 机密隔离审计。 |
| nft 原生检查 | 在新的 user + network namespace 内，只运行 `nft -c`。渲染的双族集合声明、空集、interval、timeout、限时添加与定点删除通过。WSL2 开发机内核因 `CONFIG_NFT_FIB_IPV6` 未启用在本地 `nft -c` 完整表检查时报 `fib daddr type local`；完整规则文件已在 Debian 13 生产内核实测通过 `nft -c -f` 与运行态切换。 |

Python 离线单元测试全数通过；Debian 13 生产环境已完成 C1–C3 全流程实测验收（`vpskit --audit` 达 `PASS=15 | WARN=0 | FAIL=0`）。

## 复现

在仓库根目录运行以下命令。脚本创建独立证据目录、输出路径，并用拒绝执行的替身屏蔽宿主机服务命令。原生 nft 检查只允许在新的网络命名空间内执行。安装有 fail2ban-regex 的验证环境会自动逐行比对它提取的地址。

```bash
copy=$(mktemp -d /tmp/vpskit-edge-repo.XXXXXXXX)
tar --exclude=.git -cf - . | tar -C "$copy" -xf -
(cd "$copy" && bash tests/edge/verify.sh)
```

脚本自动将测试日志与渲染产物输出至 `/tmp/vpskit-edge-check.XXXXXXXX/`，验证完毕后可按需清理临时目录。
