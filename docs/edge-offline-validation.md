# 阶段 B 的离线验证记录

基于工作区 `e787ba8` 的 CPA 模板，2026-12-01 在 /tmp 的独立仓库副本渲染和执行。没有访问 VPS、安装系统包、启动 Docker/Fail2ban、加载宿主机防火墙规则或改写服务目录。阶段 A 的官方 DROP 记录、摘要和真实结构单条样例见 [基线夹具](../tests/edge/phase-a.json)。本次使用本地确定性样本。

| 检查 | 结果和边界 |
|---|---|
| CLI 和语法 | 通过真实 `vpskit.sh --edge-render --root … --config …` 入口渲染。Bash 语法、Python compileall、Ruff F/E9、9 份 Compose 的 YAML 解析通过。systemd-analyze 在临时根和占位依赖单元下 verify 返回 0；生产启动顺序由 C 验证。 |
| 业务与来源 | T01 验证 region include 在原路径规则前、/v1 与 /v1beta、三类头在 5/6 字符边界、注释 OPTIONS 和双向 buffering off。T02 验证空/非空国家表、探针配置（`error_log /dev/null` 关闭管道、`/tmp` 临时目录隔离与 `region.conf` 语法预包含）、预期状态、失败熔断；实际 NPMplus worker 和真实 MMDB 未在 B 运行。T05/T08 校验管理片段和 s-ui 路由顺序。 |
| 访问日志和 Fail2ban | T07/T09/T14 按部署用 datepattern 识别并剥离带偏移时间，再用部署 failregex 提取具体 IPv4/IPv6；两个过滤器分别检查 451、429、499 零命中；Web jail 配置 `backend = auto` 与 `*access.log`。T11 把镜像适配脚本应用于上游配置行并在 `/tmp` 用原生 `logrotate` 实测无参 `create` 保留属主与权限。验证了 C2 全类覆盖与日常 `audit` 解耦、缺失 `fallback_access.log` 兼容及桥网关 .1 失败分支。开发机没有 nginx、fail2ban-regex，未构建或启动生产镜像；原生复验命令在 C2 手册。 |
| 名单与 DROP | T03/T10 覆盖空名单、非法项、UTC 到期、NXDOMAIN、24 小时过时、与网关相交、双族一次提交、去重前计数、相邻区间合并、异常输入保留两族旧版、宽前缀 WARN、超过 20% 拒载和撤权后候选失败。用于运行态路径的内核读回和 MMDB 故障为测试替身。 |
| 迁移、回滚与隔离审计 | T06/T12/T13/T14 使用受控时钟或固定到期行、模拟 Fail2ban/UFW/nft/Docker 输出，覆盖跨 jail 独立期限、原期限迁入、已过期不复活、`--edge-unban self` 与守护进程停机兜底解封、正常迁移、识别 Debian 13 `sshd` `# by Fail2Ban` 注释并保留 `# manual` 手工规则、drop-in 移除、旧覆盖不足保留表、强制卸表及运行态容器 `:ro` 挂载与 `0600` 机密隔离审计。真实重启、连接 DROP 计数与 UFW 交接由 C 验证。 |
| nft 原生检查 | 在新的 user + network namespace 内，只运行 `nft -c`。渲染的双族集合声明、空集、interval、timeout、限时添加与定点删除通过。**完整表未通过本机内核检查**，错误均指向 `fib daddr type local`。WSL2 6.6.84.1 的配置显示 `CONFIG_NFT_FIB_IPV6` 未启用。保留目的地址约束，须在目标 Debian 13 对完整文件执行 `nft -c -f`。 |

本轮 Python 离线测试全部通过。验证脚本的总退出码为 1，反映完整 nft 规则在该 WSL2 内核上未验证通过。未实测的端到端项目包括镜像启动与原生三点探针、真实 TLS/QUIC、流式首包和中断、实际内核合并数量、轮转后读取、跨重启期限、双管理路径持续可用性。生产现网旧镜像 digest 和逐站 access_log 样本仍需在 C1 填实。

## 复现

在仓库根目录运行以下命令。脚本创建独立证据目录、输出路径，并用拒绝执行的替身屏蔽宿主机服务命令。原生 nft 检查只允许在新的网络命名空间内执行。安装有 fail2ban-regex 的验证环境会自动逐行比对它提取的地址。

```bash
copy=$(mktemp -d /tmp/vpskit-edge-repo.XXXXXXXX)
tar --exclude=.git -cf - . | tar -C "$copy" -xf -
(cd "$copy" && bash tests/edge/verify.sh)
```

本轮原始日志、完整表诊断和实际渲染输出位于 `/tmp/vpskit-edge-check.Kd0OaEJ5/`，systemd 单元检查结果位于 `/tmp/vpskit-edge-B/systemd-verify.log`。/tmp 内容遵循开发机清理周期。
