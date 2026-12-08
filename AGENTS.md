# vps-init-kit 仓库开发与工具箱集成规范

在本仓库中进行任何功能开发、安全规则新增或故障修复时，必须默认严格遵守以下规范（无需用户每次提醒）：

## 1. 工具箱端到端集成红线（Mandatory Toolbox Integration）
禁止只写底层脚本、模板或单个 CLI 子命令而不接入工具箱。凡新增任何运维能力、安全规则、监控、修复或清理功能，必须在同一次改动中完整闭环以下全部环节：
1. **CLI 入口与帮助文档**：接入 `vpskit.sh`（或 `lib/edge_cli.py`），并在 `show_help()` 中清晰列出用法与参数说明。
2. **交互式 TUI 菜单**：接入 `vpskit.sh` 主菜单或对应子菜单（如 `modules/08-edge.sh`、`modules/07-srv-stacks.sh`、`modules/99-status.sh`），保证纯菜单用户也能发现、查看、触发、启停和回滚。
3. **生命周期与平滑升级**：涉及新配置、nftables 集合、Fail2ban 规则或 systemd 定时器时，必须同步接入：
   - 新机初始化（`--init-srv` / `--edge-init-from-srv` / `render`）
   - 在线无损升级（`--edge-upgrade`）
   - 干净回滚（`--edge-rollback`）
   - 权限与运行态审计（`--audit` / `--edge-audit` / 仪表盘摘要）
4. **自动化单测**：补充对应的离线单元测试（`tests/edge/test_edge.py` 或 `tests/security/`）。

## 2. 防呆与正常访问零误封红线
1. **交互菜单防误触**：
   - 主菜单及高影响子菜单禁止将破坏性、全量初始化或系统级变更选项设为回车默认项。
   - 已初始化主机执行全流程开荒或系统变更（Docker / SSH / UFW / Fail2ban）必须二次确认；高危操作要求显式输入大写确认词（如 `YES` / `FORCE`）。
2. **正常访问绝不误封**：
   - 所有自动封禁与自动拉黑规则必须免疫回环、Tailscale (`100.64.0.0/10`)、Docker 内网、本机公网 IP、网关、DNS、当前 SSH 来源 IP 与手工白名单 (`source-whitelist.conf`)。
   - 严禁把正常访问（`2xx`/`3xx`）或限流/客户端取消/地区限制（`429`/`499`/`451`）计入永久封禁条件；端口扫描规则须忽略 `80`/`443`/`123`。
   - 自动聚合拉黑 `/24` 网段前，必须排除任何包含正常访问（NPMplus `2xx`/`3xx` 或 SSH 成功登录）或白名单/保护段的网段，并默认设置合理过期时间与单次上限。
   - 每项封禁/拉黑能力都必须保证可随时通过 `--unban` / `--bl del` 及交互菜单秒级解封。
3. **Docker 与防火墙联动**：
   - 任何导致 `systemctl restart docker` 的逻辑，若宿主机 UFW 处于启用状态，必须自动执行 `ufw reload` 保持 `DOCKER-USER` 与容器转发链同步。

## 3. 提交前强制验证
每次改动完成后，必须运行并通过以下全部校验后再汇报或推送：
- 所有 shell 脚本语法检查：`bash -n vpskit.sh modules/*.sh lib/*.sh`、`sh -n templates/edge/npmplus/patch-logging.sh`
- 安全与工具箱测试：`python3 -m unittest discover -s tests/security -v`
- 边缘安全离线全套测试：复制仓库到 `/tmp` 临时目录后运行 `python3 <tmp>/tests/edge/test_edge.py`
- 严禁提交未跟踪的临时文件或草稿文件（如 `ai_studio_code.txt`）。
