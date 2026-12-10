# 备份留存与系统清理规范

清理入口为 `sudo vpskit --prune-backups`，菜单入口为 `[r] 备份规范、快照管理与系统清理`。
先用 `sudo vpskit --prune-backups --dry-run` 检查完整清单。

## 位置、权限和留存

| 类型 | 规范位置 | 默认留存 |
| --- | --- | --- |
| 配置快照 | `/var/backups/vps-init-kit/YYYYMMDD-HHMMSS-label/` | 10 个非空快照 |
| `/srv` 迁移归档 | `/var/backups/vps-init-kit/archives/vpskit-srv-backup-*.tar.gz[.gpg]` | 3 个 |
| 受管文件备份 | `/srv/data/cpa/config.yaml.bak.*` | 3 个 |
| Debian 备份、轮转日志 | `/var/backups`、`/var/log` | 每个文件系列保留最新 1 个轮转文件 |

配置项分别为 `BACKUP_ROOT_DIR`、`SRV_BACKUP_DIR`、`BACKUP_KEEP_SNAPSHOTS`、
`BACKUP_KEEP_SRV_ARCHIVES`、`BACKUP_KEEP_FILE_BAKS`、`BACKUP_KEEP_SYS_ROTATIONS`，
可通过 `config/local.conf` 或环境变量覆盖。归档路径独立配置；改变快照根目录不会自动改变归档目录。
`--keep N` 和 `--keep-archives M` 仅用于本次 `--prune-backups`，接受非负整数，0 表示不保留历史项。
按修改时间倒序留存，同时间以路径排序。规范目录与 `/root` 中可验证来源的 `/srv` 归档合并计算配额。
工具箱为新归档写入来源扩展属性。无标记的旧明文归档须符合标准文件名和归档布局，并包含受管端口配置。
无标记的加密归档需人工管理。
当前会话快照额外受到保护，即使配额为 0 也不会删除。

规范目录为 `0700 root:root`，归档、manifest、普通文件快照副本和新建 `.bak` 为 `0600 root:root`。
快照 manifest 记录普通文件的原权限/属主，以便回滚；旧格式 manifest 仍兼容。
符号链接和整个目录的快照副本保留原有元数据，并由外层 0700 快照目录限制访问。
已有输出目录保留原权限。缺失的父目录以 0700 创建。本次归档在输出目录内私有暂存，容器恢复后原子发布为 0600。任何容器停止失败都会中止备份，并恢复本次已停止的容器。

`--restore-srv` 在覆盖前检查归档的固定 IP 与目标 Docker `net_core` 子网。网络缺失时按归档中的 /24 创建。发生冲突时，先核对 `docker network inspect net_core`，在维护窗口对齐目标网络后重新恢复。工具会保留原目录到验收完成，并按服务 UID 重建 bind mount 目录和排除的日志路径。

源头防噪：CPA request-viewer 配置编辑前创建唯一 `.bak`，编辑后比较实际内容；内容未变时立即移除本次临时副本，
即便检查程序输出提示也不产生冗余备份。自动清理只识别采用标准时间戳命名、具备有效
`manifest.tsv` 且所有文件负载均匹配登记记录的配置快照。
清理空快照要求 manifest 无记录且没有未登记的文件负载；缺少 manifest 或含孤立负载的目录不会当成空快照。
`backup_prune_empty_snapshots [exclude_dir]` 使用同一编号确认流程，不会绕过确认静默清理。

## 四层扫描范围

1. **vpskit，safe**：空快照、超额快照、超额规范及旧路径 `/srv` 归档、超额受管 CPA `.bak`。
2. **Debian，safe**。系统备份仅匹配 `/var/backups` 中的 `dpkg.status`、`apt.extended_states`、
   `alternatives.tar`、`dpkg.arch`、`dpkg.diversions`、`dpkg.statoverride`、`group.bak`、
   `gshadow.bak`、`passwd.bak`、`shadow.bak`、`subuid.bak` 和 `subgid.bak`，含数字轮转及可选的
   `.gz` 后缀。第三方归档保留。轮转日志匹配 `/var/log` 下的 `*.gz`、数字后缀和 `*.old`。
   按目录和去掉数字/压缩/备份后缀后的文件系列留存。当前未轮转日志不删除。
   `/var/crash` 和 `/var/lib/systemd/coredump` 的诊断文件会逐项列出；这会丢失对应历史诊断数据。
   apt 缓存的 `/var/cache/apt/archives/*.deb` 逐文件列出；可选动作包括 journald 归档日志
   `--vacuum-time=14d` 和 dpkg `rc` 残留配置包的逐包 purge。不会执行 apt autoremove。
3. **用户/临时目录，review**：`/root`、`/tmp`、`/var/tmp` 的直接子项中匹配
   `*.bak*`、`*.pre-*`、`*.tar.gz`、`*.tgz`、`*.zip`、`*backup*`、`vpskit-*` 的文件/目录。
   排除规范备份目录、留存内旧归档、活动 `TMPDIR` 及 Docker 挂载。目录删除包含其内容，必须人工核对用途。
4. **根目录及 Docker**：`/` 直接子项中的非 FHS 名称匹配 `0[0-9]-*`、`*.pre-*`、`*-data`、
   `*-stack`、`*-backup*`、`*.bak*`、`*.tar.gz*`、`*.tgz` 时列为 **high-risk**。
   例如 `01-npmplus-stack`、`npmplus-data`、`vps-init-kit.pre-edge`，名称可疑不代表可以删除。
   Docker dangling images 和可回收 build cache 动作为 **review**，仅执行
   `docker image prune -f` / `docker builder prune -f`；动作作用于执行时的符合条件缓存，大小标为 action。

## 强制编号与选择

任何清理删除前必须打印**完整编号清单**，列为：index、risk、category、target/label、size、mtime、reason。
目录大小使用 `du -sh`；命令动作标为 action。文件名中的控制字符转义显示。

- `--dry-run`：打印后立即停止，零删除、零清理动作。
- `safe`：选择清单中所有 safe 项。
- `1 3 5-7`：按编号选择，区间两端都包含；重复编号只执行一次。非法或越界输入整次取消并返回错误。
- `all`：选择全部，再显示所选清单，必须输入完整小写 `yes`。
- `0`、`q`、空输入或 EOF：取消。
- 选择包含任一 review 或 high-risk 项时，再显示所选清单并要求 `yes`；其他输入取消全部所选操作。
- `--yes` / `--non-interactive`（`NON_INTERACTIVE=true`）也必须先打印清单，**仅执行 safe**，并逐项打印跳过的 review/high-risk。

示例：

```bash
sudo vpskit --list-backups
sudo vpskit --prune-backups --keep 5 --keep-archives 2 --dry-run
sudo vpskit --prune-backups                     # 人工按编号选择
sudo vpskit --prune-backups --non-interactive   # 仅 safe，仍打印完整清单
sudo vpskit --rollback /var/backups/vps-init-kit/20261206-120000-security
```

## 不可越过的保护线

`CURRENT_BACKUP_DIR`、活动 `TMPDIR`、Docker 所有容器（包括停止的容器）的 `Mounts[].Source`，
以及与这些路径相同、位于其中或包含它们的候选项，一律不列为候选、不删除。
扫描使用 `docker ps -aq` 后逐个 inspect；Docker 已安装但查询失败时整次清理停止，避免在挂载信息未知时删除。
执行前重新查询挂载，重新检查路径及 inode/mtime；等待确认期间发生变化的文件/目录会跳过。
不跟随候选项或其祖先的符号链接，不递归跨越文件系统挂载点。请避免与备份写入/目录移动同时执行清理；这不是文件系统事务。

`08-edge/state`、`08-edge/legacy-overlay`、`edge-runtime/state`、所有 `legacy-overlay`、
`edge.json.migrated-backup`、`keeper/backups`（包括包含这些内容的祖先目录）始终保护。
标准 FHS 目录（含 `/srv`、`/root`、`/tmp`、`/var` 等）本身不作为删除目标。
**Docker volumes 和 containers 永远不会自动删除**，不调用 system prune、volume prune 或 container prune。
人工输入 `all` 或编号也不能绕过上述保护。

测试可覆盖 `VPSKIT_SCAN_ROOT=/`、`VPSKIT_ROOT_HOME=/root`、`VPSKIT_TMP_DIRS=/tmp:/var/tmp`、
`VPSKIT_VAR_BACKUPS=/var/backups`、`VPSKIT_VAR_LOG=/var/log`、`VPSKIT_CPA_CONFIG=/srv/data/cpa/config.yaml`。
这些路径彼此独立；测试应全部指向临时目录，同时覆盖两个规范备份目录并 mock 外部命令。
apt 缓存/crash/coredump 路径相对于 `VPSKIT_SCAN_ROOT`；替代根目录时禁用宿主 journald/dpkg 清理动作。
Python 3 用于统一扫描、排序、编号和选择；生产 CLI 清理要求 root，测试不需要 root。
