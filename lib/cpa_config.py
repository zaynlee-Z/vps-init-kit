"""Update CPA service configuration through a pinned data-directory descriptor."""

from datetime import datetime
from io import BytesIO
import ipaddress
import os
import re
import secrets
import stat
import sys

from edge_policy import parse_ports_env
from safe_paths import absolute_parts, directory, ensure_dir, regular, replace_file, trusted

from stack_registry import STACKS

CPA_UID = STACKS["03-cpa"].uid
CONFIG = "config.yaml"


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def viewer(lines):
    notes = []
    # ---- request-log / logs-max-total-size-mb ----
    rl = [i for i, l in enumerate(lines) if re.match(r"^\s*request-log:", l)]
    if rl:
        if re.search(r"request-log:\s*false", lines[rl[0]]):
            notes.append("request-log 已被显式设为 false，保持不变（request-viewer 将只能看到错误日志）")
    else:
        anchor = None
        for i, l in enumerate(lines):
            if re.match(r"^\s*logging-to-file:", l):
                anchor = i
                break
        if anchor is None:
            for i, l in enumerate(lines):
                if re.match(r"^\s+logs:\s*$", l):
                    anchor = i
                    break
        if anchor is not None:
            ind = " " * (indent_of(lines[anchor]) if re.match(r"^\s*logging-to-file:", lines[anchor]) else indent_of(lines[anchor]) + 2)
            lines.insert(anchor + 1, f"{ind}request-log: true")
            notes.append("已写入 request-log: true")
        else:
            lines.append("request-log: true")
            notes.append("已在文件末尾写入 request-log: true")
        for i, l in enumerate(lines):
            m = re.match(r"^(\s*)logs-max-total-size-mb:\s*(\d+)", l)
            if m and int(m.group(2)) < 1024:
                lines[i] = f"{m.group(1)}logs-max-total-size-mb: 1024"
                notes.append("logs-max-total-size-mb 已抬到 1024")

    # ---- plugins.configs.request-viewer ----
    want = {"logs-dir": '"/CLIProxyAPI/logs"', "ws-listen": '"off"'}
    start = next((i for i, l in enumerate(lines) if re.match(r"^\s+request-viewer:\s*$", l)), None)
    if start is not None:
        base = indent_of(lines[start])
        end = start + 1
        present = set()
        while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
            m = re.match(r"^\s+([\w-]+):", lines[end])
            if m: present.add(m.group(1))
            end += 1
        # 回退尾部空行，避免插到下一个块之后
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        add = [f"{' ' * (base + 2)}{k}: {v}" for k, v in want.items() if k not in present]
        if add:
            lines[end:end] = add
            notes.append("已补齐 request-viewer 的 " + "/".join(k for k in want if k not in present))
    else:
        cfgi = next((i for i, l in enumerate(lines) if re.match(r"^\s+configs:\s*$", l)), None)
        if cfgi is not None:
            ind = " " * (indent_of(lines[cfgi]) + 2)
            block = [f"{ind}request-viewer:", f"{ind}  enabled: true"] + [f"{ind}  {k}: {v}" for k, v in want.items()]
            lines[cfgi + 1:cfgi + 1] = block
            notes.append("已新增 plugins.configs.request-viewer 块")
        else:
            notes.append("未找到 plugins.configs，请手动添加 request-viewer 配置")
    return "; ".join(notes)


def quota_guard(lines):
    notes = []
    # ---- disable retired codex-fleet-manager if still enabled ----
    cfm_start = next((i for i, l in enumerate(lines) if re.match(r"^\s+codex-fleet-manager:\s*(?:#.*)?$", l)), None)
    if cfm_start is not None:
        base = indent_of(lines[cfm_start])
        end = cfm_start + 1
        while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
            m = re.match(r"^(\s+enabled:\s*)true(\s*(?:#.*)?)$", lines[end])
            if m:
                lines[end] = f"{m.group(1)}false{m.group(2)}"
                notes.append("已停用退场插件 codex-fleet-manager")
                break
            end += 1

    # ---- plugins.configs.codex-quota-guard ----
    want = {
        "enabled": "true",
        "five_hour_used_percent": "88",
        "weekly_used_percent": "88",
        "refresh_seconds": "15",
    }
    start = next((i for i, l in enumerate(lines) if re.match(r"^\s+codex-quota-guard:\s*(?:#.*)?$", l)), None)
    if start is not None:
        base = indent_of(lines[start])
        end = start + 1
        present = set()
        while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
            m = re.match(r"^\s+([\w-]+):", lines[end])
            if m:
                present.add(m.group(1))
            end += 1
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        missing = [k for k in want if k not in present]
        if missing:
            lines[end:end] = [f"{' ' * (base + 2)}{k}: {want[k]}" for k in missing]
            notes.append("已补齐 codex-quota-guard 的 " + "/".join(missing))
    else:
        cfgi = next((i for i, l in enumerate(lines) if re.match(r"^\s+configs:\s*(?:\{\}\s*)?(?:#.*)?$", l)), None)
        if cfgi is not None:
            if re.match(r"^\s+configs:\s*\{\}\s*(?:#.*)?$", lines[cfgi]):
                lines[cfgi] = f"{' ' * indent_of(lines[cfgi])}configs:"
            ind = " " * (indent_of(lines[cfgi]) + 2)
            block = [f"{ind}codex-quota-guard:"] + [f"{ind}  {k}: {v}" for k, v in want.items()]
            lines[cfgi + 1:cfgi + 1] = block
            notes.append("已新增 plugins.configs.codex-quota-guard 块（默认 88%/88% 保留 ≥10% 额度）")
        else:
            notes.append("未找到 plugins.configs，请手动添加 codex-quota-guard 配置")
    return "; ".join(notes)


def trusted_proxies(lines, npm_ip):
    cidr = f"{npm_ip}/32"
    tp_idx = next((i for i, l in enumerate(lines) if re.match(r"^\s*trusted-proxies\s*:", l)), None)
    if tp_idx is not None:
        line = lines[tp_idx]
        base = indent_of(line)
        # 检查行内列表，如 trusted-proxies: [] 或 trusted-proxies: ["172.22.0.10/32"]
        after = line.split(":", 1)[1].split("#", 1)[0].strip()
        if after:
            if re.search(rf"""(?:^|[\s"'\[,]){re.escape(npm_ip)}(?:/32)?(?=$|[\s"',\]])""", after):
                return "trusted-proxies 已包含 NPMplus IP"
            if after == "[]":
                lines[tp_idx] = f"{' ' * base}trusted-proxies:"
                lines.insert(tp_idx + 1, f"{' ' * (base + 2)}- \"{cidr}\"")
                return f"已为 trusted-proxies 补入 {cidr}"
            # 非空行内数组，如 ["127.0.0.1"]
            if after.startswith("[") and after.endswith("]"):
                inner = after[1:-1].strip()
                new_val = f'[{inner}, "{cidr}"]' if inner else f'["{cidr}"]'
                lines[tp_idx] = f"{' ' * base}trusted-proxies: {new_val}"
                return f"已向 trusted-proxies 追加 {cidr}"
        end = tp_idx + 1
        found = False
        while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
            if re.search(rf'(?:^|[\s"\'-]){re.escape(npm_ip)}(?:/32)?(?:$|[\s"\'])', lines[end]):
                found = True
            end += 1
        if found:
            return "trusted-proxies 已包含 NPMplus IP"
        while end > tp_idx + 1 and not lines[end - 1].strip():
            end -= 1
        lines.insert(end, f"{' ' * (base + 2)}- \"{cidr}\"")
        return f"已向 trusted-proxies 追加 {cidr}"

    # 不存在 trusted-proxies：优先识别 v8 嵌套 server: 块，否则写入顶层
    srv_idx = next((i for i, l in enumerate(lines) if re.match(r"^server:\s*(?:#.*)?$", l)), None)
    if srv_idx is not None:
        end = srv_idx + 1
        port_idx = None
        while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > 0):
            if re.match(r"^\s+port:\s*", lines[end]):
                port_idx = end
            end += 1
        insert_at = (port_idx + 1) if port_idx is not None else (srv_idx + 1)
        ind = " " * (indent_of(lines[port_idx]) if port_idx is not None else 2)
        lines[insert_at:insert_at] = [f"{ind}trusted-proxies:", f"{ind}  - \"{cidr}\""]
        return f"已在 server 下写入 trusted-proxies: [{cidr}]"
    else:
        port_idx = next((i for i, l in enumerate(lines) if re.match(r"^port:\s*", l)), None)
        insert_at = (port_idx + 1) if port_idx is not None else 0
        lines[insert_at:insert_at] = ["trusted-proxies:", f"  - \"{cidr}\""]
        return f"已在顶层写入 trusted-proxies: [{cidr}]"


def owner(uid, gid=None):
    return (uid, uid if gid is None else gid) if os.geteuid() == 0 else (-1, -1)


def read_config(parent):
    try:
        with os.fdopen(regular(CONFIG, parent), "rb") as source:
            info = os.fstat(source.fileno())
            if info.st_uid not in (os.geteuid(), CPA_UID):
                raise ValueError("unexpected CPA config owner")
            return source.read(), info
    except FileNotFoundError:
        return None, None


def update_config(parent, updated, original, info):
    if original is not None:
        current = os.stat(CONFIG, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(info, current) or info.st_ctime_ns != current.st_ctime_ns:
            raise ValueError("CPA config changed concurrently, please retry")
        backup = f"{CONFIG}.bak.{datetime.now():%Y%m%d%H%M%S}.{secrets.token_hex(6)}"
        replace_file(parent, backup, BytesIO(original), 0o600, owner(0))
    replace_file(parent, CONFIG, BytesIO(updated), 0o600, owner(CPA_UID))
    return f"（备份: {backup}）" if original is not None else ""


def register_template_backup(snapshot, target, original, info):
    name = target.lstrip("/").replace("/", "__")
    with directory(absolute_parts(snapshot)) as snap, directory(("files",), parent=snap, check=trusted) as files:
        trusted(os.fstat(snap))
        with os.fdopen(regular("manifest.tsv", snap, os.O_RDWR), "r+", encoding="utf-8") as manifest:
            trusted(os.fstat(manifest.fileno()))
            if any(line.split("\t")[1:2] == [target] for line in manifest):
                return
            replace_file(files, name, BytesIO(original), 0o600, owner(0))
            manifest.write(f"EXISTS\t{target}\t{name}\t{stat.S_IMODE(info.st_mode):o}\t{info.st_uid}\t{info.st_gid}\n")


def template_action(original, synchronize):
    if original is None:
        return "create"
    if not re.search(rb"^plugins:", original, re.M) and (
        original.startswith("# CLIProxyAPI (CPA) 初始安全配置".encode()) or synchronize == "true"
    ):
        return "upgrade"
    return "preserved"


def init_dirs(parent):
    for name in ("auths", "static", "plugin-data"):
        ensure_dir(parent, name, 0o700, CPA_UID)
    with directory(("plugin-data",), parent=parent) as data:
        for name in ("secret-manager", "codex-switch-guard",
                     "lamplighter", "keeper", "archive"):
            ensure_dir(data, name, 0o700, CPA_UID)
        with directory(("keeper",), parent=data) as keeper:
            for name in ("backups", "logs"):
                ensure_dir(keeper, name, 0o700, CPA_UID)
    ensure_dir(parent, "plugins", 0o750, 0, CPA_UID)
    ensure_dir(parent, "bin", 0o750, 0, CPA_UID)
    ensure_dir(parent, "logs", 0o750, CPA_UID)


def plugin_dirs(parent, arch):
    ensure_dir(parent, "plugins", 0o750, 0, CPA_UID)
    ensure_dir(parent, "bin", 0o750, 0, CPA_UID)
    with directory(("plugins",), parent=parent, check=trusted) as plugins:
        ensure_dir(plugins, "linux", 0o750, 0, CPA_UID)
        with directory(("linux",), parent=plugins, check=trusted) as linux:
            ensure_dir(linux, arch, 0o750, 0, CPA_UID)


def plugin_installed(parent, prefix):
    try:
        with directory(("plugins", "linux"), parent=parent, check=trusted) as linux:
            for arch in ("amd64", "arm64"):
                try:
                    with directory((arch,), parent=linux, check=trusted) as target:
                        if any(name.startswith(prefix) and name.endswith(".so") for name in os.listdir(target)):
                            return True
                except FileNotFoundError:
                    continue
    except FileNotFoundError:
        pass
    return False


def viewer_installed(parent):
    return plugin_installed(parent, "request-viewer")


def main(root, action, *args):
    parts = absolute_parts(root)
    with directory((*parts, "data")) as data:
        trusted(os.fstat(data))
        if action in ("init-dirs", "plugin-dirs"):
            ensure_dir(data, "cpa", 0o700, CPA_UID)
        try:
            with directory(("cpa",), parent=data) as parent:
                info = os.fstat(parent)
                if info.st_uid not in (os.geteuid(), CPA_UID) or info.st_mode & 0o022:
                    raise ValueError("unsafe CPA data-directory ownership or permissions")
                if action == "init-dirs":
                    init_dirs(parent)
                    return
                if action == "plugin-dirs":
                    if args[0] not in ("amd64", "arm64"):
                        raise ValueError("unsupported CPA plugin architecture")
                    plugin_dirs(parent, args[0])
                    return
                if action == "plugin-sync":
                    from cpa_plugins import sync

                    read_config(parent)
                    sync(parent, args[0], CPA_UID)
                    return
                original, info = read_config(parent)
                if action == "check-config":
                    return
                if action in ("template", "template-status"):
                    status = template_action(original, args[0])
                    if action == "template-status" or status == "preserved":
                        print(status)
                        return
                    if status == "upgrade":
                        if not args[1]:
                            raise ValueError("CPA config changed concurrently, please retry")
                        register_template_backup(args[1], f"{root}/data/cpa/{CONFIG}", original, info)
                    print("已写入配置" + update_config(parent, sys.stdin.buffer.read(), original, info))
                    return
                if original is None:
                    return
                lines = original.decode("utf-8").split("\n")
                if action == "viewer":
                    if not viewer_installed(parent):
                        return
                    message = viewer(lines)
                elif action == "quota-guard":
                    if not plugin_installed(parent, "codex-quota-guard"):
                        return
                    message = quota_guard(lines)
                elif action == "trusted-proxies":
                    npm_ip = args[0]
                    if not npm_ip:
                        try:
                            with directory((*parts, "ops")) as ops, os.fdopen(
                                regular("ports.env", ops), encoding="utf-8"
                            ) as source:
                                npm_ip = parse_ports_env(source.read()).get("NPM_NET_IP")
                        except FileNotFoundError:
                            pass
                    message = trusted_proxies(lines, str(ipaddress.IPv4Address(npm_ip or "172.22.0.10")))
                else:
                    raise ValueError("unknown CPA maintenance action")
                updated = "\n".join(lines).encode()
                if updated != original:
                    message += update_config(parent, updated, original, info)
                print(message)
        except FileNotFoundError:
            if action not in ("viewer", "quota-guard", "trusted-proxies"):
                raise


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError) as error:
        sys.exit(f"CPA 配置或路径校验失败: {error}")
