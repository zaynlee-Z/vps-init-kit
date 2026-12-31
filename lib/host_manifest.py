"""Resolve and atomically publish the host capability declaration."""
import argparse
import fcntl
import io
import json
import os
from pathlib import Path
import stat
import sys

from stack_registry import STACK_IDS as STACKS, PANELS, read_stack_manifest, selection
from safe_paths import absolute_parts, directory, regular, replace_file, trusted

PROFILES = ("full", "no-panel", "guard-only", "bootstrap-only", "proxy", "custom")
PROXY_REQUIRED = {"bootstrap", "ssh", "firewall"}
CAPABILITIES = (
    "bootstrap", "ssh", "firewall", "fail2ban", "docker", "docker_firewall",
    "host_guard", "web_edge", "geoip", "shield", "srv", "komari_agent", "komari_server",
)
DEPENDENCIES = {
    "fail2ban": ("firewall", "ssh"),
    "docker_firewall": ("docker", "firewall"),
    "host_guard": ("firewall", "fail2ban"),
    "web_edge": ("host_guard", "srv"),
    "geoip": ("web_edge",),
    "shield": ("host_guard", "web_edge"),
    "srv": ("docker",),
    "komari_server": ("docker",),
}
SSH_MARKER = "etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
LEGACY = (
    "srv/ops/edge-runtime", "srv/ops/ports.env", "etc/vpskit-shield/proxy.env",
    "etc/systemd/system/vpskit-shield.service", "etc/systemd/system/vpskit-shield-broker.service",
    "etc/systemd/system/vpskit-shield-broker.socket", SSH_MARKER,
)
GUARD = ("var/lib/vpskit/guard/state/enabled", "etc/vpskit/guard/guard.json",
         "var/lib/vpskit/guard/state/migration.json", "var/lib/vpskit/guard/state/rollback.json")


def validate_manifest(data):
    keys = {"schema_version", "preset_version", "profile", "guard_layout", "capabilities", "stacks"}
    if not isinstance(data, dict) or set(data) != keys or data["profile"] not in PROFILES:
        raise ValueError("invalid host.json fields or profile")
    for key in ("schema_version", "preset_version"):
        if type(data[key]) is not int or data[key] != 1:
            raise ValueError(f"unsupported {key}")
    caps, stacks = data["capabilities"], data["stacks"]
    if (not isinstance(caps, dict) or set(caps) != set(CAPABILITIES)
            or any(type(v) is not bool for v in caps.values())):
        raise ValueError("expected an explicit boolean for every capability")
    if (not isinstance(stacks, list) or any(s not in STACKS for s in stacks)
            or len(set(stacks)) != len(stacks)):
        raise ValueError("invalid or duplicate stack")
    if data["profile"] == "proxy":
        excluded = ("srv", "web_edge", "geoip", "shield", "komari_server")
        layout = data["guard_layout"]
        valid_guard = (
            (not caps["host_guard"] and layout == "none")
            or (caps["host_guard"] and caps["fail2ban"] and layout == "standalone")
        )
        if (not all(caps[k] for k in PROXY_REQUIRED) or caps["docker"] != caps["docker_firewall"]
                or any(caps[k] for k in excluded)
                or stacks or not valid_guard):
            raise ValueError("invalid proxy capabilities, stacks or guard layout")
    for name, parents in DEPENDENCIES.items():
        for parent in parents:
            if caps[name] and not caps[parent]:
                raise ValueError(f"{name} requires {parent}")
    layout = ("srv" if caps["srv"] else "standalone") if caps["host_guard"] else "none"
    if data["guard_layout"] != layout and not (layout == "srv" and data["guard_layout"] == "standalone"):
        raise ValueError(f"expected guard_layout={layout}")
    if stacks and not caps["srv"]:
        raise ValueError("stacks require srv")
    if caps["web_edge"] and "01-npmplus" not in stacks:
        raise ValueError("web_edge requires 01-npmplus")
    if ("04-komari" in stacks) != caps["komari_server"]:
        raise ValueError("komari_server and 04-komari must agree")
    if data["profile"] in ("guard-only", "bootstrap-only") and caps["srv"]:
        raise ValueError("isolated profiles cannot manage srv")
    if data["profile"] == "guard-only" and not caps["host_guard"]:
        raise ValueError("guard-only requires host_guard")
    if data["profile"] == "bootstrap-only" and caps["host_guard"]:
        raise ValueError("bootstrap-only cannot manage Guard")
    if data["profile"] == "no-panel" and (caps["shield"] or any(s in stacks for s in PANELS)):
        raise ValueError("no-panel excludes Shield, 00-dockge and 04-komari. 请改用 custom 或 full")
    return data


def expand_profile(profile, *, with_docker=False, with_komari_agent=False,
                   with_bootstrap=False, with_guard=False, stacks=None, os_tier="1", guard_layout=None,
                   proxy_runtime="docker"):
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    if stacks is None:
        stacks = list(STACKS) if profile in ("full", "no-panel") else []
        if profile == "no-panel":
            stacks = [s for s in stacks if s not in PANELS]
    elif isinstance(stacks, str):
        stacks = stacks.split(",") if stacks else []
    enabled = {"ssh", "firewall", "fail2ban"}
    if profile == "proxy":
        if stacks:
            raise ValueError("proxy does not support stacks")
        if proxy_runtime not in ("docker", "native"):
            raise ValueError("proxy_runtime must be docker or native")
        enabled = PROXY_REQUIRED | {"komari_agent"}
        if proxy_runtime == "docker":
            enabled.update(("docker", "docker_firewall"))
    if profile in ("full", "no-panel", "guard-only"):
        enabled.add("host_guard")
    if with_guard:
        enabled.update(("fail2ban", "host_guard"))
    if profile in ("full", "no-panel", "bootstrap-only") or with_bootstrap:
        enabled.add("bootstrap")
    if profile in ("full", "no-panel"):
        enabled.update(("web_edge", "geoip", "srv"))
    if profile == "full":
        enabled.update(("shield", "komari_agent"))
    if profile == "custom" and stacks:
        enabled.add("srv")
    if "04-komari" in stacks:
        enabled.add("komari_server")
    if proxy_runtime != "native" and (with_docker or "srv" in enabled):
        enabled.update(("docker", "docker_firewall"))
    if with_komari_agent:
        enabled.add("komari_agent")
    if str(os_tier) not in ("1", "2") or (str(os_tier) == "2" and ("srv" in enabled or profile == "proxy")):
        raise ValueError(f"profile not supported on OS tier {os_tier}")
    layout = "srv" if "web_edge" in enabled else "standalone" if "host_guard" in enabled else "none"
    return validate_manifest({
        "schema_version": 1, "preset_version": 1, "profile": profile, "guard_layout": guard_layout or layout,
        "capabilities": {name: name in enabled for name in CAPABILITIES}, "stacks": stacks,
    })


def _root_parts(root):
    path = Path(root).absolute()
    return () if path == Path("/") else absolute_parts(str(path))


def _exists(root, name):
    try:
        (Path(root) / name).lstat()
    except FileNotFoundError:
        return False
    return True


def detect_existing_installation(root):
    # The runtime directory itself covers enabled, rollback.json and migration.json.
    if any(_exists(root, item) for item in GUARD):
        return {"mode": "orphaned-guard"}
    if any(_exists(root, item) for item in LEGACY):
        return {"mode": "legacy"}
    return {"mode": "uninitialized"}


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _read(parent, live):
    # Only a missing directory entry is evidence of an unmanaged host. Fail closed
    # if the entry exists but cannot be opened (including missing /proc/self/fd).
    os.stat("host.json", dir_fd=parent, follow_symlinks=False)
    try:
        fd = regular("host.json", parent)
    except FileNotFoundError as exc:
        raise ValueError("host.json disappeared or could not be opened") from exc
    with os.fdopen(fd, "rb") as stream:
        for fd, mode in ((parent, 0o700), (stream.fileno(), 0o600)):
            info = os.fstat(fd)
            if stat.S_IMODE(info.st_mode) != mode or (live and (info.st_uid or info.st_gid)):
                raise ValueError("host.json requires private 0700/0600 paths and root:root on /")
        raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("oversized host.json")
        return validate_manifest(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique))


def resolve_host(root="/"):
    parts = _root_parts(root)
    with directory(parts) as base:
        try:
            with directory(("etc", "vpskit"), parent=base) as parent:
                return {"mode": "managed", **_read(parent, not parts)}
        except FileNotFoundError:
            return detect_existing_installation(root)


def runtime_selection(root):
    """Use /srv selection for standalone init-srv, with host.json always taking precedence."""
    host = resolve_host(root)
    if host["mode"] == "managed":
        return host["stacks"], host["capabilities"]["shield"]
    manifest = read_stack_manifest(Path(root) / "srv")
    if manifest and not manifest["integrations"].get("legacy"):
        return manifest["stacks"], manifest["integrations"].get("shield", False)
    return None, True


def _new_ssh_marker(root, snapshot, *, srv=False):
    """The first bootstrap must prove its transaction created the SSH drop-in."""
    if not snapshot or (not srv and any(_exists(root, s) for s in LEGACY if s != SSH_MARKER)):
        return False
    with directory(absolute_parts(snapshot)) as parent:
        trusted(os.fstat(parent))
        with os.fdopen(regular("manifest.tsv", parent), encoding="utf-8") as records:
            trusted(os.fstat(records.fileno()))
            target = str(Path(root).absolute() / SSH_MARKER)
            entries = set(records)
            if srv and f"CREATED\t{Path(root).absolute() / 'srv/ops/ports.env'}\t-\n" not in entries:
                return False
            return f"CREATED\t{target}\t-\n" in entries


def write_manifest(root, data, *, bootstrap_snapshot=None):
    validate_manifest(data)
    parts = _root_parts(root)
    current = resolve_host(root)
    if current.get("guard_layout") == "standalone" and data["capabilities"]["host_guard"]:
        data = {**data, "guard_layout": "standalone"}
    if current["mode"] == "orphaned-guard":
        raise ValueError("orphaned-guard: restore host.json first")
    if current["mode"] == "legacy":
        # First bootstrap creates this marker before publishing its declaration.
        if data["profile"] not in ("bootstrap-only", "guard-only", "full", "no-panel", "proxy") or not _new_ssh_marker(
                root, bootstrap_snapshot, srv=data["capabilities"]["srv"]):
            raise ValueError("legacy installation is read-only")
    with directory(parts) as base, directory(("etc",), parent=base, create=True, check=trusted) as etc:
        try:
            os.mkdir("vpskit", 0o700, dir_fd=etc)
        except FileExistsError:
            pass
        with directory(("vpskit",), parent=etc, check=trusted) as parent:
            fcntl.flock(parent, fcntl.LOCK_EX)
            try:
                stored = _read(parent, not parts)
            except FileNotFoundError:
                stored = None
            if stored != ({k: v for k, v in current.items() if k != "mode"} or None):
                raise ValueError("host.json changed during publication")
            if not parts:
                os.fchown(parent, 0, 0)
            os.fchmod(parent, 0o700)
            payload = (json.dumps(data, indent=2) + "\n").encode()
            replace_file(parent, "host.json", io.BytesIO(payload), 0o600, (-1, -1) if parts else (0, 0))
            os.fsync(parent)


def change_stacks(root, action, requested, publish):
    host = resolve_host(root)
    if action == "plan" and host["mode"] in ("uninitialized", "legacy"):
        current, _ = runtime_selection(root)
        return ",".join(selection(requested if requested else current))
    if host.pop("mode") != "managed" or not host["capabilities"]["srv"]:
        raise ValueError("请先通过主机模式启用 SRV 能力并写入 host.json")
    ids = selection(requested)
    current = set(host["stacks"])
    if action == "disable":
        if not set(ids) <= current:
            raise ValueError("不能停用未启用的栈")
        current.difference_update(ids)
    elif action == "replace":
        current = set(ids)
    else:
        current.update(ids)
    host["stacks"] = list(selection(current))
    host["capabilities"]["komari_server"] = "04-komari" in current
    validate_manifest(host)
    if publish:
        write_manifest(root, host)
    return ",".join(host["stacks"])


def shell_env(host):
    print("HOST_MODE=" + host["mode"])
    print("HOST_PROFILE=" + host.get("profile", ""))
    print("HOST_LAYOUT=" + host.get("guard_layout", "none"))
    print("HOST_STACKS=" + ",".join(host.get("stacks", [])))
    for name in CAPABILITIES:
        print(f"CAP_{name}={int(host.get('capabilities', {}).get(name, False))}")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    change = commands.add_parser("stacks", allow_abbrev=False)
    change.add_argument("action", choices=("enable", "add", "disable", "replace", "plan"))
    change.add_argument("ids")
    change.add_argument("--root", default="/")
    change.add_argument("--publish", action="store_true")
    for command in ("show", "detect", "shell-env", "plan", "write"):
        sub = commands.add_parser(command, allow_abbrev=False)
        sub.add_argument("--root", default="/")
        if command in ("plan", "write"):
            sub.add_argument("profile", choices=PROFILES)
            sub.add_argument("--os-tier", choices=("1", "2", "unsupported"), default="1")
            sub.add_argument("--with-docker", action="store_true")
            sub.add_argument("--with-komari-agent", action="store_true")
            sub.add_argument("--with-bootstrap", action="store_true")
            sub.add_argument("--with-guard", action="store_true", help="enable Host-Guard and Fail2ban")
            sub.add_argument("--runtime", choices=("docker", "native"), default="docker",
                             help="proxy runtime backend")
            sub.add_argument("--stacks")
            sub.add_argument("--guard-layout", choices=("standalone", "srv", "none"))
            if command == "plan":
                sub.add_argument("--shell-env", action="store_true")
            else:
                sub.add_argument("--bootstrap-snapshot", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.command == "stacks":
        return print(change_stacks(args.root, args.action, args.ids, args.publish))
    if args.command == "list":
        result = PROFILES
    elif args.command in ("plan", "write"):
        current = resolve_host(args.root)
        if args.profile == "no-panel" and current.get("profile") == "full" and args.stacks is None:
            args.stacks = [k for k in current["stacks"] if k not in PANELS]
        if current.get("guard_layout") == "standalone" and (
                args.profile in ("full", "no-panel", "guard-only") or (args.profile == "proxy" and args.with_guard)):
            if args.guard_layout not in (None, "standalone"):
                raise ValueError("不能迁移已有 standalone Guard 状态")
            args.guard_layout = "standalone"
        if current.get("profile") == "bootstrap-only" and args.profile == "guard-only":
            args.with_bootstrap = True
            args.with_docker |= current["capabilities"]["docker"]
            args.with_komari_agent |= current["capabilities"]["komari_agent"]
        result = expand_profile(args.profile, guard_layout=args.guard_layout, with_docker=args.with_docker,
                                with_komari_agent=args.with_komari_agent, with_bootstrap=args.with_bootstrap,
                                with_guard=args.with_guard, stacks=args.stacks, os_tier=args.os_tier,
                                proxy_runtime=args.runtime)
        if args.command == "write":
            write_manifest(args.root, result, bootstrap_snapshot=args.bootstrap_snapshot)
        else:
            resolve_host(args.root)
            if args.shell_env:
                return shell_env({"mode": "managed", **result})
    else:
        result = resolve_host(args.root)
        if args.command == "shell-env":
            return shell_env(result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError) as exc:
        sys.exit(f"host.json: {exc}")
