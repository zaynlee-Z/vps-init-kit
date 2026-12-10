"""Validate, stage and merge /srv backups, and load /srv settings as data."""

import grp
from io import BytesIO
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile

from cpa_config import CPA_UID, init_dirs as init_cpa_dirs
from edge_policy import parse_ports_env
from safe_paths import (absolute_parts, apply_metadata, directory, ensure_dir, lock_tree,
                        private_directory, regular, replace_file, set_file, trusted)

PORTS = set("""
DOCKGE_PORT NPM_ADMIN_PORT SUI_PANEL_PORT CPA_ADMIN_PORT CPA_KEEPER_PORT FB_PORT
SUI_REALITY_PORT SUI_HY2_PORT SUI_ANYTLS_PORT DERP_PORT DERP_STUN_PORT SUI_SUB_LOCAL_PORT
CPA_OAUTH_LOCAL_PORT KOMARI_LOCAL_PORT VW_LOCAL_PORT WARP_LOCAL_PORT SUBBOOST_LOCAL_PORT
""".split())
REQUIRED_PORTS = PORTS - {"CPA_KEEPER_PORT", "DERP_PORT", "DERP_STUN_PORT", "WARP_LOCAL_PORT", "SUBBOOST_LOCAL_PORT"}
IPS = {"NPM_NET_IP", "SUI_NET_IP", "WARP_NET_IP", "N100_TS_IP"}
STRINGS = set("""
SRV_TZ SRV_DOMAIN SUI_ADMIN_USER SUI_SUB_PATH CPA_API_KEY CPA_MGMT_SECRET KEEPER_LOGIN_PASSWORD
PROM_SCRAPE_TOKEN VW_ADMIN_TOKEN SUBBOOST_DB_PASSWORD SUBBOOST_ENCRYPTION_KEY SUBBOOST_JWT_SECRET
SUBBOOST_CRON_SECRET SUBBOOST_SETUP_TOKEN
""".split())
SETTINGS = PORTS | IPS | STRINGS
NET_CORE_ADDRESSES = {
    "NPM_NET_IP": ("01-npmplus", "172.22.0.10"),
    "SUI_NET_IP": ("02-s-ui", "172.22.0.20"),
    "WARP_NET_IP": ("08-warp", "172.22.0.80"),
}
RESTORE_ENTRIES = ("stacks", "data", "ops", "logs", "README.md")


def load_ports(source, *, complete=False):
    values = parse_ports_env(source.read())
    if complete and not REQUIRED_PORTS <= values.keys():
        raise ValueError("ports.env is missing required service ports")
    env = {key: value for key, value in values.items() if key in SETTINGS}
    seen_ports = {}
    for key, value in env.items():
        if key in PORTS:
            if not re.fullmatch(r"[1-9][0-9]{0,4}", value) or int(value) > 65535:
                raise ValueError(f"invalid port in ports.env: {key}")
            if value in seen_ports:
                raise ValueError(f"duplicate port {value}: {seen_ports[value]} and {key}")
            seen_ports[value] = key
        elif key in IPS:
            ipaddress.IPv4Address(value)
        elif key == "SRV_DOMAIN":
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value):
                raise ValueError("invalid SRV_DOMAIN in ports.env")
        elif not re.fullmatch(r"[A-Za-z0-9_.~:/@,+%=-]*", value):
            raise ValueError(f"unsafe setting in ports.env: {key}")
    return env


def archive_parts(name):
    parts = tuple(part for part in name.split("/") if part not in ("", "."))
    if (name.startswith("/") or not parts or parts[0] != "srv" or ".." in parts
            or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise ValueError(f"unsafe archive path: {name!r}")
    return parts


def archive_members(archive):
    members = {}
    for item in archive:
        parts = archive_parts(item.name)
        if (parts in members or item.mode & 0o6000
                or not (item.isdir() or item.isreg() or item.issym() or item.islnk())
                or not all(0 <= ident < 2**32 - 1 for ident in (item.uid, item.gid))):
            raise ValueError(f"unsafe archive member: {item.name!r}")
        if len(parts) == 1 and not item.isdir():
            raise ValueError("archive /srv root must be a directory")
        if len(parts) > 1 and parts[1] not in ("stacks", "data", "ops"):
            raise ValueError(f"unexpected top-level archive path: {item.name!r}")
        if item.islnk() or item.issym():
            target = item.linkname
            if not target or target.startswith("/") or any(ord(char) < 32 or ord(char) == 127 for char in target):
                raise ValueError(f"unsafe archive link: {item.name!r}")
            if item.issym():
                target = posixpath.normpath(posixpath.join(*parts[:-1], target))
            target = archive_parts(target)
            # Business data may include links such as Certbot's live certificates.
            # Keep them inside their own volume and out of host-managed trees.
            if len(parts) < 4 or parts[1] != "data" or target[:3] != parts[:3]:
                raise ValueError(f"archive link leaves its service volume: {item.name!r}")
        members[parts] = item
    for parts, item in members.items():
        for length in range(1, len(parts)):
            ancestor = members.get(parts[:length])
            if ancestor is not None and not ancestor.isdir():
                raise ValueError(f"archive member has a non-directory ancestor: {item.name!r}")
        if item.islnk():
            target = members.get(archive_parts(item.linkname))
            if target is None or not target.isreg():
                raise ValueError(f"archive hard link has no regular target: {item.name!r}")
        if ((len(parts) == 4 and parts[1] == "stacks" and parts[-1] in (".env", "compose.yaml"))
                or parts in {("srv", "data", "cpa", "config.yaml"),
                             ("srv", "data", "cpa", "plugin-data", "reductant", "hmac.key")}):
            if not item.isreg():
                raise ValueError(f"expected a regular archive configuration file: {item.name!r}")
    ports = members.get(("srv", "ops", "ports.env"))
    if ports is None or not ports.isreg():
        raise ValueError("archive is missing a regular srv/ops/ports.env")
    return members


def stage_archive(archive_path, stage):
    trusted(stage.stat())
    if stat.S_IMODE(stage.stat().st_mode) != 0o700:
        raise ValueError("staging directory must have mode 0700")
    # Validation and extraction use the same open archive handle and member offsets.
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive_members(archive)
        for parts, item in members.items():
            path = stage.joinpath(*parts)
            if item.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if item.issym():
                path.symlink_to(item.linkname)
                if os.geteuid() == 0:
                    os.lchown(path, item.uid, item.gid)
                os.utime(path, (item.mtime, item.mtime), follow_symlinks=False)
                continue
            if item.islnk():
                item = members[archive_parts(item.linkname)]
            with archive.extractfile(item) as source, path.open("xb") as output:
                shutil.copyfileobj(source, output)
                output.flush()
                apply_metadata(output.fileno(), item.mode & 0o1777, item.uid, item.gid)
                os.utime(output.fileno(), (item.mtime, item.mtime))
        ports = stage / "srv/ops/ports.env"
        with ports.open(encoding="utf-8") as source:
            env = load_ports(source, complete=True)
        # Keep the validated settings only. Discard unrelated assignments and shell text.
        ports.unlink()
        with ports.open("x", encoding="utf-8") as output:
            output.writelines(f'{key}="{value}"\n' for key, value in env.items())
            os.fchmod(output.fileno(), 0o600)
        old_edge = stage / "srv/ops/edge.json"
        if old_edge.exists() and not isinstance(json.loads(old_edge.read_text()), dict):
            raise ValueError("invalid archived edge.json")
        for parts, item in members.items():
            if item.issym():
                volume = stage.joinpath(*parts[:3])
                try:
                    resolved = stage.joinpath(*parts).resolve(strict=True)
                except (FileNotFoundError, RuntimeError) as error:
                    raise ValueError(f"unresolved archive symlink: {item.name!r}") from error
                if not resolved.is_relative_to(volume):
                    raise ValueError(f"archive symlink escapes its service volume: {item.name!r}")
        for parts, item in sorted(members.items(), key=lambda pair: len(pair[0]), reverse=True):
            if item.isdir():
                with directory(absolute_parts(str(stage.joinpath(*parts)))) as fd:
                    apply_metadata(fd, item.mode & 0o1777, item.uid, item.gid)
                    os.utime(fd, (item.mtime, item.mtime))


def merge_tree(source, destination, lineage=(), *, preflight=False):
    for item in source.iterdir():
        info = item.lstat()
        parts = (*lineage, item.name)
        host_managed = parts[0] in ("ops", "stacks") or len(parts) == 1
        uid, gid = (0, 0) if host_managed else (info.st_uid, info.st_gid)
        owner = (uid, gid) if os.geteuid() == 0 else (-1, -1)
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISDIR(info.st_mode):
            try:
                with directory((item.name,), parent=destination, create=not preflight) as subdir:
                    if host_managed:
                        trusted(os.fstat(subdir))
                    merge_tree(item, subdir, parts, preflight=preflight)
                    if not preflight:
                        apply_metadata(subdir, mode & 0o1755 if host_managed else mode, uid, gid)
                        os.utime(subdir, ns=(info.st_atime_ns, info.st_mtime_ns))
            except FileNotFoundError:
                if not preflight:
                    raise
            continue
        try:
            existing = os.stat(item.name, dir_fd=destination, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing and stat.S_ISDIR(existing.st_mode):
            raise ValueError(f"archive file conflicts with a directory: {'/'.join(parts)}")
        if preflight:
            continue
        if stat.S_ISLNK(info.st_mode):
            # Publish a symlink from private staging so the rename never follows either end.
            with private_directory(destination) as staging:
                os.symlink(os.readlink(item), "payload", dir_fd=staging)
                try:
                    if owner != (-1, -1):
                        os.chown("payload", *owner, dir_fd=staging, follow_symlinks=False)
                    os.utime("payload", ns=(info.st_atime_ns, info.st_mtime_ns),
                             dir_fd=staging, follow_symlinks=False)
                    os.replace("payload", item.name, src_dir_fd=staging, dst_dir_fd=destination)
                finally:
                    try:
                        os.unlink("payload", dir_fd=staging)
                    except FileNotFoundError:
                        pass
        else:
            with item.open("rb") as data:
                replace_file(destination, item.name, data, mode & 0o1755 if host_managed else mode,
                             owner, mtime_ns=info.st_mtime_ns)


def merge_archive(stage, root, *, validate_only=False):
    parts = absolute_parts(root)
    with directory(parts[:-1]) as parent:
        trusted(os.fstat(parent))
        try:
            with directory((parts[-1],), parent=parent, create=not validate_only) as destination:
                trusted(os.fstat(destination))
                merge_tree(stage / "srv", destination, preflight=True)
                if not validate_only:
                    merge_tree(stage / "srv", destination)
        except FileNotFoundError:
            if not validate_only:
                raise


def prepare_commit(stage, root, work):
    with directory(absolute_parts(root)) as live, directory(absolute_parts(work)) as transaction:
        info = os.fstat(live)
        trusted(info)
        trusted(os.fstat(transaction))
        (Path(work) / "root-metadata").write_text(
            f"{stat.S_IMODE(info.st_mode)} {info.st_uid} {info.st_gid}\n")
        (Path(work) / "old").mkdir(mode=0o700)
        candidate = Path(work) / "srv"
        candidate.mkdir(mode=0o750)
        for name in RESTORE_ENTRIES:
            source = Path(root) / name
            if os.path.lexists(source):
                subprocess.run(["cp", "-a", "--reflink=auto", "--", source, candidate / name], check=True)
        merge_archive(stage, str(candidate))
        enforce_permissions(str(candidate))
        if not os.path.lexists(candidate / "README.md"):
            (candidate / "README.md").touch(mode=0o600)


def apply_commit(root, work, *, rollback=False):
    with directory(absolute_parts(root)) as live, directory(absolute_parts(work)) as transaction:
        trusted(os.fstat(live))
        trusted(os.fstat(transaction))
        marker = Path(work) / "publishing"
        if rollback and not marker.exists():
            return
        with directory(("old",), parent=transaction, check=trusted) as old, \
             directory(("srv",), parent=transaction, check=trusted) as new:
            old_names, pending = set(os.listdir(old)), set(os.listdir(new))
            if not rollback:
                if not set(RESTORE_ENTRIES) <= pending:
                    raise ValueError("incomplete restore candidate")
                marker.touch(exist_ok=False)
            for name in (reversed(RESTORE_ENTRIES) if rollback else RESTORE_ENTRIES):
                if rollback:
                    if name not in pending:
                        # If the candidate was installed, save it back before putting
                        # the original entry in place. Each rollback step can be retried.
                        try:
                            os.rename(name, name, src_dir_fd=live, dst_dir_fd=new)
                        except FileNotFoundError:
                            pass
                    if name in old_names:
                        os.rename(name, name, src_dir_fd=old, dst_dir_fd=live)
                    continue
                try:
                    os.rename(name, name, src_dir_fd=live, dst_dir_fd=old)
                except FileNotFoundError:
                    pass
                os.rename(name, name, src_dir_fd=new, dst_dir_fd=live)
            if not rollback:
                apply_metadata(live, 0o750, 0, 0)
        if rollback:
            apply_metadata(live, *map(int, (Path(work) / "root-metadata").read_text().split()))
            marker.unlink()


def net_core_plan(root, ipam):
    root = Path(root)
    with (root / "ops/ports.env").open(encoding="utf-8") as source:
        ports = load_ports(source, complete=True)
    found = {}
    for env in sorted(root.glob("stacks/*/.env")):
        # Never follow a retained live symlink or execute a Compose environment file.
        with directory(absolute_parts(str(env.parent))) as parent, \
             os.fdopen(regular(env.name, parent), encoding="utf-8") as source:
            for key, address in stack_addresses(source):
                if key in found and found[key] != address:
                    raise ValueError(f"conflicting {key} in archived stack .env files")
                found[key] = address
    for key, (_, default) in NET_CORE_ADDRESSES.items():
        if key in ports:
            value = ipaddress.IPv4Address(ports[key])
            if key in found and found[key] != value:
                raise ValueError(f"{key} disagrees between ports.env and stack .env")
            found[key] = value
    # Legacy archives may omit all static IPs, or only the addresses of newer stacks.
    reference = next(iter(found.values()), ipaddress.IPv4Address("172.22.0.10"))
    prefix = str(reference).rsplit(".", 1)[0]
    for key, (stack, default) in NET_CORE_ADDRESSES.items():
        if key not in found:
            fallback = default if (root / "stacks" / stack / "compose.yaml").exists() else (
                prefix + "." + default.rsplit(".", 1)[1])
            found[key] = ipaddress.IPv4Address(fallback)
    if len(set(found.values())) != len(found):
        raise ValueError("archived services share a net_core address")

    if ipam is None:
        subnet = ipaddress.IPv4Network(f"{reference}/24", strict=False)
        if any(ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address)
               for ip in found.values()):
            raise ValueError("archived net_core addresses cannot share a single /24")
        gateway = next(ip for ip in subnet.hosts() if ip not in found.values())
        return prefix, str(subnet), str(gateway), found

    networks = []
    for entry in ipam:
        subnet = ipaddress.ip_network(entry["Subnet"])
        if subnet.version == 4:
            reserved = {subnet.network_address, subnet.broadcast_address}
            if entry.get("Gateway"):
                reserved.add(ipaddress.IPv4Address(entry["Gateway"]))
            for address in (entry.get("AuxiliaryAddresses") or {}).values():
                reserved.add(ipaddress.IPv4Address(address))
            networks.append((subnet, reserved))
    for key, address in found.items():
        if not any(address in subnet and address not in reserved for subnet, reserved in networks):
            raise ValueError(f"net_core IPAM conflict: {key}={address}. Run docker network inspect net_core "
                             "and align the target network with the archive, or recreate it with the archived "
                             "subnet after disconnecting its containers, then retry.")
    return prefix, "-", "-", found


def stack_addresses(lines):
    for line in lines:
        key, separator, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        if separator and key in NET_CORE_ADDRESSES:
            value = re.split(r"\s+#", value.strip(), maxsplit=1)[0].strip()
            yield key, ipaddress.IPv4Address(value.strip("'\""))


def persist_net_core_settings(root, addresses):
    root = Path(root)
    for key, (stack, _) in NET_CORE_ADDRESSES.items():
        for path in (root / "ops/ports.env", root / "stacks" / stack / ".env"):
            if path.name == ".env" and not (path.parent / "compose.yaml").exists():
                continue
            with directory(absolute_parts(str(path.parent))) as parent:
                trusted(os.fstat(parent))
                try:
                    with os.fdopen(regular(path.name, parent), encoding="utf-8") as source:
                        data = source.read()
                except FileNotFoundError:
                    data = ""
                if key not in dict(stack_addresses(data.splitlines())):
                    data += ("" if not data or data.endswith("\n") else "\n") + f"{key}={addresses[key]}\n"
                    owner = (0, 0) if os.geteuid() == 0 else (-1, -1)
                    replace_file(parent, path.name, BytesIO(data.encode()), 0o600, owner)


def bind_directories(base):
    for name, mode, gid in (("stacks", 0o750, 0), ("data", 0o750, 0),
                            ("ops", 0o700, 0), ("logs", 0o750, grp.getgrnam("adm").gr_gid)):
        ensure_dir(base, name, mode, 0, gid)
    with directory(("logs",), parent=base, check=trusted) as logs:
        ensure_dir(logs, "cpa", 0o750, CPA_UID)
        ensure_dir(logs, "npmplus", 0o750, 20010)
        with directory(("npmplus",), parent=logs) as npm:
            for name in ("access.log", "error.log", "fallback_access.log", "fallback_error.log"):
                set_file(npm, name, 20010, 20010, 0o640, create=True)
    with directory(("data",), parent=base, check=trusted) as data:
        for name, uid, mode, children in (
            ("dockge", 0, 0o700, ()), ("npmplus", 20010, 0o750, ("tls",)),
            ("s-ui", 0, 0o700, ("db", "cert")), ("cpa", CPA_UID, 0o700, ()),
            ("komari", 20040, 0o750, ()), ("vaultwarden", 20050, 0o700, ()),
            ("filebrowser", 20060, 0o750, ("files", "db", "config")),
            ("derper", 0, 0o700, ("certs",)), ("warp", 0, 0o700, ()),
            ("subboost", 0, 0o750, ()), ("vpskit-geoip", 0, 0o755, ()),
        ):
            ensure_dir(data, name, mode, uid)
            with directory((name,), parent=data) as service:
                for child in children:
                    ensure_dir(service, child, mode, uid)
        with directory(("npmplus", "tls"), parent=data) as tls:
            ensure_dir(tls, "certbot", 0o750, 20010)
        with directory(("subboost",), parent=data) as subboost:
            ensure_dir(subboost, "db", 0o700, 70)
        with directory(("cpa",), parent=data) as cpa:
            init_cpa_dirs(cpa)
    with directory(("ops",), parent=base, check=trusted) as ops:
        for name in ("nginx-snippets", "s-ui-snippets"):
            ensure_dir(ops, name, 0o700, 0)


def enforce_permissions(root):
    with directory(absolute_parts(root)) as base:
        trusted(os.fstat(base))
        apply_metadata(base, 0o750, 0, 0)
        bind_directories(base)
        with directory(("data",), parent=base, check=trusted) as data:
            for path, uid, mode in ((("s-ui",), 0, None), (("komari",), 20040, None),
                                    (("vaultwarden",), 20050, None), (("filebrowser",), 20060, None),
                                    (("subboost", "db"), 70, 0o700), (("vpskit-geoip",), 0, 0o755)):
                lock_tree(data, path, uid, uid)
                if mode is not None:
                    try:
                        with directory(path, parent=data) as service:
                            os.fchmod(service, mode)
                    except (FileNotFoundError, NotADirectoryError):
                        pass
            try:
                with directory(("cpa",), parent=data) as cpa:
                    if os.fstat(cpa).st_uid not in (os.geteuid(), 20030):
                        raise ValueError("unexpected CPA data-directory owner")
                    apply_metadata(cpa, 0o700, 20030, 20030)
                    for name in ("auths", "static", "plugin-data"):
                        lock_tree(cpa, (name,), 20030, 20030)
                    set_file(cpa, "config.yaml", 20030, 20030, 0o600)
                    try:
                        with directory(("plugin-data", "reductant"), parent=cpa) as plugin:
                            set_file(plugin, "hmac.key", 20030, 20030, 0o600)
                    except (FileNotFoundError, NotADirectoryError):
                        pass
                    lock_tree(cpa, ("plugins",), 0, 20030, dir_mode=0o750, file_mode=0o640)
                    lock_tree(cpa, ("bin",), 0, 20030, dir_mode=0o750, file_mode=0o750)
            except (FileNotFoundError, NotADirectoryError):
                pass
        with directory(("ops",), parent=base, check=trusted) as ops:
            for name in ("ports.env", "source-whitelist.conf", "geo-deny-countries.conf",
                         "edge.json", "edge.json.migrated-backup", "Country.mmdb"):
                set_file(ops, name, 0, 0, 0o600)
            for name, suffix in (("nginx-snippets", ".conf"), ("s-ui-snippets", ".json")):
                ensure_dir(ops, name, 0o700, 0)
                with directory((name,), parent=ops, check=trusted) as snippets:
                    for file in os.listdir(snippets):
                        if file.endswith(suffix):
                            set_file(snippets, file, 0, 0, 0o600)
        with directory(("stacks",), parent=base, check=trusted) as stacks:
            for name in os.listdir(stacks):
                try:
                    with directory((name,), parent=stacks, check=trusted) as stack:
                        set_file(stack, ".env", 0, 0, 0o600)
                        set_file(stack, "compose.yaml", 0, 0, 0o640)
                except (FileNotFoundError, NotADirectoryError):
                    pass


def main(action, *args):
    if action == "stage":
        stage_archive(args[0], Path(args[1]))
    elif action in ("merge", "check-merge"):
        merge_archive(Path(args[0]), args[1], validate_only=action == "check-merge")
    elif action == "prepare-commit":
        prepare_commit(Path(args[0]), *args[1:])
    elif action in ("apply-commit", "rollback-commit"):
        apply_commit(*args, rollback=action == "rollback-commit")
    elif action in ("net-core", "net-core-save"):
        ipam = json.load(sys.stdin)
        prefix, subnet, gateway, addresses = net_core_plan(args[0], ipam)
        if action == "net-core-save":
            persist_net_core_settings(args[0], addresses)
        print(prefix, subnet, gateway)
    elif action == "bind-dirs":
        with directory(absolute_parts(args[0]), create=True) as base:
            trusted(os.fstat(base))
            apply_metadata(base, 0o750, 0, 0)
            bind_directories(base)
    elif action == "permissions":
        enforce_permissions(args[0])
    elif action == "ports":
        parts = absolute_parts(args[0])
        with directory(parts[:-1]) as parent, os.fdopen(regular(parts[-1], parent), encoding="utf-8") as source:
            env = load_ports(source)
        for key, value in env.items():
            print(f"{key}={value}")
    elif action == "write-runbook":
        with directory(absolute_parts(args[0])) as base:
            trusted(os.fstat(base))
            replace_file(base, "README.md", sys.stdin.buffer, 0o600, (0, 0) if os.geteuid() == 0 else (-1, -1))
    elif action in ("clear-runtime", "migrate-edge"):
        with directory((*absolute_parts(args[0]), "ops")) as ops:
            trusted(os.fstat(ops))
            if action == "clear-runtime":
                try:
                    with directory(("edge-runtime",), parent=ops, check=trusted) as runtime:
                        for name in ("state", "nft", "npmplus-build"):
                            try:
                                os.unlink(name, dir_fd=runtime)
                            except IsADirectoryError:
                                shutil.rmtree(name, dir_fd=runtime)
                            except FileNotFoundError:
                                pass
                        try:
                            with directory(("nginx",), parent=runtime, check=trusted) as nginx:
                                for name in os.listdir(nginx):
                                    if name == "current" or name.startswith("v-"):
                                        try:
                                            os.unlink(name, dir_fd=nginx)
                                        except IsADirectoryError:
                                            shutil.rmtree(name, dir_fd=nginx)
                        except FileNotFoundError:
                            pass
                except FileNotFoundError:
                    pass
            else:
                try:
                    with os.fdopen(regular("edge.json", ops), "rb") as source:
                        replace_file(ops, "edge.json.migrated-backup", source, 0o600,
                                     (0, 0) if os.geteuid() == 0 else (-1, -1))
                    os.unlink("edge.json", dir_fd=ops)
                    print("已将旧机 edge.json 保存为 /srv/ops/edge.json.migrated-backup。")
                except FileNotFoundError:
                    pass
    elif action == "derp-host":
        address = str(ipaddress.IPv4Address(args[1]))
        try:
            with directory((*absolute_parts(args[0]), "stacks", "07-derper")) as stack:
                trusted(os.fstat(stack))
                with os.fdopen(regular(".env", stack), encoding="utf-8") as source:
                    lines = [line for line in source.read().splitlines() if not line.startswith("DERP_HOST=")]
                lines.append(f"DERP_HOST={address}")
                replace_file(stack, ".env", BytesIO(("\n".join(lines) + "\n").encode()),
                             0o600, (0, 0) if os.geteuid() == 0 else (-1, -1))
                print("已将 07-derper/.env 中的 DERP_HOST 更新为本机当前公网 IPv4。")
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, tarfile.TarError, EOFError) as error:
        sys.exit(f"/srv 恢复或设置校验失败: {error}")
