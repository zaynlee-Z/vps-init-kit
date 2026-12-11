"""Install and inspect the opt-in Shield services from the edge lifecycle."""

from contextlib import contextmanager, suppress
import errno
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import tempfile
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from edge_access_log import MANAGED_NPM_LOG
from edge_policy import BASE, DNS_NAME, TPL, atomic, parse_ports_env, read_json, require
from safe_paths import absolute_parts, apply_metadata, directory, regular

UNITS = ("vpskit-shield-broker.socket", "vpskit-shield-broker.service", "vpskit-shield.service")
ENABLED_UNITS = (UNITS[0], UNITS[2])
SYSUSER = "vpskit-shield.conf"
ROOT_DATA = Path("/var/lib/vpskit-shield-broker")
PANEL_DATA = Path("/var/lib/vpskit-shield")
RUNTIME = Path("/usr/local/lib/vpskit-shield")
BROKER_SOCKET = Path("/run/vpskit-shield/broker.sock")
PANEL_SOCKET = Path("/run/vpskit-shield-http/http.sock")
COLLECTOR_STATUS = PANEL_SOCKET.with_name("collector-status.json")
PROXY_ENV = Path("/etc/vpskit-shield/proxy.env")
PROXY_GROUP = Path(f"{UNITS[2]}.d/10-proxy-group.conf")
NPM_TIMEZONE_ENV = PROXY_ENV.with_name("npmplus-timezone.env")
NPM_STACK_ENV = Path("srv/stacks/01-npmplus/.env")
NPMPLUS_UID = 20010
NPMPLUS_SOCKET_VOLUME = "      - /run/vpskit-shield-http:/run/vpskit-shield-http\n"
PROXY_KEYS = ("SHIELD_ORIGIN", "SHIELD_PROXY_UID", "SHIELD_PROXY_GID", "SHIELD_PROXY_MANAGED")
WEB_ROOT = Path("templates/shield/web")
PYTHON_FILES = (
    "edge_access_log.py", "edge_policy.py", "edge_runtime.py", "live_inbound.py", "safe_paths.py",
    "shield_auth.py", "shield_broker.py", "shield_cli.py", "shield_collector.py",
    "shield_geo.py", "shield_http.py", "shield_lifecycle.py", "shield_qr.py", "shield_store.py",
    "srv_admin_bind.py", "ssh_whitelist.py",
)


def service_user():
    user = pwd.getpwnam("vpskit-shield")
    require(user.pw_uid > 0 and user.pw_gid > 0, "Shield service must be unprivileged")
    return user


def parse_origin(value):
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password or
            value != f"https://{url.netloc}" or
            not re.fullmatch(r"[a-zA-Z0-9.\-\[\]:]+", url.netloc)):
        raise ValueError("origin must be an HTTPS scheme and authority")
    port = url.port
    require(port is None or port > 0, "invalid HTTPS origin port")
    return url.netloc.lower()


def proxy_settings(origin=None, proxy_uids=None, proxy_gid=None, *, env=None):
    env = {} if env is None else env
    origin = origin if origin is not None else env.get("SHIELD_ORIGIN")
    if proxy_uids is None:
        proxy_uids = [int(env["SHIELD_PROXY_UID"])] if "SHIELD_PROXY_UID" in env else []
    if proxy_gid is None and "SHIELD_PROXY_GID" in env:
        proxy_gid = int(env["SHIELD_PROXY_GID"])
    require(not proxy_uids or origin, "trusted proxy UIDs require an HTTPS origin")
    require(proxy_gid is None or proxy_uids, "proxy GID requires a trusted proxy UID")
    if origin is not None:
        parse_origin(origin)
    if proxy_gid is None and proxy_uids:
        proxy_gid = proxy_uids[0]
    require(all(type(uid) is int and 0 < uid < 2**32 - 1 for uid in proxy_uids), "invalid proxy UID")
    require(proxy_gid is None or type(proxy_gid) is int and 0 < proxy_gid < 2**32 - 1, "invalid proxy GID")
    return origin, proxy_uids, proxy_gid


def srv_ports(root):
    path = root / "srv/ops/ports.env"
    return parse_ports_env(path.read_text()) if path.is_file() else {}


def sui_net_ip(root):
    with suppress(OSError, ValueError):
        addr = ipaddress.IPv4Address(srv_ports(root).get("SUI_NET_IP", ""))
        if addr.is_private and not (addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified):
            return str(addr)
    return None


def configured_origin(root):
    path = root / PROXY_ENV.relative_to("/")
    with suppress(OSError, ValueError):
        with directory(absolute_parts(str(path.parent))) as parent, os.fdopen(regular(path.name, parent), "rb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != config_owner(root)[0] or info.st_mode & 0o022 or info.st_size > 4096:
                return None
            origin = parse_ports_env(stream.read(4097).decode()).get("SHIELD_ORIGIN", "")
        host = urlsplit(origin).hostname
        if host and DNS_NAME.fullmatch(host):
            return f"https://{parse_origin(origin)}"
    return None


def srv_domain(root=Path("/")):
    return (read_json(root / "srv/ops/edge.json", {}).get("domain") or
            srv_ports(root).get("SRV_DOMAIN"))


def panel_origin(domain):
    require(domain and DNS_NAME.fullmatch(domain) and DNS_NAME.fullmatch(f"ops-kit.{domain}"),
            "找不到有效主域名，请指定 --origin")
    return f"https://ops-kit.{domain.lower()}"


@contextmanager
def managed_directory(path, owner, *, create=True):
    if create:
        # Missing parents must also be traversable by the unprivileged service.
        previous = os.umask(0o022)
        try:
            path.mkdir(mode=0o755, parents=True, exist_ok=True)
        finally:
            os.umask(previous)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = os.fstat(fd)
        require(directory.st_uid == owner[0] and not directory.st_mode & 0o022,
                f"unsafe Shield directory: {path}")
        if create and stat.S_IMODE(directory.st_mode) != 0o755:
            os.fchmod(fd, 0o755)
        yield fd
    finally:
        os.close(fd)


def managed_file(path, data, owner):
    if data is None:
        with suppress(FileNotFoundError):
            with managed_directory(path.parent, owner, create=False):
                path.unlink()
                return True
        return False
    with managed_directory(path.parent, owner):
        with suppress(FileNotFoundError):
            attrs = path.lstat()
            if (stat.S_ISREG(attrs.st_mode) and (attrs.st_uid, attrs.st_gid) == owner and
                    stat.S_IMODE(attrs.st_mode) == 0o644 and path.read_text() == data):
                return False
        atomic(path, data, 0o644, owner=owner)
        return True


def proxy_group_config(group):
    if group is not None and group != NPMPLUS_UID:
        return f"[Service]\nSupplementaryGroups={group}\n"
    return None


def config_owner(root):
    return (0, 0) if root == Path("/") else (os.geteuid(), os.getegid())


@contextmanager
def proxy_lock(root, owner):
    path = root / PROXY_ENV.relative_to("/")
    with managed_directory(path.parent, owner) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield path


def write_proxy_config(root, origin, proxy_uid, proxy_gid=None, *, default=False):
    owner = config_owner(root)
    origin, _, group = proxy_settings(origin, [proxy_uid], proxy_gid)
    mode = "auto" if default else "manual"
    with proxy_lock(root, owner) as path:
        if default:
            env = audit_proxy_env(path, owner=owner)
            if env and env.get("SHIELD_PROXY_MANAGED") != "auto":
                return False
            if env:
                _, uids, group = proxy_settings(env=env)
                proxy_uid = uids[0]
        data = (f"SHIELD_ORIGIN={origin}\nSHIELD_PROXY_UID={proxy_uid}\n"
                f"SHIELD_PROXY_GID={group}\nSHIELD_PROXY_MANAGED={mode}\n")
        changed = managed_file(root / "etc/systemd/system" / PROXY_GROUP, proxy_group_config(group), owner)
        return managed_file(path, data, owner) or changed


def npm_timezone_name(root=Path("/")):
    with suppress(OSError, ValueError, ZoneInfoNotFoundError):
        raw = (root / NPM_STACK_ENV).read_text()
        entries = re.findall(r"""(?m)^[ \t]*(?:export[ \t]+)?TZ[ \t]*=[ \t]*([^#\r\n]*)(?:[ \t]*#.*)?$""", raw)
        if entries:
            value = parse_ports_env(f"TZ={entries[-1]}")["TZ"]
            if re.fullmatch(r"[A-Za-z0-9_+./-]+", value):
                ZoneInfo(value)
                return value
    return None


def npm_timezone_config(root):
    name = npm_timezone_name(root)
    return f"SHIELD_NPM_TIMEZONE={name}\n" if name else None


def render_gateway(root, domain):
    if not domain:
        return False
    changed = write_proxy_config(root, panel_origin(domain), NPMPLUS_UID, default=True)
    ports = srv_ports(root)
    if not ports.get("SUI_NET_IP"):
        return changed
    sui_ip = str(ipaddress.IPv4Address(ports["SUI_NET_IP"]))
    srv_templates = BASE / "templates/srv"
    ops = root / "srv/ops"
    guard = Path("nginx-snippets/admin-shield-guard.conf")
    target = ops / guard
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(target, (srv_templates / guard).read_text().replace("__SUI_NET_IP__", sui_ip)
           .replace("__SRV_DOMAIN__", domain.lower()))

    if all(ports.get(key) for key in ("SUI_ADMIN_USER", "NPM_NET_IP", "WARP_NET_IP")):
        routes = Path("s-ui-snippets/routing-and-warp.json")
        raw = (srv_templates / routes).read_text().replace("__SRV_DOMAIN__", domain.lower())
        for key in ("NPM_NET_IP", "WARP_NET_IP"):
            raw = raw.replace(f"__{key}__", str(ipaddress.IPv4Address(ports[key])))
        raw = raw.replace('"__SUI_ADMIN_USER__"', json.dumps(ports["SUI_ADMIN_USER"], ensure_ascii=False))
        target = ops / routes
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(target, raw)
    return changed


def stage_npmplus_mount(root):
    """Add the mount to the stock compose file without recreating the running container."""
    relative = Path("stacks/01-npmplus/compose.yaml")
    path = root / "srv" / relative
    if not path.is_file():
        return
    current = path.read_text()
    if NPMPLUS_SOCKET_VOLUME.strip() in {line.strip() for line in current.splitlines()}:
        return
    template = (BASE / "templates/srv" / relative).read_text()
    legacy_comment = "      # 管理后台端口：仅对 Tailscale 私网放行，公网静默丢弃\n"
    if current.replace(legacy_comment, "") == template.replace(NPMPLUS_SOCKET_VOLUME, ""):
        attrs = path.stat()
        atomic(path, template, stat.S_IMODE(attrs.st_mode), owner=(attrs.st_uid, attrs.st_gid))
        print("已更新 01-npmplus 编排。计划内执行 docker compose up -d --no-deps npmplus 应用挂载。")
    else:
        print("01-npmplus 使用自定义编排。请将 Shield Socket 目录挂载合并到 volumes 后重建 npmplus。")


def restart_configured_proxy(run):
    state = run("systemctl", "show", UNITS[2], "--property=ActiveState", "--property=UnitFileState").splitlines()
    if {"ActiveState=active", "UnitFileState=enabled", "UnitFileState=enabled-runtime"}.intersection(state):
        run("systemctl", "restart", UNITS[2])


def release_files():
    paths = [BASE / "lib" / name for name in PYTHON_FILES]
    for folder in (TPL, BASE / "templates/srv/fail2ban", BASE / WEB_ROOT):
        paths.extend(sorted(p for p in folder.rglob("*") if p.is_file()))
    return paths


def live_sse_location(contents):
    contents = re.sub(r"(?m)#.*$", "", contents)
    match = re.search(r"(?m)^\s*location\s*=\s*/api/live-inbound\s*\{([^{}]*)\}", contents)
    if not match:
        return False
    directives = {" ".join(line.split()) for line in match[1].split(";")}
    return {
        "proxy_pass http://unix:/run/vpskit-shield-http/http.sock",
        "proxy_buffering off", "proxy_cache off", "proxy_read_timeout 3600s", "proxy_ignore_client_abort off",
    }.issubset(directives)


def preflight_release(root, domain, run):
    required = [TPL / "systemd" / name for name in UNITS]
    required += [TPL / "sysusers" / SYSUSER]
    required += [BASE / WEB_ROOT / name for name in (
        "index.html", "api.js", "app.js", "charts.js", "i18n.js", "styles.css", "shield.svg", "icons.svg", "flags.svg",
    )]
    required += [BASE / "lib" / name for name in PYTHON_FILES]
    for path in required:
        require(path.is_file() and not path.is_symlink(), f"missing Shield release file: {path.name}")
    files = {path.relative_to(BASE): path.read_bytes() for path in release_files()}
    for path in required:
        raw = files.get(path.relative_to(BASE), b"")
        require(raw.strip(), f"missing or empty Shield release file: {path.name}")
        if path.suffix == ".py":
            try:
                compile(raw, str(path), "exec")
            except SyntaxError as error:
                raise ValueError(f"invalid Shield Python file: {path.name}:{error.lineno}") from error
    # Evaluate the gateway against production inputs in an isolated root.
    owner = config_owner(root)
    proxy = PROXY_ENV.relative_to("/")
    audit_proxy_env(root / proxy, owner=owner)
    with tempfile.TemporaryDirectory(prefix="vpskit-shield-check-") as tmp:
        candidate = Path(tmp)
        if root == Path("/"):
            for name in UNITS:
                (candidate / name).write_bytes(files[(TPL / "systemd" / name).relative_to(BASE)])
            run("systemd-analyze", "verify", *(str(candidate / name) for name in UNITS))
        for rel in (proxy, Path("srv/ops/ports.env")):
            if (root / rel).is_file():
                (candidate / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(root / rel, candidate / rel)
        render_gateway(candidate, domain)
        guard = candidate / "srv/ops/nginx-snippets/admin-shield-guard.conf"
        routes = candidate / "srv/ops/s-ui-snippets/routing-and-warp.json"
        if routes.is_file():
            json.loads(routes.read_text())
        raw = guard.read_bytes() if guard.is_file() else None
        require(raw is None or raw.strip() and not re.search(rb"__[A-Z_]+__", raw),
                "incomplete Shield Nginx guard")
        require(raw is None or live_sse_location(raw.decode()), "incomplete Shield live inbound proxy")
        return raw, files


def collector_input_permissions(root, *, repair=False):
    """Inspect or repair existing collector inputs using pinned descriptors."""
    drift = []

    def metadata(fd, uid, gid, mode, path, *, accept_root=False):
        info = os.fstat(fd)
        if info.st_uid != uid and not (repair and accept_root and info.st_uid == 0):
            drift.append(str(path))
        elif info.st_uid != uid or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode:
            if repair:
                apply_metadata(fd, mode, uid, gid)
            else:
                drift.append(str(path))

    def file_metadata(parent, name, uid, gid, mode, path, *, accept_root=False):
        try:
            fd = regular(name, parent)
        except FileNotFoundError:
            return
        except ValueError:
            drift.append(str(path))
            return
        except OSError as error:
            if error.errno != errno.ELOOP:
                raise
            drift.append(str(path))
            return
        try:
            metadata(fd, uid, gid, mode, path, accept_root=accept_root)
        finally:
            os.close(fd)

    logs = root / "srv/logs"
    npm = logs / "npmplus"
    try:
        with directory(absolute_parts(str(logs))) as parent, directory((npm.name,), parent=parent) as fd:
            if os.fstat(fd).st_uid == NPMPLUS_UID:
                metadata(parent, 0, grp.getgrnam("adm").gr_gid, 0o750, logs)
                metadata(fd, NPMPLUS_UID, NPMPLUS_UID, 0o750, npm)
                for name in os.listdir(fd):
                    if MANAGED_NPM_LOG.fullmatch(name):
                        file_metadata(fd, name, NPMPLUS_UID, NPMPLUS_UID, 0o640, npm / name, accept_root=True)
                    elif name.endswith(".log"):
                        file_metadata(fd, name, NPMPLUS_UID, NPMPLUS_UID, 0o640, npm / name)
            else:
                drift.append(str(npm))
    except FileNotFoundError:
        pass
    except NotADirectoryError:
        drift.append(str(npm))

    geo = root / "srv/data/vpskit-geoip"
    try:
        with directory(absolute_parts(str(geo))) as fd:
            metadata(fd, 0, 0, 0o755, geo)
            if os.fstat(fd).st_uid == 0:
                current = geo / "current.mmdb"
                name = current.name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    # Edge publishes a relative link to an immutable, versioned database.
                    name = os.readlink(name, dir_fd=fd)
                    if info.st_uid != 0 or not re.fullmatch(r"[a-f0-9]{64}\.mmdb", name):
                        drift.append(str(current))
                        return drift
                file_metadata(fd, name, 0, 0, 0o644, current)
    except FileNotFoundError:
        pass
    except NotADirectoryError:
        drift.append(str(geo))
    return drift


def install(root=Path("/"), *, files=None):
    root = Path(root)
    collector_input_permissions(root, repair=True)
    if files is None:
        files = {path.relative_to(BASE): path.read_bytes() for path in release_files()}
    unit_dir = root / "etc/systemd/system"
    sysusers = root / "etc/sysusers.d"
    unit_dir.mkdir(parents=True, exist_ok=True)
    sysusers.mkdir(parents=True, exist_ok=True)
    for name in UNITS:
        atomic(unit_dir / name, files[(TPL / "systemd" / name).relative_to(BASE)], 0o644)
    atomic(sysusers / SYSUSER, files[(TPL / "sysusers" / SYSUSER).relative_to(BASE)], 0o644)
    owner = config_owner(root)
    with proxy_lock(root, owner) as path:
        env = audit_proxy_env(path, owner=owner)
        _, _, group = proxy_settings(env=env)
        changed = managed_file(unit_dir / PROXY_GROUP, proxy_group_config(group), owner)
        changed = managed_file(root / NPM_TIMEZONE_ENV.relative_to("/"), npm_timezone_config(root), owner) or changed

    runtime = root / RUNTIME.relative_to("/")
    with managed_directory(runtime, owner):
        check_mode(runtime, owner[0], 0o755, kind=stat.S_ISDIR)
    digest = hashlib.sha256()
    for path, data in files.items():
        digest.update(str(path).encode() + b"\0" + hashlib.sha256(data).digest())
    release = runtime / digest.hexdigest()[:24]
    current = runtime / "current"
    if current.is_symlink() and current.readlink() == Path(release.name):
        return changed
    if not release.is_dir():
        with tempfile.TemporaryDirectory(prefix=".release-", dir=runtime) as staging:
            staged_release = Path(staging) / release.name
            for path, data in files.items():
                target = staged_release / path
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                atomic(target, data, 0o644)
            for directory in (staged_release, *[p for p in staged_release.rglob("*") if p.is_dir()]):
                directory.chmod(0o755)
            staged_release.rename(release)
    next_link = runtime / ".current"
    next_link.unlink(missing_ok=True)
    next_link.symlink_to(release.name)
    os.replace(next_link, current)
    return True


def refresh(run, changed, *, restart=False):
    run("systemctl", "daemon-reload")
    if restart and changed:
        # The socket stays bound while idle broker code and HTTP workers are refreshed.
        run("systemctl", "try-restart", UNITS[1], UNITS[2])


def stop(run, *, remove=False, root=Path("/")):
    unit_dir = root / "etc/systemd/system"
    installed = any((unit_dir / unit).is_file() for unit in UNITS)
    if installed and root == Path("/"):
        run("systemctl", "disable", "--now", UNITS[2], UNITS[0])
        run("systemctl", "stop", UNITS[1])
    if remove:
        proxy = root / PROXY_ENV.relative_to("/")
        proxy.unlink(missing_ok=True)
        (root / NPM_TIMEZONE_ENV.relative_to("/")).unlink(missing_ok=True)
        if proxy.parent.is_dir() and not any(proxy.parent.iterdir()):
            proxy.parent.rmdir()
        dropin = unit_dir / PROXY_GROUP
        managed_file(dropin, None, config_owner(root))
        if dropin.parent.is_dir() and not any(dropin.parent.iterdir()):
            dropin.parent.rmdir()
        for name in UNITS:
            (unit_dir / name).unlink(missing_ok=True)
        (root / "etc/sysusers.d" / SYSUSER).unlink(missing_ok=True)
        runtime = root / RUNTIME.relative_to("/")
        if runtime.is_dir():
            shutil.rmtree(runtime)
        if installed and root == Path("/"):
            run("systemctl", "daemon-reload")


def check_mode(path, uid, mode, *, kind=None):
    attrs = path.lstat()
    require(not stat.S_ISLNK(attrs.st_mode) and attrs.st_uid == uid and
            stat.S_IMODE(attrs.st_mode) == mode and (kind is None or kind(attrs.st_mode)),
            f"Shield ownership, type or mode drift: {path}")
    return attrs


def audit_units(unit_dir):
    for name in UNITS:
        path = unit_dir / name
        check_mode(path, 0, 0o644, kind=stat.S_ISREG)
        require(path.read_bytes() == (TPL / "systemd" / name).read_bytes(), f"Shield unit drift: {name}")


def audit_socket(path, user, *, panel=False, proxy_gid=None):
    group = user.pw_gid if proxy_gid is None else proxy_gid
    if panel:
        directory = check_mode(path.parent, user.pw_uid, 0o700 if proxy_gid is None else 0o750,
                               kind=stat.S_ISDIR)
        require(directory.st_gid == group, f"Shield socket directory group drift: {path.parent}")
    attrs = check_mode(path, user.pw_uid if panel else 0,
                       0o600 if panel and proxy_gid is None else 0o660, kind=stat.S_ISSOCK)
    require(attrs.st_gid == group, f"Shield socket group drift: {path}")


def audit_proxy_env(path=PROXY_ENV, *, owner=(0, 0)):
    if not path.exists() and not path.is_symlink():
        return {}
    attrs = check_mode(path, owner[0], 0o644, kind=stat.S_ISREG)
    require(attrs.st_gid == owner[1], f"Shield proxy configuration group drift: {path}")
    lines = path.read_text().splitlines()
    env = parse_ports_env("\n".join(lines))
    require({"SHIELD_ORIGIN", "SHIELD_PROXY_UID"} <= env.keys() <= set(PROXY_KEYS) and
            len(lines) == len(env) and all(f"{key}={value}" in lines for key, value in env.items()) and
            env.get("SHIELD_PROXY_MANAGED", "manual") in ("auto", "manual"),
            f"invalid Shield proxy configuration: {path}")
    proxy_settings(env=env)
    return env


def audit_proxy_gid(run, env):
    command = run("systemctl", "show", UNITS[2], "--property=ExecStart", "--value")
    options = re.findall(r"(?:^|\s)--(origin|proxy-uid|proxy-gid)(?:=|\s+)([^\s;]+)", command)
    args = dict(options)
    uids = [int(value) for name, value in options if name == "proxy-uid"]
    _, _, gid = proxy_settings(args.get("origin"), uids or None,
                               int(args["proxy-gid"]) if "proxy-gid" in args else None, env=env)
    return gid


def audit_managed_file(path, expected):
    if expected is None:
        require(not path.exists() and not path.is_symlink(), f"unexpected Shield configuration: {path}")
        return
    attrs = check_mode(path, 0, 0o644, kind=stat.S_ISREG)
    require(attrs.st_gid == 0 and path.read_text() == expected, f"Shield configuration drift: {path}")


def audit_proxy_group(run, unit_dir, gid):
    dropin = proxy_group_config(gid)
    audit_managed_file(unit_dir / PROXY_GROUP, dropin)
    if dropin and run is not None:
        groups = run("systemctl", "show", UNITS[2], "--property=SupplementaryGroups", "--value").split()
        require(str(gid) in groups, "Shield proxy group is missing from the loaded systemd unit")


def audit_web(runtime, *, uid=0):
    current = runtime / "current"
    check_mode(runtime, uid, 0o755, kind=stat.S_ISDIR)
    attrs = current.lstat()
    release = current.readlink()
    require(attrs.st_uid == uid and len(release.parts) == 1 and current.resolve().parent == runtime,
            "Shield release link drift")
    check_mode(current.resolve(), uid, 0o755, kind=stat.S_ISDIR)
    live = current / "lib/live_inbound.py"
    check_mode(live.parent, uid, 0o755, kind=stat.S_ISDIR)
    check_mode(live, uid, 0o644, kind=stat.S_ISREG)
    require(live.read_bytes() == (BASE / "lib/live_inbound.py").read_bytes(), "Shield live inbound parser drift")
    folder = current.resolve()
    for part in WEB_ROOT.parts:
        folder /= part
        check_mode(folder, uid, 0o755, kind=stat.S_ISDIR)
    assets = (BASE / WEB_ROOT).rglob("*")
    for source in assets:
        path = folder / source.relative_to(BASE / WEB_ROOT)
        if source.is_dir():
            check_mode(path, uid, 0o755, kind=stat.S_ISDIR)
        else:
            check_mode(path, uid, 0o644, kind=stat.S_ISREG)
            require(path.read_bytes() == source.read_bytes(), f"Shield static asset drift: {path.name}")


def audit(run, *, chain=False):
    unit_dir = Path("/etc/systemd/system")
    installed = any((unit_dir / unit).exists() for unit in UNITS)
    env = audit_proxy_env()
    result = {"installed": installed, "proxy_origin": env.get("SHIELD_ORIGIN"),
              "proxy_managed": env.get("SHIELD_PROXY_MANAGED", "manual") if env else None}
    if chain and (ROOT_DATA / "ledger.sqlite3").exists():
        from shield_store import Store

        check_mode(ROOT_DATA, 0, 0o700, kind=stat.S_ISDIR)
        key = ROOT_DATA / "audit.key"
        check_mode(key, 0, 0o600, kind=stat.S_ISREG)
        ledger = Store(ROOT_DATA / "ledger.sqlite3", audit_key=key.read_bytes())
        try:
            result["audit_chain"] = ledger.verify_audit_chain()
            require(result["audit_chain"], "Shield audit chain verification failed")
        finally:
            ledger.close()
    if not installed:
        return result
    result["collector_permission_drift"] = collector_input_permissions(Path("/"))
    audit_units(unit_dir)
    _, _, configured_gid = proxy_settings(env=env)
    audit_proxy_group(run, unit_dir, configured_gid)
    gid = audit_proxy_gid(run, env)
    result["proxy_gid"] = gid
    audit_managed_file(NPM_TIMEZONE_ENV, npm_timezone_config(Path("/")))
    audit_web(RUNTIME)
    result["web"] = "verified"
    if ROOT_DATA.exists():
        check_mode(ROOT_DATA, 0, 0o700, kind=stat.S_ISDIR)
        for path in ROOT_DATA.iterdir():
            check_mode(path, 0, 0o600, kind=stat.S_ISREG)
    for key, unit, path in (("http", UNITS[2], PANEL_SOCKET), ("broker_socket", UNITS[0], BROKER_SOCKET)):
        status = run("systemctl", "show", unit, "--property=ActiveState", "--value").strip()
        result[key] = status
        if status == "active":
            audit_socket(path, service_user(), panel=key == "http", proxy_gid=gid if key == "http" else None)
    if PANEL_DATA.exists():
        uid = service_user().pw_uid
        check_mode(PANEL_DATA, uid, 0o700, kind=stat.S_ISDIR)
        for path in PANEL_DATA.iterdir():
            check_mode(path, uid, 0o600, kind=stat.S_ISREG)
    return result
