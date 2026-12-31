"""Apply validated policy to the single VPSKit table and the pinned NPMplus image."""

from collections import Counter, defaultdict
import configparser
import contextlib
from datetime import datetime, timezone
import fcntl
import gzip
from io import BytesIO
from itertools import chain
import json
import os
from pathlib import Path
import shutil
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.parse import urlsplit

import host_manifest
import guard_engine as guard
import stack_registry as registry
from edge_access_log import (
    LEGACY_FORMAT, NPM_LOG_DIR, SERVICE_FORMAT, SERVICE_SLUG, access_log_time, discover_npm_logs,
    log_rotations, parse_access_log,
)
from py_compat import parse_iso_utc
from safe_paths import absolute_parts, directory, regular, replace_file
from ssh_whitelist import host_networks, ignore_ips, peer_address, ssh_peers
from srv_admin_bind import check_binding
from edge_policy import (
    BASE,
    TPL,
    ISO,
    FAMILIES,
    MMDB_METADATA_MARKER,
    MMDB_METADATA_MAX_SIZE,
    DNS_NAME,
    PROTECTED,
    PUBLIC_ROLES,
    SRV_STACKS,
    STACK_SERVICES,
    active_blacklist,
    atomic,
    blacklist,
    build_edge_config,
    carve_blacklist_text,
    config,
    countries,
    firewall,
    ip,
    is_global_unicast,
    lines,
    manual_block_drop_rules,
    memberships,
    host_global_memberships,
    nft_set,
    parse_bans,
    parse_ip_addr_json,
    parse_ports_env,
    port_list,
    portscan_drop_rules,
    proxy_drop_rules,
    read_json,
    recidive_drop_rules,
    resolve,
    render_sui_routes,
    require,
    sha,
    srv_ports,
    suggest_blacklist_subnets,
    validate_feed,
    whitelist,
    with_site_defaults,
    site_host,
    role_sites,
    selected_sites,
    stack_service,
)

TABLE = "inet vpskit_edge"
SYNC_TIMERS = guard.TIMERS
SYNC_UNITS = tuple(unit for timer in SYNC_TIMERS for unit in (timer.removesuffix(".timer") + ".service", timer))
MOUNT = "/etc/vpskit-edge"
MMDB_MOUNT = "/etc/vpskit-geoip"
ACTIVE_SOCK = "/run/vpskit-edge-active.sock"
NPM_MAIN_CONF = "/usr/local/nginx/conf/nginx.conf"
LEGACY_ACTIVE_SOCK = "/tmp/vpskit-edge-active.sock"
CANDIDATE_SOCK = "/tmp/vpskit-edge-candidate.sock"
JAILS = guard.UFW_JAILS
BAN_KINDS = tuple(dict.fromkeys(JAILS.values()))
BOOT = "observation"
PROBE_POOL = (
    ("CN", "223.5.5.5"),
    ("US", "8.8.8.8"),
    ("JP", "133.130.0.1"),
    ("SG", "165.21.83.88"),
    ("HK", "202.45.84.58"),
    ("TW", "168.95.1.1"),
    ("KR", "168.126.63.1"),
    ("DE", "194.25.2.129"),
    ("GB", "194.168.4.100"),
    ("FR", "80.10.246.2"),
    ("NL", "195.121.1.34"),
    ("RU", "77.88.8.8"),
)
NPM_NGINX_SH = (
    'if [ "${PUID:-0}" != "0" ]; then '
    'exec su-exec "$PUID:${PGID:-$PUID}" nginx -e /dev/null "$@"; '
    'fi; exec nginx -e /dev/null "$@"'
)
FB = BASE / "templates/srv/fail2ban"
RESCUE_DEFAULTS = "fail2ban/jail.d/00-vpskit-edge-rescue.conf"
WHITELIST_DEFAULTS = "fail2ban/jail.d/01-vpskit-edge-whitelist.conf"
TLS_SCAN_FILTER = "fail2ban/filter.d/npmplus-tls-scan.conf"
EXTRA_FILTERS = (
    ("fail2ban/filter.d/npmplus-tls-scan.conf", "filter-npmplus-tls-scan.conf", "npmplus-tls-scan.conf"),
    ("fail2ban/filter.d/ufw-port-scan.conf", "filter-ufw-port-scan.conf", "ufw-port-scan.conf"),
    ("fail2ban/filter.d/npmplus-slow-scan.conf", "filter-npmplus-slow-scan.conf", "npmplus-slow-scan.conf"),
    ("fail2ban/filter.d/vpskit-recidive.conf", "filter-vpskit-recidive.conf", "vpskit-recidive.conf"),
    ("fail2ban/filter.d/ufw-trap-scan.conf", "filter-ufw-trap-scan.conf", "ufw-trap-scan.conf"),
    ("fail2ban/filter.d/ufw-udp-scan.conf", "filter-ufw-udp-scan.conf", "ufw-udp-scan.conf"),
    ("fail2ban/filter.d/sshd-intrusion.conf", "filter-sshd-intrusion.conf", "sshd-intrusion.conf"),
)
FILES = {f"filter.d/npmplus-{n}.conf": FB / f"filter-npmplus-{n}.conf" for n in ("guard", "auth-scan")}
FILES.update(
    {
        "filter.d/sui-reality-scan.conf": FB / "filter-sui-reality-scan.conf",
        "action.d/vpskit-edge.conf": FB / "action-vpskit-edge.conf",
        "jail.d/99-vpskit-edge.local": FB / "jail-vpskit-edge.local",
    }
)


MALICIOUS_TAGS = {"fw", "fw_trap", "tls", "npm444", "npm400", "ssh", "ssh_intrusion", "reality", "f2b"}
SSH_INTRUSION_LOG = re.compile(
    r"Invalid user|not allowed|ROOT LOGIN REFUSED|Failed (?:password|keyboard-interactive)|authentication failure",
    re.I,
)
SSH_PROBE_LOG = re.compile(r"Unable to negotiate|Did not receive identification|banner exchange|maximum authentication", re.I)
SSH_PEER_LOG = re.compile(r"\b(?:from\s+|by\s+|with\s+|rhost=)([\da-f:.]+)(?=\s|$)", re.I)
SUI_PEER_LOG = re.compile(r"\bfrom\s+(\[[\da-f:.]+\]|[\d.]+):\d+\b", re.I)
NPM_PROTOCOL_LOG = re.compile(
    r"^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)\s+\[\w+\]\s+\d+#\d+:\s+\*\d+\s+"
    r"(?:handshake rejected while SSL handshaking|SSL_do_handshake\(\) failed \([^)]*WRONG_VERSION_NUMBER[^)]*\)"
    r" while SSL handshaking|client sent (?:invalid (?:method|request)|plain HTTP request to HTTPS port)"
    r" while reading client request (?:line|header)),\s+client:\s+(?P<ip>[\da-fA-F:.]+),"
    r"\s+server:\s+(?:_|\S+:443)(?:,\s+.*)?$"
)
F2B_BAN_LOG = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[,.]\d+)?)\s+"
    r"fail2ban\.actions\s+\[\d+\]:\s+NOTICE\s+\[(?P<jail>[^\]]+)\]\s+"
    r"(?P<restored>Restore\s+)?Ban\s+(?P<ip>[\da-fA-F:.]+)\s*$"
)
REPEAT_BAN_HOURS = 7 * 24
REPEAT_BAN_NOTE = "auto:repeat-ban("


def in_networks(addr, nets):
    return any(addr in net for net in nets)


def ticket_covers(actual, expected):
    return actual == -1 or expected != -1 and actual >= expected - 2


def _nft_destroy_unsupported(exc):
    message = str(exc).lower()
    return (("destroy" in message and ("syntax error" in message or "unexpected" in message))
            or "operation not supported" in message or "eopnotsupp" in message)


def _nft_missing_element(exc):
    message = str(exc).lower()
    return any(detail in message for detail in ("no such file or directory", "element does not exist", "enoent"))


def run(*args, data=None, timeout=90):
    try:
        p = subprocess.run(
            args,
            input=data,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=dict(os.environ, LC_ALL="C"),
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{args[0]} {args[1]} timed out") from None
    # nginx -T and Fail2ban diagnostics can contain credentials. Never echo stdout/stderr.
    if p.returncode:
        message = f"{args[0]} {args[1]} failed ({p.returncode})"
        if args[0] == "nft":
            # Preserve the error categories needed by the compatibility fallback.
            batch = data or ""
            destroy = args[1] == "destroy" or batch.startswith("destroy element ")
            if destroy and _nft_destroy_unsupported(p.stderr):
                message += ": destroy operation not supported"
            elif batch.startswith("delete element ") and _nft_missing_element(p.stderr):
                message += ": element does not exist"
        raise RuntimeError(message)
    return p.stdout


def npm_nginx(*args):
    return run("docker", "exec", "npmplus", "sh", "-ceu", NPM_NGINX_SH, "sh", *args)


def access_log_candidate(text, enable):
    before, after = (LEGACY_FORMAT, SERVICE_FORMAT) if enable else (SERVICE_FORMAT, LEGACY_FORMAT)
    pattern = r"(?m)^([ \t]*log_format alog ')" + re.escape(before) + r"(';[ \t]*)$"
    updated, count = re.subn(pattern, lambda m: m[1] + after + m[2], text)
    require(count <= 1, "ambiguous managed alog configuration")
    return updated


def switch_access_log(enable):
    """Change only the exact managed format and reload workers in place."""
    text = run("docker", "exec", "npmplus", "cat", NPM_MAIN_CONF)
    updated = access_log_candidate(text, enable)
    if updated == text:
        return False
    staged = NPM_MAIN_CONF + ".vpskit-service"

    def stage(content):
        run("docker", "exec", "npmplus", "cp", "-p", NPM_MAIN_CONF, staged)
        run("docker", "exec", "-i", "npmplus", "tee", staged, data=content)

    try:
        stage(updated)
        npm_nginx("-t", "-c", staged)
        run("docker", "exec", "npmplus", "mv", "-f", staged, NPM_MAIN_CONF)
        try:
            npm_nginx("-s", "reload")
        except (RuntimeError, OSError):
            stage(text)
            run("docker", "exec", "npmplus", "mv", "-f", staged, NPM_MAIN_CONF)
            npm_nginx("-s", "reload")
            raise
    finally:
        with contextlib.suppress(RuntimeError, OSError):
            run("docker", "exec", "npmplus", "rm", "-f", staged)
    return True


def nft(batch, check=False, *, state=None):
    if batch.strip():
        with lock((state or Path("/srv/ops/edge-runtime/state")) / "nft.lock"):
            run("nft", *(["-c"] if check else []), "-f", "-", data=batch + "\n")


def table_exists():
    return any(
        x.get("table", {}).get("name") == "vpskit_edge" and x["table"]["family"] == "inet"
        for x in json.loads(run("nft", "-j", "list", "tables"))["nftables"]
    )


def replacement(name, nets):
    batch = f"flush set {TABLE} {name}\n"
    if nets:
        batch += f"add element {TABLE} {name} {{ " + ", ".join(nets) + " }\n"
    return batch


def listening_ssh_ports():
    ports = []
    with contextlib.suppress(OSError, RuntimeError):
        listeners = run("ss", "-tlnp")
        ports.extend(re.findall(r'(?m)^LISTEN\s+\d+\s+\d+\s+\S+:(\d+)\s+[^\n]*"sshd(?:-session)?"', listeners))
    for socket in ("ssh.socket", "sshd.socket"):
        with contextlib.suppress(OSError, RuntimeError):
            run("systemctl", "is-active", "--quiet", socket)
            listeners = run("systemctl", "show", "-p", "Listen", "--value", socket)
            ports.extend(re.findall(r"(?:^|\s)(?:\S+:)?(\d+) \(Stream\)", listeners))
    return port_list(list(map(int, ports)))


def static_batch(prefix, nets):
    return "".join(
        replacement(f"{prefix}_v{v}", [x for x in nets if ip.ip_network(x).version == v])
        for v in FAMILIES
    )


def _valid_ip_network(value):
    try:
        ip.ip_network(value, strict=False)
    except (TypeError, ValueError):
        return False
    return True


def elements(name):
    items = json.loads(run("nft", "-j", "list", "set", "inet", "vpskit_edge", name))["nftables"]
    return next(item["set"].get("elem", []) for item in items if "set" in item)


def ranges(items):
    result = []
    for x in items:
        if isinstance(x, str):
            result.append(ip.ip_network(x))
        elif "prefix" in x:
            result.append(ip.ip_network(f"{x['prefix']['addr']}/{x['prefix']['len']}"))
        elif "range" in x:
            result.extend(ip.summarize_address_range(*map(ip.ip_address, x["range"])))
        else:
            raise ValueError("unexpected nft interval encoding")
    return list(ip.collapse_addresses(result))


def read_static(prefix, expected=None):
    result = []
    counts = {}
    for v in FAMILIES:
        items = elements(f"{prefix}_v{v}")
        nets = ranges(items)
        if expected is not None:
            want = [ip.ip_network(x) for x in expected if ip.ip_network(x).version == v]
            require(nets == list(ip.collapse_addresses(want)), f"{prefix}_v{v} readback mismatch")
        counts[str(v)] = len(items)
        result.extend(map(str, nets))
    return result, counts


def revision_batch(version):
    return replacement("policy_revision", [str(int(version[:8], 16))])


def intersect(old, new):
    result = set()
    for a in map(ip.ip_network, old):
        for b in map(ip.ip_network, new):
            if a.version == b.version and a.overlaps(b):
                result.add(str(a if a.prefixlen >= b.prefixlen else b))
    return sorted(result)


@contextlib.contextmanager
def lock(path, emergency=False):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600), "a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (fcntl.LOCK_NB if emergency else 0))
        except BlockingIOError:
            print("WARN 应急回滚正在中止同步任务，发布锁仍被持有")
            raise
        yield


def switch_link(link, target):
    new = link.with_name("." + link.name + ".next")
    new.unlink(missing_ok=True)
    new.symlink_to(target)
    os.replace(new, link)


DEFAULT_SERVICES = {
    "api": "cpa-api", "ops-cpa": "cpa-admin", "ops-dg": "dockge",
    "ops-npm": "npmplus", "ops-sui": "s-ui", "sub": "s-ui-sub",
    "boost": "subboost", "status": "komari", "pan": "filebrowser",
    "vault": "vaultwarden", "ops-shield": "vpskit-shield",
    "dockge": "dockge", "npmplus": "npmplus", "komari": "komari",
    "filebrowser": "filebrowser", "vaultwarden": "vaultwarden", "shield": "vpskit-shield",
}


def service_map(domain, sites):
    services = {f"{prefix}.{domain.lower()}": service for prefix, service in DEFAULT_SERVICES.items()}
    for host, role in sites.items():
        label = host.lower().split(".")[0]
        if role == "fallback":
            services[host.lower()] = "fallback"
        elif host.lower() == f"ops-kit.{domain.lower()}" and role == "admin":
            services[host.lower()] = "vpskit-shield"
        elif host.lower() not in services:
            services[host.lower()] = DEFAULT_SERVICES.get(
                label, label if re.fullmatch(SERVICE_SLUG, label) else "unknown"
            )
    return services


def base_http(domain, admins, fallbacks, business=None, *, status_guard=True, site_stacks=None, shield_host=None,
              managed_stacks=None):
    role_map = business or {}
    sites = {}
    for role in PUBLIC_ROLES:
        for name in role_map.get(role, ["sub", "boost"] if role == "sub" else [role]):
            host = site_host(name, domain)
            sites[host] = role
    for name in admins:
        sites[site_host(name, domain)] = "admin"
    sites.update({n: "fallback" for n in fallbacks if n != "_"})
    services = service_map(domain, sites)
    if managed_stacks is not None:
        # Avoid labelling disabled stock hosts in the generated service map.
        for k, spec in registry.STACKS.items():
            if k not in managed_stacks:
                for prefix in (spec.service, *spec.admin_hosts, *(host for host, _ in spec.public_hosts)):
                    host = f"{prefix}.{domain.lower()}"
                    if host not in sites:
                        services.pop(host, None)
    roles = {host.lower(): role for host, role in sites.items()}
    for host, stack in (site_stacks or {}).items():
        role = roles.get(host, "other")
        if role != "fallback" and (role != "admin" or host != f"ops-kit.{domain.lower()}"):
            services[host] = stack_service(stack, role)
    marker = ""
    if shield_host and shield_host != f"ops-kit.{domain.lower()}":
        require(DNS_NAME.fullmatch(shield_host), "invalid Shield host")
        sites = {host: role for host, role in sites.items() if host.lower() != shield_host}
        sites[shield_host] = "admin"
        services[shield_host] = "vpskit-shield"
        marker = f"# VPSKit Shield origin host: {shield_host}\n"
    template = (TPL / "nginx/http-base.conf").read_text()
    require(all(template.count(marker) == 1 for marker in ("__GUARD_SITES__", "__SITES__", "__SERVICES__")),
            "incomplete Nginx HTTP template")
    return (
        marker + template
        .replace("__GUARD_SITES__", "fallback|admin|api|sub|status" if status_guard else "fallback|admin|api|sub")
        .replace("__SITES__", "\n    ".join(f'"{k}" {v};' for k, v in sites.items()))
        .replace("__SERVICES__", "\n    ".join(f'"{k}" {v};' for k, v in services.items()))
    )


def site_http(c, shield_host=None):
    return base_http(
        c["domain"], c["admin_sites"], c["fallback_names"],
        {role: role_sites(c, role) for role in PUBLIC_ROLES},
        status_guard=c.get("site_defaults_version", 1) >= 2,
        site_stacks=c.get("site_stacks"), shield_host=shield_host, managed_stacks=c.get("managed_stacks"),
    )


def legacy_site_http(site):
    return re.sub(r"(?ms)^map \$server_name \$vpskit_service \{.*?^}\n", "", site)


def npmplus_configured_hosts(root):
    """Read generated NPMplus hosts when a proxy host inventory is available."""
    base = root / "srv/data/npmplus/nginx"
    hosts = set()
    proxy_available = False
    limit = 256 * 1024
    for kind in ("proxy_host", "redirection_host"):
        try:
            with directory(absolute_parts(str(base / kind))) as parent:
                for name in os.listdir(parent):
                    if not name.endswith(".conf"):
                        continue
                    try:
                        with os.fdopen(regular(name, parent), "rb") as stream:
                            if os.fstat(stream.fileno()).st_size > limit:
                                continue
                            contents = stream.read(limit + 1)
                        if len(contents) > limit:
                            continue
                        contents = contents.decode()
                    except (OSError, ValueError):
                        continue
                    proxy_available |= kind == "proxy_host"
                    directives = "\n".join(line.partition("#")[0] for line in contents.splitlines())
                    for names in re.findall(r"(?m)(?:^|(?<=[{;]))[ \t]*server_name\s+([^;{}]+);", directives):
                        hosts.update(name.lower() for name in names.split() if DNS_NAME.fullmatch(name))
        except OSError:
            continue
    return hosts if proxy_available else None


def whitelist_source(source):
    require(isinstance(source, str) and source and not re.search(r"[\s#]", source), "invalid whitelist source")
    return whitelist(source)[0]["source"]


def managed_jails(root):
    host = host_manifest.resolve_host(root)
    if host.get("profile") == "guard-only" or (
        host.get("guard_layout") == "standalone" and not host.get("capabilities", {}).get("web_edge")
    ):
        return {name: guard.JAILS[name] for name in guard.GuardPlan.resolve(root).jails}
    ids, _ = host_manifest.runtime_selection(root)
    if ids is None or "02-s-ui" in ids:
        return JAILS
    return {name: kind for name, kind in JAILS.items() if kind != "proxy"}


class Edge:
    def __init__(self, root, *, plan=None):
        self.plan = plan or guard.GuardPlan.resolve(root)
        self.paths = self.plan.paths
        self.standalone = self.plan.layout == "standalone"
        self.offline = False
        self.sources = self.paths.config
        self.ops = self.paths.web or self.sources
        self.base = self.ops / "edge-runtime" if self.plan.web else self.paths.runtime
        self.ng = self.base / "nginx" if self.plan.web else None
        self.databases = self.paths.geoip
        self.state = self.paths.state
        self.web_state = self.base / "state"
        self.nftdir = self.paths.nft.parent
        self.etc = root / "etc"
        self.root = root
        self.topology = self.ops / "edge.json" if self.plan.web else self.sources / "guard.json"

    def selected_stacks(self):
        return host_manifest.runtime_selection(self.root)[0] if self.plan.web else []

    def stacks(self):
        return registry.selection(self.selected_stacks())

    def shield_enabled(self):
        return self.plan.shield if self.standalone else host_manifest.runtime_selection(self.root)[1]

    def jails(self):
        return {name: guard.JAILS[name] for name in self.plan.jails} if self.standalone else managed_jails(self.root)

    def _nft(self, batch, check=False):
        if self.offline:
            return
        if self.standalone:
            nft(batch, check=check, state=self.state)
        elif check:
            nft(batch, check=True)
        else:
            nft(batch)

    def _destroy_table(self):
        try:
            run("nft", "destroy", "table", "inet", "vpskit_edge")
        except RuntimeError as exc:
            if not _nft_destroy_unsupported(exc):
                raise
            if table_exists():
                run("nft", "delete", "table", "inet", "vpskit_edge")

    def _replace_elements(self, removals, add_batch=""):
        batch = "".join(f"destroy element {TABLE} {name} {{ {addr} }}\n" for name, addr in removals) + add_batch
        try:
            self._nft(batch)
        except RuntimeError as exc:
            if not _nft_destroy_unsupported(exc):
                raise
            for name, addr in removals:
                try:
                    self._nft(f"delete element {TABLE} {name} {{ {addr} }}\n")
                except RuntimeError as del_exc:
                    if not _nft_missing_element(del_exc):
                        raise
            if add_batch:
                self._nft(add_batch)

    def _policy_path(self, name):
        return (self.sources if name.startswith("source-") else self.ops) / name

    def stack_defaults(self, c):
        ids = self.selected_stacks()
        updated = selected_sites(c, ids, self.shield_enabled())
        if ids is None:
            return updated
        ports = srv_ports(self.root)
        # Preserve operator-defined protection while reconciling managed admin ports.
        selected = set(registry.required_admin_ports(ids))
        admin = set(c["admin_tcp"])
        for key in registry.required_admin_ports(None):
            value = ports.get(key, "")
            if value.isdigit():
                if key in selected and int(value) not in {80, 443, *c["ssh_tcp"]}:
                    admin.add(int(value))
                else:
                    admin.discard(int(value))
        return config(dict(updated, admin_tcp=sorted(admin)))

    def shield_origin(self):
        if not self.shield_enabled():
            return None
        from shield_lifecycle import configured_origin

        return configured_origin(self.root)

    def shield_host(self):
        origin = self.shield_origin()
        return urlsplit(origin).hostname if origin else None

    def site_inventory(self, c):
        domain = c["domain"]
        bindings = c.get("site_stacks", {})
        stacks = {prefix: stack for stack, _, _, prefix in SRV_STACKS if prefix}
        hosts = {site_host(name, domain).lower(): role for role in (*PUBLIC_ROLES, "admin")
                 for name in role_sites(c, role)}
        for host in bindings:
            hosts.setdefault(host, "other")
        origin = self.shield_origin()
        shield_host = urlsplit(origin).hostname if origin else None
        default_shield = f"ops-kit.{domain.lower()}" if self.shield_enabled() else None
        npm_hosts = npmplus_configured_hosts(self.root)
        if shield_host:
            hosts[shield_host] = "admin"
            if shield_host != default_shield and default_shield not in (npm_hosts or ()):
                hosts.pop(default_shield, None)
        for host, role in hosts.items():
            prefix = host.split(".", 1)[0]
            stack = ("vpskit-shield" if host in (shield_host, default_shield) else bindings.get(host)
                     or (stacks.get(prefix) if role == "admin" else None))
            yield {"host": host, "role": role, "stack": stack,
                   "service": stack_service(stack, role) if stack else None,
                   "exists_in_npm": None if npm_hosts is None else host in npm_hosts,
                   "url": origin if host == shield_host else f"https://{host}" if DNS_NAME.fullmatch(host) else None}

    @staticmethod
    def configured_site_http(c, previous):
        marker = re.match(r"# VPSKit Shield origin host: (\S+)\n", previous)
        return site_http(c, marker[1] if marker else None)

    def features(self):
        return guard.GuardConfig(read_json(self.sources / "guard.json"))["features"]

    def render_guard(self, supplied=None, wan=None, *, discover=False, publish=False):
        self.paths.prepare()
        with lock(self.state / "publish.lock"):
            require(not (self.state / "rollback.json").exists(), "rollback pending")
            previous = self.conf() if self.topology.exists() else None
            if supplied:
                cfg = guard.GuardConfig(read_json(supplied))
            elif discover or not previous:
                cfg = guard.GuardConfig.discover(run, wan, previous, offline=self.offline)
                proxy_state = self.root / "etc/vpskit/proxy/instance.json"
                if proxy_state.is_file():
                    try:
                        proxy = json.loads(proxy_state.read_text())
                        if proxy.get("config", {}).get("firewall_mode") == "cloud-sg":
                            cfg["features"]["portscan"] = False
                            cfg["features"]["auto_blacklist"] = False
                    except (OSError, ValueError, TypeError):
                        pass
            else:
                cfg = previous
            proxy_state = self.root / "etc/vpskit/proxy/instance.json"
            if proxy_state.is_file():
                try:
                    proxy = json.loads(proxy_state.read_text())
                    proxy_cfg = proxy.get("config", {})
                    panel_port = proxy.get("sui_panel_port") or proxy_cfg.get("sui_panel_port")
                    if isinstance(panel_port, int) or isinstance(panel_port, str) and panel_port.isdigit():
                        panel_port = int(panel_port)
                        if 1 <= panel_port <= 65535:
                            cfg = guard.GuardConfig(dict(cfg, panel_tcp=[panel_port]))
                    allow_v4, allow_v6 = [], []
                    for value in proxy_cfg.get("sui_admin_allowlist", []):
                        try:
                            network = ip.ip_network(value, strict=False)
                        except (TypeError, ValueError):
                            continue
                        (allow_v4 if network.version == 4 else allow_v6).append(str(network))
                    cfg = guard.GuardConfig(dict(cfg, panel_allow_v4=allow_v4, panel_allow_v6=allow_v6))
                except (OSError, ValueError, TypeError, AttributeError):
                    pass
            active = (self.state / "enabled").exists()
            if active:
                require(previous and (publish or previous == cfg), "运行中请通过 --edge-init 更新拓扑")
            if publish:
                # An initial install needs the source policy for preflight. On
                # reconfiguration retain the bootable pair until checks pass.
                if previous is None:
                    atomic(self.topology, cfg)
                self.publish_guard(candidate=cfg)
            elif not active:
                atomic(self.paths.nft, firewall(cfg, plan=self.plan))
                atomic(self.topology, cfg)
        return cfg

    def ssh_rescue(self, c, *, boot=False):
        path = self.sources / "source-whitelist.conf"
        raw = self.whitelist_text() if path.exists() else ""
        if not self.standalone and "target=ssh" not in raw and not (self.state / "ssh-rescue").exists():
            return ""
        records = whitelist(raw)
        extra = ""
        if not self.standalone:
            # Legacy snapshots remain byte-identical. Attach optional rescue rules only on demand.
            existing = set() if boot else self.kernel_sets()
            for v in FAMILIES:
                name = f"source_exempt_ssh_v{v}"
                if name not in existing:
                    proto = "ip" if v == 4 else "ip6"
                    extra += (f"add set {TABLE} {name} {{ type ipv{v}_addr; flags interval; auto-merge; }}\n"
                              f"insert rule {TABLE} intel_drop_check ct state new fib daddr type local "
                              f"tcp dport @ssh_ports {proto} saddr @{name} return\n")
            atomic(self.state / "ssh-rescue", "1\n")
        if boot:
            records = [r for r in records if "/" in r["source"]]
        cache = {} if boot else read_json(self.state / "ddns.json", {})
        _, _, ssh, _ = memberships(records, cache, time.time(),
                                    c.get("bridge_gateway"), lookup=lambda _: ("temporary", []), split=True)
        if self.standalone and not self.features()["whitelist"]:
            ssh = []
        if not self.offline:
            ssh = sorted(set(ssh) | {str(ip.ip_network(p)) for p in ssh_peers(run, c["ssh_tcp"])})
        return extra + static_batch("source_exempt_ssh", ssh)

    def _cache_whitelist(self, previous, fresh):
        for name, entry in fresh.items():
            old = previous.get(name, {})
            answers = set(entry.get("answers", ()))
            pending = (answers - set(old.get("answers", ()))) if old else set()
            if pending:
                entry["unban_pending"] = sorted(pending)
        atomic(self.state / "ddns.json", fresh)

    def _unban_whitelist_refresh(self, nets=()):
        path = self.state / "ddns.json"
        fresh = read_json(path, {})
        pending = {ip.ip_network(answer) for entry in fresh.values() for answer in entry.get("unban_pending", ())}
        self._unban_matching(pending | set(nets), strict=True, publish_locked=True)
        if pending:
            for entry in fresh.values():
                entry.pop("unban_pending", None)
            atomic(path, fresh)

    def _effective_persistent_rescue_nets(self, now):
        result = []
        records = whitelist(self.whitelist_text())
        for record in records:
            target = record.get("target", "public-web")
            if record.get("expiry") is not None:
                continue
            if not (target == "host-global" or target == "ssh" and record.get("scope") == "source-exempt"):
                continue
            try:
                network = ip.ip_network(record["source"], strict=False)
            except (TypeError, ValueError):
                continue
            result.append(str(network))
        return sorted(set(result), key=lambda value: (ip.ip_network(value).version, ip.ip_network(value).network_address))

    def guard_policy(self, *, unban_refresh=True):
        c = self.conf()
        cache = self.state / "ddns.json"
        now = time.time()
        previous = read_json(cache, {})
        sources, _, _, fresh = memberships(whitelist(self.whitelist_text()), previous,
                                            now, lookup=resolve, all_sources=True)
        self._cache_whitelist(previous, fresh)
        if self.offline:
            if unban_refresh:
                self._unban_whitelist_refresh()
            return
        batch = self.ssh_rescue(c)
        if self.plan.proxy_host or self.plan.cn_allow:
            records = whitelist(self.whitelist_text())
            global_nets, _ = host_global_memberships(records, fresh, now, lookup=lambda _: ("temporary", []))
            panel_allow = list(c.get("panel_allow_v4", [])) + list(c.get("panel_allow_v6", []))
            if not panel_allow:
                panel_allow = [
                    str(ip.ip_network(value, strict=False))
                    for value in c.get("sui_admin_allowlist", [])
                    if _valid_ip_network(value)
                ]
            batch += static_batch("wl_global", global_nets)
            batch += static_batch("panel_allow", panel_allow)
        self._nft(batch, check=True)
        self._nft(batch)
        if self.plan.proxy_host or self.plan.cn_allow:
            existing = self.kernel_sets()
            if "wl_global_v4" in existing or "wl_global_v6" in existing:
                read_static("wl_global", global_nets)
            if "panel_allow_v4" in existing or "panel_allow_v6" in existing:
                read_static("panel_allow", panel_allow)
        self._sync_fail2ban_whitelist(sources)
        self.sync_blacklist()
        if unban_refresh:
            self._unban_whitelist_refresh()

    def kernel_sets(self):
        objects = json.loads(run("nft", "-j", "-t", "list", "table", "inet", "vpskit_edge"))["nftables"]
        return {obj["set"]["name"] for obj in objects if "set" in obj}

    def sync_ssh_ports(self, ports):
        """Update only SSH port policy while preserving the live ban and rescue sets."""
        ports = port_list(list(ports))
        require(ports, "无法确认当前 SSH 监听端口")
        with lock(self.state / "publish.lock"):
            require((self.state / "enabled").is_file() and not (self.state / "rollback.json").exists(),
                    "edge inactive or rolling back")
            guard.private(self.paths.nft)
            snapshot = self.paths.nft.read_text()
            rules, count = re.subn(r"(?m)^    set ssh_ports \{[^\n]*\}$",
                                   nft_set("ssh_ports", "inet_service", ports), snapshot)
            require(count == 1, "启动规则缺少唯一的 ssh_ports 集合")
            changes = {}
            if self.standalone:
                changes[self.sources / "guard.json"] = guard.GuardConfig(
                    dict(read_json(self.sources / "guard.json"), ssh_tcp=ports))
            if self.plan.web and (not self.standalone or "admin_tcp" in snapshot or self.topology.exists()):
                changes[self.topology] = config(dict(read_json(self.topology), ssh_tcp=ports))
            changes[self.paths.nft] = rules
            originals = {}
            for path in changes:
                guard.private(path)
                originals[path] = path.read_bytes()
            batch = replacement("ssh_ports", list(map(str, ports)))
            self._nft(batch, check=True)
            written = []
            try:
                for path, value in changes.items():
                    atomic(path, value)
                    written.append(path)
                self._nft(batch)
            except (OSError, RuntimeError, ValueError):
                for path in reversed(written):
                    atomic(path, originals[path])
                raise

    def host_overlay(self):
        jail = (FB / "jail-vpskit-edge.local").read_text()
        sections = {m[1]: m[0] for m in re.finditer(r"(?ms)^\[([^\]]+)\].*?(?=^\[|\Z)", jail)}
        # Reuse the scan thresholds and protection settings with the backend's native filters.
        data = sections["DEFAULT"]
        for name in self.plan.jails:
            template = name.replace("firewalld-", "ufw-", 1)
            data += sections[template].replace(template, name)
        fb = self.etc / "fail2ban"
        files = {
            fb / "jail.d/99-vpskit-edge.local": data.encode(),
            fb / "action.d/vpskit-edge.conf": (FB / "action-vpskit-edge.conf").read_bytes(),
            self.etc / RESCUE_DEFAULTS: (FB / "edge-rescue-defaults.conf").read_bytes(),
            self.etc / "systemd/system/fail2ban.service.d/70-vpskit-edge.conf":
                (TPL / "systemd/fail2ban-edge.conf").read_bytes(),
        }
        for name in self.plan.jails:
            if name != "sshd":
                files[fb / f"filter.d/{name}.conf"] = (FB / f"filter-{name}.conf").read_bytes()
        return files

    def _restore_contexts(self, paths):
        if self.offline or self.plan.firewall_backend != "firewalld" or not shutil.which("restorecon"):
            return
        mode = os.environ.get("SELINUX_MODE")
        if mode is None and shutil.which("getenforce"):
            mode = run("getenforce").strip()
        if mode and mode.lower() == "enforcing" and paths:
            run("restorecon", "-F", *map(str, paths))

    def web_ready(self):
        try:
            logs = self.root / NPM_LOG_DIR
            if not all((logs / name).is_file() for name in ("access.log", "error.log")):
                return False
            database = self.ops / "Country.mmdb"
            if not database.is_file():
                return False
            with database.open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - MMDB_METADATA_MAX_SIZE))
                if MMDB_METADATA_MARKER not in stream.read(MMDB_METADATA_MAX_SIZE):
                    return False
            status = run("docker", "inspect", "--type", "container", "--format",
                         "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", "npmplus")
            return status.split() in (["running"], ["running", "healthy"])
        except (OSError, RuntimeError):
            return False

    def _web_policy_published(self):
        current = self.ng / "current"
        return ((self.state / "enabled").is_file() and (self.web_state / "policy.json").is_file()
                and current.is_symlink() and current.readlink().name != BOOT
                and (current / "policy.conf").is_file())

    def _web_policy_pending(self):
        return (read_json(self.state / "migration.json", {}).get("web_pending", False)
                or not self.offline and not self._web_policy_published() and not self.web_ready())

    def publish_guard(self, *, preview=False, allow_staging=False, candidate=None):
        """Called under publish.lock. Upgrade without flushing or replacing the live table."""
        require(not (self.state / "rollback.json").exists(), "rollback pending")
        for name in guard.POLICIES:
            guard.private(self.sources / name)
        blacklist((self.sources / "source-blacklist.conf").read_text())
        cfg = candidate if candidate is not None else self.conf()
        # SRV initialization creates the bind-mounted log files before Docker starts.
        web_pending = (self.plan.web and not self.offline and not self._web_policy_published()
                       and not self.web_ready())
        require(not web_pending or allow_staging,
                "请先启动 npmplus、核验 Web 日志并准备 Country.mmdb，再执行 --edge-migrate --commit")
        publisher = Edge(self.root, plan=self.plan.host_only(self.root)) if web_pending else self
        rules = firewall(publisher.conf() if web_pending else cfg, plan=publisher.plan)
        existing = not self.offline and table_exists()
        require(not existing or (self.state / "enabled").exists() or (self.state / "restoring").exists(),
                "existing table without ownership marker")
        if not self.offline:
            features = guard.probe_nft_features(run)
            missing = [name for name in guard.REQUIRED_NFT_FEATURES if not features.get(name)]
            require(not missing, "nft 不支持 " + ", ".join(missing) + "，请先升级 nftables 和内核")
        existing_sets = self.kernel_sets() if existing else set()
        delta = guard.online_delta(rules, existing_sets) if existing else rules
        cn_pair = None
        if existing and self.plan.cn_allow and cfg["features"].get("cn_allow", False):
            import cn_policy
            v4, v6 = cn_policy.load_last_good(self.state)
            require(v4 and v6, "CN allow-only requires verified IPv4 and IPv6 sets")
            # Always reload verified CN sets on upgrade so empty or drifted live sets self-heal.
            cn_pair = (v4, v6)
            delta += cn_policy.build_cn_batch(v4, v6)
        overlay = publisher._fail2ban_overlay(update_cache=False, candidate=candidate)
        units = publisher.plan.units(self.etc)
        fb = {p: raw for p, raw in overlay.items() if p.is_relative_to(self.etc / "fail2ban")}
        if not self.offline:
            self._nft(delta + self.ssh_rescue(cfg, boot=not existing), check=True)
        publisher._preflight_upgrade(rules, "", None, fb, {p.name: raw for p, raw in units.items()}, None, True, None)
        if preview:
            print("Host-Guard 预检通过，使用 --edge-migrate --commit 发布。")
            return
        firewalld = not self.offline and self.plan.firewall_backend == "firewalld"
        if not self.offline and not firewalld and self.features()["portscan"]:
            guard.check_logging(self.plan, run, enable=True)
        guard.save_originals(self.state, self.root, {**overlay, **units})
        phase = self.state / "migration.json"
        journal = self.state / "upgrade.json"
        atomic(phase, {"phase": "installing"})
        atomic(journal, {"status": "running"})
        try:
            if existing:
                self._nft(delta + self.ssh_rescue(cfg))
                if cn_pair is not None:
                    require(ranges(elements("cn_allow_v4")) == cn_pair[0], "CN IPv4 readback mismatch")
                    require(ranges(elements("cn_allow_v6")) == cn_pair[1], "CN IPv6 readback mismatch")
            if candidate is not None:
                previous = self.topology.read_bytes()
                atomic(self.topology, candidate)
            try:
                atomic(self.paths.nft, rules)
            except OSError:
                if candidate is not None:
                    atomic(self.topology, previous)
                raise
            if not existing and not self.offline:
                self.restore()
            if firewalld:
                self._handoff_firewalld(cfg)
            for p, raw in {**units, **overlay}.items():
                if p not in fb or self.offline:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    atomic(p, raw, 0o644)
            if not self.offline:
                self._restore_contexts([p for p in (*units, *overlay) if p not in fb])
                run("systemctl", "daemon-reload")
                run("systemctl", "enable", guard.SERVICE)
                if self.plan.proxy_host:
                    run("systemctl", "enable", "--now", "vpskit-reality-guard.service")
                publisher.install_jails(overlay=fb)
                if firewalld:
                    guard.check_logging(self.plan, run, enable=True)
                for timer in publisher.plan.timers:
                    run("systemctl", "enable", "--now", timer)
                    run("systemctl", "is-active", "--quiet", timer)
            atomic(phase, {"phase": "staged" if self.offline else "active", "web_pending": web_pending})
            if web_pending:
                print("宿主机防护继续运行。启动 npmplus、核验日志并准备 Country.mmdb 后执行 --edge-migrate --commit。")
            if not self.offline and not publisher.plan.web:
                publisher.guard_policy()
            atomic(journal, {"status": "complete"})
        except Exception:
            atomic(journal, {"status": "failed"})
            raise

    def rollback_guard(self, finish, force):
        path = self.state / "rollback.json"
        manifest = self.state / "backup-manifest.json"
        require(manifest.is_file(), "缺少 Guard v2 原始文件清单")
        with lock(self.state / "tickets.lock", emergency=force):
            if not path.exists():
                require(not finish or force, "先执行 --edge-rollback")
                atomic(path, {"bans": [] if self.offline or not table_exists() else self.bans()})
        inventory = read_json(path)
        firewalld = self.plan.firewall_backend == "firewalld"
        if not inventory.get("restored"):
            allowed = set(self.plan.units(self.etc)) | set(self.overlay()) | {self.etc / WHITELIST_DEFAULTS}
            if self.plan.web:
                allowed.update(self.etc / rel for rel, _, _ in EXTRA_FILTERS)
                allowed.add(self.etc / "fail2ban/filter.d/sui-reality-scan.conf")
            if firewalld:
                # Earlier EL releases used these filenames in their v2 manifests.
                allowed.update(self.etc / rel for rel, _, name in EXTRA_FILTERS if name.startswith("ufw-"))
            originals = guard.checked_originals(self.state, self.root, allowed)
            if not self.offline:
                if firewalld:
                    guard.firewalld_log_denied(run)
                if self.plan.web:
                    link = self.ng / "current"
                    if link.is_symlink() and link.resolve().name != BOOT:
                        switch_link(link, BOOT)
                    if "npmplus" in run("docker", "ps", "--format", "{{.Names}}").splitlines():
                        switch_access_log(False)
                        npm_nginx("-t")
                        npm_nginx("-s", "reload")
                for unit in self.plan.timers:
                    if (self.etc / "systemd/system" / unit).exists():
                        run("systemctl", "disable", "--now", unit)
                # Stopping the service while the old Requires= drop-in is still
                # loaded would also stop Fail2ban before it can accept the reload.
                if (self.etc / "systemd/system" / guard.SERVICE).exists():
                    run("systemctl", "disable", guard.SERVICE)
                if self.plan.proxy_host and (self.etc / "systemd/system/vpskit-reality-guard.service").exists():
                    run("systemctl", "disable", "--now", "vpskit-reality-guard.service")
            guard.restore_originals(originals)
            if not self.offline:
                self._restore_contexts([p for p, entry, _ in originals if entry["exists"]])
                run("systemctl", "daemon-reload")
                run("fail2ban-client", "-t")
                if firewalld:
                    run("systemctl", "restart", "fail2ban")
                    run("fail2ban-client", "status")
                else:
                    run("fail2ban-client", "reload")
                    run("fail2ban-client", "status", "sshd")
            atomic(path, dict(inventory, restored=True))
        if not (finish or force):
            print("已还原原始配置。核验 SSH 接管后执行 --edge-rollback --finish。")
            return
        if not self.offline:
            if force:
                if run("systemctl", "list-units", "--plain", "--no-legend", guard.SERVICE).strip():
                    run("systemctl", "stop", guard.SERVICE)
                if self.plan.proxy_host:
                    run("systemctl", "disable", "--now", "vpskit-reality-guard.service")
                self._destroy_table()
            elif table_exists():
                require((self.state / "enabled").exists() or (self.state / "restoring").exists(),
                        "refusing to remove unowned table")
                pending = self.bans()
                if pending and firewalld:
                    old = {(r["kind"], r["ip"]): r["expiry"] for r in self.legacy()}
                    pending = [r for r in pending if not ticket_covers(old.get((r["kind"], r["ip"]), 0), r["expiry"])]
                require(not pending, "存在尚未接管的活动封禁，请先核验并解封" if firewalld
                        else "存在活动封禁，请先核验并解封")
                if firewalld and run("systemctl", "list-units", "--plain", "--no-legend", guard.SERVICE).strip():
                    run("systemctl", "stop", guard.SERVICE)
                if self.plan.proxy_host:
                    run("systemctl", "disable", "--now", "vpskit-reality-guard.service")
                self._nft("delete table " + TABLE)
        self._clear_guard_state(clear_tickets=force or firewalld, emergency=force)
        manifest.unlink()
        for p in self.state.glob("original-*"):
            p.unlink()

    def _clear_guard_state(self, *, clear_tickets, emergency):
        with lock(self.state / "tickets.lock", emergency=emergency):
            for name in ("enabled", "restoring", "migration.json", "upgrade.json"):
                (self.state / name).unlink(missing_ok=True)
            if clear_tickets:
                for name in ("handoff.json", "tickets.json", "reality-strikes.json", "reality.cursor"):
                    (self.state / name).unlink(missing_ok=True)
            if self.plan.web:
                for name in ("policy.json", "publish.json"):
                    (self.web_state / name).unlink(missing_ok=True)
            (self.state / "rollback.json").unlink(missing_ok=True)

    def emergency_rollback(self, error):
        print(f"WARN 应急回滚清单或状态异常：{error}", file=sys.stderr)

        def stop(*args):
            try:
                run("systemctl", *args)
            except (RuntimeError, OSError) as failure:
                print(f"WARN {failure}", file=sys.stderr)

        if not self.offline:
            for timer in self.plan.timers:
                stop("disable", "--now", timer)
                stop("stop", timer.removesuffix(".timer") + ".service")
            stop("disable", "--now", guard.SERVICE)
            if self.plan.proxy_host:
                stop("disable", "--now", "vpskit-reality-guard.service")
            self._destroy_table()
        if self.standalone:
            self._clear_guard_state(clear_tickets=True, emergency=False)
            manifest = self.state / "backup-manifest.json"
            if manifest.is_file() or manifest.is_symlink():
                manifest.replace(self.state / "last-rollback-manifest.json")
            print("已清理 Guard 运行标记与票据。请核验 SSH 和宿主机防火墙，"
                  "从备份恢复旧 Fail2ban jail 与 systemd 依赖，确认接管后可用 --edge-init 重新初始化。",
                  file=sys.stderr)
        else:
            print("已应急卸载自有表；请从 C1 备份恢复旧 jail、systemd 依赖与后台端口防护。",
                  file=sys.stderr)

    def audit_guard(self):
        for p in (self.sources, self.paths.runtime, self.state, self.nftdir):
            guard.private(p, 0o700)
        for name in guard.POLICIES:
            guard.private(self.sources / name)
        whitelist(self.whitelist_text())
        blacklist((self.sources / "source-blacklist.conf").read_text())
        require(not self.plan.web or not self._web_policy_pending(),
                "Web 待接入，请启动 npmplus、核验日志并准备 Country.mmdb 后执行 --edge-migrate --commit")
        rules = firewall(self.conf(), plan=self.plan)
        cfg = self.conf()
        proxy_state = self.root / "etc/vpskit/proxy/instance.json"
        if self.plan.proxy_host and proxy_state.is_file():
            proxy = None
            try:
                proxy = json.loads(proxy_state.read_text())
            except (OSError, ValueError, TypeError):
                proxy = None
            if isinstance(proxy, dict) and (proxy.get("sui_panel_port") or proxy.get("config", {}).get("sui_panel_port")):
                require(cfg.get("panel_tcp"), "proxy panel_tcp missing from Guard configuration")
        guard.private(self.paths.nft)
        guard.private(self.state / "backup-manifest.json")
        require(self.paths.nft.read_text() == rules, "Guard nft snapshot drift")
        require(read_json(self.state / "backup-manifest.json", {}).get("schema_version") == 2, "missing v2 manifest")
        for p, raw in {**self.plan.units(self.etc), **self.overlay()}.items():
            require(not p.is_symlink() and p.read_bytes() == raw, f"{p.name}: 配置漂移")
        if self.offline:
            print("Host-Guard 离线配置核验通过，未检查内核运行态")
            return
        require((self.state / "enabled").exists() and table_exists(), "inet vpskit_edge inactive")
        require(read_json(self.state / "migration.json", {}).get("phase") == "active", "Guard 迁移尚未完成")
        if self.plan.firewall_backend == "firewalld" or self.features()["portscan"]:
            guard.check_logging(self.plan, run)
            run("journalctl", "-k", "-n", "1", "--no-pager")
        require(set(re.findall(r"(?m)^    set (\w+)", rules)) <= self.kernel_sets(), "missing Guard nft sets")
        if self.plan.proxy_host:
            records = whitelist(self.whitelist_text())
            fresh = read_json(self.state / "ddns.json", {})
            global_nets, _ = host_global_memberships(records, fresh, time.time(), lookup=lambda _: ("temporary", []))
            panel_allow = list(cfg.get("panel_allow_v4", [])) + list(cfg.get("panel_allow_v6", []))
            if "wl_global_v4" in self.kernel_sets() or "wl_global_v6" in self.kernel_sets():
                read_static("wl_global", global_nets)
            if "panel_allow_v4" in self.kernel_sets() or "panel_allow_v6" in self.kernel_sets():
                read_static("panel_allow", panel_allow)
        if self.plan.cn_allow and cfg["features"].get("cn_allow", False):
            import cn_policy
            v4, v6 = cn_policy.load_last_good(self.state)
            require(v4 and v6, "CN allow-only requires verified IPv4 and IPv6 sets")
            require(ranges(elements("cn_allow_v4")) == v4,
                    "CN IPv4 内核集合缺失或与本地缓存不一致，请执行 vpskit --cn-allow sync")
            require(ranges(elements("cn_allow_v6")) == v6,
                    "CN IPv6 内核集合缺失或与本地缓存不一致，请执行 vpskit --cn-allow sync")
        if not self.plan.web:
            saved = read_json(self.state / "drop-status.json", {}).get("active", {})
            if saved and self.features()["drop"]:
                read_static("drop", [net for family in saved.values() for net in family["networks"]])
            if (self.state / "blacklist.json").exists():
                read_static("manual_block", self._active_manual_blocks(self.conf()))
        for jail in self.plan.jails:
            run("fail2ban-client", "status", jail)
            require("vpskit-edge" in run("fail2ban-client", "get", jail, "actions"), f"{jail} action drift")
        for timer in self.plan.timers:
            run("systemctl", "is-active", "--quiet", timer)
            run("systemctl", "is-enabled", "--quiet", timer)
        print(f"Host-Guard inet vpskit_edge 正常，{len(self.plan.jails)} 个 jail，{len(self.plan.timers)} 个定时器")

    def diagnose_guard(self, target):
        print("Host-Guard", self.state, read_json(self.state / "migration.json", {}))
        print("WAN", self.conf()["wan"], "SSH", self.conf()["ssh_tcp"])
        if target:
            addr = ip.ip_address(target)
            for name, nets in (("白名单", self.source_whitelist_networks()),
                               ("黑名单", self._active_manual_blocks(self.conf()))):
                print(name, in_networks(addr, map(ip.ip_network, nets)))
            if not self.offline:
                print("封禁", [r for r in self.bans() if r["ip"] == str(addr)])

    def render(self, supplied=None, domain="example.com"):
        if not self.plan.web:
            return self.render_guard(supplied)
        if self.standalone:
            self.paths.prepare()
        for path, mode in [
            (self.ops, 0o700),
            (self.base, 0o755),
            (self.web_state, 0o700),
            (self.ng, 0o755),
            (self.state, 0o700),
            (self.nftdir, 0o700),
            (self.ng / BOOT, 0o755),
        ]:
            path.mkdir(mode=mode, parents=True, exist_ok=True)
            if path != self.ops:
                path.chmod(mode)
        with directory(absolute_parts(str(self.databases)), create=True) as fd:
            require(os.fstat(fd).st_uid == os.geteuid(), "unexpected GeoIP directory owner")
            os.fchmod(fd, 0o755)
        for name in ("source-whitelist.conf", "source-blacklist.conf", "geo-deny-countries.conf"):
            p = self._policy_path(name)
            require(not p.is_symlink(), f"{name}: expected a private regular file")
            if not p.exists():
                atomic(p, (TPL / name).read_bytes())
            p.chmod(0o600)
            if self.root == Path("/"):
                os.chown(p, 0, 0)
        with lock(self.state / "publish.lock"):
            c = json.loads(supplied.read_text()) if supplied else read_json(self.ops / "edge.json")
            active = (self.state / "enabled").exists() and (
                not self.standalone or (self.ng / "http-base.conf").is_file() and c is not None
                and self.paths.nft.is_file() and "admin_tcp" in self.paths.nft.read_text())
            include_shield = self.shield_enabled()
            if c is not None:
                c = config(c)
                if not active:
                    c = self.stack_defaults(c)
                elif supplied:
                    installed = self.conf()
                    if c == self.stack_defaults(installed):
                        c = installed
                site = site_http(c, self.shield_host())
            else:
                require(DNS_NAME.fullmatch(domain), "invalid site domain")
                admins = ["ops-cpa", "ops-sui", "ops-dg", "ops-npm"]
                if include_shield:
                    admins.append("ops-kit")
                business = None
                if self.selected_stacks() is not None:
                    roles = registry.default_site_roles(self.stacks(), include_shield)
                    admins = roles["admin_sites"]
                    business = {key: roles[key + "_sites"] for key in PUBLIC_ROLES}
                site = base_http(domain, admins, ["_", "localhost"], business, shield_host=self.shield_host(),
                                 managed_stacks=self.selected_stacks())
            rules = firewall(c, plan=self.plan) if c else None
            if active:
                previous = self.ng.joinpath("http-base.conf").read_text()
                require(c, "active topology changed; coordinate C2/C3 reconfiguration")
                before = self.configured_site_http(c, previous)
                require(previous in (before, legacy_site_http(before)),
                        "active topology changed; coordinate C2/C3 reconfiguration")
                snapshot = self.firewall_snapshot(c, rules)
                if snapshot != rules or self.stack_defaults(c) != c:
                    print("运行 sudo vpskit --edge-upgrade 更新域名分类与封禁规则。", file=sys.stderr)
                rules = snapshot
                if before != site:
                    self.publish_sites(c, c, candidate=(previous, site))
                elif previous != site:
                    atomic(self.ng / "http-base.conf", site, 0o644)
            else:
                atomic(self.ng / "http-base.conf", site, 0o644)
            # Before C3 a mounted ordinary guard is inert and requires no MMDB.
            atomic(
                self.ng / BOOT / "policy.conf", "map $host $vpskit_region_deny { default 0; }\n", 0o644
            )
            atomic(self.ng / BOOT / "region.conf", "# C2 observation\n", 0o644)
            if not (self.ng / "current").is_symlink():
                switch_link(self.ng / "current", BOOT)
            atomic(self.ng / "ordinary.conf", f"include {MOUNT}/current/region.conf;\n", 0o644)
            atomic(self.base / "npmplus.logrotate", (TPL / "logrotate/npmplus").read_bytes())
            shutil.copytree(TPL / "npmplus", self.base / "npmplus-build", dirs_exist_ok=True)
            if c:
                if not self.standalone or not (self.state / "enabled").exists() or active:
                    atomic(self.paths.nft, rules)
                atomic(self.ops / "edge.json", c)
            if not include_shield:
                render_sui_routes(self.ops, srv_ports(self.root), c["domain"] if c else domain,
                                  include_shield=False, stacks=self.selected_stacks())

    def firewall_snapshot(self, c, rules):
        snapshot = self.paths.nft.read_text()
        if not self.plan.web:
            require(snapshot == rules, "Guard 启动规则与配置不一致，请执行 --edge-init")
            return snapshot
        allowed = {
            firewall(c, plan=self.plan, include_proxy=ipx, include_manual_block=imb, include_extended_bans=ieb)
            for ipx in (True, False)
            for imb in (True, False)
            for ieb in (True, False)
        }
        require(
            snapshot in allowed,
            "active topology changed; coordinate C2/C3 reconfiguration",
        )
        return snapshot

    def conf(self):
        if not self.plan.web:
            return guard.GuardConfig(read_json(self.topology))
        c = config(read_json(self.topology))
        if self.standalone:
            host = guard.GuardConfig(read_json(self.sources / "guard.json"))
            c["protected"] = sorted(set(c["protected"] + host["protected"]))
        return c

    def publish_sites(self, old, updated, *, candidate=None):
        base = self.ng / "http-base.conf"
        previous = base.read_text()
        if candidate is None:
            before = self.configured_site_http(old, previous)
            after = site_http(updated, self.shield_host())
            require(previous in (before, after, legacy_site_http(before)), "http-base.conf differs from edge.json")
        else:
            before, after = candidate
            require(previous == before, "http-base.conf changed after preflight")
        if previous == after:
            if old != updated:
                atomic(self.ops / "edge.json", updated)
            return
        active = (self.state / "enabled").exists()
        atomic(base, after, 0o644)
        reload_attempted = False
        try:
            if active:
                npm_nginx("-t")
                reload_attempted = True
                npm_nginx("-s", "reload")
            atomic(self.ops / "edge.json", updated)
        except Exception:
            atomic(base, previous, 0o644)
            if reload_attempted:
                npm_nginx("-t")
                npm_nginx("-s", "reload")
            raise

    def sites(self, op, name=None, role=None, *, stack=None):
        c = self.conf()
        domain = c["domain"]
        if op == "list":
            for row in self.site_inventory(c):
                print(row["role"], row["host"], *([row["stack"]] if row["stack"] else []))
            return
        require(not (self.state / "rollback.json").exists(), "rollback pending")
        host = site_host(name, domain).lower()
        require(DNS_NAME.fullmatch(host), "请输入 DNS 主机名或子域名前缀")
        require(host != self.shield_host(), "site is reserved for the configured Shield origin")
        require(host not in {n.lower() for n in c["fallback_names"]}, "reserved fallback name")
        # An existing public assignment can be deleted before reserving ops-kit.
        include_shield = self.shield_enabled()
        deleting_gateway = include_shield and op == "del" and host == f"ops-kit.{domain.lower()}"
        updated = c if deleting_gateway else with_site_defaults(c, include_shield=include_shield)
        roles = {r: role_sites(updated, r) for r in (*PUBLIC_ROLES, "admin")}
        owners = {r for r, names in roles.items() if any(site_host(n, domain).lower() == host for n in names)}
        require("admin" not in owners, "admin sites use the dedicated rescue configuration")
        bindings = dict(updated.get("site_stacks", {}))
        if op == "add":
            require(role in PUBLIC_ROLES and not owners - {role}, "domain already assigned to a different role")
            if not owners:
                updated = dict(updated, **{f"{role}_sites": [*roles[role], host]})
            if stack is not None:
                require(stack in STACK_SERVICES, "invalid managed stack ID")
                require(stack in self.stacks() or (stack == "vpskit-shield" and include_shield),
                        "stack not enabled in current profile")
                require(include_shield or stack != "vpskit-shield", "Shield is disabled")
                bindings[host] = stack
        else:
            require(len(owners) == 1 or (not owners and host in bindings), "domain missing or assigned to multiple roles")
            owner = owners.pop() if owners else "other"
            require(role is None or role == owner, "site role does not match")
            role = owner
            if role in PUBLIC_ROLES:
                remaining = [n for n in roles[role] if site_host(n, domain).lower() != host]
                updated = dict(updated, **{f"{role}_sites": remaining})
            bindings.pop(host, None)
        if bindings or "site_stacks" in updated:
            updated = dict(updated, site_stacks=bindings)
        self.publish_sites(c, config(with_site_defaults(updated, include_shield=include_shield)))
        print(role, host, "已登记" if op == "add" else "已移除")
        if op == "add":
            print("地区策略须在该 NPMplus Proxy Host 的 Advanced 中包含 include /etc/vpskit-edge/ordinary.conf;")

    def discover_srv_defaults(
        self,
        wan_override=None,
        domain_override=None,
        web_override=None,
    ):
        ports_path = self.ops / "ports.env"
        ports = parse_ports_env(ports_path.read_text()) if ports_path.exists() else {}
        inherited = read_json(self.ops / "edge.json")
        if inherited is None:
            inherited = read_json(self.ops / "edge.json.migrated-backup")

        domain = domain_override or ports.get("SRV_DOMAIN") or (inherited or {}).get("domain") or "example.com"

        if web_override:
            wan_entries = list(web_override)
        else:
            r4 = run("ip", "-j", "-4", "route", "show", "default")
            r6 = run("ip", "-j", "-6", "route", "show", "default")
            addr_raw = run("ip", "-j", "addr", "show")
            _, wan_entries = parse_ip_addr_json(r4, r6, addr_raw, want_wans=wan_override)

        ssh_ports = []
        try:
            ssh_ports = listening_ssh_ports()
        except (RuntimeError, OSError, ValueError):
            pass
        if not ssh_ports:
            try:
                ssh_ports = list(map(int, re.findall(r"(?m)^port (\d+)$", run("sshd", "-T"))))
            except (RuntimeError, OSError, ValueError):
                pass
        if not ssh_ports:
            require(not (self.state / "enabled").exists(), "无法探测当前 SSH 端口，已保留 Host-Guard 配置")
            ssh_ports = [22]

        bridge_gw = "172.22.0.1"
        try:
            topo = json.loads(run("docker", "network", "inspect", "net_core"))[0]
            for cfg in topo.get("IPAM", {}).get("Config", []):
                if cfg.get("Gateway"):
                    bridge_gw = cfg["Gateway"]
                    break
        except (RuntimeError, OSError, ValueError, IndexError, KeyError):
            pass

        admin_ports = []
        for k in registry.required_admin_ports(self.stacks()):
            val = ports.get(k, "")
            if val.isdigit():
                admin_ports.append(int(val))
        try:
            containers = run("docker", "ps", "--format", "{{.Names}}").splitlines()
            for name in containers:
                binds = json.loads(run("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name)) or {}
                for target, bindings in binds.items():
                    if not target.endswith("/tcp"):
                        continue
                    internal = name in (
                        "cpa",
                        "cpa-keeper",
                        "dockge",
                        "filebrowser",
                        "komari",
                        "warp",
                    ) or (name, target) in [("npmplus", "81/tcp"), ("s-ui", "2095/tcp"), ("s-ui", "2096/tcp")]
                    if not internal:
                        continue
                    for b in bindings or []:
                        addr = ip.ip_address(b["HostIp"])
                        if not (addr.is_loopback or addr in ip.ip_network("100.64.0.0/10")):
                            admin_ports.append(int(b["HostPort"]))
        except (RuntimeError, OSError, ValueError, KeyError):
            pass

        public_tcp = {80, 443}
        for k in (key for stack in self.stacks() for key in registry.STACKS[stack].public_tcp):
            val = ports.get(k, "")
            if val.isdigit():
                public_tcp.add(int(val))
        admin_ports = [p for p in admin_ports if p not in public_tcp]

        return build_edge_config(
            domain=domain,
            wan_entries=wan_entries,
            ssh_tcp=ssh_ports,
            admin_tcp=admin_ports,
            bridge_gateway=bridge_gw,
            inherited=inherited,
            include_shield=self.shield_enabled(), stacks=self.selected_stacks(),
        )

    def init_from_srv(
        self,
        wan_override=None,
        domain_override=None,
        web_override=None,
        install_units=True,
    ):
        require(
            not (self.state / "enabled").exists() or (self.standalone and "admin_tcp" not in self.paths.nft.read_text()),
            "edge already active; run --edge-rollback before regenerating host topology",
        )
        cfg = self.discover_srv_defaults(
            wan_override=wan_override,
            domain_override=domain_override,
            web_override=web_override,
        )
        if self.standalone:
            self.paths.prepare()
            host_path = self.sources / "guard.json"
            host = read_json(host_path, dict(schema_version=1, wan=cfg["wan"], ssh_tcp=cfg["ssh_tcp"],
                                            protected=[], features=dict.fromkeys(guard.FEATURES, True)))
            host = guard.GuardConfig(dict(host, ssh_tcp=cfg["ssh_tcp"]))
            cfg["wan"] = sorted(set(host["wan"] + cfg["wan"]))
            config(cfg)
            if (self.state / "enabled").exists():
                # Keep the host-only boot snapshot usable until the combined policy is published.
                host_edge = Edge(self.root, plan=self.plan.host_only(self.root))
                host_edge.offline = self.offline
                host_edge.sync_ssh_ports(cfg["ssh_tcp"])
            else:
                atomic(host_path, host)
        self.ops.mkdir(mode=0o700, parents=True, exist_ok=True)
        cfg_path = self.ops / "edge.json"
        atomic(cfg_path, cfg, 0o600)
        if self.root == Path("/"):
            os.chown(cfg_path, 0, 0)
        self.render(cfg_path)
        if self.shield_enabled():
            from shield_lifecycle import render_gateway

            render_gateway(self.root, cfg["domain"])
        if self.standalone and install_units:
            with lock(self.state / "publish.lock"):
                self.publish_guard(allow_staging=True)
            return cfg
        if install_units:
            unit_dst = self.etc / "systemd/system"
            unit_dst.mkdir(parents=True, exist_ok=True)
            cn_units = ("vpskit-cn-sync.service", "vpskit-cn-sync.timer") if self.plan.proxy_host else ()
            for name in (
                "vpskit-edge-nft.service",
                "vpskit-npmplus-logrotate.service",
                "vpskit-npmplus-logrotate.timer",
                *SYNC_UNITS,
                *cn_units,
            ):
                atomic(unit_dst / name, (TPL / "systemd" / name).read_bytes(), 0o644)
            if self.root == Path("/"):
                with contextlib.suppress(RuntimeError, OSError):
                    run("systemctl", "daemon-reload")
        return cfg

    def restore(self):
        import cn_policy
        # A power loss between declaring Web capabilities and publishing the
        # combined table must not strand the previous host-only boot snapshot.
        if self.standalone and self.plan.web and "admin_tcp" not in self.paths.nft.read_text():
            return Edge(self.root, plan=self.plan.host_only(self.root)).restore()
        c = self.conf()
        initial = not table_exists()
        marker = self.state / "enabled"
        if not initial:
            require(
                marker.exists() or (self.state / "restoring").exists(),
                "existing table without VPSKit ownership marker; inspect first",
            )
            self.replay_legacy(resolve_ddns=False)
            atomic(marker, "1\n")
            (self.state / "restoring").unlink(missing_ok=True)
            return
        rules = self.firewall_snapshot(c, firewall(c, plan=self.plan))
        saved = read_json(self.state / "drop-status.json", {}).get("active", {})
        blocks = [n for fam in saved.values() for n in fam["networks"]]
        if self.standalone and not self.features()["drop"]:
            blocks = []
        manual_blocks = self._active_manual_blocks(c, strict=False)
        # Restore static SSH rescue before DROP. Clip the active
        # Nginx grant list before Docker starts; the timer revalidates DDNS.
        if self.plan.web and (self.ng / "current").resolve().name != BOOT and not (self.web_state / "policy.json").exists():
            switch_link(self.ng / "current", BOOT)
        if self.plan.web and (self.ng / "current").resolve().name != BOOT:
            version = self.boot_restrict()
            rules += revision_batch(version)
        boot_batch = rules + self.ssh_rescue(c, boot=True) + static_batch("drop", blocks)
        if "manual_block_v4" in rules:
            boot_batch += static_batch("manual_block", manual_blocks)
        if self.plan.proxy_host or self.plan.cn_allow:
            # Host-global sets are populated in this same transaction.  Do not
            # resolve DNS here, and never add gateway/resolver addresses.
            records = whitelist(self.whitelist_text()) if (self.sources / "source-whitelist.conf").exists() else []
            global_nets, _ = host_global_memberships(records, {}, time.time(), lookup=lambda _: ("temporary", []))
            boot_batch += static_batch("wl_global", global_nets)
            panel_allow = list(c.get("sui_admin_allowlist", []))
            panel_allow += c.get("panel_allow_v4", []) + c.get("panel_allow_v6", [])
            boot_batch += static_batch("panel_allow", panel_allow)
            if self.plan.cn_allow and c["features"].get("cn_allow", False):
                v4, v6 = cn_policy.load_last_good(self.state)
                require(v4 and v6, "CN allow-only requires verified IPv4 and IPv6 sets")
                boot_batch += static_batch("cn_allow", [str(n) for n in (*v4, *v6)])
        self._nft(boot_batch, check=True)
        atomic(self.state / "restoring", "1\n")
        self._nft(boot_batch)
        self.replay_legacy(resolve_ddns=False)
        atomic(marker, "1\n")
        (self.state / "restoring").unlink(missing_ok=True)

    def protected(self, c, *, allow_missing_resolv=False):
        nets = [ip.ip_network(s) for s in c["protected"] + [r["address"] for r in c.get("web", [])]]
        nets.extend(host_networks(run, self.etc / "resolv.conf", include_docker=self.plan.web and self.root == Path("/"),
                                  allow_missing_resolver=allow_missing_resolv))
        if self.standalone:
            nets.extend(map(ip.ip_network, ssh_peers(run, c["ssh_tcp"], strict=True)))
        return nets

    def drop(self):
        if self.standalone and not self.features()["drop"]:
            self._nft(static_batch("drop", []))
            return
        path = self.state / "drop-status.json"
        state = read_json(path, {})
        old = state.get("active", {})
        active = {}
        try:
            protected = self.protected(self.conf())
            for v in FAMILIES:
                url = f"https://www.spamhaus.org/drop/drop_v{v}.json"
                with urllib.request.urlopen(url, timeout=45) as response:
                    require(response.status == 200, "DROP HTTP error")
                    raw = response.read(8 * 1024 * 1024 + 1)
                require(len(raw) <= 8 * 1024 * 1024, "DROP too large")
                fam = validate_feed(raw, v, protected, old.get(str(v)))
                fam.update(url=url, fetched=int(time.time()))
                active[str(v)] = fam
            blocks = [n for fam in active.values() for n in fam["networks"]]
            batch = (self.ssh_rescue(self.conf()) if self.standalone else "") + static_batch("drop", blocks)
            self._nft(batch, check=True)
            self._nft(batch)
            try:
                _, counts = read_static("drop", blocks)
            except Exception:
                self._nft(static_batch("drop", [n for fam in old.values() for n in fam["networks"]]))
                raise
            for v, count in counts.items():
                active[v]["kernel_elements"] = count
            atomic(path, dict(active=active, attempt="ok", time=int(time.time())))
        except Exception as e:
            atomic(path, dict(active=old, attempt=str(e), time=int(time.time())))
            raise

    def _cn_caller_preflight(self, v4, v6, *, force_console=False, now=None):
        now = time.time() if now is None else now
        caller = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT", "")).split()
        if not caller:
            require(force_console or not os.environ.get("SSH_CONNECTION"),
                    "启用 CN allow-only 需要持久白名单")
            return
        address = ip.ip_address(caller[0].removeprefix("::ffff:"))
        persistent = [ip.ip_network(net) for net in self._effective_persistent_rescue_nets(now)]
        allowed = any(address in net for net in persistent) or any(address in net for net in v4 + v6)
        if not self.offline and table_exists():
            existing = self.kernel_sets()
            live = []
            for prefix in ("wl_global", "source_exempt_ssh"):
                for family in FAMILIES:
                    if f"{prefix}_v{family}" in existing:
                        live.extend(ranges(elements(f"{prefix}_v{family}")))
            allowed = allowed and (any(address in net for net in live) or any(address in net for net in v4 + v6))
        require(allowed, "当前 SSH 来源不在 CN allow 集合或持久白名单，请先添加永久 host-global/ssh 白名单")

    def sync_cn(self, *, v4_file=None, v6_file=None, force_console=False,
                publish_locked=False, apply_live=None):
        """Fetch, verify and persist both CN families under the publication lock."""
        import cn_policy
        context = contextlib.nullcontext() if publish_locked else lock(self.state / "publish.lock")
        with context:
            if not self.offline:
                require((self.state / "enabled").is_file() and not (self.state / "rollback.json").exists(),
                        "edge inactive or rolling back")
            previous = cn_policy.load_last_good(self.state)
            v4, v6, sources = cn_policy.fetch_pair(
                v4_file=v4_file, v6_file=v6_file,
                last_good={4: previous[0], 6: previous[1]},
            )
            require(v4 and v6, "verified CN IPv4 and IPv6 sets are required")
            self._cn_caller_preflight(v4, v6, force_console=force_console)
            should_apply_live = ((not self.offline and self.plan.cn_allow and
                                  self.features().get("cn_allow", False))
                                 if apply_live is None else apply_live)
            if should_apply_live:
                batch = cn_policy.build_cn_batch(v4, v6)
                self._nft(batch, check=True)
                self._nft(batch)
                try:
                    require(ranges(elements("cn_allow_v4")) == v4, "CN IPv4 readback mismatch")
                    require(ranges(elements("cn_allow_v6")) == v6, "CN IPv6 readback mismatch")
                except Exception:
                    if previous[0] and previous[1]:
                        self._nft(cn_policy.build_cn_batch(previous[0], previous[1]))
                    raise
            cn_policy.persist(self.state, v4, v6, sources)
            status_path = self.state / "cn/cn-status.json"
            status_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            status = read_json(status_path, {})
            status["enabled"] = bool(status.get("enabled", self.plan.cn_allow and self.features().get("cn_allow", False)))
            atomic(status_path, status)
            return {"v4_count": len(v4), "v6_count": len(v6), "sources": sources}

    def set_cn_allow(self, enabled: bool, *, v4_file=None, v6_file=None,
                     force_console=False, publish_locked=False):
        import cn_policy
        context = contextlib.nullcontext() if publish_locked else lock(self.state / "publish.lock")
        with context:
            if not self.offline:
                require((self.state / "enabled").is_file() and not (self.state / "rollback.json").exists(),
                        "edge inactive or rolling back")
            guard_path = self.sources / "guard.json"
            old_guard = guard_path.read_bytes() if guard_path.exists() else None
            old_nft = self.paths.nft.read_bytes() if self.paths.nft.exists() else None
            old_plan = self.plan
            cfg = self.conf()
            old_enabled = bool(cfg["features"].get("cn_allow", False))
            try:
                if enabled:
                    if not self.offline:
                        self.guard_policy(unban_refresh=False)
                    previous = cn_policy.load_last_good(self.state)
                    if v4_file or v6_file or not all(previous):
                        self.sync_cn(v4_file=v4_file, v6_file=v6_file, force_console=force_console,
                                     publish_locked=True, apply_live=False)
                    v4, v6 = cn_policy.load_last_good(self.state)
                    require(v4 and v6, "CN allow-only requires verified IPv4 and IPv6 sets")
                    self._cn_caller_preflight(v4, v6, force_console=force_console)
                updated = dict(cfg)
                updated["features"] = dict(cfg["features"], cn_allow=bool(enabled))
                updated = guard.GuardConfig(updated)
                atomic(guard_path, updated)
                self.plan = guard.GuardPlan.resolve(self.root)
                rules = firewall(updated, plan=self.plan)
                atomic(self.paths.nft, rules)
                if not self.offline and table_exists():
                    active_bans = self.bans()
                    now = int(time.time())
                    records = whitelist(self.whitelist_text())
                    fresh = read_json(self.state / "ddns.json", {})
                    global_nets, _ = host_global_memberships(records, fresh, time.time(),
                                                              lookup=lambda _: ("temporary", []))
                    panel_allow = list(updated.get("panel_allow_v4", [])) + list(updated.get("panel_allow_v6", []))
                    saved_drop = read_json(self.state / "drop-status.json", {}).get("active", {})
                    drop_blocks = [] if (self.standalone and not updated["features"].get("drop", True)) else [
                        n for fam in saved_drop.values() for n in fam.get("networks", ())
                    ]
                    manual_blocks = self._active_manual_blocks(updated, strict=False)
                    batch = (f"delete table {TABLE}\n{rules}\n" + self.ssh_rescue(updated)
                             + static_batch("drop", drop_blocks)
                             + static_batch("wl_global", global_nets)
                             + static_batch("panel_allow", panel_allow))
                    if "manual_block_v4" in rules:
                        batch += static_batch("manual_block", manual_blocks)
                    if enabled:
                        batch += static_batch("cn_allow", [str(n) for n in (*v4, *v6)])
                    for record in active_bans:
                        if record["expiry"] != -1 and record["expiry"] <= now:
                            continue
                        family = ip.ip_address(record["ip"]).version
                        timeout = "" if record["expiry"] == -1 else f" timeout {max(1, int(record['expiry'] - now))}s"
                        batch += f"add element {TABLE} f2b_{record['kind']}_v{family} {{ {record['ip']}{timeout} }}\n"
                    self._nft(batch, check=True)
                    self._nft(batch)
                    if enabled:
                        require(ranges(elements("cn_allow_v4")) == v4, "CN IPv4 readback mismatch")
                        require(ranges(elements("cn_allow_v6")) == v6, "CN IPv6 readback mismatch")
                    read_static("wl_global", global_nets)
                    read_static("panel_allow", panel_allow)
                status_path = self.state / "cn/cn-status.json"
                status_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                status = read_json(status_path, {})
                status["enabled"] = bool(enabled)
                atomic(status_path, status)
            except Exception:
                if old_guard is None:
                    guard_path.unlink(missing_ok=True)
                else:
                    atomic(guard_path, old_guard)
                if old_nft is not None:
                    atomic(self.paths.nft, old_nft)
                self.plan = old_plan
                raise
            return {"enabled": bool(enabled), "previous": old_enabled}

    def version(self, c, codes, geo, db):
        identity = dict(
            codes=codes,
            geo=geo,
            db=sha(db),
            gateway=c["bridge_gateway"],
            probes=[c["allow_probe"], c["deny_probe"], c["unknown_probe"]],
            policy=3,
        )
        version = sha(json.dumps(identity, sort_keys=True).encode())[:24]
        folder = self.ng / version
        folder.mkdir(exist_ok=True)
        folder.chmod(0o755)
        mmdb = self.databases / (identity["db"] + ".mmdb")
        if not mmdb.exists() or sha(mmdb.read_bytes()) != identity["db"]:
            atomic(mmdb, db, 0o644)
        allow_ip, allow_country = c["allow_probe"]
        require(allow_country in ISO and allow_country not in codes, "allow probe policy")
        require(
            not any(ip.ip_address(allow_ip) in ip.ip_network(n) for n in geo),
            "allow probe is whitelisted",
        )
        probes = [("allow", allow_ip, allow_country, 0)]
        if codes:
            deny_ip, deny_country = c["deny_probe"]
            require(deny_country in codes, "deny probe policy")
            probes.append(("deny", deny_ip, deny_country, 1))
        probes.append(("unknown", c["unknown_probe"], "", 1))
        cfg = f"""geoip2 {MMDB_MOUNT}/{mmdb.name} {{
    $vpskit_country source=$vpskit_peer country iso_code;
}}
geo $vpskit_peer $vpskit_geo {{
    default 0;
"""
        cfg += "".join(f"    {x} 1;\n" for x in geo) + "}\n"
        cfg += "map $vpskit_country $vpskit_country_denied {\n    default 1;\n"
        cfg += "".join(f"    {x} 0;\n" for x in sorted(ISO - set(codes))) + "}\n"
        gw = ip.ip_address(c["bridge_gateway"])
        cfg += f"geo $vpskit_peer $vpskit_gateway {{ default 0; {gw} 1; }}\n"
        cfg += 'map "$vpskit_gateway:$vpskit_geo:$vpskit_country_denied" $vpskit_region_deny { default 1; "0:0:0" 0; "0:1:0" 0; "0:1:1" 0; }\n'
        # The only code assigning a synthetic peer runs on a Unix-only listener.
        # A constant URI selects the fixed sample; no request header selects an IP.
        server = (
            "server {\n    listen unix:__SOCKET__;\n    server_name localhost;\n    access_log off;\n"
        )
        for name, addr, _, deny in probes:
            address = ip.ip_address(addr)
            if deny:
                require(
                    not any(address in ip.ip_network(n) for n in geo), f"{name} probe is whitelisted"
                )
            server += f'''    location = /{name} {{
        set $vpskit_peer "{address}";
        error_page 451 = @probe_denied;
        if ($vpskit_region_deny) {{ return 451; }}
        return 200 "{version}|$vpskit_country|0";
    }}
'''
        server += f'''    location @probe_denied {{
        add_header Cache-Control no-store always;
        return 451 "{version}|$vpskit_country|1";
    }}
    location / {{ return 404; }}
}}
'''
        atomic(folder / "region.conf", (TPL / "nginx/region.conf").read_bytes(), 0o644)
        atomic(
            folder / "policy.conf",
            cfg + server.replace("__SOCKET__", ACTIVE_SOCK),
            0o644,
        )
        pre = """load_module modules/ngx_http_geoip2_module.so;
pid /tmp/vpskit-edge-candidate.pid;
error_log /dev/null crit;
events {}
http {
    access_log off;
    client_body_temp_path /tmp/vpskit-edge-body_temp;
    proxy_temp_path /tmp/vpskit-edge-proxy_temp;
    fastcgi_temp_path /tmp/vpskit-edge-fastcgi_temp;
    uwsgi_temp_path /tmp/vpskit-edge-uwsgi_temp;
    scgi_temp_path /tmp/vpskit-edge-scgi_temp;
    map $realip_remote_addr $vpskit_peer { default $realip_remote_addr; "" $remote_addr; }
"""
        region_check = f"""server {{
    listen unix:/tmp/vpskit-edge-candidate-region.sock;
    server_name region-check.invalid;
    access_log off;
    include {MOUNT}/{version}/region.conf;
    location / {{ return 204; }}
}}
"""
        atomic(
            folder / "probe.conf",
            pre
            + cfg
            + server.replace("__SOCKET__", CANDIDATE_SOCK)
            + region_check
            + "}\n",
            0o644,
        )
        return version, probes

    def probe_socket(self, version, sock):
        if sock == "candidate":
            return CANDIDATE_SOCK
        if sock == "active":
            policy_conf = self.ng / version / "policy.conf"
            if policy_conf.exists() and f"listen unix:{LEGACY_ACTIVE_SOCK};" in policy_conf.read_text():
                return LEGACY_ACTIVE_SOCK
            return ACTIVE_SOCK
        return f"/tmp/vpskit-edge-{sock}.sock"

    def probe(self, version, probes, sock):
        socket_path = self.probe_socket(version, sock)
        for name, _, country, deny in probes:
            res = run(
                "docker",
                "exec",
                "npmplus",
                "curl",
                "-sS",
                "--max-time",
                "3",
                "--unix-socket",
                socket_path,
                "-i",
                "http://localhost/" + name,
            )
            head, _, body = res.replace("\r", "").partition("\n\n")
            require(
                head.split()[1] == ("451" if deny else "200")
                and body == f"{version}|{country}|{deny}"
                and (not deny or "cache-control: no-store" in head.lower()),
                f"{sock} {name} probe mismatch",
            )

    def wait_probe(self, version, probes, sock):
        for i in range(25):
            try:
                self.probe(version, probes, sock)
                return
            except (ValueError, RuntimeError):
                if i == 24:
                    raise
                time.sleep(0.2)

    def candidate(self, version, probes):
        conf = f"{MOUNT}/{version}/probe.conf"
        npm_nginx("-c", conf, "-t")
        run(
            "docker",
            "exec",
            "npmplus",
            "rm",
            "-f",
            "/tmp/vpskit-edge-candidate.sock",
            "/tmp/vpskit-edge-candidate-region.sock",
            "/tmp/vpskit-edge-candidate.pid",
        )
        try:
            npm_nginx("-c", conf)
            self.wait_probe(version, probes, "candidate")
        finally:
            try:
                npm_nginx("-c", conf, "-s", "stop")
            except RuntimeError:
                pass
            run(
                "docker",
                "exec",
                "npmplus",
                "rm",
                "-rf",
                "/tmp/vpskit-edge-candidate.sock",
                "/tmp/vpskit-edge-candidate-region.sock",
                "/tmp/vpskit-edge-candidate.pid",
                "/tmp/vpskit-edge-body_temp",
                "/tmp/vpskit-edge-proxy_temp",
                "/tmp/vpskit-edge-fastcgi_temp",
                "/tmp/vpskit-edge-uwsgi_temp",
                "/tmp/vpskit-edge-scgi_temp",
            )

    def activate(self, version, probes):
        switch_link(self.ng / "current", version)
        npm_nginx("-t")
        npm_nginx("-s", "reload")
        self.wait_probe(version, probes, "active")

    def boot_restrict(self):
        # Prevent an expired/NXDOMAIN exception from reviving before DNS is up.
        prev = read_json(self.web_state / "policy.json")
        require(prev, "missing last validated policy")
        db = (self.web_state / prev["mmdb"]).read_bytes()
        ver, probes = self.version(prev["config"], prev["countries"], [], db)
        switch_link(self.ng / "current", ver)
        prev.update(geo=[], exempt=[], version=ver, probes=probes)
        atomic(self.web_state / "policy.json", prev)
        return ver

    def with_probes(self, c, codes, geo=()):
        c = dict(c)
        excluded = sorted(map(ip.ip_network, (*geo, c["bridge_gateway"])),
                          key=lambda net: (net.version, int(net.network_address)))

        def usable(addr, country, matches):
            return country in matches and not in_networks(ip.ip_address(addr), excluded)

        def pick(samples, matches):
            for country, addr in samples:
                if usable(addr, country, matches):
                    return [addr, country]
            from shield_geo import CountryDB

            path = self.ops / "Country.mmdb"
            if path.is_file():
                try:
                    database = CountryDB(path)
                    try:
                        return database.probe_address(matches, excluded)
                    finally:
                        database.close()
                except (KeyError, IndexError, AttributeError, TypeError) as error:
                    raise ValueError("cannot read country probe from Country.mmdb") from error
            return None

        denied = set(codes)
        allow_ip, allow_country = c["allow_probe"]
        if not usable(allow_ip, allow_country, ISO - denied):
            sample = pick(PROBE_POOL, ISO - denied)
            require(sample, "no allowed country available for probe")
            c["allow_probe"] = sample
        if codes:
            deny_ip, deny_country = c["deny_probe"]
            if not usable(deny_ip, deny_country, denied):
                sample = pick(PROBE_POOL, denied)
                require(sample, "add a matching deny_probe in edge.json for this country list")
                c["deny_probe"] = sample
        return c

    def preview_policy(self):
        c = self.conf()
        codes = countries((self.ops / "geo-deny-countries.conf").read_text())
        records = whitelist((self.sources / "source-whitelist.conf").read_text())
        geo, _, _ = memberships(
            records, read_json(self.state / "ddns.json", {}), time.time(), c["bridge_gateway"]
        )
        version, probes = self.version(
            self.with_probes(c, codes, geo), codes, geo, (self.ops / "Country.mmdb").read_bytes()
        )
        self.candidate(version, probes)
        print("candidate", version, " ".join(name for name, *_ in probes))

    def policy(self, *, unban_refresh=True):
        if not self.plan.web:
            return self.guard_policy(unban_refresh=unban_refresh)
        state = self.web_state / "policy.json"
        if self.standalone and self._web_policy_pending():
            host_edge = Edge(self.root, plan=self.plan.host_only(self.root))
            host_edge.offline = self.offline
            return host_edge.guard_policy(unban_refresh=unban_refresh)
        prev = read_json(state, {})
        c = self.conf()
        now = time.time()
        invalid = None
        try:
            records = whitelist(self.whitelist_text())
        except (ValueError, OSError) as e:
            if not prev:
                raise
            records, invalid = prev["records"], str(e)
        try:
            codes = countries((self.ops / "geo-deny-countries.conf").read_text())
        except (ValueError, OSError) as e:
            if not prev:
                raise
            codes, invalid = prev["countries"], str(e)
        cachepath = self.state / "ddns.json"
        previous_cache = read_json(cachepath, {})
        try:
            geo, exempt, cache = memberships(records, previous_cache, now, c["bridge_gateway"])
        except ValueError as e:
            if not prev:
                raise
            records, codes, invalid = prev["records"], prev["countries"], str(e)
            geo, exempt, cache = memberships(records, previous_cache, now, c["bridge_gateway"])
        if invalid:
            geo = intersect(prev["geo"], geo)
            exempt = intersect(prev["exempt"], exempt)
            codes = prev["countries"]
        self._cache_whitelist(previous_cache, cache)
        if not invalid:
            self._sync_blacklist_best_effort(c)
        old_geo = prev.get("geo", [])
        retained = intersect(old_geo, geo)
        actual, _ = read_static("source_exempt_web")
        retain_nft = intersect(actual, exempt)
        hold = static_batch("source_exempt_web", retain_nft)
        grant = static_batch("source_exempt_web", exempt)
        if self.standalone or any(r.get("target") == "ssh" for r in [*records, *prev.get("records", [])]):
            grant += self.ssh_rescue(c)
        journal = self.web_state / "publish.json"
        atomic(journal, dict(stage="revoke", geo=geo, exempt=exempt))
        self._nft(hold, check=True)
        self._nft(grant, check=True)
        self._nft(hold)
        # Recovery policy contains only grants still valid in both generations.
        recovery = BOOT
        if prev:
            backup = (self.web_state / prev["mmdb"]).read_bytes()
            recovery, old_probes = self.version(prev["config"], prev["countries"], retained, backup)
        try:
            db = (self.ops / "Country.mmdb").read_bytes()
            eff = self.with_probes(c, codes, geo)
            version, probes = self.version(eff, codes, geo, db)
            atomic(journal, dict(stage="probe", desired=version))
            grant += revision_batch(version)
            self._nft(grant, check=True)
            if version == prev.get("version") and (self.ng / "current").resolve().name == version:
                try:
                    self.probe(version, probes, "active")
                except (ValueError, RuntimeError):
                    self.candidate(version, probes)
                    self.activate(version, probes)
            else:
                self.candidate(version, probes)
                self.activate(version, probes)
            self._nft(grant)
            read_static("source_exempt_web", exempt)
            dbfile = "country-" + sha(db) + ".mmdb"
            if not (self.web_state / dbfile).exists():
                atomic(self.web_state / dbfile, db)
            atomic(
                state,
                dict(
                    config=eff,
                    mmdb=dbfile,
                    countries=codes,
                    geo=geo,
                    exempt=exempt,
                    cache=cache,
                    records=records,
                    version=version,
                    probes=probes,
                ),
            )
            atomic(journal, dict(stage="active", desired=version, nft_verified=exempt))
        except Exception as e:
            atomic(journal, dict(stage="recovering", error=str(e), recovery=recovery))
            self._nft(hold)
            if prev:
                self.activate(recovery, old_probes)
                self._nft(revision_batch(recovery))
                prev.update(geo=retained, exempt=retain_nft, version=recovery, probes=old_probes)
                atomic(state, prev)
            else:
                switch_link(self.ng / "current", BOOT)
                npm_nginx("-t")
                npm_nginx("-s", "reload")
            atomic(journal, dict(stage="last-good", error=str(e), active=recovery))
            self._sync_fail2ban_whitelist(retained if prev else [])
            raise
        switch_link(self.databases / "current.mmdb", sha(db) + ".mmdb")
        if self.standalone or any(r.get("target") in ("ssh", "host-global")
                                 for r in [*records, *prev.get("records", [])]):
            self._sync_fail2ban_whitelist(self._active_whitelist_nets(c))
        else:
            self._sync_fail2ban_whitelist(geo)
        keep = {version, recovery, BOOT}
        for child in self.ng.iterdir():
            if re.fullmatch("[0-9a-f]{24}", child.name) and child.name not in keep:
                shutil.rmtree(child)
        keep_databases = {name.removeprefix("country-") for name in (dbfile, prev.get("mmdb", ""))}
        for child in self.databases.glob("*.mmdb"):
            if re.fullmatch(r"[0-9a-f]{64}\.mmdb", child.name) and child.name not in keep_databases:
                child.unlink()
        for child in self.web_state.glob("country-*.mmdb"):
            if child.name not in (dbfile, prev.get("mmdb")):
                child.unlink()
        if invalid:
            raise ValueError("applied expiry reconciliation to last valid inputs: " + invalid)
        if unban_refresh:
            self._unban_whitelist_refresh()

    def _write_ops(self, name, content):
        path = self._policy_path(name)
        require(not path.is_symlink(), f"{name}: expected a regular file")
        atomic(path, content, 0o600)
        if self.root == Path("/"):
            os.chown(path, 0, 0)

    def _sync_if_enabled(self, sync):
        if sync and (self.state / "enabled").exists():
            require(not (self.state / "rollback.json").exists(), "edge rolling back")
            self.policy()

    def whitelist_text(self):
        with directory(absolute_parts(str(self.sources))) as parent:
            with os.fdopen(regular("source-whitelist.conf", parent), "rt") as stream:
                return stream.read()

    def _write_whitelist(self, content):
        with directory(absolute_parts(str(self.sources))) as parent:
            replace_file(parent, "source-whitelist.conf", BytesIO(content.encode()), 0o600, (-1, -1))

    def wl(self, op, source=None, exempt=False, days=None, expires=None, note="", sync=True,
           old_source=None, target_scope=None, old_target=None, permanent=False, *, publish_locked=False):
        try:
            raw = self.whitelist_text()
        except FileNotFoundError:
            raw = (TPL / "source-whitelist.conf").read_text()
        records = whitelist(raw)
        if op == "list":
            if not records:
                print("(empty whitelist)")
                return
            for r in records:
                exp = (
                    datetime.fromtimestamp(r["expiry"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    if r["expiry"] is not None
                    else "-"
                )
                comment = f" # {r['note']}" if r["note"] else ""
                extra = " target=" + r["target"] if "target" in r else ""
                print(f"{r['source']} scope={r['scope']} expires={exp}{extra}{comment}")
            return
        require(op in ("add", "edit", "del"), "unknown whitelist operation")
        target = whitelist_source(source)
        previous = whitelist_source(old_source) if op == "edit" else target
        entries = raw.split("\n")
        by_key = defaultdict(list)
        for (number, _), record in zip(lines(raw), records):
            by_key[record["source"], record.get("target", "public-web")].append(number - 1)
        if not self.plan.web:
            require(target_scope in (None, "ssh", "host-global") or op == "del",
                    "当前主机未启用 Web-Edge / GeoIP，未修改任何文件")
        if op == "edit":
            keys = [key for key in by_key if key[0] == previous and (old_target is None or key[1] == old_target)]
            if old_target is None and len(keys) > 1 and (previous, target_scope) in by_key:
                keys = [(previous, target_scope)]
            require(keys, f"{previous}: not in whitelist")
            require(len(keys) == 1 and len(by_key[keys[0]]) == 1,
                    f"{previous}: ambiguous whitelist entry; specify --old-target")
            old_key = keys[0]
            matches = by_key[old_key]
            old_record = whitelist(entries[matches[0]])[0]
            if target_scope is None:
                target_scope = old_record.get("target")
            new_key = (target, target_scope or "public-web")
            require(new_key == old_key or new_key not in by_key,
                    f"{target}: already in whitelist")
        elif op == "add":
            if target_scope is None and not self.plan.web:
                target_scope = "host-global" if host_manifest.resolve_host(self.root).get("profile") == "proxy" else "ssh"
            matches = by_key.get((target, target_scope or "public-web"), [])
        else:
            matches = sorted(index for (src, scope), indices in by_key.items()
                             if src == target and (target_scope is None or scope == target_scope)
                             for index in indices)
            require(matches, f"{previous}: not in whitelist")
        if op in ("add", "edit"):
            parts = [target]
            if exempt:
                parts.append("scope=source-exempt")
            if target_scope in ("ssh", "host-global") and not exempt:
                parts.append("scope=" + target_scope)
            if target_scope:
                parts.append("target=" + target_scope)
            require(days is None or expires is None, "choose days or expires")
            require(not permanent or (days is None and expires is None), "choose permanent or an expiry")
            if not permanent and days is None and expires is None:
                if op == "add":
                    days = 7
                elif old_record["expiry"] is not None:
                    expires = datetime.fromtimestamp(old_record["expiry"], tz=timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    )
            if days is not None:
                require(days > 0, "days must be > 0")
                exp_str = datetime.fromtimestamp(time.time() + days * 86400, tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                parts.append(f"expires={exp_str}")
            elif expires:
                parts.append(f"expires={expires}")
            if note:
                clean_note = " ".join(note.splitlines()).strip()
                if clean_note:
                    parts.append("# " + clean_note)
            entry = " ".join(parts)
            whitelist(entry)
        if op == "edit":
            entries[matches[0]] = entry
            content = "\n".join(entries)
        else:
            if not entries[-1]:
                entries.pop()
            for index in reversed(matches):
                del entries[index]
            if op == "add":
                entries.append(entry)
            content = "\n".join(entries).rstrip() + "\n"
        migration = read_json(self.state / "migration.json", {})
        live = (not self.offline and not (self.state / "rollback.json").exists()
                and ((self.state / "enabled").exists() or migration.get("phase") == "active"))
        self._write_whitelist(content)
        if sync and live:
            try:
                self.policy(unban_refresh=op != "add")
            except (OSError, ValueError, RuntimeError):
                self._write_whitelist(raw)
                raise
        if sync and op in ("add", "edit"):
            if live and migration.get("phase") == "active" and "/" in target:
                net = ip.ip_network(target)
                if net.num_addresses == 1:
                    active_geo = self._active_whitelist_nets(self.conf())
                    if target in active_geo:
                        addr = str(net.network_address)
                        jails = (self.plan.host_only(self.root).jails if self.standalone and migration.get("web_pending")
                                 else self.jails())
                        for jail in jails:
                            try:
                                require(
                                    "vpskit-edge" in run("fail2ban-client", "get", jail, "actions").split(),
                                    f"{jail}: not an edge jail",
                                )
                                run("fail2ban-client", "set", jail, "unbanip", addr)
                            except (OSError, ValueError, RuntimeError) as e:
                                print(f"WARN {jail}: ignoreip synced; existing ban may remain for {addr} ({e})")
            if op == "add":
                cache = read_json(self.state / "ddns.json", {})
                now = time.time()
                lookup = (lambda _: ("temporary", [])) if live else resolve
                selected = whitelist(entry)
                nets, _, fresh = memberships(selected, cache, now, lookup=lookup, split=False, all_sources=True)
                if live:
                    self._unban_whitelist_refresh(map(ip.ip_network, nets))
                elif nets:
                    self._unban_matching(nets, strict=True, publish_locked=publish_locked)
                    if fresh:
                        atomic(self.state / "ddns.json", {**cache, **fresh})
        elif not sync and op == "add":
            print("已跳过内核与 Fail2ban 实时解封（--no-sync）。")
        print({"add": "whitelist added:", "edit": "whitelist updated:", "del": "whitelist removed:"}[op],
              f"{target} ({len(matches)} 条)" if op == "del" else entry)

    def geo(self, op, targets=(), sync=True):
        path = self.ops / "geo-deny-countries.conf"
        raw = path.read_text() if path.exists() else (TPL / "geo-deny-countries.conf").read_text()
        items = [line.partition("#")[0].strip() for line in raw.splitlines() if line.partition("#")[0].strip()]
        allow_only = any(x.startswith("!") for x in items)
        if op == "list":
            if allow_only:
                allowed = sorted(x[1:] for x in items)
                print("mode: allow-only (+ unknown=451) | allowed:", " ".join(allowed))
            elif items:
                print("mode: blacklist (+ unknown=451) | denied:", " ".join(sorted(set(items))))
            else:
                print("mode: unknown-only (empty blacklist; unknown=451)")
            return
        if op == "reset":
            content = (TPL / "geo-deny-countries.conf").read_text()
            self._write_ops("geo-deny-countries.conf", content)
            print("geo policy reset to unknown-only")
            self._sync_if_enabled(sync)
            return
        norm = [c.strip().upper() for c in targets if c.strip()]
        require(norm and all(c in ISO for c in norm), "invalid ISO country code")
        if op == "allow-only":
            lines_out = [f"!{c}" for c in sorted(set(norm))]
        elif op == "set-deny":
            lines_out = sorted(set(norm))
        elif op == "deny":
            if allow_only:
                allowed = {x[1:] for x in items} - set(norm)
                require(allowed, "cannot deny all allowed countries; use --geo reset or blacklist")
                lines_out = [f"!{c}" for c in sorted(allowed)]
            else:
                lines_out = sorted(set(items) | set(norm))
        elif op == "allow":
            if allow_only:
                allowed = {x[1:] for x in items} | set(norm)
                lines_out = [f"!{c}" for c in sorted(allowed)]
            else:
                lines_out = sorted(set(items) - set(norm))
        else:
            raise ValueError("unknown geo operation")
        content = "\n".join(lines_out) + ("\n" if lines_out else "")
        countries(content)
        self._write_ops("geo-deny-countries.conf", content or (TPL / "geo-deny-countries.conf").read_text())
        print("geo updated:", ", ".join(lines_out) if lines_out else "(empty blacklist)")
        self._sync_if_enabled(sync)

    def _protected_for_blacklist(self, c):
        nets = [ip.ip_network(s) for s in c["protected"] + [r["address"] for r in c.get("web", [])]]
        try:
            nets = self.protected(c)
        except (RuntimeError, OSError, ValueError, TypeError, KeyError):
            pass
        return nets

    def _active_whitelist_nets(self, c, *, strict=False):
        try:
            path = self.sources / "source-whitelist.conf"
            now = time.time()
            cache = read_json(self.state / "ddns.json", {})
            if strict:
                require(path.is_file() and not path.is_symlink(), "cannot verify source whitelist")

            def lookup(name):
                if not strict:
                    return "temporary", []
                entry = cache.get(name, {})
                if (0 <= now - entry.get("time", 0) < 86400
                        and isinstance(entry.get("answers"), list)):
                    return "ok", entry["answers"]
                status, answers = resolve(name)
                require(status != "temporary", "cannot verify source whitelist DDNS")
                return status, answers

            geo, _, _ = memberships(
                whitelist(path.read_text()), cache, now,
                c.get("bridge_gateway"), lookup=lookup, split=False, all_sources=True,
            )
            return geo
        except (AttributeError, ValueError, OSError, TypeError):
            if strict:
                raise ValueError("cannot verify source whitelist for automatic blacklist") from None
            return []

    def _unban_matching(self, unban_nets, *, strict=False, publish_locked=False):
        nets = [ip.ip_network(net) for net in unban_nets]
        if not nets:
            return
        def matches(addr):
            value = ip.ip_address(addr)
            return any(value.version == net.version and value in net for net in nets)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        ctx = contextlib.nullcontext() if publish_locked else lock(self.state / "publish.lock")
        with ctx:
            # The caller has already published the whitelist when this is used from wl().
            is_active = self.offline or read_json(self.state / "migration.json", {}).get("phase") == "active"
            candidates = {row["ip"] for row in self.bans() if matches(row["ip"])} if is_active else set()
            for name, default in (("tickets.json", {}), ("handoff.json", []), ("rollback.json", {})):
                file_path = self.state / name
                if not file_path.exists():
                    continue
                value = read_json(file_path, default)
                if name == "tickets.json" and isinstance(value, dict):
                    candidates.update(key.split("/", 1)[1] for key in value if "/" in key and matches(key.split("/", 1)[1]))
                else:
                    rows = value.get("bans", []) if name == "rollback.json" and isinstance(value, dict) else value
                    if isinstance(rows, list):
                        candidates.update(row["ip"] for row in rows if isinstance(row, dict) and "ip" in row and matches(row["ip"]))
            for addr in sorted(candidates):
                if not self.offline:
                    try:
                        run("fail2ban-client", "unban", addr)
                    except (RuntimeError, OSError) as error:
                        if strict:
                            raise
                        print(f"WARN fail2ban unban {addr} failed: {error}")
            path = self.sources / "source-blacklist.conf"
            if path.exists():
                current_raw = path.read_text()
                new_raw, _, _ = carve_blacklist_text(current_raw, nets, time.time())
                if new_raw != current_raw:
                    self._write_ops("source-blacklist.conf", new_raw)
                    self._update_auto_unbanned(sources=nets)
                    if (self.state / "enabled").exists() and not self.offline:
                        self.sync_blacklist()
            with lock(self.state / "tickets.lock"):
                tickets_path = self.state / "tickets.json"
                if tickets_path.exists():
                    live = read_json(tickets_path, {})
                    if isinstance(live, dict):
                        updated = {k: v for k, v in live.items() if not ("/" in k and matches(k.split("/", 1)[1]))}
                        if updated != live:
                            atomic(tickets_path, updated)
                handoff_path = self.state / "handoff.json"
                if handoff_path.exists():
                    rows = read_json(handoff_path, [])
                    if isinstance(rows, list):
                        updated_rows = [r for r in rows if not matches(r.get("ip", "::"))]
                        if updated_rows != rows:
                            atomic(handoff_path, updated_rows)
                rollback_path = self.state / "rollback.json"
                if rollback_path.exists():
                    transfer = read_json(rollback_path, {})
                    if isinstance(transfer, dict):
                        old_bans = transfer.get("bans", [])
                        new_bans = [r for r in old_bans if not matches(r.get("ip", "::"))]
                        if new_bans != old_bans:
                            transfer["bans"] = new_bans
                            atomic(rollback_path, transfer)
                strikes = self.state / "reality-strikes.json"
                if strikes.exists():
                    value = read_json(strikes, {})
                    if isinstance(value, dict):
                        updated_strikes = {k: v for k, v in value.items() if not matches(k)}
                        if updated_strikes != value:
                            atomic(strikes, updated_strikes)
                if is_active:
                    removals = [
                        (f"f2b_{row['kind']}_v{ip.ip_address(row['ip']).version}", row["ip"])
                        for row in self.bans() if matches(row["ip"])
                    ]
                    if removals:
                        self._replace_elements(removals)
                        if strict:
                            remaining = [row["ip"] for row in self.bans() if matches(row["ip"])]
                            require(not remaining, f"unban verification failed: remaining bans {remaining}")

    def source_whitelist_networks(self):
        """Read current source entries and cached DDNS answers without a DNS lookup."""
        return self._active_whitelist_nets(read_json(self.topology, {}))

    def shield_protected_sources(self, caller):
        c = self.conf()
        networks = [*PROTECTED, *self.protected(c), ip.ip_network(c["bridge_gateway"]), ip.ip_network(caller)]
        records = whitelist((self.sources / "source-whitelist.conf").read_text())

        def strict_lookup(name):
            status, answers = resolve(name)
            require(status != "temporary", "cannot validate an active DDNS whitelist entry")
            return status, answers

        allowed, _, _ = memberships(records, {}, time.time(), c["bridge_gateway"], lookup=strict_lookup, all_sources=True)
        networks.extend(map(ip.ip_network, allowed))
        networks.extend(map(ip.ip_network, ssh_peers(run, c["ssh_tcp"], strict=True)))
        return networks

    def shield_block_check(self, caller, *, require_access_logs=False):
        """Collect authoritative protections once for a Shield publication."""
        networks = self.shield_protected_sources(caller)
        intel = self._collect_security_intel(hours=24, require_access_logs=require_access_logs)
        networks.extend(intel["hard_safe_nets"])
        verified = False

        def check(target):
            nonlocal verified
            if ((require_access_logs and not intel["access_window_complete"])
                    or not is_global_unicast(target.network_address)
                    or any(n.version == target.version and n.overlaps(target) for n in networks)
                    or any(a.version == target.version and a in target for a in intel["active_safe_ips"])):
                return False
            if not verified:
                live = read_json(self.web_state / "policy.json", {})
                require(live.get("version") and live.get("probes"), "active policy probes unavailable")
                self.probe(live["version"], live["probes"], "active")
                verified = True
            return True

        return check

    def shield_block_guard(self, target, caller):
        require(is_global_unicast(target.network_address), "target is not global unicast")
        require(self.shield_block_check(caller)(target),
                "block overlaps a protected, whitelisted or recently successful source")

    def unban_whitelist(self, addr, *, days=7, note="", exempt=False):
        # Publish the exception first so new tickets cannot race the unban.
        require((self.offline or (self.state / "enabled").is_file()) and not (self.state / "rollback.json").exists(),
                "edge inactive or rolling back")
        addr = str(ip.ip_address(addr))
        target = str(ip.ip_network(addr))
        now = int(time.time())
        path = self.sources / "source-whitelist.conf"
        active = [item for item in whitelist(path.read_text()) if item["source"] == target
                  and (item["expiry"] is None or item["expiry"] > now)]
        expiry = now + days * 86400
        if any(item["expiry"] is None for item in active):
            expires = None
        else:
            expiry = max([expiry, *(item["expiry"] for item in active)])
            expires = datetime.fromtimestamp(expiry, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        exempt = exempt or any(item["scope"] == "source-exempt" for item in active)

        if not self.plan.web or any(r.get("target") == "ssh" for r in active):
            self.policy_transaction("source-whitelist.conf", lambda: self.wl(
                "add", addr, expires=expires, note=note, exempt=exempt, target_scope="ssh"))
            require(target in self._active_whitelist_nets(self.conf()), "SSH whitelist publication failed")
            return self.unban(addr, strict=True, publish_locked=True)

        def published_geo():
            policy = read_json(self.web_state / "policy.json", {})
            journal = read_json(self.web_state / "publish.json", {})
            version = policy.get("version")
            if (not version or (self.ng / "current").resolve().name != version or
                    journal.get("stage") not in (None, "active", "last-good")):
                return None
            geo = policy.get("geo", [])
            if target in geo and (not exempt or target in policy.get("exempt", [])):
                return geo
            return None

        def publish_and_verify(*, force=False):
            if force or published_geo() is None:
                self.policy()
            geo = published_geo()
            require(geo is not None, "whitelist is missing from the published Edge policy")
            self._sync_fail2ban_whitelist(geo)

        def add_and_publish():
            self.wl("add", addr, expires=expires, note=note, exempt=exempt, sync=False)
            publish_and_verify(force=True)

        if not any((item["expiry"] is None or item["expiry"] >= expiry)
                   and (not exempt or item["scope"] == "source-exempt") for item in active):
            self.policy_transaction("source-whitelist.conf", add_and_publish)
        else:
            publish_and_verify()
        self.unban(addr, strict=True, publish_locked=True)

    def policy_transaction(self, name, action):
        """Restore intended inputs if a validated Edge publication fails."""
        path = self._policy_path(name)
        is_whitelist = name == "source-whitelist.conf"
        previous = self.whitelist_text() if is_whitelist else path.read_bytes()
        cooldown = self.state / "auto-unbanned.json"
        cooldown_previous = cooldown.read_bytes() if name == "source-blacklist.conf" and cooldown.exists() else None
        try:
            return action()
        except (RuntimeError, OSError, ValueError):
            current = self.whitelist_text() if is_whitelist else path.read_bytes() if path.exists() else None
            if current != previous:
                if is_whitelist:
                    self._write_whitelist(previous)
                else:
                    atomic(path, previous)
                if name == "source-blacklist.conf":
                    if cooldown_previous is None:
                        cooldown.unlink(missing_ok=True)
                    else:
                        atomic(cooldown, cooldown_previous)
                    self.sync_blacklist()
                else:
                    self.policy()
            raise

    shield_policy_change = policy_transaction

    def _active_manual_blocks(self, c, *, strict=True):
        path = self.sources / "source-blacklist.conf"
        if not path.exists() or (self.standalone and not self.features()["blacklist"]):
            return []
        try:
            records = blacklist(path.read_text())
            return active_blacklist(
                records, time.time(), self._protected_for_blacklist(c),
                whitelist_nets=self._active_whitelist_nets(c),
            )
        except (ValueError, OSError):
            if strict:
                raise
            return []

    def _ensure_manual_block_sets(self):
        if self.offline:
            return False
        objects = json.loads(run("nft", "-j", "-t", "list", "table", "inet", "vpskit_edge"))["nftables"]
        sets = {obj["set"]["name"] for obj in objects if "set" in obj}
        commands = []
        for v in FAMILIES:
            name = f"manual_block_v{v}"
            if name not in sets:
                commands.append(f"add set {TABLE} {name} {{ type ipv{v}_addr; flags interval; auto-merge; }}")
                commands.extend(f"add rule {TABLE} prerouting {rule}" for rule in manual_block_drop_rules(v))
        if commands:
            self._nft("\n".join(commands))
        return bool(commands)

    def sync_blacklist(self):
        c = self.conf()
        blocks = self._active_manual_blocks(c, strict=True)
        self._ensure_manual_block_sets()
        batch = static_batch("manual_block", blocks)
        self._nft(batch, check=True)
        self._nft(batch)
        atomic(self.state / "blacklist.json", dict(active=blocks, time=int(time.time())))
        return blocks

    def _sync_blacklist_best_effort(self, c):
        path = self.sources / "source-blacklist.conf"
        if not path.exists() or not (self.state / "enabled").exists():
            return
        try:
            records = blacklist(path.read_text())
            marker = self.state / "blacklist.json"
            if not records and not marker.exists():
                return
            objects = json.loads(run("nft", "-j", "-t", "list", "table", "inet", "vpskit_edge"))["nftables"]
            sets = {obj["set"]["name"] for obj in objects if "set" in obj}
            if "manual_block_v4" not in sets or "manual_block_v6" not in sets:
                return
            blocks = active_blacklist(
                records, time.time(), self._protected_for_blacklist(c),
                whitelist_nets=self._active_whitelist_nets(c),
            )
            batch = static_batch("manual_block", blocks)
            self._nft(batch, check=True)
            self._nft(batch)
            atomic(marker, dict(active=blocks, time=int(time.time())))
        except (RuntimeError, OSError, ValueError, TypeError, KeyError):
            pass

    def _active_auto_unbanned(self, now):
        entries = read_json(self.state / "auto-unbanned.json", {})
        require(isinstance(entries, dict), "invalid auto-unbanned state")
        return {ip.ip_network(source): expiry for source, expiry in entries.items() if expiry > now}

    def _update_auto_unbanned(self, *, sources=(), overlap=None):
        path = self.state / "auto-unbanned.json"
        if not sources and not path.exists():
            return
        now = time.time()
        entries = self._active_auto_unbanned(now)
        if overlap is not None:
            entries = {net: expiry for net, expiry in entries.items() if not overlap.overlaps(net)}
        entries.update(dict.fromkeys(sources, now + 86400))
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(path, {str(net): expiry for net, expiry in entries.items()})

    def bl(self, op, source=None, days=None, expires=None, note="", sync=True):
        path = self.sources / "source-blacklist.conf"
        raw = path.read_text() if path.exists() else (TPL / "source-blacklist.conf").read_text()
        records = blacklist(raw)
        if op == "list":
            if not records:
                print("(empty blacklist)")
                return
            now = time.time()
            for r in records:
                if r["expiry"] is not None:
                    exp = datetime.fromtimestamp(r["expiry"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    st = "expired" if r["expiry"] <= now else "active"
                else:
                    exp, st = "-", "active"
                print(f"{r['source']} status={st} expires={exp}")
            return
        if op == "sync":
            require((self.offline or (self.state / "enabled").exists()) and not (self.state / "rollback.json").exists(), "edge inactive or rolling back")
            blocks = self.sync_blacklist()
            print(f"blacklist synced ({len(blocks)} active entries)")
            return
        require(source, "source required")
        target = blacklist(source)[0]["source"]
        target_net = ip.ip_network(target)
        removed = {target}
        if op == "del":
            exact = any(r["source"] == target for r in records)
            if not exact:
                removed.clear()
            if target_net.num_addresses == 1:
                now = time.time()
                for line in raw.splitlines():
                    body, _, comment = line.partition("#")
                    if body.strip() and (not exact or comment.strip().startswith("auto-")):
                        rec = blacklist(body)[0]
                        if ((rec["expiry"] is None or rec["expiry"] > now)
                                and target_net.network_address in ip.ip_network(rec["source"])):
                            removed.add(rec["source"])
            require(removed, f"{target}: not in blacklist")
        kept = []
        for line in raw.splitlines():
            body = line.partition("#")[0].strip()
            if body and blacklist(body)[0]["source"] in removed:
                continue
            kept.append(line)
        if op == "add":
            ssh = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or "").split()
            if ssh:
                caller_ip = None
                try:
                    caller_ip = ip.ip_address(ssh[0].removeprefix("::ffff:"))
                except ValueError:
                    pass
                if caller_ip is not None:
                    require(
                        caller_ip.version != target_net.version or caller_ip not in target_net,
                        f"refusing to blacklist current SSH client {caller_ip}",
                    )
            if self.topology.exists():
                active_blacklist([dict(source=target, expiry=None)], time.time(), self._protected_for_blacklist(self.conf()))
            parts = [target]
            if days is not None:
                require(days > 0, "days must be > 0")
                exp_str = datetime.fromtimestamp(time.time() + days * 86400, tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                parts.append(f"expires={exp_str}")
            elif expires:
                parts.append(f"expires={expires}")
            if note:
                clean_note = " ".join(note.splitlines()).strip()
                if clean_note:
                    parts.append("# " + clean_note)
            entry = " ".join(parts)
            blacklist(entry)
            kept.append(entry)
            print("blacklist added:", entry)
        elif op == "del":
            if target in removed:
                print("blacklist removed:", target)
            else:
                print(f"blacklist removed covering subnets for {target_net.network_address}: {', '.join(sorted(removed))}")
        else:
            raise ValueError("unknown blacklist operation")
        self._write_ops("source-blacklist.conf", "\n".join(kept).rstrip() + "\n")
        if op == "del":
            self._update_auto_unbanned(sources=tuple(map(ip.ip_network, removed | {target})))
        else:
            self._update_auto_unbanned(overlap=target_net)
        if sync and (self.state / "enabled").exists():
            require(not (self.state / "rollback.json").exists(), "edge rolling back")
            blocks = self.sync_blacklist()
            print(f"blacklist synced ({len(blocks)} active entries)")
            if (op == "del" and target_net.num_addresses == 1
                    and any(r["source"] == target and r["expiry"] is None for r in records)):
                self._unban_locked(str(target_net.network_address), strict=True, clear_blacklist=False)

    def _collect_security_intel(self, *, hours=24, require_access_logs=False, repeat_window=False):
        self.evidence = dict.fromkeys(("ssh", "kernel", "fail2ban", "npmplus"), guard.Evidence.UNAVAILABLE)
        if not self.plan.web:
            self.evidence["npmplus"] = guard.Evidence.NOT_CONFIGURED
        require(hours > 0, "hours must be positive")
        if require_access_logs:
            try:
                c = self.conf()
                protected = self.protected(c)
            except (RuntimeError, OSError, ValueError, TypeError, KeyError) as error:
                raise ValueError("cannot verify protected networks for automatic blacklist") from error
        else:
            c = read_json(self.topology, {})
            protected = self._protected_for_blacklist(c) if c else []
        hard_safe = {*PROTECTED, *protected}
        if c.get("bridge_gateway"):
            hard_safe.add(ip.ip_network(c["bridge_gateway"]))
        # All targets protect against automated bans, including SSH-only exceptions.
        hard_safe.update(map(ip.ip_network, self._active_whitelist_nets(c, strict=require_access_logs)))
        hard_safe.update(map(ip.ip_network, ssh_peers(run, c.get("ssh_tcp", ()), strict=require_access_logs)))

        now = time.time()
        hard_safe.update(self._active_auto_unbanned(now))
        cutoff = now - hours * 3600
        safety_hours = max(hours, 24)
        repeat_cutoff = now - REPEAT_BAN_HOURS * 3600
        since = f"{hours} hours ago"
        existing_bl = []
        with contextlib.suppress(ValueError, OSError):
            existing_bl = [
                r["source"] for r in blacklist((self.sources / "source-blacklist.conf").read_text())
                if r["expiry"] is None or r["expiry"] > now
            ]

        active_safe = set()
        repeat_safe = set()
        by_ip = defaultdict(Counter)

        def record(value, tag):
            addr = peer_address(value)
            if addr is not None:
                by_ip[addr][tag] += 1

        def mark_safe(value, *, recent=True):
            addr = peer_address(value)
            if addr is not None and not addr.is_loopback:
                if recent:
                    active_safe.add(addr)
                if repeat_window:
                    repeat_safe.add(addr)

        def journal(*args, required=False, window=since):
            try:
                result = run("journalctl", *args, "--no-pager", "--since", window, "-o", "cat").splitlines()
            except (RuntimeError, OSError):
                if required:
                    raise
                return None
            if "-k" in args:
                self.evidence["kernel"] = guard.Evidence.HEALTHY
            return result

        def log_lines(path, *, required=False, optional=False, earliest=cutoff, follow_symlinks=False):
            current = self.root / path

            def rotations():
                try:
                    yield from log_rotations(current)
                except OSError:
                    if required:
                        raise ValueError("cannot verify access logs for automatic blacklist") from None
            # Open the current file before enumerating rotations so a rename
            # cannot hide the first rotation between listing and reading.
            for log in chain((current,), rotations()):
                try:
                    attrs = log.stat(follow_symlinks=follow_symlinks)
                    if log != current and attrs.st_mtime < earliest:
                        continue
                    if not stat.S_ISREG(attrs.st_mode):
                        raise OSError("expected a regular log file")
                    if log.suffix == ".gz":
                        with gzip.open(log, "rt", errors="replace") as stream:
                            yield from stream
                    else:
                        with log.open(errors="replace") as stream:
                            yield from stream
                except FileNotFoundError:
                    if required and (log != current or not optional or current.is_symlink()):
                        raise ValueError("cannot verify access logs for automatic blacklist") from None
                except (OSError, EOFError, zlib.error):
                    if required:
                        raise ValueError("cannot verify access logs for automatic blacklist") from None

        for line in journal("-k", required=require_access_logs and not self.plan.web) or ():
            event = guard.parse_firewall_log(line)
            if event and event.backend == self.plan.firewall_backend and event.scan:
                record(event.source, "fw_trap" if event.trap else "fw")

        ssh_logs = ("-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth")
        events = journal(*ssh_logs, required=require_access_logs)
        recent_ssh = events if hours == safety_hours else journal(
            *ssh_logs, required=require_access_logs, window=f"{safety_hours} hours ago")
        oldest = None
        if recent_ssh is not None:
            # +1 reads the first retained entry without dumping the whole journal.
            # Use the system journal so a quiet SSH service can still prove coverage.
            with contextlib.suppress(OSError, RuntimeError):
                first = run("journalctl", "--system", "--no-pager", "--quiet",
                            "--output=short-unix", "--lines=+1")
                if match := re.match(r"([0-9]+(?:\.[0-9]+)?)\s", first):
                    oldest = float(match[1])

        def successful_ssh(rows, *, recent):
            complete = rows is not None
            for line in rows or ():
                if line.lstrip().startswith("Accepted "):
                    match = re.search(r"\bfrom\s+([\da-f:.]+)\s+port\s+\d+", line, re.I)
                    if match and peer_address(match[1]) is not None:
                        mark_safe(match[1], recent=recent)
                    else:
                        complete = False
            return complete

        ssh_window_complete = successful_ssh(recent_ssh, recent=True) and oldest is not None and (
            oldest <= now - safety_hours * 3600)
        ssh_repeat_complete = ssh_window_complete
        if repeat_window and safety_hours < REPEAT_BAN_HOURS:
            repeat_ssh = journal(*ssh_logs, required=True, window=f"{REPEAT_BAN_HOURS} hours ago")
            ssh_repeat_complete = (successful_ssh(repeat_ssh, recent=False) and ssh_window_complete
                                   and oldest <= repeat_cutoff)
        if ssh_window_complete and (not repeat_window or ssh_repeat_complete):
            self.evidence["ssh"] = guard.Evidence.HEALTHY
        elif recent_ssh is not None:
            self.evidence["ssh"] = guard.Evidence.INCOMPLETE
        for line in events or ():
            if line.lstrip().startswith("Accepted "):
                continue
            intrusion = SSH_INTRUSION_LOG.search(line)
            if not intrusion and not SSH_PROBE_LOG.search(line):
                continue
            match = SSH_PEER_LOG.search(line)
            if match:
                record(match[1], "ssh_intrusion" if intrusion else "ssh")

        if self.plan.proxy_host:
            instance = self.root / "etc/vpskit/proxy/instance.json"
            native = False
            with contextlib.suppress(OSError, ValueError, TypeError):
                native = json.loads(instance.read_text()).get("runtime") == "native"
            sui_args = ("-u", "s-ui.service") if native else ("CONTAINER_NAME=s-ui",)
            sui_pending = {}
            for line in (journal(*sui_args) or ()):
                clean = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", line)
                accepted = re.search(r"INFO\s+-\s+inbound/vless\[(?P<tag>[^\]]+)\]\s+inbound connection from\s+", clean, re.I)
                if accepted:
                    match = SUI_PEER_LOG.search(clean)
                    if match:
                        sui_pending[accepted["tag"]] = (match[1], time.time())
                    continue
                valid = re.search(r"INFO\s+-\s+inbound/vless\[(?P<tag>[^\]]+)\]\s+\[[^\]]+\]\s+inbound connection to\s+", clean, re.I)
                if valid and valid["tag"] in sui_pending and time.time() - sui_pending[valid["tag"]][1] <= 5:
                    mark_safe(sui_pending.pop(valid["tag"])[0])
                    continue
                if "REALITY: processed invalid connection" in clean:
                    # The three-tier REALITY guard owns these probes on proxy hosts.
                    continue
        elif "02-s-ui" in self.stacks():
            for line in (journal("CONTAINER_NAME=s-ui") or ()):
                clean = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", line)
                if "REALITY: processed invalid connection" in clean:
                    match = SUI_PEER_LOG.search(clean)
                    if match:
                        record(match[1], "reality")
                elif re.search(r"\bINFO\s+-\s+inbound/\S+\[[^\]]+\]\s+inbound(?:\s+packet)?\s+connection\s+from\s+", clean):
                    match = SUI_PEER_LOG.search(clean)
                    if match:
                        mark_safe(match[1])

        access_window_complete = True
        access_cutoff = now - safety_hours * 3600
        npm_logs, gaps = {}, {}
        if self.plan.web:
            log_dir = self.root / NPM_LOG_DIR
            npm_logs, gaps = discover_npm_logs(log_dir)
            primary = log_dir / "access.log"
            npm_logs.setdefault(primary, "npm")
        if gaps.get("unreadable_npm_directory") or gaps.get("uncovered_npm_access_files"):
            access_window_complete = False
        repeat_window_complete = access_window_complete
        earliest_access = min(access_cutoff, repeat_cutoff) if repeat_window else access_cutoff
        for path, source in npm_logs.items():
            if source == "npm-error":
                continue
            for line in log_lines(path, required=require_access_logs, optional=path != primary,
                                  earliest=earliest_access):
                line = line.rstrip()
                if not line:
                    continue
                access = parse_access_log(line)
                when = access.time if access else None
                if access is None and line.startswith("["):
                    when = access_log_time(line[1:].partition("]")[0])
                logged = None
                with contextlib.suppress(ValueError, OverflowError):
                    if when is not None:
                        logged = when.timestamp()
                if logged is not None and logged < earliest_access:
                    continue
                recent = logged is None or logged >= access_cutoff
                peer = peer_address(access.ip) if access else None
                if peer is None:
                    # The record could describe a successful request from any subnet.
                    if recent:
                        access_window_complete = False
                    repeat_window_complete = False
                    continue
                status = access.status
                if status is None:
                    mark_safe(str(peer), recent=False)
                    if recent:
                        hard_safe.add(ip.ip_network(peer))
                    continue
                if 200 <= status < 400:
                    mark_safe(str(peer), recent=recent)
                    continue
                if not access.redacted_format or logged is None or logged < cutoff:
                    continue
                if status == 444 and access.reason == "guard":
                    record(access.ip, "npm444")
                elif status == 400 and access.site == "fallback" and access.method == "OTHER":
                    record(access.ip, "npm400")
                elif status in (401, 403) and access.reason == "auth":
                    record(access.ip, "npm_auth")
                elif status == 451:
                    record(access.ip, "npm451")

        npm_tz = None
        with contextlib.suppress(OSError, ValueError, ZoneInfoNotFoundError):
            tz = parse_ports_env((self.ops / "ports.env").read_text()).get("TZ") if self.plan.web else None
            if tz:
                npm_tz = ZoneInfo(tz)
        for path, source in npm_logs.items():
            if source == "npm-error":
                for line in log_lines(path):
                    match = NPM_PROTOCOL_LOG.fullmatch(line.rstrip())
                    if match:
                        with contextlib.suppress(ValueError):
                            logged = datetime.strptime(match["time"], "%Y/%m/%d %H:%M:%S").replace(tzinfo=npm_tz)
                            if logged.timestamp() >= cutoff:
                                record(match["ip"], "tls")

        recent_bans = Counter()
        seen_bans = set()
        for line in log_lines("var/log/fail2ban.log", follow_symlinks=self.plan.web,
                              required=require_access_logs and not self.plan.web,
                              earliest=min(cutoff, repeat_cutoff) if repeat_window else cutoff):
            match = F2B_BAN_LOG.search(line)
            if not self.plan.web and not match and re.search(r"NOTICE\s+\[[^\]]+\]\s+(?:Restore\s+)?Ban\s", line):
                self.evidence["fail2ban"] = guard.Evidence.INCOMPLETE
            if match and (self.plan.web or match["jail"] in self.plan.jails):
                with contextlib.suppress(ValueError):
                    logged = parse_iso_utc(match["time"]).timestamp()
                    if logged >= cutoff:
                        record(match["ip"], "f2b")
                    # The recidive jail derives its bans from the same records.
                    if (repeat_window and repeat_cutoff <= logged <= now and not match["restored"]
                            and match["jail"] != "vpskit-recidive" and (addr := peer_address(match["ip"]))):
                        key = (addr, logged)
                        if key not in seen_bans:
                            seen_bans.add(key)
                            recent_bans[addr] += 1

        if self.evidence["fail2ban"] != guard.Evidence.INCOMPLETE and (self.root / "var/log/fail2ban.log").is_file():
            self.evidence["fail2ban"] = guard.Evidence.HEALTHY
        self.evidence["npmplus"] = (guard.Evidence.NOT_CONFIGURED if not self.plan.web else
                                    guard.Evidence.HEALTHY if access_window_complete and repeat_window_complete
                                    else guard.Evidence.INCOMPLETE)
        return dict(
            evidence=self.evidence,
            hard_safe_nets=hard_safe,
            active_safe_ips=active_safe,
            access_window_complete=access_window_complete,
            existing_bl=existing_bl,
            existing_bl_nets=[ip.ip_network(net) for net in existing_bl],
            events=by_ip,
            recent_bans=recent_bans,
            repeat_safe_ips=repeat_safe,
            repeat_window_complete=repeat_window_complete,
            ssh_window_complete=ssh_window_complete,
            ssh_repeat_complete=ssh_repeat_complete,
        )

    def _subnet_suggestions(self, intel, min_ips):
        if not intel["access_window_complete"]:
            return []
        events = (
            (str(addr), "fw" if tag == "fw_trap" else tag)
            for addr, counts in intel["events"].items()
            for tag, hits in counts.items()
            if tag in MALICIOUS_TAGS
            for _ in range(hits)
        )
        return suggest_blacklist_subnets(
            events,
            safe_ips=intel["hard_safe_nets"] | intel["active_safe_ips"],
            existing_blacklist=intel["existing_bl"],
            min_ips=min_ips,
            min_burst_ips=3 if min_ips <= 4 else None,
            min_burst_hits=10,
        )

    def bl_suggest(self, *, hours=24, min_ips=4, as_json=False, quiet=False):
        require(min_ips > 0, "min_ips must be positive")
        ranked = self._subnet_suggestions(self._collect_security_intel(hours=hours), min_ips)
        if quiet:
            return ranked
        if as_json:
            print(json.dumps(ranked, ensure_ascii=False))
            return ranked
        if not ranked:
            print(f"近 {hours}h 未发现满足条件且无正常访问的高危 /24 或 /64 网段。")
            return ranked
        threshold = f"同段恶意 IP ≥ {min_ips}"
        if min_ips <= 4:
            threshold += " 或 3 个 IP 累计 ≥ 10 次"
        print(f"=== 高危扫描 /24 与 /64 网段建议（近 {hours}h | {threshold}）===")
        for idx, row in enumerate(ranked, 1):
            src_desc = ", ".join(f"{k}({v})" for k, v in row["sources"].items())
            print(f"  [{idx}] {row['cidr']:<18} | {row['distinct_ips']:2d} 个恶意 IP | 命中 {row['hits']:4d} 次 | 来源: {src_desc}")
        print("提示：可在访问控制的黑名单菜单中挑选网段，也可执行 sudo vpskit --bl add <CIDR>。")
        return ranked

    def bl_suggest_ips(self, *, hours=24):
        return self._ip_suggestions(self._collect_security_intel(hours=hours))

    def _ip_suggestions(self, intel):
        if not intel["access_window_complete"]:
            return []
        excluded = [*intel["hard_safe_nets"], *intel["existing_bl_nets"]]
        tags = MALICIOUS_TAGS - {"f2b"}
        rows = []
        for addr, counts in intel["events"].items():
            if addr in intel["active_safe_ips"] or not is_global_unicast(addr) or in_networks(addr, excluded):
                continue
            malicious = sum(counts[tag] for tag in tags)
            categories = sum(counts[tag] > 0 for tag in tags)
            reason = None
            if counts["fw_trap"]:
                reason = "fw_trap"
            elif counts["ssh_intrusion"]:
                reason = "ssh_intrusion"
            elif counts["f2b"]:
                reason = "f2b"
            elif counts["npm400"] >= 2:
                reason = "npm400"
            elif counts["npm_auth"] >= 10:
                reason = "npm_auth"
            elif categories >= 2 and malicious >= 2:
                reason = "multiple"
            elif malicious >= 4:
                reason = "repeated"
            if reason:
                rows.append(dict(ip=str(addr), hits=counts.total() - counts["npm451"], reason=reason))
        return sorted(rows, key=lambda row: (-row["hits"], row["ip"]))

    def anomalies(self, *, hours=24, top=20, as_json=False):
        require(top > 0, "top must be positive")
        intel = self._collect_security_intel(hours=hours)
        by_ip = intel["events"]
        by_cat = Counter()
        ips_by_cat = defaultdict(set)
        for addr, counts in by_ip.items():
            by_cat.update(counts)
            for tag in counts:
                ips_by_cat[tag].add(addr)

        banned_kinds = {}
        with contextlib.suppress(RuntimeError, OSError, ValueError):
            for r in self.bans():
                banned_kinds.setdefault(r["ip"], set()).add(r["kind"])

        backend = "firewalld" if self.plan.firewall_backend == "firewalld" else "UFW"
        cat_labels = {
            "fw": f"{backend} 随机端口扫段",
            "fw_trap": f"{backend} 高危诱饵端口",
            "tls": "NPM 443 TLS 拒绝",
            "npm444": "NPM 444 护栏断连",
            "npm400": "NPM 400 畸形协议",
            "npm_auth": "NPM 401/403 鉴权失败",
            "npm451": "NPM 451 地区限制",
            "ssh": "SSH 协议探测",
            "ssh_intrusion": "SSH 入侵尝试",
            "reality": "s-ui Reality 扫描",
            "f2b": "Fail2ban 封禁",
        }
        ranked_ips = sorted(
            by_ip.items(),
            key=lambda kv: (-kv[1].total(), str(kv[0])),
        )[:top]
        ip_rows = []
        for addr, cats in ranked_ips:
            ip_rows.append(
                {
                    "ip": str(addr),
                    "hits": cats.total(),
                    "categories": dict(sorted(cats.items(), key=lambda x: (-x[1], x[0]))),
                    "banned": sorted(banned_kinds.get(str(addr), set())),
                    "blacklisted": in_networks(addr, intel["existing_bl_nets"]),
                    "protected": addr in intel["active_safe_ips"] or in_networks(addr, intel["hard_safe_nets"]),
                }
            )
        subnets = self._subnet_suggestions(intel, min_ips=4)
        result = {
            "hours": hours,
            "categories": dict(by_cat),
            "ip_rows": ip_rows,
            "top_ips": [x["ip"] for x in ip_rows],
            "subnets": subnets,
        }
        if as_json:
            print(json.dumps(result, ensure_ascii=False))
            return result

        print(f"=== 近 {hours} 小时异常访问统计 ===")
        if not by_cat:
            print(f"  [正常] 近 {hours} 小时内未发现异常探测或拦截记录。")
            return result

        print("  [分类汇总]")
        for key, label in cat_labels.items():
            if key in by_cat:
                print(f"    - {label:<20}: {by_cat[key]:6d} 次 | {len(ips_by_cat[key]):4d} 个独立 IP")

        print(f"\n  [高频异常来源 IP TOP {len(ip_rows)}]")
        for idx, row in enumerate(ip_rows, 1):
            detail = ", ".join(f"{k}:{v}" for k, v in row["categories"].items())
            tags = []
            if row["banned"]:
                tags.append("已封:" + "/".join(row["banned"]))
            if row["blacklisted"]:
                tags.append("黑名单")
            if row["protected"]:
                tags.append("含正常访问(保护)")
            state = f"[{' | '.join(tags)}]" if tags else "[未封禁]"
            print(f"    {idx:2d}. {row['ip']:<18} | {row['hits']:5d} 次 | {state:<22} | {detail}")

        if subnets:
            print(f"\n  [高危 /24 与 /64 网段候选（已排除含正常访问与白名单段，共 {len(subnets)} 段）]")
            for s_idx, row in enumerate(subnets[:10], 1):
                src_desc = ", ".join(f"{k}({v})" for k, v in row["sources"].items())
                tag = f"S{s_idx}."
                print(f"   {tag:>4} {row['cidr']:<18} | {row['distinct_ips']:2d} 个恶意 IP | {row['hits']:4d} 次 | {src_desc}")
        return result

    def bl_auto(self, *, hours=24, min_ips=4, days=30, max_add=20, dry_run=False, include_ips=True,
                repeat_bans=3, source=None, candidate_check=None):
        require(hours > 0 and min_ips > 0 and days >= 0 and max_add > 0 and repeat_bans >= 0,
                "invalid auto-blacklist parameters")
        require(dry_run or not (self.state / "rollback.json").exists(), "edge rolling back")
        if self.standalone:
            require(days > 0, "自动聚合网段必须设置过期时间")
            if not self.features()["auto_blacklist"] or not self.features()["blacklist"]:
                return []
        promote = include_ips and source is None and repeat_bans > 0
        repeat_window = promote or days == 0
        intel = self._collect_security_intel(hours=hours, require_access_logs=True, repeat_window=repeat_window)
        if not self.plan.web:
            require(all(intel["evidence"][key] == guard.Evidence.HEALTHY
                        for key in ("kernel", "fail2ban")), "宿主机日志不完整，跳过自动拉黑")
        if not intel["ssh_window_complete"]:
            print("WARN SSH 日志未覆盖所需回溯窗口，本轮跳过新增自动拉黑。")
        elif repeat_window and not intel["ssh_repeat_complete"]:
            print("WARN SSH 日志未覆盖 7 天回溯窗口，本轮跳过累犯永久拉黑。")
        if not intel["access_window_complete"]:
            print("WARN 访问日志回溯窗口中存在无法识别来源的记录，本轮跳过新增自动拉黑。")
        elif repeat_window and not intel["repeat_window_complete"]:
            print("WARN 7 天访问日志回溯窗口中存在无法识别来源的记录，本轮跳过累犯永久拉黑。")
        can_add = intel["ssh_window_complete"]
        if days == 0:
            can_add = can_add and intel["ssh_repeat_complete"] and intel["repeat_window_complete"]
            intel["active_safe_ips"].update(intel["repeat_safe_ips"])
        ranked = self._subnet_suggestions(intel, min_ips) if can_add else []
        if source is not None:
            ranked = [row for row in ranked if row["cidr"] == source]
            require(ranked, "source is no longer an automatic candidate")
        ranked_ips = self._ip_suggestions(intel) if include_ips and can_add else []
        path = self.sources / "source-blacklist.conf"
        raw = path.read_text() if path.exists() else (TPL / "source-blacklist.conf").read_text()
        now = time.time()
        kept = []
        pruned = 0
        existing_sources = set()
        active_nets = []
        replaceable = defaultdict(list)
        reserved = set()
        manual_nets = []
        for line in raw.splitlines():
            body, _, comment = line.partition("#")
            body_s = body.strip()
            if not body_s:
                kept.append(line)
                continue
            rec = blacklist(body_s)[0]
            if (
                rec["expiry"] is not None
                and rec["expiry"] <= now
                and comment.strip().startswith("auto-")
            ):
                pruned += 1
                continue
            existing_sources.add(rec["source"])
            if rec["expiry"] is None or rec["expiry"] > now:
                net = ip.ip_network(rec["source"])
                active_nets.append(net)
                if not comment.strip().startswith(("auto-", REPEAT_BAN_NOTE)):
                    manual_nets.append(net)
            if rec["expiry"] is not None and comment.strip().startswith("auto-ip-"):
                replaceable[rec["source"]].append(line)
            else:
                reserved.add(rec["source"])
            kept.append(line)

        exp_part = ""
        if days > 0:
            exp_str = datetime.fromtimestamp(now + days * 86400, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            exp_part = f" expires={exp_str}"

        added = []
        for row in ranked:
            cidr = row["cidr"]
            if cidr in existing_sources:
                continue
            if candidate_check is not None and not candidate_check(ip.ip_network(cidr)):
                require(source is None, "candidate overlaps a protected source")
                continue
            entry = f"{cidr}{exp_part} # auto-{hours}h({row['distinct_ips']}ips,{row['hits']}hits)"
            blacklist(entry)
            kept.append(entry)
            active_nets.append(ip.ip_network(cidr))
            added.append(entry)
            if len(added) == max_add:
                break

        subnet_count = len(added)
        promoted = 0
        replaced = set()
        if promote and intel["repeat_window_complete"] and intel["ssh_repeat_complete"]:
            excluded = [*intel["hard_safe_nets"], *manual_nets]
            for addr, count in sorted(intel["recent_bans"].items(), key=lambda item: (-item[1], item[0].version, item[0])):
                if count < repeat_bans or promoted == max_add:
                    break
                target = ip.ip_network(addr)
                if (str(target) in reserved or addr in intel["repeat_safe_ips"]
                        or not is_global_unicast(addr) or in_networks(addr, excluded)
                        or (candidate_check is not None and not candidate_check(target))):
                    continue
                entry = f"{addr} # {REPEAT_BAN_NOTE}{count})"
                replaced.update(replaceable[str(target)])
                active_nets.append(target)
                added.append(entry)
                promoted += 1
            kept = [line for line in kept if line not in replaced]
            kept.extend(added[subnet_count:])
        for row in ranked_ips:
            if len(added) - subnet_count == max_add:
                break
            addr = ip.ip_address(row["ip"])
            if str(ip.ip_network(addr)) in existing_sources or in_networks(addr, active_nets):
                continue
            if candidate_check is not None and not candidate_check(ip.ip_network(addr)):
                continue
            entry = f"{addr}{exp_part} # auto-ip-{hours}h({row['hits']}hits,{row['reason']})"
            blacklist(entry)
            kept.append(entry)
            active_nets.append(ip.ip_network(addr))
            added.append(entry)

        summary = f"{subnet_count} 个高危网段、{len(added) - subnet_count} 个单 IP（永久 {promoted} 个）"
        if dry_run:
            print(f"[dry-run] 拟自动新增 {summary}，清理过期自动条目 {pruned} 条。")
            for item in added:
                print("  +", item)
            return added

        if added or pruned:
            new_content = "\n".join(kept).rstrip() + "\n"
            recs = blacklist(new_content)
            if self.topology.exists():
                active_blacklist(recs, now, self._protected_for_blacklist(self.conf()))
            if (self.state / "enabled").exists() and not (self.state / "rollback.json").exists():
                def publish():
                    self._write_ops("source-blacklist.conf", new_content)
                    return self.sync_blacklist()

                blocks = self.policy_transaction("source-blacklist.conf", publish) if path.exists() else publish()
                print(
                    f"自动黑名单同步完成：新增 {summary}，清理过期自动项 {pruned} 条，当前内核生效 {len(blocks)} 条。"
                )
            else:
                self._write_ops("source-blacklist.conf", new_content)
                print(f"自动黑名单已更新文件：新增 {summary}，清理过期自动项 {pruned} 条。")
            for item in added:
                print("  +", item)
        else:
            print(f"近 {hours}h 无新增自动拉黑候选或过期自动条目。")
        return added

    def bl_clear_auto(self):
        path = self.sources / "source-blacklist.conf"
        if not path.exists():
            print("黑名单文件不存在，无需清理。")
            return 0
        raw = path.read_text()
        kept = []
        removed = 0
        for line in raw.splitlines():
            body, _, comment = line.partition("#")
            if body.strip() and comment.strip().startswith(("auto-", REPEAT_BAN_NOTE)):
                removed += 1
                continue
            kept.append(line)
        if not removed:
            print("当前黑名单中没有自动拉黑条目。")
            return 0
        self._write_ops("source-blacklist.conf", "\n".join(kept).rstrip() + "\n")
        if (self.state / "enabled").exists() and not (self.state / "rollback.json").exists():
            blocks = self.sync_blacklist()
            print(f"已清空 {removed} 条自动拉黑条目（保留手工黑名单，当前内核生效 {len(blocks)} 条）。")
        else:
            print(f"已清空 {removed} 条自动拉黑条目（保留手工黑名单）。")
        return removed

    def ticket(self, op, kind, addr, seconds=0, start=None, *, source="fail2ban", jail=None,
               tickets_locked=False):
        require(op in ("ban", "unban"), "invalid action")
        require(kind in self.plan.ban_kinds or (op == "unban" and kind in ("proxy", "proxy_perm")),
                "invalid action")
        require(source in ("fail2ban", "shield", "reality"), "invalid ticket source")
        if source == "reality":
            require(kind in ("proxy", "proxy_perm"), "REALITY tickets only manage proxy bans")
            require(op == "unban" or (seconds > 0 if kind == "proxy" else seconds == -1),
                    "invalid REALITY ticket duration")
        require(jail is None or (source == "fail2ban" and guard.JAILS.get(jail) == kind),
                "invalid jail for ticket kind")
        if self.standalone:
            require(source != "shield" or self.plan.shield, "unmanaged ticket source")
            require(kind in self.plan.ban_kinds or self.plan.web and op == "unban", "unmanaged ticket kind")
        protected = None
        if self.standalone and op == "ban":
            features = self.features()
            if (kind in ("portscan", "recidive") and not features[kind]
                    or jail and jail.startswith(("ufw-", "firewalld-")) and not features["portscan"]):
                return
            require(jail is None or jail in self.plan.jails, "unmanaged jail")
            protected = self._ticket_protected(self.conf())
        claim = source if jail is None else f"f2b:{jail}"
        addr = str(ip.ip_address(addr))
        context = contextlib.nullcontext() if tickets_locked else lock(self.state / "tickets.lock")
        with context:
            # Rollback preserves a frozen inventory while Fail2ban restores the old actions.
            if (self.state / "rollback.json").exists() or (
                    self.standalone and not self.offline and not (self.state / "enabled").exists()):
                return
            now = int(time.time())
            if op == "ban" and self.standalone:
                protected = self._ticket_protected(self.conf())
                if in_networks(peer_address(addr), protected):
                    return
            live = read_json(self.state / "tickets.json", {})
            key = f"{kind}/{addr}"
            slots = {slot: end for slot, end in self._ticket_slots(live, key).items()
                     if end == -1 or end > now}
            if op == "ban":
                require(seconds == -1 or seconds > 0, "invalid ticket duration")
                if kind == "proxy":
                    permanent = self._ticket_slots(live, f"proxy_perm/{addr}")
                    if any(value == -1 or value > now for value in permanent.values()):
                        return
                deadline = -1 if seconds == -1 else (start if start is not None else now) + seconds
                if source == "shield":
                    prior = slots.get(claim, 0)
                    deadline = -1 if -1 in (deadline, prior) else max(deadline, prior)
                if jail is None or deadline == -1 or deadline > now:
                    slots[claim] = deadline
            else:
                slots.pop(claim, None)
            if slots:
                live[key] = slots
            else:
                live.pop(key, None)
            self.write_ticket(kind, addr, live, now, protected=protected)
            atomic(self.state / "tickets.json", live)

    @staticmethod
    def _ticket_slots(live, key):
        value = live.get(key, {})
        return {"fail2ban": value} if isinstance(value, int) else value.copy()

    def _ticket_protected(self, c, *, resolve_ddns=True):
        dynamic = self.protected(c, allow_missing_resolv=not resolve_ddns) if not self.offline else map(ip.ip_network, c["protected"])
        if resolve_ddns:
            allowed = self._active_whitelist_nets(c, strict=True)
        else:
            cache = {}
            with contextlib.suppress(OSError, ValueError):
                cache = read_json(self.state / "ddns.json", {})
            allowed = ignore_ips(self.whitelist_text(), cache if isinstance(cache, dict) else {}, time.time())
        nets = {*PROTECTED, *dynamic, *map(ip.ip_network, allowed)}
        if not self.standalone or self.offline:
            nets.update(map(ip.ip_network, ssh_peers(run, c["ssh_tcp"], strict=not self.offline)))
        if c.get("bridge_gateway"):
            nets.add(ip.ip_network(c["bridge_gateway"]))
        return nets

    def write_ticket(self, kind, addr, live, now, *, protected=None):
        if kind in ("proxy", "proxy_perm") and not self.plan.sui:
            return
        key = f"{kind}/{addr}"
        deadlines = [0, *self._ticket_slots(live, key).values()]
        transfer = read_json(self.state / "rollback.json", {})
        residual = [int(r["expiry"]) for r in chain(read_json(self.state / "handoff.json", []),
                                                   transfer.get("bans", []))
                    if r["kind"] == kind and r["ip"] == addr]
        deadlines.extend(residual)
        expiry = -1 if -1 in deadlines else max(deadlines)
        name = f"f2b_{kind}_v{ip.ip_address(addr).version}"
        add_batch = ""
        if expiry == -1 or expiry > now:
            if protected is None and (self.standalone or residual):
                protected = self._ticket_protected(self.conf())
            if protected is None or not in_networks(peer_address(addr), protected):
                ttl = "" if expiry == -1 else f" timeout {expiry - now}s"
                add_batch = f"add element {TABLE} {name} {{ {addr}{ttl} }}\n"
        self._replace_elements([(name, addr)], add_batch)

    def replay_legacy(self, previous=(), *, resolve_ddns=True):
        with lock(self.state / "tickets.lock"):
            records = read_json(self.state / "handoff.json", [])
            transfer = read_json(self.state / "rollback.json", {}).get("bans", [])
            live = read_json(self.state / "tickets.json", {})
            keys = {(r["kind"], r["ip"]) for r in [*previous, *records, *transfer]}
            keys.update(tuple(key.split("/", 1)) for key in live)
            kinds = self.plan.ban_kinds
            keys = {(kind, addr) for kind, addr in keys if kind in kinds}
            if not keys:
                return
            protected = self._ticket_protected(self.conf(), resolve_ddns=resolve_ddns)
            now = int(time.time())
            for kind, addr in sorted(keys):
                self.write_ticket(kind, addr, live, now, protected=protected)

    def bans(self):
        result = []
        if self.offline:
            for key, claims in read_json(self.state / "tickets.json", {}).items():
                kind, addr = key.split("/", 1)
                values = [claims] if isinstance(claims, int) else list(claims.values())
                expiry = -1 if -1 in values else max(values, default=0)
                if expiry == -1 or expiry > time.time():
                    result.append(dict(kind=kind, ip=addr, expiry=expiry))
            return result
        # Mixed layouts can still be running the host-only table during Web attachment.
        existing = self.kernel_sets() if self.standalone and self.plan.web else None
        for kind in self.plan.ban_kinds:
            for v in FAMILIES:
                name = f"f2b_{kind}_v{v}"
                if existing is not None and name not in existing:
                    continue
                # Text expiry carries explicit units across nft versions.
                out = run("nft", "list", "set", "inet", "vpskit_edge", name)
                match = re.search(r"elements\s*=\s*\{([^}]*)\}", out)
                if not match:
                    continue
                for entry in match[1].split(","):
                    words = entry.split()
                    require(words, "empty dynamic element")
                    expiry = -1
                    duration = None
                    if "timeout" in words or "expires" in words:
                        require("expires" in words, "missing dynamic expiry")
                        expiry = time.time() + duration_seconds(words[words.index("expires") + 1])
                        if "timeout" in words:
                            duration = duration_seconds(words[words.index("timeout") + 1])
                    result.append(dict(kind=kind, ip=str(ip.ip_address(words[0])), expiry=expiry, duration=duration))
        return result

    def _unban_blacklist(self, addr, *, strict=False):
        path = self.sources / "source-blacklist.conf"
        if not path.exists():
            return
        addr_obj = ip.ip_address(addr)
        kept, removed, manual = [], set(), set()
        now = time.time()
        raw = path.read_text()
        blacklist(raw)
        for line in raw.splitlines():
            body, _, comment = line.partition("#")
            if body.strip():
                record = blacklist(body)[0]
                net = ip.ip_network(record["source"])
                if addr_obj in net:
                    if net.num_addresses == 1 or comment.strip().startswith("auto-"):
                        removed.add(str(net))
                        continue
                    if record["expiry"] is None or record["expiry"] > now:
                        manual.add(str(net))
            kept.append(line)
        if removed:
            self._write_ops("source-blacklist.conf", "\n".join(kept).rstrip() + "\n")
        if (removed or strict) and (self.state / "enabled").exists():
            self.sync_blacklist()
        if removed:
            print(f"已移除 {addr} 的黑名单条目：{', '.join(sorted(removed))}")
        for cidr in sorted(manual):
            print(f"WARN {addr} 仍匹配手工黑名单 {cidr}；可运行 vpskit --bl del {cidr} 或 vpskit --wl add {addr}")

    def unban(self, target, *, strict=False, publish_locked=False):
        if target == "self":
            ssh = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or "").split()
            require(ssh, "cannot determine caller IP from SSH_CONNECTION; pass an explicit IP")
            target = ssh[0].removeprefix("::ffff:")
        addr = None if target == "all" else str(ip.ip_address(target))
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with contextlib.nullcontext() if publish_locked else lock(self.state / "publish.lock"):
            self._unban_locked(addr, strict=strict)

    def _unban_locked(self, addr, *, strict, clear_blacklist=True):
        # fail2ban synchronously invokes actionunban; take tickets.lock afterwards.
        # Still clear local tickets and kernel sets if fail2ban is stopped.
        try:
            if not self.offline:
                run("fail2ban-client", "unban", "--all" if addr is None else addr)
        except RuntimeError as e:
            print(f"WARN fail2ban-client unban skipped ({e}); clearing kernel sets directly")
        if addr is not None and clear_blacklist:
            if self.ops.exists() or self.state.exists():
                try:
                    self._update_auto_unbanned(sources=(ip.ip_network(addr),))
                except (OSError, ValueError, TypeError) as error:
                    if strict:
                        raise
                    print(f"WARN {addr} 24 小时自动拉黑冷却期记录失败（{error}）")
            try:
                if strict:
                    self.policy_transaction("source-blacklist.conf", lambda: self._unban_blacklist(addr, strict=True))
                else:
                    self._unban_blacklist(addr)
            except (RuntimeError, OSError, ValueError) as error:
                if strict:
                    raise
                print(f"WARN {addr} 黑名单解封未完成（{error}）")
        with lock(self.state / "tickets.lock"):
            path = self.state / "rollback.json"
            transfer = read_json(path)
            rows = self.bans()
            records = read_json(self.state / "handoff.json", [])
            atomic(self.state / "handoff.json", [r for r in records if addr and r["ip"] != addr])
            live = read_json(self.state / "tickets.json", {})
            if addr is None:
                live = {}
            else:
                for kind in self.plan.ban_kinds:
                    live.pop(f"{kind}/{addr}", None)
            atomic(self.state / "tickets.json", live)
            strikes_path = self.state / "reality-strikes.json"
            if strikes_path.exists():
                strikes = read_json(strikes_path, {})
                if isinstance(strikes, dict):
                    if addr is None:
                        strikes = {}
                    else:
                        strikes.pop(addr, None)
                    atomic(strikes_path, strikes, 0o600)
            if transfer is not None:
                released = [r for r in transfer["bans"] if addr is None or r["ip"] == addr]
                if released:
                    transfer["bans"] = [r for r in transfer["bans"] if addr is not None and r["ip"] != addr]
                    transfer.setdefault("released", []).extend(released)
                    atomic(path, transfer)
            removals = []
            for r in rows:
                if addr is None or addr == r["ip"]:
                    name = f"f2b_{r['kind']}_v{ip.ip_address(r['ip']).version}"
                    removals.append((name, r["ip"]))
            if removals:
                self._replace_elements(removals)
            if transfer is not None:
                require(not any(addr is None or r["ip"] == addr for r in self.bans()),
                        "rollback unban: kernel readback still contains the released address")

    def legacy(self, *, include_retired=False):
        if self.plan.firewall_backend == "firewalld":
            listed = run("fail2ban-client", "status").partition("Jail list:")
            require(listed[1], "unrecognized jail list")
            active = listed[2].replace(",", " ").split()
            records = []
            retired = [name for name in guard.HOST_JAILS if name.startswith("ufw-")]
            for jail in ("sshd", *(retired if include_retired else ())):
                if jail not in active:
                    continue
                raw_actions = run("fail2ban-client", "get", jail, "actions").splitlines()
                actions = [s.strip() for s in raw_actions if s.strip() and not s.rstrip().endswith(":")]
                if jail == "sshd" and actions == ["vpskit-edge"]:
                    continue
                expected = (("firewallcmd-rich-rules", "firewallcmd-ipset", "nftables-multiport")
                            if jail == "sshd" else ("vpskit-edge",))
                require(len(actions) == 1 and actions[0] in expected, f"{jail}: unexpected legacy actions")
                raw = run("fail2ban-client", "get", jail, "banip", "--with-time")
                for r in parse_bans(raw, jail, allow_permanent=True):
                    records.append(dict(r, kind=JAILS[jail], action=actions[0], origin="legacy:" + jail))
            return records
        records = []
        for jail, kind, action in [
            ("npmplus-scan", "guard", "vpskit-ufw-docker"),
            ("sshd", "ssh", "ufw"),
        ]:
            if jail == "npmplus-scan":
                status = run("fail2ban-client", "status")
                listed = re.search(r"Jail list:\s*(.*)", status)
                require(listed, "unrecognized jail list")
                if jail not in listed[1].replace(",", " ").split():
                    require("npmplus-guard" not in listed[1], "new jails already active")
                    continue
            actions = run("fail2ban-client", "get", jail, "actions").strip().splitlines()
            require(
                [s.strip() for s in actions if s.strip() and not s.endswith(":")] == [action],
                f"{jail}: unexpected legacy actions",
            )
            raw = run("fail2ban-client", "get", jail, "banip", "--with-time")
            for r in parse_bans(raw, jail):
                records.append(dict(r, kind=kind, action=action, origin="legacy:" + jail))
        return records

    def _handoff_firewalld(self, cfg):
        path = self.state / "handoff.json"
        old = read_json(path, [])
        records = [*old, *self.legacy(include_retired=True)]
        if not records:
            return
        protected = self._ticket_protected(cfg)
        now = time.time()
        retained = {}
        for record in records:
            expiry = record["expiry"]
            if (expiry != -1 and expiry <= now) or in_networks(peer_address(record["ip"]), protected):
                continue
            key = (record["kind"], record["ip"])
            previous = retained.get(key)
            if previous is None or previous["expiry"] != -1 and (expiry == -1 or expiry > previous["expiry"]):
                retained[key] = record
        records = list(retained.values())
        atomic(path, records)
        self.replay_legacy(old)
        self.verify_handoff(records)

    def snapshot(self):
        old = read_json(self.state / "handoff.json", [])
        records = self.legacy()
        atomic(self.state / "handoff.json", records)
        self.replay_legacy(old)
        self.verify_handoff(records)
        return records

    def verify_handoff(self, records):
        if not records:
            return
        protected = self._ticket_protected(self.conf())
        current = {(r["kind"], r["ip"]): r["expiry"] for r in self.bans()}
        for r in records:
            if (r["expiry"] == -1 or r["expiry"] > time.time() + 2) and not in_networks(
                    peer_address(r["ip"]), protected):
                expires = current.get((r["kind"], r["ip"]), 0)
                require(ticket_covers(expires, r["expiry"]), "handoff TTL mismatch")

    def overlay(self, *, numbered=False):
        if not self.plan.web:
            return self.host_overlay()
        result = {self.etc / "fail2ban" / path: source.read_bytes() for path, source in FILES.items()}
        result[self.etc / "systemd/system/fail2ban.service.d/70-vpskit-edge.conf"] = (
            TPL / "systemd/fail2ban-edge.conf"
        ).read_bytes()
        if not numbered and "02-s-ui" not in self.stacks():
            result.pop(self.etc / "fail2ban/filter.d/sui-reality-scan.conf")
            jail = self.etc / "fail2ban/jail.d/99-vpskit-edge.local"
            result[jail] = re.sub(rb"(?ms)^\[sui-reality-scan\].*?(?=^\[|\Z)", b"", result[jail])
        # Append new paths after the numbered legacy backup slots.
        result[self.etc / RESCUE_DEFAULTS] = (FB / "edge-rescue-defaults.conf").read_bytes()
        return result

    @contextlib.contextmanager
    def quiet_old_jails(self):
        # Only the short commit window. Leave UFW rules in place while the old
        # actions stop (the historical web action also deletes a generic REJECT).
        # The audited exact-spec cleanup below is the sole UFW writer.
        actions = []
        try:
            existing = (
                run("fail2ban-client", "status").partition("Jail list:")[2].replace(",", " ").split()
            )
            for jail, action in [("sshd", "ufw"), ("npmplus-scan", "vpskit-ufw-docker")]:
                if jail not in existing:
                    continue
                require(
                    action in run("fail2ban-client", "get", jail, "actions").split(),
                    "unexpected legacy writer",
                )
                args = (jail, "action", action, "actionunban")
                old = run("fail2ban-client", "get", *args).strip()
                run("fail2ban-client", "set", jail, "idle", "on")
                actions.append((jail, action, old))
                run("fail2ban-client", "set", *args, "/bin/true")
            yield
        finally:
            for jail, action, old in actions:
                active = (
                    run("fail2ban-client", "status").partition("Jail list:")[2].replace(",", " ").split()
                )
                if jail in active and action in run("fail2ban-client", "get", jail, "actions").split():
                    run("fail2ban-client", "set", jail, "action", action, "actionunban", old)
                    run("fail2ban-client", "set", jail, "idle", "off")

    def migrate(self, commit):
        if self.standalone:
            if commit:
                self.publish_guard()
            else:
                self.publish_guard(preview=True)
            return
        require(not (self.state / "rollback.json").exists(), "rollback pending")
        phase = self.state / "migration.json"
        status = read_json(phase, {})
        if status.get("phase") == "active":
            return
        if status.get("phase") == "installing":
            try:
                ssh_actions = run("fail2ban-client", "get", "sshd", "actions").split()
            except RuntimeError:
                ssh_actions = []
            if "ufw" in ssh_actions:
                with self.quiet_old_jails():
                    self.snapshot()
                    self.install_jails()
            else:
                self.install_jails()
            return
        if commit:
            with self.quiet_old_jails():
                self.prepare_migration()
                self.install_jails()
        else:
            records = self.snapshot()
            print(f"已交接 {len(records)} 条活动 ticket。核验独立 canary 的新表计数后执行 --commit。")

    def prepare_migration(self):
        records = self.snapshot()
        rules = owned_rules(run("ufw", "status", "numbered"), records)
        atomic(self.state / "ufw-handoff.json", rules)
        backup = self.state / "legacy-overlay"
        backup.mkdir(mode=0o700, exist_ok=True)
        managed = self.overlay()
        for i, p in enumerate(self.overlay(numbered=True)):
            if p not in managed:
                continue
            if p.exists():
                atomic(backup / str(i), p.read_bytes())
            else:
                (backup / str(i)).unlink(missing_ok=True)
        atomic(self.state / "migration.json", {"phase": "installing", "rescue_backup": True,
                                               "numbered_proxy": True, "skip_proxy": "02-s-ui" not in self.stacks()})
        self.backup_extra_filters(read_json(self.state / "migration.json"))

    def backup_extra_filters(self, migration):
        backed = set(migration.get("extra_filter_backups", []))
        if migration.get("tls_scan_backup"):
            backed.add("npmplus-tls-scan.conf")
        for rel_dst, _, bk_name in EXTRA_FILTERS:
            if bk_name in backed:
                continue
            dst = self.etc / rel_dst
            backup = self.state / "legacy-overlay" / bk_name
            if dst.exists():
                backup.parent.mkdir(mode=0o700, exist_ok=True)
                atomic(backup, dst.read_bytes())
            else:
                backup.unlink(missing_ok=True)
            backed.add(bk_name)
        if backed != set(migration.get("extra_filter_backups", [])):
            migration["extra_filter_backups"] = sorted(backed)
            migration["tls_scan_backup"] = True
            atomic(self.state / "migration.json", migration)

    def backup_rescue_default(self, migration):
        path = self.etc / RESCUE_DEFAULTS
        slot = len(self.overlay(numbered=True)) - 1 - int(bool(migration.get("pre_proxy_backup")))
        backup = self.state / "legacy-overlay" / str(slot)
        if path.exists():
            backup.parent.mkdir(mode=0o700, exist_ok=True)
            atomic(backup, path.read_bytes())
        else:
            backup.unlink(missing_ok=True)
        migration["rescue_backup"] = True
        atomic(self.state / "migration.json", migration)

    def _fail2ban_whitelist_content(self, geo=None, *, update_cache=True, candidate=None):
        if geo is None or self.root == Path("/"):
            c = candidate if candidate is not None else self.conf()
        if geo is None:
            geo, _, cache = memberships(
                whitelist((self.sources / "source-whitelist.conf").read_text()),
                read_json(self.state / "ddns.json", {}), time.time(), c.get("bridge_gateway"),
                split=False, all_sources=True,
            )
            if update_cache:
                atomic(self.state / "ddns.json", cache)
        protected = set(geo)
        if self.root == Path("/"):
            protected.update(map(str, self._protected_for_blacklist(c)))
            if c.get("bridge_gateway"):
                protected.add(str(ip.ip_network(c["bridge_gateway"])))
            protected.update(map(str, map(ip.ip_network, ssh_peers(run, c["ssh_tcp"]))))
        return ("[DEFAULT]\nvpskit_whitelist_ips = " + " ".join(sorted(protected)) + "\n").encode()

    def _sync_fail2ban_whitelist(self, geo):
        if read_json(self.state / "migration.json", {}).get("phase") != "active":
            return
        path = self.etc / WHITELIST_DEFAULTS
        raw = self._fail2ban_whitelist_content(geo)
        previous = path.read_bytes() if path.exists() else None
        if previous == raw:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic(path, raw, 0o644)
        reloading = False
        try:
            self._restore_contexts([path])
            run("fail2ban-client", "-t")
            reloading = True
            run("fail2ban-client", "reload")
        except Exception:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                atomic(path, previous, 0o644)
                self._restore_contexts([path])
            if reloading:
                run("fail2ban-client", "reload")
            raise

    def _fail2ban_overlay(self, *, upgrade=False, update_cache=True, candidate=None):
        overlay = self.overlay()
        if upgrade and self.plan.web:
            changed = {self.etc / RESCUE_DEFAULTS}
            for name in ("action.d/vpskit-edge.conf", "filter.d/npmplus-guard.conf", "filter.d/npmplus-auth-scan.conf",
                         "filter.d/sui-reality-scan.conf", "jail.d/99-vpskit-edge.local"):
                changed.add(self.etc / "fail2ban" / name)
            overlay = {p: raw for p, raw in overlay.items() if p in changed}
        # Generated state is deliberately outside overlay()'s numbered backup slots.
        # Install it in the same validated transaction as the jail configuration.
        overlay[self.etc / WHITELIST_DEFAULTS] = self._fail2ban_whitelist_content(
            update_cache=update_cache, candidate=candidate)
        for rel_dst, tpl_name, _ in EXTRA_FILTERS if self.plan.web else ():
            overlay[self.etc / rel_dst] = (FB / tpl_name).read_bytes()
        return overlay

    def _sync_fail2ban_overlay(self, *, upgrade=False, overlay=None):
        """Install managed configuration and verify the live jail bindings."""
        if overlay is None:
            overlay = self._fail2ban_overlay(upgrade=upgrade)
        previous = {}
        reloading = False
        restarted = False

        def _verify_jails(attempts):
            for i in range(attempts):
                try:
                    for jail in self.jails():
                        if self.plan.firewall_backend == "firewalld":
                            run("fail2ban-client", "status", jail)
                        require(
                            "vpskit-edge" in run("fail2ban-client", "get", jail, "actions"),
                            f"{jail} did not switch",
                        )
                    return
                except (RuntimeError, ValueError):
                    if i == attempts - 1:
                        raise
                    time.sleep(0.4)

        try:
            for p, raw in overlay.items():
                if upgrade:
                    previous[p] = p.read_bytes() if p.exists() else None
                p.parent.mkdir(parents=True, exist_ok=True)
                atomic(p, raw, 0o644)
            self._restore_contexts(overlay)
            if "vpskit-recidive" in self.plan.jails and not self.offline:
                f2b_log = self.etc.parent / "var/log/fail2ban.log"
                if not f2b_log.exists() and not f2b_log.is_symlink():
                    f2b_log.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                    fd = os.open(f2b_log, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o640)
                    try:
                        os.fchmod(fd, 0o640)
                    finally:
                        os.close(fd)
            run("fail2ban-client", "-t")
            if upgrade:
                reloading = True
                try:
                    run("fail2ban-client", "reload")
                except RuntimeError:
                    try:
                        run("systemctl", "is-active", "fail2ban")
                    except RuntimeError:
                        # cloud-sg skips legacy fail2ban setup, so fail2ban may be
                        # installed but inactive on first Guard initialization.
                        reloading = False
                        restarted = True
                        run("systemctl", "daemon-reload")
                        run("systemctl", "enable", "--now", "fail2ban")
                        _verify_jails(25)
                    else:
                        raise
                else:
                    try:
                        _verify_jails(5)
                    except ValueError:
                        # Fail2ban 1.0.2 can leave a jail without actions after a reload.
                        restarted = True
                        run("systemctl", "restart", "fail2ban")
                        _verify_jails(25)
            else:
                run("systemctl", "daemon-reload")
                run("systemctl", "restart", "fail2ban")
                _verify_jails(25)
        except Exception:
            for p, raw in previous.items():
                if raw is None:
                    p.unlink(missing_ok=True)
                else:
                    atomic(p, raw, 0o644)
            self._restore_contexts([p for p, raw in previous.items() if raw is not None])
            if restarted:
                run("systemctl", "restart", "fail2ban")
            elif reloading:
                run("fail2ban-client", "reload")
            raise

    def _preflight_nginx_upgrade(self, site, active, guard=None):
        with tempfile.TemporaryDirectory(prefix=".upgrade-", dir=self.ng) as work:
            work = Path(work)
            work.chmod(0o755)
            if guard is not None:
                atomic(work / "shield-guard.conf", guard, 0o644)
                site += ("\nserver { listen 127.0.0.1:65535; server_name vpskit-upgrade.invalid; "
                         f"include {MOUNT}/{work.name}/shield-guard.conf; }}\n")
            atomic(work / "http-base.conf", site, 0o644)
            main = run("docker", "exec", "npmplus", "cat", NPM_MAIN_CONF)
            include = f"include {MOUNT}/http-base.conf;"
            main, count = re.subn(r"(?m)^([ \t]*)" + re.escape(include),
                                  rf"\g<1>include {MOUNT}/{work.name}/http-base.conf;", main)
            require(count == 1, "NPMplus managed http-base.conf include missing or ambiguous")
            if active:
                main = access_log_candidate(main, True)
            staged = run("docker", "exec", "npmplus", "mktemp", NPM_MAIN_CONF + ".vpskit-upgrade.XXXXXXXX").strip()
            require(re.fullmatch(re.escape(NPM_MAIN_CONF) + r"\.vpskit-upgrade\.[a-zA-Z0-9]{8}", staged),
                    "invalid NPMplus candidate path")
            try:
                run("docker", "exec", "npmplus", "cp", "-p", NPM_MAIN_CONF, staged)
                run("docker", "exec", "-i", "npmplus", "tee", staged, data=main)
                npm_nginx("-t", "-c", staged)
            finally:
                run("docker", "exec", "npmplus", "rm", "-f", staged)

    def _preflight_upgrade(self, rules, delta, site, overlay, units, npm_files, active, nginx_guard):
        if not self.offline and self.plan.firewall_backend == "firewalld":
            guard.firewalld_log_denied(run)
            run("journalctl", "-k", "-n", "1", "--no-pager")
            run("fail2ban-client", "ping")
        if site is not None:
            require(rules.strip() and site.strip() and not re.search(r"__[A-Z_]+__", rules + site),
                    "incomplete nft or Nginx template")
            self._nft(f"delete table {TABLE}\n{rules}", check=True)
        if delta:
            self._nft(delta, check=True)
        # Preserve the existing distro config and local jails in the candidate.
        with tempfile.TemporaryDirectory(prefix="vpskit-edge-check-") as tmp:
            tmp = Path(tmp)
            fb = tmp / "fail2ban"
            if (self.etc / "fail2ban").is_dir():
                shutil.copytree(self.etc / "fail2ban", fb, symlinks=True)
            else:
                fb.mkdir()
            for path, raw in overlay.items():
                require(raw.strip(), f"empty Fail2ban template: {path.name}")
                ini = configparser.RawConfigParser(strict=False)
                ini.read_string(raw.decode())
                relative = path.relative_to(self.etc / "fail2ban")
                if relative.parts[0] == "filter.d":
                    require(ini.get("Definition", "failregex", fallback="").strip(),
                            f"missing failregex: {path.name}")
                elif relative.parts[0] == "action.d":
                    require(all(ini.get("Definition", key, fallback="").strip()
                                for key in ("actionban", "actionunban")), f"incomplete action: {path.name}")
                elif path.name == "99-vpskit-edge.local":
                    require(all(jail in ini
                                and ini.getboolean(jail, "enabled", fallback=False)
                                and ini.get(jail, "action", fallback="").startswith("vpskit-edge[")
                                for jail in self.jails()), "candidate is missing managed Fail2ban jails or actions")
                else:
                    require("vpskit_whitelist_ips" in ini.defaults(),
                            f"incomplete Fail2ban whitelist defaults: {path.name}")
                candidate = fb / relative
                # Never follow a copied symlink when writing the shadow tree.
                require(not any(p.is_symlink() for p in candidate.parents if p.is_relative_to(fb)),
                        f"unexpected Fail2ban candidate directory: {candidate.parent.name}")
                candidate.parent.mkdir(parents=True, exist_ok=True)
                atomic(candidate, raw, 0o644)
            if npm_files is not None:
                require(npm_files["Dockerfile"].strip() and npm_files["patch-logging.sh"].strip(),
                        "incomplete NPMplus build templates")
                run("sh", "-n", data=npm_files["patch-logging.sh"].decode())
            for name, raw in units.items():
                ini = configparser.RawConfigParser()
                ini.read_string(raw.decode())
                kind = name.rsplit(".", 1)[1].title()
                require(kind in ini and len(ini[kind]), f"incomplete systemd unit: {name}")
                atomic(tmp / name, raw, 0o644)
            if self.root == Path("/"):
                run("fail2ban-client", "-c", str(fb), "-t")
                run("systemd-analyze", "verify", *(str(tmp / name) for name in units))
                if site is not None:
                    self._preflight_nginx_upgrade(site, active, nginx_guard)

    def upgrade_runtime(self, *, preflight=None, finish=None, shield_generation=None):
        """Validate every candidate, then publish under the CLI's publication lock."""
        if not self.plan.web:
            return self.publish_guard()
        if self.standalone and self.offline:
            updated = self.stack_defaults(self.conf())
            atomic(self.topology, updated)
            atomic(self.ng / "http-base.conf", site_http(updated, self.shield_host()), 0o644)
            self.publish_guard()
            if finish:
                finish(updated)
            return
        if self.standalone:
            features = guard.probe_nft_features(run)
            missing = [name for name in guard.REQUIRED_NFT_FEATURES if not features.get(name)]
            require(not missing, "缺少 nft 功能 " + ", ".join(missing))
            require(not self._web_policy_pending(),
                    "请先启动 npmplus、核验日志并准备 Country.mmdb，再执行 --edge-migrate --commit")
        journal_path = self.state / "upgrade.json"
        step = "读取配置并生成候选文件"
        recorded = False
        try:
            previous = read_json(journal_path, {})
            require(isinstance(previous, dict), "invalid edge upgrade journal")
            c = self.conf()
            include_shield = self.shield_enabled()
            updated = self.stack_defaults(c)
            rules = firewall(updated, plan=self.plan if self.standalone else None)
            snapshot = self.firewall_snapshot(c, rules)
            phase = self.state / "migration.json"
            migration = read_json(phase, {})
            active = migration.get("phase") == "active"
            site = site_http(updated, self.shield_host())
            old_site = (self.ng / "http-base.conf").read_text()
            before = self.configured_site_http(c, old_site)
            require(old_site in (before, site, legacy_site_http(before)),
                    "http-base.conf differs from edge.json")
            # Terse output omits elements, including potentially large DROP lists.
            objects = json.loads(run("nft", "-j", "-t", "list", "table", "inet", "vpskit_edge"))["nftables"]
            sets = {obj["set"]["name"] for obj in objects if "set" in obj}
            commands = []
            if set(c["admin_tcp"]) != set(updated["admin_tcp"]):
                commands.append(replacement("admin_tcp", list(map(str, updated["admin_tcp"]))).strip())
            for v in FAMILIES:
                for set_prefix, flags, rule_fn in (
                    ("f2b_proxy", "flags timeout;", proxy_drop_rules),
                    ("f2b_portscan", "flags timeout;", portscan_drop_rules),
                    ("f2b_recidive", "flags timeout;", recidive_drop_rules),
                    ("manual_block", "flags interval; auto-merge;", manual_block_drop_rules),
                ):
                    if set_prefix == "f2b_proxy" and "02-s-ui" not in self.stacks():
                        continue
                    name = f"{set_prefix}_v{v}"
                    if name not in sets:
                        commands.append(f"add set {TABLE} {name} {{ type ipv{v}_addr; {flags} }}")
                        commands.extend(f"add rule {TABLE} prerouting {rule}" for rule in rule_fn(v))
            if "02-s-ui" not in self.stacks() and sets & {"f2b_proxy_v4", "f2b_proxy_v6"}:
                # Only detach references to the retired sets in our own prerouting chain.
                chain = json.loads(run("nft", "-j", "-a", "list", "chain", "inet", "vpskit_edge", "prerouting"))
                for entry in chain["nftables"]:
                    rule = entry.get("rule", {})
                    if re.search(r'"@f2b_proxy_v[46]"', json.dumps(rule.get("expr"))):
                        commands.append(f"delete rule {TABLE} prerouting handle {int(rule['handle'])}")
                for name in sorted(sets & {"f2b_proxy_v4", "f2b_proxy_v6"}):
                    commands.append(f"delete set {TABLE} {name}")
            delta = "\n".join(commands)
            overlay = self._fail2ban_overlay(upgrade=True, update_cache=False)
            units = {name: (TPL / "systemd" / name).read_bytes() for name in SYNC_UNITS}
            npm_files = {name: (TPL / "npmplus" / name).read_bytes() for name in ("Dockerfile", "patch-logging.sh")}
            bl_path = self.sources / "source-blacklist.conf"
            bl_template = None
            if not bl_path.exists():
                bl_template = (TPL / bl_path.name).read_text()
            blacklist(bl_template if bl_template is not None else bl_path.read_text())
            shield_guard = None
            if include_shield and preflight:
                step = "Shield 发布文件与网关预检"
                shield_guard = preflight(updated)
            step = "nftables、Nginx、Fail2ban 与 systemd 候选预检"
            self._preflight_upgrade(rules, delta, site, overlay, units, npm_files, active, shield_guard)

            # Keep the first generation across retries after a partial publication.
            before = previous.get("before") if previous.get("status") in ("running", "failed") else None
            if before is None:
                current = self.ng / "current"
                before = {
                    "config": sha((self.ops / "edge.json").read_bytes()),
                    "firewall": sha(snapshot.encode()),
                    "policy": read_json(self.web_state / "policy.json", {}).get("version"),
                    "nginx": str(current.readlink()) if current.is_symlink() else None,
                    "shield": shield_generation,
                }
            journal = {"status": "running", "before": before, "started": int(time.time())}

            def record(label):
                nonlocal step, recorded
                step = label
                atomic(journal_path, dict(journal, step=step))
                recorded = True

            record("备份迁移配置")
            if self.standalone:
                guard.save_originals(self.state, self.root, overlay)
            if active and not self.standalone and "02-s-ui" in self.stacks() and migration.get("skip_proxy"):
                proxy = self.etc / "fail2ban/filter.d/sui-reality-scan.conf"
                slot = list(self.overlay(numbered=True)).index(proxy)
                backup = self.state / "legacy-overlay" / str(slot)
                if proxy.exists():
                    atomic(backup, proxy.read_bytes())
                else:
                    backup.unlink(missing_ok=True)
                migration["skip_proxy"] = False
                atomic(phase, migration)
            if (active and not self.standalone and "02-s-ui" in self.stacks() and "set f2b_proxy_v4 " not in snapshot
                    and not migration.get("numbered_proxy") and not migration.get("pre_proxy_backup")):
                # Pre-proxy migrations numbered their backups before the new filter existed.
                # Keep those slots and save the newly managed filter separately.
                proxy = self.etc / "fail2ban/filter.d/sui-reality-scan.conf"
                extra = self.state / "legacy-overlay/sui-reality-scan.conf"
                if proxy.exists():
                    extra.parent.mkdir(mode=0o700, exist_ok=True)
                    atomic(extra, proxy.read_bytes())
                else:
                    extra.unlink(missing_ok=True)
                migration["pre_proxy_backup"] = True
                atomic(phase, migration)
            if active and not self.standalone:
                if not migration.get("rescue_backup"):
                    self.backup_rescue_default(migration)
                self.backup_extra_filters(migration)
            record("发布 nftables 增量与启动规则")
            if delta:
                self._nft(delta)
            if bl_template is not None:
                self._write_ops(bl_path.name, bl_template)
            atomic(self.paths.nft, rules)

            record("发布 Nginx 站点与构建配置")
            build = self.base / "npmplus-build"
            build.mkdir(exist_ok=True)
            for name, raw in npm_files.items():
                atomic(build / name, raw, 0o755 if name.endswith(".sh") else 0o644)
            atomic(self.base / "npmplus.logrotate", (TPL / "logrotate/npmplus").read_bytes())
            try:
                self.publish_sites(c, updated, candidate=(old_site, site))
            except Exception:
                # A retry validates the on-disk snapshot against the old edge.json.
                atomic(self.paths.nft, snapshot)
                raise
            db = read_json(self.web_state / "policy.json", {}).get("mmdb", "").removeprefix("country-")
            if re.fullmatch(r"[a-f0-9]{64}\.mmdb", db) and (self.databases / db).is_file():
                switch_link(self.databases / "current.mmdb", db)
            if active:
                record("切换 Fail2ban")
                self._sync_fail2ban_overlay(upgrade=True, overlay=overlay)
                if "02-s-ui" not in self.stacks() and not migration.get("skip_proxy"):
                    proxy = self.etc / "fail2ban/filter.d/sui-reality-scan.conf"
                    if proxy.is_file() and proxy.read_bytes() == FILES["filter.d/sui-reality-scan.conf"].read_bytes():
                        proxy.unlink()
                if self.root == Path("/"):
                    record("切换 NPMplus 日志格式")
                    switch_access_log(True)
            if finish:
                record("发布 Shield 与管理栈配置" if include_shield else "发布管理栈配置")
                finish(updated)
            record("安装定时器单元")
            unit_dst = self.etc / "systemd/system"
            unit_dst.mkdir(parents=True, exist_ok=True)
            for name, raw in units.items():
                atomic(unit_dst / name, raw, 0o644)
            if self.root == Path("/"):
                record("重新加载 systemd 单元")
                run("systemctl", "daemon-reload")
                for timer in SYNC_TIMERS:
                    record(f"启用并验证 {timer}")
                    run("systemctl", "enable", "--now", timer)
                    run("systemctl", "restart", timer)
                    run("systemctl", "is-active", "--quiet", timer)
            self._sync_blacklist_best_effort(updated)
            atomic(journal_path, dict(journal, status="complete", step="完成"))
        except (OSError, ValueError, KeyError, RuntimeError, TypeError) as error:
            if recorded:
                with contextlib.suppress(OSError):
                    atomic(journal_path, dict(journal, status="failed", step=step, error=str(error)))
                raise RuntimeError(
                    f"边缘升级在「{step}」失败: {error}。进度和升级前代次记录于 {journal_path}。"
                    "修复故障后重跑 sudo vpskit --edge-upgrade 续跑，或执行 sudo vpskit --edge-rollback 回到旧防护。"
                ) from error
            raise RuntimeError(f"边缘升级预检「{step}」失败: {error}。本次尚未发布。") from error
        if not active:
            print("已更新封禁集合。执行 --edge-migrate --commit 后，Fail2ban 将接入新规则。")
        if self.root == Path("/"):
            with contextlib.suppress(RuntimeError, OSError):
                launch_sh = run("docker", "exec", "npmplus", "cat", "/usr/local/bin/launch.sh")
                if "vpskit-edge-active.sock" not in launch_sh:
                    print("提示：检测到当前 npmplus 镜像尚未内置 socket 防残留补丁，建议执行 sudo vpskit --npm-repair --rebuild。")

    def install_jails(self, *, overlay=None):
        if self.standalone:
            self._sync_fail2ban_overlay(upgrade=True, overlay=overlay)
            if self.plan.firewall_backend == "firewalld":
                self.verify_handoff(read_json(self.state / "handoff.json", []))
            return
        migration = read_json(self.state / "migration.json", {})
        if not migration.get("rescue_backup"):
            self.backup_rescue_default(migration)
        self.backup_extra_filters(migration)
        self._sync_fail2ban_overlay()
        self._sync_blacklist_best_effort(self.conf())
        self.replay_legacy()
        self.verify_handoff(read_json(self.state / "handoff.json", []))
        # Old actions can already have withdrawn their own rules on restart.
        # Use exact specs still present, never a stale numbered-rule index.
        candidates = read_json(self.state / "ufw-handoff.json", [])
        still = owned_rules(run("ufw", "status", "numbered"), read_json(self.state / "handoff.json", []))
        for rule in candidates:
            if rule in still:
                run("ufw", *rule)
        atomic(self.state / "migration.json", dict(migration, phase="active"))

    def rollback(self, finish, force):
        if self.standalone:
            return self.rollback_guard(finish, force)
        path = self.state / "rollback.json"
        errors = []

        def step(fn):
            try:
                return fn()
            except Exception as e:
                if not force:
                    raise
                errors.append(str(e))

        for name in ["whitelist", "drop"]:
            step(lambda: run("systemctl", "disable", "--now", f"vpskit-{name}-sync.timer"))
            if force:
                step(lambda: run("systemctl", "stop", f"vpskit-{name}-sync.service"))
        if (self.etc / "systemd/system/vpskit-cn-sync.timer").exists():
            step(lambda: run("systemctl", "disable", "--now", "vpskit-cn-sync.timer"))
            if force:
                step(lambda: run("systemctl", "stop", "vpskit-cn-sync.service"))
        if (self.etc / "systemd/system/vpskit-blacklist-auto.timer").exists():
            step(lambda: run("systemctl", "disable", "--now", "vpskit-blacklist-auto.timer"))
            if force:
                step(lambda: run("systemctl", "stop", "vpskit-blacklist-auto.service"))
        # CLI syncs share publish.lock and check rollback.json after acquiring it.
        with lock(self.state / "tickets.lock", emergency=force):
            if not path.exists():
                rows = step(self.bans)
                atomic(
                    path, {"bans": rows or [], "time": int(time.time()), "inventory_ok": rows is not None}
                )
        inventory = step(lambda: read_json(path)) or {}
        rows = inventory.get("bans", [])
        if force and not isinstance(rows, list):
            rows = []
            errors.append("rollback inventory unreadable")
        now = time.time()
        print("回滚交接清单（kind IP 剩余秒；-1 永久）", flush=True)
        for row in rows:
            if row["expiry"] == -1 or row["expiry"] > now:
                print(
                    row["kind"],
                    row["ip"],
                    -1 if row["expiry"] == -1 else int(row["expiry"] - now),
                    flush=True,
                )

        def restore_files():
            (self.etc / WHITELIST_DEFAULTS).unlink(missing_ok=True)
            phase = self.state / "migration.json"
            if phase.exists():
                backup = self.state / "legacy-overlay"
                require(backup.is_dir(), "missing legacy overlay backup")
                paths = list(self.overlay(numbered=True))
                backups = {}
                migration = read_json(phase)
                if not migration.get("rescue_backup"):
                    paths.remove(self.etc / RESCUE_DEFAULTS)
                if migration.get("pre_proxy_backup"):
                    proxy = self.etc / "fail2ban/filter.d/sui-reality-scan.conf"
                    paths.remove(proxy)
                    backups[proxy] = backup / "sui-reality-scan.conf"
                for rel_dst, _, bk_name in EXTRA_FILTERS:
                    backups[self.etc / rel_dst] = backup / bk_name
                backups.update({p: backup / str(i) for i, p in enumerate(paths)})
                if migration.get("skip_proxy"):
                    backups.pop(self.etc / "fail2ban/filter.d/sui-reality-scan.conf", None)
                for p, old in backups.items():
                    if old.exists():
                        atomic(p, old.read_bytes(), 0o644)
                    else:
                        p.unlink(missing_ok=True)
                run("systemctl", "daemon-reload")
                run("fail2ban-client", "-t")
                run("systemctl", "restart", "fail2ban")
                phase.unlink()

        migration = (self.state / "migration.json").exists()
        link = self.ng / "current"
        detach = link.is_symlink() and link.resolve().name != BOOT

        def proxy_running():
            names = run("docker", "ps", "--filter", "name=^/npmplus$", "--format", "{{.Names}}")
            return "npmplus" in names.splitlines()

        def while_proxy_running(action):
            if self.root != Path("/"):
                return action()
            if proxy_running():
                try:
                    return action()
                except (RuntimeError, OSError):
                    if proxy_running():
                        raise
            print("WARN npmplus 容器未运行，跳过容器内日志格式恢复或 Nginx 重载。", file=sys.stderr)

        def reload_nginx():
            npm_nginx("-t")
            npm_nginx("-s", "reload")

        def detach_region():
            before = os.readlink(link)
            switch_link(link, BOOT)
            try:
                while_proxy_running(reload_nginx)
            except Exception:
                switch_link(link, before)
                raise

        def detach_shield_origin():
            host = host_manifest.resolve_host(self.root)
            if host["mode"] == "managed" and not host["capabilities"]["shield"]:
                return
            base = self.ng / "http-base.conf"
            if not base.is_file() or self.shield_host():
                return
            previous = base.read_text()
            if not previous.startswith("# VPSKit Shield origin host: "):
                return
            c = self.conf()
            expected = self.configured_site_http(c, previous)
            require(previous == expected, "http-base.conf differs from edge.json")
            atomic(base, site_http(c), 0o644)
            try:
                while_proxy_running(reload_nginx)
            except Exception:
                atomic(base, previous, 0o644)
                raise

        if detach:
            step(detach_region)
        if migration and self.root == Path("/"):
            step(lambda: while_proxy_running(lambda: switch_access_log(False)))
        step(restore_files)
        if force and not (self.state / "legacy-overlay").is_dir():
            step(lambda: (self.etc / WHITELIST_DEFAULTS).unlink(missing_ok=True))
            for rel_dst, _, _ in EXTRA_FILTERS:
                step(lambda p=self.etc / rel_dst: p.unlink(missing_ok=True))
            for p, content in self.overlay().items():
                if p.is_file() and p.read_bytes() == content:
                    p.unlink()
            step(lambda: run("systemctl", "daemon-reload"))
            step(lambda: run("systemctl", "restart", "fail2ban"))
        # Emergency cleanup also works when migration state/backups were lost.
        dropin = self.etc / "systemd/system/fail2ban.service.d/70-vpskit-edge.conf"
        if dropin.exists() and dropin.read_bytes() == (TPL / "systemd/fail2ban-edge.conf").read_bytes():
            dropin.unlink()
            step(lambda: run("systemctl", "daemon-reload"))
        if not (finish or force):
            print("新表仍在。按清单在旧 jail 核对/接管后，用 --finish 卸表。")
            return

        def verify():
            pending = [r for r in rows if r["expiry"] == -1 or r["expiry"] > time.time()]
            permanent = sorted({r["ip"] for r in pending if r["expiry"] == -1})
            if permanent:
                commands = "；".join(f"vpskit --edge-unban {addr}" for addr in permanent)
                raise ValueError(f"永久票据仍待解除：{commands}。确认旧侧已接管后也可使用 vpskit --edge-rollback --force。")
            if not pending:
                return
            legacy = self.legacy()
            actual = {(r["kind"], r["ip"]): r["expiry"] for r in legacy}
            ufw_rules = owned_rules(run("ufw", "status", "numbered"), legacy)
            for r in pending:
                k = "ssh" if r["kind"] == "ssh" else "guard"
                deadline = actual.get((k, r["ip"]), 0)
                require(
                    deadline == -1 or deadline >= int(r["expiry"]) - 2,
                    "old jail coverage/expiry incomplete",
                )
                require(
                    all(rule in ufw_rules for rule in rule_specs(k, r["ip"])),
                    "old UFW coverage incomplete",
                )

        step(verify)
        step(detach_shield_origin)
        step(lambda: run("systemctl", "disable", "--now", "vpskit-edge-nft.service"))
        if force:
            self._destroy_table()
        elif table_exists():
            self._nft("delete table " + TABLE)
        (self.state / "enabled").unlink(missing_ok=True)
        for name in (
            "handoff.json",
            "tickets.json",
            "auto-unbanned.json",
            "migration.json",
            "policy.json",
            "publish.json",
            "upgrade.json",
            "restoring",
        ):
            (self.state / name).unlink(missing_ok=True)
        atomic(self.state / "last-rollback.json", dict(inventory, warnings=errors))
        path.unlink()
        if errors:
            print("强制卸表后的待核验项：", *errors, sep="\n")

    def check_logs(self, full_coverage=True):
        # Keep the full dump in memory; the Advanced sections may contain keys.
        text = npm_nginx("-T")
        require(
            any(re.search(r"(?m)^\s*log_format alog '" + re.escape(fmt) + r"';", text)
                for fmt in (LEGACY_FORMAT, SERVICE_FORMAT)),
            "unexpected alog format",
        )
        directives = re.findall(r"(?m)^\s*access_log\s+([^;]+);", text)
        require("/data/nginx/logs/access.log alog" in directives, "missing parent security access_log")
        for rule in directives:
            target = rule.split()[0]
            if target.startswith("/data/nginx/logs/") and target.endswith("access.log"):
                require(rule.endswith(" alog"), "unsafe format in jail input")
        print(
            "HTTP alog verified"
            + ("; verify per-site inheritance with fresh events" if full_coverage else "")
        )
        seen = set()
        gateway = self.conf()["bridge_gateway"]
        log_dir = self.root / NPM_LOG_DIR
        npm_logs, gaps = discover_npm_logs(log_dir)
        require("missing_npm_access_log" not in gaps, "missing access.log")
        for path, source in npm_logs.items():
            if source == "npm-error" or path.is_symlink() or not path.is_file():
                continue
            for line in run("tail", "-n", "2000", str(path)).splitlines():
                access = parse_access_log(line)
                if not access or not access.redacted_format or access.time is None or access.status is None:
                    continue  # Files can still contain records from before C2.
                require(access.ip != gateway, "桥网关 .1 被记为客户端；暂停该族入口")
                seen.add(access.site)
        if full_coverage:
            expected = {"api", "sub", "status", "admin", "fallback"}
            if self.selected_stacks() is not None:
                expected = registry.expected_log_roles(self.stacks(), self.site_inventory(self.conf()))
            missing = expected - seen
            require(not missing, "missing recent safe log classes: " + ", ".join(sorted(missing)))
            print("日志覆盖已观测", ", ".join(sorted(seen)))

    def audit_isolation(self):
        require((self.ng.stat().st_mode & 0o777) == 0o755, "nginx runtime dir mode != 0755")
        for d in (self.state, self.nftdir):
            require((d.stat().st_mode & 0o777) == 0o700, f"{d.name} dir mode != 0700")
        private_files = ("source-whitelist.conf", "source-blacklist.conf", "geo-deny-countries.conf", "edge.json", "Country.mmdb")
        for name in private_files:
            p = self._policy_path(name)
            if not p.exists():
                continue
            require(not p.is_symlink() and p.is_file(), f"{name}: must be regular file")
            st = p.stat()
            require((st.st_mode & 0o777) == 0o600, f"{name}: mode != 0600")
            if self.root == Path("/"):
                require(st.st_uid == 0 and st.st_gid == 0, f"{name}: owner != root:root")
        logdir = self.root / "srv/logs/npmplus"
        if logdir.exists():
            require((logdir.stat().st_mode & 0o022) == 0, "npmplus log dir writable by group/others")
        forbidden = tuple(
            str((self.ops / rel).resolve())
            for rel in (
                *private_files,
                "nginx-snippets",
                "edge-runtime/state",
                "edge-runtime/nft",
            )
        )
        containers = run("docker", "ps", "--format", "{{.Names}}").splitlines()
        require("npmplus" in containers, "npmplus container not running")
        active_policy = (self.ng / "current").resolve().name != BOOT
        for cname in containers:
            mounts = json.loads(run("docker", "inspect", "--format", "{{json .Mounts}}", cname)) or []
            by_dest = {}
            for m in mounts:
                src = str(Path(m["Source"]).resolve()) if m.get("Source") else ""
                if src:
                    prefix = src.rstrip("/") + "/"
                    for bad in forbidden:
                        require(
                            src != bad and not src.startswith(bad + "/") and not bad.startswith(prefix),
                            f"{cname} mounts private host path {bad}",
                        )
                by_dest[m.get("Destination")] = m
            if cname == "npmplus":
                edge_m = by_dest.get(MOUNT)
                require(
                    edge_m
                    and edge_m.get("RW") is False
                    and Path(edge_m.get("Source", "")).resolve() == self.ng.resolve(),
                    "npmplus missing read-only /etc/vpskit-edge mount",
                )
                if active_policy:
                    geo_m = by_dest.get(MMDB_MOUNT)
                    require(
                        geo_m
                        and geo_m.get("RW") is False
                        and Path(geo_m.get("Source", "")).resolve() == self.databases.resolve(),
                        f"npmplus missing read-only {MMDB_MOUNT} mount",
                    )

    def check_ports(self, running=False):
        c = self.conf()
        admin = set(c["admin_tcp"])
        if running:
            require(set(elements("admin_tcp")) == admin, "kernel admin port set mismatch")
        containers = run("docker", "ps", "--format", "{{.Names}}").splitlines()
        for name in containers:
            ports = (
                json.loads(run("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name))
                or {}
            )
            for target, bindings in ports.items():
                for bind in bindings or []:
                    addr = ip.ip_address(bind["HostIp"])
                    port = int(bind["HostPort"])
                    print(name, target, addr, port)
                    check_binding(name, target, addr)
                    if name in ("subboost-db", "subboost-cron"):
                        raise ValueError(f"{name} must not publish host ports")
                    if name in ("subboost", "vaultwarden"):
                        require(addr.is_loopback, f"{name} must publish only on loopback")
                    internal = name in (
                        "cpa",
                        "cpa-keeper",
                        "dockge",
                        "filebrowser",
                        "komari",
                        "warp",
                    ) or (name, target) in [
                        ("npmplus", "81/tcp"),
                        ("s-ui", "2095/tcp"),
                        ("s-ui", "2096/tcp"),
                    ]
                    if internal and not (addr.is_loopback or addr in ip.ip_network("100.64.0.0/10")):
                        require(
                            target.endswith("/tcp") and port in admin,
                            f"{name} published port missing from WAN guard",
                        )
                    if not internal and target.endswith("/tcp"):
                        require(port not in admin, f"{name} public listener overlaps admin_tcp")
                    if name == "npmplus" and target == "80/tcp":
                        require(addr.is_loopback, "NPMplus public HTTP enabled")

    def audit_sui_trust(self, text=None):
        if "02-s-ui" in self.stacks():
            return
        ports = srv_ports(self.root)
        candidates = {"172.22.0.20", ports.get("SUI_NET_IP")}
        if ports.get("NPM_NET_IP"):
            candidates.add(ports["NPM_NET_IP"].rsplit(".", 1)[0] + ".20")
        active = re.sub(r"(?m)#.*$", "", npm_nginx("-T") if text is None else text)
        for addr in candidates:
            if addr and re.search(r'(?:\ballow\s+|(?:\$vpskit_peer|\$remote_addr)\s*=\s*)["\x27]?'
                                  + re.escape(addr) + r'(?=["\x27\s;)/])', active):
                raise ValueError(f"02-s-ui 已停用，仍放行旧 SUI_NET_IP {addr}，请清理 NPMplus Proxy Host 的 Advanced 配置")

    def _audit_cn(self):
        status_path = self.state / "cn/cn-status.json"
        if not status_path.exists():
            if self.plan.cn_allow:
                print("WARN CN allow-only 未找到已验证状态")
            return
        status = read_json(status_path, {})
        print("CN allow-only", status.get("v4_count", 0), "IPv4 CIDRs,", status.get("v6_count", 0),
              "IPv6 CIDRs", status.get("updated_at", "unknown"))
        stamp = status.get("updated_at")
        if stamp:
            try:
                updated = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
                if time.time() - updated > 7 * 86400:
                    print("WARN CN allow-only status is stale (> 7 days)")
            except (TypeError, ValueError):
                print("WARN CN allow-only status timestamp is invalid")

    def audit(self):
        if self.standalone:
            self.audit_guard()
            self._audit_cn()
            if not self.plan.web or self.offline:
                return
        self.audit_sui_trust()
        c = self.conf()
        self.audit_isolation()
        site = site_http(c, self.shield_host())
        require((self.ng / "http-base.conf").read_text() in (site, legacy_site_http(site)),
                "NPMplus site mapping drift; run vpskit --edge-upgrade")
        self.check_ports(running=True)
        self.check_logs(full_coverage=False)
        require((self.base / "npmplus.logrotate").read_bytes() == (TPL / "logrotate/npmplus").read_bytes(),
                "NPMplus logrotate drift; run vpskit --edge-upgrade")
        state = read_json(self.state / "drop-status.json", {})
        print("DROP latest attempt", state.get("attempt", "未同步"))
        for v, info in state.get("active", {}).items():
            readback = ranges(elements("drop_v" + v))
            require(list(map(str, readback)) == info["networks"], "DROP coverage drift")
            print(
                "IPv" + v,
                "source_records",
                info["source_records"],
                "kernel_elements",
                len(elements("drop_v" + v)),
            )
        prev = read_json(self.web_state / "policy.json", {})
        print("policy publication", read_json(self.web_state / "publish.json", {}))
        if prev:
            self.probe(prev["version"], prev["probes"], "active")
            read_static("source_exempt_web", prev["exempt"])
            markers = elements("policy_revision")
            require(
                len(markers) == 1 and int(str(markers[0]), 0) == int(prev["version"][:8], 16),
                "nft policy revision drift",
            )
            print("worker + nft revision and coverage verified", prev["version"])
        topology = json.loads(run("docker", "network", "inspect", "net_core"))[0]
        gateways = {
            str(ip.ip_address(x["Gateway"])) for x in topology["IPAM"]["Config"] if x.get("Gateway")
        } | {str(ip.ip_address(c["bridge_gateway"]))}
        if not topology["EnableIPv6"]:
            print("WARN net_core IPv6=false；须用公网双栈新请求核实 peer，发现网关源时停止该族入口")
        for name in ("access", "fallback_access"):
            p = self.root / f"srv/logs/npmplus/{name}.log"
            if p.exists():
                for line in run("tail", "-n", "1000", str(p)).splitlines():
                    if any(f" peer={g} " in line for g in gateways):
                        raise ValueError("检测到桥网关洗白；停止该公网族监听，勿豁免网关或信任 XFF")
        geo = list(map(ip.ip_network, self._active_whitelist_nets(c)))
        action = self.etc / "fail2ban/action.d/vpskit-edge.conf"
        require(action.read_bytes() == (FB / "action-vpskit-edge.conf").read_bytes(),
                "Fail2ban jail ticket action drift; run vpskit --edge-upgrade")
        recidive = self.etc / "fail2ban/filter.d/vpskit-recidive.conf"
        require(recidive.read_bytes() == (FB / "filter-vpskit-recidive.conf").read_bytes(),
                "Fail2ban recidive filter drift; run vpskit --edge-upgrade")
        jails = configparser.ConfigParser(interpolation=None)
        jails.read(self.etc / "fail2ban/jail.d/99-vpskit-edge.local")
        require(jails.get("vpskit-recidive", "bantime", fallback=None) == "24h",
                "Fail2ban recidive duration drift; run vpskit --edge-upgrade")
        tickets = read_json(self.state / "tickets.json", {})
        now = time.time()
        legacy_deadlines = (self._ticket_slots(tickets, key).get("fail2ban", 0) for key in tickets)
        legacy_count = sum(deadline == -1 or deadline > now for deadline in legacy_deadlines)
        if legacy_count:
            print(f"WARN {legacy_count} 个旧版无 jail 票据。可通过 vpskit --edge-unban IP 立即解除。")
        if "02-s-ui" not in self.stacks():
            require(not jails.has_section("sui-reality-scan"), "残留 s-ui jail，请执行 --edge-upgrade")
            require("f2b_proxy_" not in (self.paths.nft).read_text(), "残留 s-ui 集合，请执行 --edge-upgrade")
        for jail in self.jails():
            output = run("fail2ban-client", "get", jail, "ignoreip").strip()
            effective = []
            for token in output.split():
                with contextlib.suppress(ValueError):
                    effective.append(ip.ip_network(token, strict=False))
            require(
                all(any(net.version == allowed.version and net.subnet_of(allowed) for allowed in effective) for net in geo),
                f"{jail}: active whitelist missing from ignoreip",
            )
            print(jail, "effective ignoreip:", output)
        blocks = self._active_manual_blocks(c)
        _, counts = read_static("manual_block", blocks)
        print("manual_block: active kernel elements", counts)
        unit_dir = self.etc / "systemd/system"
        upgrade = read_json(self.state / "upgrade.json", {})
        if upgrade:
            print("边缘升级状态", upgrade.get("status"), upgrade.get("step"))
        for name in SYNC_UNITS:
            unit = unit_dir / name
            require(unit.is_file() and not unit.is_symlink(), f"{name}: managed unit missing")
            attributes = unit.stat()
            require(attributes.st_uid == 0 and attributes.st_mode & 0o777 == 0o644, f"{name}: unsafe ownership or mode")
            require(unit.read_bytes() == (TPL / "systemd" / name).read_bytes(), f"{name}: unit content drift")
        for timer in SYNC_TIMERS:
            print(timer, run(
                "systemctl", "show", timer, "--property=ActiveState,TimersCalendar,NextElapseUSecRealtime"
            ).strip())

    def _probe_ip_geo(self, addr):
        cur = self.ng / "current"
        if not cur.exists():
            return None
        ver = cur.resolve().name
        if ver == BOOT:
            return dict(mode="observation", country="", wl="0", country_denied="0", gw="0", deny="0")
        pol = self.ng / ver / "policy.conf"
        if not pol.is_file():
            return None
        maps_cfg = pol.read_text().partition("\nserver {\n")[0]
        tag = f"diag-{os.getpid()}"
        conf_host = self.ng / f"{tag}.conf"
        conf_in = f"{MOUNT}/{tag}.conf"
        sock = f"/tmp/vpskit-edge-{tag}.sock"
        pidf = f"/tmp/vpskit-edge-{tag}.pid"
        doc = f"""load_module modules/ngx_http_geoip2_module.so;
pid {pidf};
error_log /dev/null crit;
events {{}}
http {{
    access_log off;
    client_body_temp_path /tmp/vpskit-edge-{tag}-body;
    proxy_temp_path /tmp/vpskit-edge-{tag}-proxy;
    fastcgi_temp_path /tmp/vpskit-edge-{tag}-fcgi;
    uwsgi_temp_path /tmp/vpskit-edge-{tag}-uwsgi;
    scgi_temp_path /tmp/vpskit-edge-{tag}-scgi;
    map $realip_remote_addr $vpskit_peer {{ default $realip_remote_addr; "" $remote_addr; }}
{maps_cfg}
    server {{
        listen unix:{sock};
        server_name localhost;
        location = /diag {{
            set $vpskit_peer "{addr}";
            return 200 "$vpskit_country|$vpskit_geo|$vpskit_country_denied|$vpskit_gateway|$vpskit_region_deny";
        }}
    }}
}}
"""
        atomic(conf_host, doc, 0o644)
        try:
            run("docker", "exec", "npmplus", "rm", "-f", sock, pidf)
            npm_nginx("-c", conf_in)
            out = ""
            for i in range(15):
                try:
                    out = run(
                        "docker",
                        "exec",
                        "npmplus",
                        "curl",
                        "-sS",
                        "--max-time",
                        "2",
                        "--unix-socket",
                        sock,
                        "http://localhost/diag",
                    )
                    break
                except RuntimeError:
                    if i == 14:
                        raise
                    time.sleep(0.15)
            cc, wl_hit, c_deny, gw_hit, r_deny = out.strip().split("|")
            return dict(
                mode="active",
                country=cc,
                wl=wl_hit,
                country_denied=c_deny,
                gw=gw_hit,
                deny=r_deny,
            )
        except (RuntimeError, ValueError, OSError):
            return None
        finally:
            with contextlib.suppress(OSError, RuntimeError):
                npm_nginx("-c", conf_in, "-s", "stop")
            with contextlib.suppress(OSError, RuntimeError):
                run(
                    "docker",
                    "exec",
                    "npmplus",
                    "rm",
                    "-rf",
                    sock,
                    pidf,
                    f"/tmp/vpskit-edge-{tag}-body",
                    f"/tmp/vpskit-edge-{tag}-proxy",
                    f"/tmp/vpskit-edge-{tag}-fcgi",
                    f"/tmp/vpskit-edge-{tag}-uwsgi",
                    f"/tmp/vpskit-edge-{tag}-scgi",
                )
            with contextlib.suppress(OSError):
                conf_host.unlink()

    def diagnose(self, target=None):
        if not self.plan.web:
            return self.diagnose_guard(target)
        c = read_json(self.topology, {})
        gateway = c.get("bridge_gateway", "172.22.0.1")
        web_addrs = {str(ip.ip_address(w["address"])) for w in c.get("web", []) if "address" in w}
        parsed_logs = []
        npm_logs, _ = discover_npm_logs(self.root / NPM_LOG_DIR)
        for lp, source in npm_logs.items():
            if source == "npm-error" or lp.is_symlink() or not lp.is_file():
                continue
            try:
                lines = run("tail", "-n", "1000", str(lp)).splitlines()
            except RuntimeError:
                lines = lp.read_text(errors="replace").splitlines()[-1000:]
            for line in lines:
                access = parse_access_log(line)
                if access and access.time is not None and access.status is not None:
                    parsed_logs.append(
                        dict(
                            ts=f"[{access.time.isoformat()}]",
                            peer=access.ip,
                            site=access.site,
                            service=access.service,
                            method=access.method,
                            reason=access.reason,
                            status=access.status,
                        )
                    )

        if target is None:
            print("=== 近期异常请求汇总 (扫描最近安全日志 status >= 400) ===")
            anomalies = [r for r in parsed_logs if r["status"] >= 400]
            if not anomalies:
                print("  [正常] 近期安全日志中未发现 4xx/5xx 异常或拦截记录。")
            else:
                counts = {}
                for r in anomalies:
                    key = (r["status"], r["site"], r["reason"], r["peer"])
                    counts[key] = counts.get(key, 0) + 1
                print("  [高频异常 TOP 10]")
                for (st, site, rsn, peer), cnt in sorted(
                    counts.items(), key=lambda x: (-x[1], x[0][0])
                )[:10]:
                    print(f"    {cnt:4d} 次 | status={st} site={site:<8} peer={peer:<24} -> {explain_log_event(site, rsn, st)}")
                print("\n  [最近 10 条异常明细]")
                for r in anomalies[-10:]:
                    print(
                        f"    {r['ts']} peer={r['peer']} site={r['site']} service={r['service']} {r['method']} status={r['status']} -> {explain_log_event(r['site'], r['reason'], r['status'])}"
                    )
                peers_451 = {r["peer"] for r in anomalies if r["status"] == 451}
                if peers_451:
                    print("\n  [HTTP 451 智能根因提示]")
                    for p_str in sorted(peers_451):
                        try:
                            p_obj = ip.ip_address(p_str)
                        except ValueError:
                            continue
                        if p_str == gateway:
                            print(
                                f"    * peer={p_str} (网桥网关)：在宿主机本机执行 curl 自测所致；请改从外部设备测试，可用 logrotate -f 清理旧日志。"
                            )
                        elif p_obj.is_private:
                            print(
                                f"    * peer={p_str} (容器/私网地址)：多为客户端挂着本机 s-ui 代理访问公开站，内网 IP 无国家码故触发 451。\n"
                                f"      -> 建议本地代理将本机域名设 DIRECT 直连；若需允许经 s-ui 访问公开站: vpskit --wl add {p_str} --note s-ui内网转发"
                            )
                        elif p_str in web_addrs:
                            print(
                                f"    * peer={p_str} (VPS 自身公网 IP)：流量经本机出口回环访问，命中机房所在国限制。\n"
                                f"      -> 建议本地设 DIRECT 直连，或执行: vpskit --wl add {p_str} --note 本机公网回环"
                            )
                        else:
                            print(
                                f"    * peer={p_str} (外部公网 IP)：所在国家受限或库内无归属。若为你本人出口，放行可执行: vpskit --wl add {p_str} --note 我的出口"
                            )
            ssh = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or "").split()
            if not ssh:
                return
            try:
                target = str(ip.ip_address(ssh[0].removeprefix("::ffff:")))
            except ValueError:
                return
            print("")

        if target == "self":
            ssh = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or "").split()
            require(ssh, "cannot determine caller IP from SSH_CONNECTION; pass an explicit IP")
            target = ssh[0].removeprefix("::ffff:")
        addr_obj = ip.ip_address(target)
        addr = str(addr_obj)
        ver_fam = addr_obj.version
        print(f"=== IP 全链路五层拦截诊断: {addr} ===")
        dynamic = {"state": "unavailable", "bans": []}
        intelligence = {"state": "unavailable", "blacklist": [], "drop": None}
        trusted = {"state": "unavailable"}
        recent = {"state": "clear"}

        # 1. Fail2ban dynamic sets
        try:
            active_bans = [r for r in self.bans() if r["ip"] == addr]
            dynamic.update(state="blocked" if active_bans else "clear", bans=active_bans)
            if active_bans:
                for b in active_bans:
                    rem = "永久" if b["expiry"] == -1 else f"剩余 {max(0, round(b['expiry'] - time.time()))}s"
                    print(f"  1. 动态行为封禁 (Fail2ban) : [拦截!] 命中集合 f2b_{b['kind']}_v{ver_fam} ({rem}) -> 解封: vpskit --unban {addr}")
            else:
                print("  1. 动态行为封禁 (Fail2ban) : [正常] 未在 guard / scan / proxy / ssh 封禁集合中")
        except (RuntimeError, ValueError):
            print("  1. 动态行为封禁 (Fail2ban) : [跳过] inet vpskit_edge 表尚未加载")

        # 2. Manual blacklist & Spamhaus DROP kernel sets
        bl_path = self.sources / "source-blacklist.conf"
        if bl_path.exists():
            try:
                bl_recs = blacklist(bl_path.read_text())
                now = time.time()
                bl_hit = [
                    r["source"]
                    for r in bl_recs
                    if (r["expiry"] is None or r["expiry"] > now)
                    and ip.ip_network(r["source"]).version == ver_fam
                    and addr_obj in ip.ip_network(r["source"])
                ]
                if bl_hit and in_networks(addr_obj, map(ip.ip_network, self._active_whitelist_nets(c))):
                    intelligence.update(blacklist=bl_hit, exempt=True)
                    print(f"  2a. 手工来源黑名单         : [已由白名单优先豁免] 匹配 {', '.join(bl_hit)}")
                elif bl_hit:
                    intelligence.update(blacklist=bl_hit, state="blocked")
                    print(
                        f"  2a. 手工来源黑名单         : [拦截!] 命中手工黑名单 ({', '.join(bl_hit)})，内核 prerouting 全端口静默丢弃\n"
                        f"                               -> 移除: vpskit --bl del {bl_hit[0]}"
                    )
            except (ValueError, OSError) as e:
                print(f"  2a. 手工来源黑名单         : [异常] 名单解析失败 ({e})")

        # 2. Spamhaus DROP kernel set
        try:
            run("nft", "list", "table", "inet", "vpskit_edge")
            try:
                drop_out = run("nft", "get", "element", "inet", "vpskit_edge", f"drop_v{ver_fam}", f"{{ {addr} }}")
                m_el = re.search(r"elements\s*=\s*\{\s*([^}\s]+)", drop_out)
                matched_net = m_el[1] if m_el else "drop_v" + str(ver_fam)
                intelligence.update(drop=matched_net, state="blocked")
                print(
                    f"  2. 恶意网段情报 (DROP)     : [拦截!] 命中 Spamhaus DROP 网段 ({matched_net})，连接会在内核层静默丢弃\n"
                    f"                               -> 若确认误伤需豁免公网 Web 访问: vpskit --wl add {addr} --exempt"
                )
            except RuntimeError:
                if intelligence["state"] != "blocked":
                    intelligence["state"] = "exempt" if intelligence.get("exempt") else "clear"
                print(f"  2. 恶意网段情报 (DROP)     : [正常] 未命中 drop_v{ver_fam} 情报黑名单")
        except RuntimeError:
            print("  2. 恶意网段情报 (DROP)     : [跳过] inet vpskit_edge 表尚未加载")

        # 3. Manual whitelist
        wl_path = self.sources / "source-whitelist.conf"
        wl_raw = wl_path.read_text() if wl_path.exists() else ""
        try:
            records = whitelist(wl_raw)
            now = time.time()
            geo_nets, exempt_nets, _ = memberships(
                records, read_json(self.state / "ddns.json", {}), now, gateway,
                lookup=lambda _: ("temporary", []),
            )
            in_exempt = any(addr_obj in ip.ip_network(n) for n in exempt_nets if ip.ip_network(n).version == ver_fam)
            in_geo = any(addr_obj in ip.ip_network(n) for n in geo_nets if ip.ip_network(n).version == ver_fam)
            expired_hit = any(
                r["expiry"] is not None
                and r["expiry"] <= now
                and "/" in r["source"]
                and ip.ip_network(r["source"]).version == ver_fam
                and addr_obj in ip.ip_network(r["source"])
                for r in records
            )
            if in_exempt:
                trusted.update(state="exempt", scope="source-exempt")
                print("  3. 手工来源白名单          : [已豁免] 命中 scope=source-exempt (豁免普通站地区 451 + 公网 Web 新连接 DROP)")
            elif in_geo:
                trusted.update(state="exempt", scope="geo")
                print("  3. 手工来源白名单          : [已豁免] 命中 scope=geo (豁免普通站地区 451)")
            elif expired_hit:
                trusted["state"] = "expired"
                print(f"  3. 手工来源白名单          : [已过期!] 白名单中存在匹配项但已到期失效 -> 续期: vpskit --wl add {addr}")
            else:
                trusted["state"] = "clear"
                print("  3. 手工来源白名单          : [未配置] 不在手工白名单中")
        except ValueError as e:
            print(f"  3. 手工来源白名单          : [异常] 名单解析失败 ({e})")

        # 4. GeoIP & HTTP 451 decision
        geo_res = self._probe_ip_geo(addr)
        region = {"state": "unavailable"}
        if geo_res is None:
            print("  4. 地区准入裁决 (HTTP 451) : [离线] 容器探针未运行，请通过 vpskit --geo list 查看静态地区策略")
        elif geo_res["mode"] == "observation":
            region["state"] = "observation"
            print("  4. 地区准入裁决 (HTTP 451) : [观察模式] 当前为 observation，不拦截任何地区")
        else:
            region.update(country=geo_res["country"], gateway=geo_res["gw"] == "1",
                          state="blocked" if geo_res["deny"] == "1" else "allowed")
            cc_disp = geo_res["country"] or "(空/内网/未知地区)"
            if geo_res["gw"] == "1":
                print(f"  4. 地区准入裁决 (HTTP 451) : [拦截 -> 451] 国家码={cc_disp} | 命中网桥网关防洗白熔断")
            elif geo_res["deny"] == "1":
                print(
                    f"  4. 地区准入裁决 (HTTP 451) : [拦截 -> 451] Country.mmdb 归属={cc_disp}，当前地区策略拒绝访问普通公开站\n"
                    f"                               -> 放行单 IP: vpskit --wl add {addr} | 或开放该国: vpskit --geo allow {geo_res['country'] or '<国家码>'}"
                )
            elif geo_res["wl"] == "1":
                print(f"  4. 地区准入裁决 (HTTP 451) : [放行] Country.mmdb 归属={cc_disp} (由手工白名单优先放行)")
            else:
                print(f"  4. 地区准入裁决 (HTTP 451) : [放行] Country.mmdb 归属={cc_disp} (符合当前开放地区策略)")

        # 5. Recent logs for this IP
        ip_logs = [r for r in parsed_logs if r["peer"] == addr]
        if not ip_logs:
            print("  5. 近期访问安全日志        : (最近 1000 条日志中无该 IP 访问记录；若完全连不上请重点看第 1、2 层或本地代理分流)")
        else:
            recent.update(state="observed", count=len(ip_logs))
            print(f"  5. 近期访问安全日志 (共匹配 {len(ip_logs)} 条，展示最近 5 条):")
            for r in ip_logs[-5:]:
                print(
                    f"     - {r['ts']} site={r['site']} service={r['service']} {r['method']} status={r['status']} -> {explain_log_event(r['site'], r['reason'], r['status'])}"
                )
        return [dynamic, intelligence, trusted, region, recent]


def rule_specs(kind, addr):
    if kind == "ssh":
        return [["delete", "reject", "from", addr, "to", "any"]]
    return [
        ["route", "delete", "reject", "proto", proto, "from", addr, "to", "any", "port", port]
        for port, proto in [("80", "tcp"), ("443", "udp"), ("443", "tcp")]
    ]


def owned_rules(status, records):
    rules = []
    for r in records:
        addr = r["ip"]
        for rule in rule_specs(r["kind"], addr):
            dest, action = (
                ("Anywhere", "IN") if r["kind"] == "ssh" else (rule[-1] + "/" + rule[4], "FWD")
            )
            comment = r"(?:\s+# by Fail2Ban\b.*)?" if r["kind"] == "ssh" else ""
            pattern = rf"^\[\s*\d+\]\s+{re.escape(dest)}(?: \(v6\))?\s+REJECT {action}\s+{re.escape(addr)}(?:\s+\(v6\))?{comment}\s*$"
            if re.search(pattern, status, re.MULTILINE):
                rules.append(rule)
    return rules


def explain_log_event(site, reason, status):
    if site == "fallback" and status == 400:
        return "400 公网非 HTTP/畸形协议嗅探（计入 f2b_guard）"
    if status == 451:
        return "HTTP 451 地区策略拒绝（来源国家受限或属内网/未知地区，且未在白名单；非 Fail2ban 封禁）"
    if status == 444:
        if site == "admin":
            return "444 后台白名单拦截（非 Tailscale 且非 s-ui 唯一管理员通道；多次触发将入 f2b_guard）"
        if site == "api":
            return "444 API 预检拦截（非 /v1|/v1beta、缺长度≥6 凭证头或 URL 暴露 key=；计入 f2b_guard）"
        if site == "sub":
            return "444 订阅站防护拦截（如订阅前缀或 SubBoost 内部接口规则；计入 f2b_guard）"
        if site == "status" and reason == "guard":
            return "444 普通站点防护拦截（计入 f2b_guard）"
        if site == "fallback":
            return "444 未知域名或公网 IP 直连兜底拦截（计入 f2b_guard）"
        return "444 边界静默断连拦截"
    if status in (401, 403) and reason == "auth":
        return f"HTTP {status} 业务凭证/订阅口令无效（高频失败将入 f2b_scan）"
    if status in (429, 499):
        return f"HTTP {status} 正常限流或客户端主动断连（已豁免，不计入封禁）"
    if status >= 500:
        return f"HTTP {status} 后端容器未就绪或连接失败（请检查对应服务容器是否运行）"
    return f"HTTP {status} ({site}/{reason})"


def duration_seconds(text):
    parts = re.findall(r"(\d+)(ms|[dhms])", text)
    require(parts and "".join(n + u for n, u in parts) == text, "invalid nft expires")
    units = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(int(n) * units[u] for n, u in parts)
