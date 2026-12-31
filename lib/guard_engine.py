"""Host-Guard capability planning, policy validation and transactional file storage."""
from dataclasses import dataclass, replace
from enum import Enum
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import time

import host_manifest
from edge_policy import TPL, atomic, blacklist, ip, port_list, require, sha, whitelist
from safe_paths import absolute_parts, directory, regular, replace_file, trusted

JAILS = {
    "npmplus-guard": "guard",
    "npmplus-tls-scan": "guard",
    "npmplus-auth-scan": "scan",
    "sui-reality-scan": "proxy",
    "ufw-port-scan": "portscan",
    "ufw-udp-scan": "portscan",
    "ufw-trap-scan": "recidive",
    "npmplus-slow-scan": "recidive",
    "vpskit-recidive": "recidive",
    "sshd": "ssh",
    "sshd-intrusion": "recidive",
    "firewalld-port-scan": "portscan",
    "firewalld-udp-scan": "portscan",
    "firewalld-trap-scan": "recidive",
}
HOST_JAILS = ("sshd", "sshd-intrusion", "ufw-port-scan", "ufw-udp-scan", "ufw-trap-scan", "vpskit-recidive")
FIREWALLD_JAILS = tuple(name.replace("ufw-", "firewalld-") for name in HOST_JAILS)
UFW_JAILS = {name: kind for name, kind in JAILS.items() if not name.startswith("firewalld-")}
HOST_KINDS = ("ssh", "portscan", "recidive")
TIMERS = ("vpskit-whitelist-sync.timer", "vpskit-drop-sync.timer", "vpskit-blacklist-auto.timer")
FEATURES = ("drop", "blacklist", "whitelist", "portscan", "recidive", "auto_blacklist", "cn_allow", "reality_guard")
REQUIRED_NFT_FEATURES = ("nft -j", "fib daddr type local", "auto-merge", "timeout")
POLICIES = ("guard.json", "source-whitelist.conf", "source-blacklist.conf")
SERVICE = "vpskit-edge-nft.service"
TRAP_PORTS = {21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
FIREWALL_LOG = re.compile(
    r"^\s*(?:(?:\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+)?"
    r"(?:(?:[\w.-]+\s+)?kernel:\s+)?(?:\[\s*\d+(?:\.\d+)?\]\s+)?"
    r"(?:(?P<ufw>\[UFW(?:6?\s+DOCKER)?\s+BLOCK\])|"
    r"(?P<firewalld>FINAL_REJECT:|STATE_INVALID_DROP:|filter_[\w.-]+_(?:REJECT|DROP):))"
    r"\s+IN=(?P<interface>\S+)\s+(?:\S+\s+)*?SRC=(?P<source>[\da-fA-F:.]+)\s+"
    r"(?:\S+\s+)*?PROTO=(?P<protocol>TCP|UDP)\s+(?:\S+\s+)*?DPT=(?P<port>[0-9]{1,5})(?=\s|$)"
)


@dataclass(frozen=True)
class FirewallEvent:
    backend: str
    prefix: str
    interface: str
    source: str
    protocol: str
    port: int

    @property
    def scan(self):
        return self.port not in (80, 443, 123) and (
            self.port != 41641 or self.protocol == "TCP" and self.backend == "firewalld")

    @property
    def trap(self):
        return self.protocol == "TCP" and self.port in TRAP_PORTS


def parse_firewall_log(line):
    match = FIREWALL_LOG.match(line)
    if not match:
        return None
    port = int(match["port"])
    if not 1 <= port <= 65535:
        return None
    try:
        source = str(ip.ip_address(match["source"]))
    except ValueError:
        return None
    backend = "ufw" if match["ufw"] else "firewalld"
    return FirewallEvent(backend, match[backend], match["interface"], source, match["protocol"], port)


class Evidence(str, Enum):
    NOT_CONFIGURED = "NOT_CONFIGURED"
    HEALTHY = "HEALTHY"
    INCOMPLETE = "INCOMPLETE"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class GuardPaths:
    config: Path
    runtime: Path
    state: Path
    nft: Path
    web: Path | None
    geoip: Path | None

    @classmethod
    def build(cls, root, layout, web, geoip):
        ops = root / "srv/ops" if web else None
        standalone = layout == "standalone"
        config = root / "etc/vpskit/guard" if standalone else ops
        base = root / "var/lib/vpskit/guard" if standalone else ops / "edge-runtime"
        return cls(config, base, base / "state", base / "nft" / ("guard.nft" if standalone else "edge.nft"),
                   ops, root / "srv/data/vpskit-geoip" if geoip else None)

    def prepare(self):
        for path in (self.config, self.runtime, self.state, self.nft.parent):
            with directory(absolute_parts(str(path)), create=True) as fd:
                trusted(os.fstat(fd))
                os.fchmod(fd, 0o700)
        for name in POLICIES:
            p = self.config / name
            if not p.exists() and not p.is_symlink() and name != "guard.json":
                atomic(p, (TPL / name).read_bytes())
            if p.exists() or p.is_symlink():
                private(p)


def private(path, mode=0o600):
    info = path.lstat()
    require((stat.S_ISDIR(info.st_mode) if mode == 0o700 else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            and stat.S_IMODE(info.st_mode) == mode and info.st_uid == os.geteuid()
            and (os.geteuid() != 0 or info.st_gid == 0), f"{path}: expected private {mode:o} permissions")


@dataclass(frozen=True)
class GuardPlan:
    layout: str
    web: bool
    geoip: bool
    sui: bool
    shield: bool
    firewall_backend: str
    jails: tuple
    ban_kinds: tuple
    timers: tuple
    paths: GuardPaths
    cn_allow: bool = False
    proxy_host: bool = False

    @classmethod
    def resolve(cls, root):
        host = host_manifest.resolve_host(root)
        isolated = host["mode"] == "orphaned-guard"
        caps = host.get("capabilities", {})
        web = not isolated and caps.get("web_edge", True)
        layout = host.get("guard_layout", "srv") if web else "standalone"
        geoip = web and caps.get("geoip", True)
        stacks, shield = host_manifest.runtime_selection(root) if web else ([], False)
        proxy_host = host.get("profile") == "proxy"
        sui = True if proxy_host else web and (stacks is None or "02-s-ui" in stacks)
        cloud_proxy = False
        proxy_state = root / "etc/vpskit/proxy/instance.json"
        if host.get("profile") == "proxy" and proxy_state.is_file():
            try:
                cloud_proxy = json.loads(proxy_state.read_text()).get("config", {}).get("firewall_mode") == "cloud-sg"
            except (OSError, ValueError, TypeError):
                cloud_proxy = False
        backend = "ufw"
        release = root / "etc/os-release"
        if not web and release.is_file() and re.search(
                r"""(?m)^ID=["']?(?:almalinux|rocky|centos)["']?$""", release.read_text()):
            backend = "firewalld"
        if cloud_proxy:
            backend = "nftables"
        host_jails = FIREWALLD_JAILS if backend == "firewalld" else HOST_JAILS
        if cloud_proxy:
            # Guard owns an nftables table in cloud-sg mode.  UFW remains an
            # untouched user choice and its fail2ban jails are not installed.
            names = ("sshd", "sshd-intrusion", "vpskit-recidive")
        else:
            names = tuple(n for n in UFW_JAILS if sui or JAILS[n] != "proxy") if web else host_jails
        kinds = (
            tuple(dict.fromkeys((*HOST_KINDS, "proxy", "proxy_perm")))
            if proxy_host else
            (tuple(dict.fromkeys(JAILS[n] for n in names)) if web else HOST_KINDS)
        )
        timers = TIMERS + (("vpskit-npmplus-logrotate.timer",) if web else ())
        if proxy_host:
            timers += ("vpskit-cn-sync.timer",)
        paths = GuardPaths.build(root, layout, web, geoip)
        cn_allow = False
        if proxy_host:
            for candidate in (root / "etc/vpskit/guard/guard.json", paths.config / "guard.json"):
                if candidate.is_file():
                    try:
                        cn_allow = bool(json.loads(candidate.read_text()).get("features", {}).get("cn_allow", False))
                    except (OSError, ValueError, TypeError, AttributeError):
                        cn_allow = False
                    break
        return cls(layout, web, geoip, sui, shield, backend, names, kinds, timers,
                   paths, cn_allow=cn_allow, proxy_host=proxy_host)

    def host_only(self, root):
        require(self.layout == "standalone", "only standalone layout can retain the host plan")
        jails = FIREWALLD_JAILS if self.firewall_backend == "firewalld" else HOST_JAILS
        return replace(self, web=False, geoip=False, sui=False, shield=False, jails=jails,
                       ban_kinds=HOST_KINDS, timers=TIMERS, paths=GuardPaths.build(root, self.layout, False, False),
                       cn_allow=False, proxy_host=False)

    def units(self, etc):
        python = os.environ.get("VPSKIT_PYTHON")
        environment = b""
        if python and python != "/usr/bin/python3":
            require(Path(python).is_absolute() and not re.search(r"[\x00-\x1f\x7f]", python),
                    "invalid VPSKIT_PYTHON path")
            value = "VPSKIT_PYTHON=" + python
            if not re.fullmatch(r"[A-Za-z0-9_./+=-]+", value):
                value = '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'
            environment = f"Environment={value}\n".encode()
        units = [SERVICE]
        if self.proxy_host:
            units.append("vpskit-reality-guard.service")
        for timer in self.timers:
            units.extend((timer, timer.replace(".timer", ".service")))
        result = {}
        for name in units:
            data = (TPL / "systemd" / name).read_bytes()
            if not self.web:
                data = data.replace(b" docker.service", b"")
            if self.firewall_backend == "firewalld":
                data = data.replace(b" ufw.service", b" firewalld.service")
            if environment and name.endswith(".service"):
                data = data.replace(b"[Service]\n", b"[Service]\n" + environment, 1)
            result[etc / "systemd/system" / name] = data
        return result


class GuardConfig(dict):
    """Only L3/L4 settings. Never infer Web endpoints from host addresses."""
    def __getitem__(self, key):
        if key == "panel_tcp" and key not in self:
            return []
        return super().__getitem__(key)

    def get(self, key, default=None):
        if key == "panel_tcp" and key not in self:
            return []
        return super().get(key, default)

    def __init__(self, data):
        required = {"schema_version", "wan", "ssh_tcp", "protected", "features"}
        optional = {"panel_tcp", "panel_allow_v4", "panel_allow_v6"}
        require(isinstance(data, dict) and required <= set(data) and set(data) <= required | optional
                and type(data["schema_version"]) is int and data["schema_version"] == 1, "invalid guard.json schema")
        wan = data["wan"]
        require(isinstance(wan, list) and wan and all(isinstance(w, str)
                and re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", w) for w in wan), "invalid WAN")
        ports = port_list(data["ssh_tcp"])
        require(ports, "SSH ports required")
        features = data["features"]
        require(isinstance(features, dict) and set(features) <= set(FEATURES)
                and all(type(v) is bool for v in features.values()), "invalid Guard features")
        features = dict(features)
        features.setdefault("cn_allow", False)
        features.setdefault("reality_guard", False)
        require(isinstance(data["protected"], list) and all(isinstance(n, str) for n in data["protected"]),
                "invalid protected networks")
        normalized = dict(data, features=features)
        if "panel_tcp" in normalized:
            normalized["panel_tcp"] = port_list(normalized["panel_tcp"])
        for family in (4, 6):
            key = f"panel_allow_v{family}"
            if key in normalized:
                require(isinstance(normalized[key], list), f"invalid {key}")
                values = []
                for value in normalized[key]:
                    try:
                        network = ip.ip_network(value, strict=False)
                    except (TypeError, ValueError):
                        require(False, f"invalid {key}")
                    require(network.version == family, f"invalid {key} family")
                    values.append(str(network))
                normalized[key] = sorted(set(values))
        super().__init__(normalized, wan=sorted(set(wan)), ssh_tcp=ports,
                         protected=[str(ip.ip_network(n)) for n in data["protected"]])

    @classmethod
    def discover(cls, command, wan=None, previous=None, *, offline=False):
        previous = previous or {}
        if not wan and (not offline or not previous):
            wan = [r["dev"] for family in ("-4", "-6")
                   for r in json.loads(command("ip", "-j", family, "route", "show", "default"))
                   if r.get("dev") and not r["dev"].startswith(("lo", "br-", "docker", "tailscale", "veth"))]
        if offline:
            ports = previous.get("ssh_tcp", [22])
            wan = wan or previous.get("wan")
        else:
            ports = [int(p) for p in re.findall(r"(?m)^port (\d+)$", command("sshd", "-T"))]
            for line in command("ss", "-Hltnp").splitlines():
                if '"sshd' in line:
                    ports.append(int(line.split()[3].rsplit(":", 1)[1]))
            session = os.environ.get("SSH_CONNECTION", "").split()
            if len(session) == 4:
                ports.append(int(session[-1]))
        require(wan, "无法探测 WAN，请指定 --wan IFACE")
        features = previous.get("features") if previous else None
        if features is None:
            features = {key: key != "cn_allow" for key in FEATURES}
        return cls(dict(schema_version=1, wan=wan, ssh_tcp=ports, protected=previous.get("protected", []),
                        features=features))


def probe_nft_features(run_fn):
    """Check syntax in disposable check-only batches. Never modify the ruleset."""
    table = f"inet vpskit_probe_{os.getpid()}"
    probes = {
        "fib daddr type local": f"add chain {table} c\nadd rule {table} c fib daddr type local return",
        "auto-merge": f"add set {table} s {{ type ipv4_addr; flags interval; auto-merge; }}",
        "timeout": f"add set {table} s {{ type ipv4_addr; flags timeout; }}",
        "destroy element": f"add set {table} s {{ type ipv4_addr; }}\ndestroy element {table} s {{ 192.0.2.1 }}",
    }
    result = {}
    try:
        result["nft -j"] = isinstance(json.loads(run_fn("nft", "-j", "list", "tables")).get("nftables"), list)
    except (ValueError, OSError, RuntimeError):
        result["nft -j"] = False
    for feature, body in probes.items():
        try:
            run_fn("nft", "-c", "-f", "-", data=f"add table {table}\n{body}\n")
            result[feature] = True
        except (OSError, RuntimeError):
            result[feature] = False
    return result


def firewalld_log_denied(command):
    require(command("firewall-cmd", "--state").strip() == "running", "firewalld inactive")
    mode = command("firewall-cmd", "--get-log-denied").strip()
    require(mode in ("all", "unicast", "off", "broadcast", "multicast"), "unknown firewalld LogDenied")
    return mode


def check_logging(plan, command, *, enable=False):
    if plan.firewall_backend == "nftables":
        return
    if plan.firewall_backend == "firewalld":
        mode = firewalld_log_denied(command)
        if mode not in ("all", "unicast") and enable:
            command("firewall-cmd", "--set-log-denied=unicast")
            mode = firewalld_log_denied(command)
        require(mode in ("all", "unicast"), f"firewalld LogDenied is {mode}; expected all or unicast")
        return
    status = command("ufw", "status", "verbose")
    require("Status: active" in status, "UFW inactive")
    if not re.search(r"(?im)^Logging:\s+on\b", status):
        require(enable and re.search(r"(?im)^Logging:\s+off\b", status), "UFW logging off or unknown")
        command("ufw", "logging", "low")


def save_originals(state, root, targets):
    """Append newly managed files only. Retries must never overwrite the original."""
    path = state / "backup-manifest.json"
    data = json.loads(path.read_text()) if path.exists() else {"schema_version": 2, "files": {}}
    require(data["schema_version"] == 2, "invalid backup manifest")
    for p in targets:
        key = "/" + str(p.relative_to(root))
        if key in data["files"]:
            continue
        require(not p.is_symlink(), f"unsafe overlay {p}")
        entry = dict(path=key, exists=p.exists(), sha256=None)
        if entry["exists"]:
            info = p.stat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"unsafe overlay {p}")
            content = p.read_bytes()
            entry.update(sha256=sha(content), mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
            atomic(state / ("original-" + entry["sha256"]), content)
        data["files"][key] = entry
    atomic(path, data)


def checked_originals(state, root, allowed):
    path = state / "backup-manifest.json"
    private(path)
    data = json.loads(path.read_text())
    require(data["schema_version"] == 2 and data["files"], "invalid backup manifest")
    checked = []
    for key, entry in data["files"].items():
        p = root.joinpath(*absolute_parts(key))
        require(p in allowed and key == entry["path"] and type(entry["exists"]) is bool, "unexpected overlay path")
        content = None
        if entry["exists"]:
            require(re.fullmatch("[a-f0-9]{64}", entry["sha256"]), "invalid backup hash")
            backup = state / ("original-" + entry["sha256"])
            private(backup)
            content = backup.read_bytes()
            require(sha(content) == entry["sha256"], "damaged original file")
        checked.append((p, entry, content))
    return checked


def restore_originals(checked):
    for p, entry, content in checked:
        if content is None:
            p.unlink(missing_ok=True)
        else:
            atomic(p, content, entry["mode"], owner=(entry["uid"], entry["gid"]))


def _validate_bundle(files):
    host = host_manifest.validate_manifest(json.loads(files["host.json"], object_pairs_hook=host_manifest._unique))
    wanted = {"host.json"}
    if host["guard_layout"] == "standalone":
        wanted.update("guard/" + name for name in POLICIES)
        GuardConfig(json.loads(files["guard/guard.json"], object_pairs_hook=host_manifest._unique))
        whitelist(files["guard/source-whitelist.conf"].decode())
        blacklist(files["guard/source-blacklist.conf"].decode())
    require(files.keys() == wanted and len(files["host.json"]) <= 65536, "inconsistent host backup")
    return host


def backup_host(root, output=None):
    host = host_manifest.resolve_host(root)
    require(host["mode"] == "managed", "需要有效的 host.json")
    output = Path(output or time.strftime("vpskit-host-%Y%m%d-%H%M%S.tar.gz")).absolute()
    require(not output.exists() and not output.is_symlink(), "备份目标已存在")
    paths = ["host.json"]
    if host["guard_layout"] == "standalone":
        paths.extend("guard/" + name for name in POLICIES)
    files = {}
    for name in paths:
        path = root / "etc/vpskit" / name
        private(path.parent, 0o700)
        private(path)
        files[name] = path.read_bytes()
        require(len(files[name]) <= 4 * 1024**2, "oversized policy")
    _validate_bundle(files)
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            item = tarfile.TarInfo("etc/vpskit/" + name)
            item.mode, item.size = 0o600, len(content)
            archive.addfile(item, BytesIO(content))
    atomic(output, buffer.getvalue(), replace=False)
    print(output)


def restore_host(root, archive):
    archive = Path(archive)
    private(archive)
    files = {}
    allowed = {"etc/vpskit/host.json", *("etc/vpskit/guard/" + name for name in POLICIES)}
    try:
        with tarfile.open(archive, "r|gz") as tar:
            for item in tar:
                require(item.name in allowed and item.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and not item.linkname and item.mode == 0o600 and item.uid == item.gid == 0
                        and 0 <= item.size <= 4 * 1024**2, "不安全的备份成员或权限")
                allowed.remove(item.name)
                files[item.name.removeprefix("etc/vpskit/")] = tar.extractfile(item).read()
    except (tarfile.TarError, EOFError) as error:
        raise ValueError("无效的宿主机备份") from error
    host = _validate_bundle(files)
    current = host_manifest.resolve_host(root)
    require(current["mode"] != "legacy" and (current["mode"] != "orphaned-guard"
            or host["guard_layout"] == "standalone"), "拒绝覆盖其他布局")
    if current["mode"] == "managed":
        require(current == {"mode": "managed", **host}, "主机能力不同，请先通过 --profile 核对")
    # Validate every directory and existing target before replacing any policy.
    base = root / "etc/vpskit"
    for name in files:
        p = base / name
        with directory(absolute_parts(str(p.parent)), create=True) as fd:
            trusted(os.fstat(fd))
            os.fchmod(fd, 0o700)
            if p.exists() or p.is_symlink():
                os.close(regular(p.name, fd))
    for name in sorted(files):
        p = base / name
        with directory(absolute_parts(str(p.parent))) as fd:
            replace_file(fd, p.name, BytesIO(files[name]), 0o600, (-1, -1))
    print("已恢复策略，未加载运行态。请执行 --edge-init --wan IFACE 重新探测本机网卡和 SSH 端口。")


def online_delta(rules, existing):
    """Replace only the two owned chains, keeping all live address/timeout sets."""
    commands = []
    chain = None
    for line in rules.splitlines():
        text = line.strip()
        if text.startswith("set "):
            name = text.split()[1]
            if name not in existing:
                commands.append(f"add set inet vpskit_edge {text[4:]}")
            elif name in ("wan_ifaces", "ssh_ports", "admin_tcp", "panel_tcp", "ban_web_tcp", "ban_web_udp",
                          "cn_allow_v4", "cn_allow_v6") or name.startswith("intel_exempt_web_"):
                commands.append(f"flush set inet vpskit_edge {name}")
                if "elements = " in text:
                    values = text.partition("elements = ")[2].split(";", 1)[0]
                    commands.append(f"add element inet vpskit_edge {name} {values}")
        elif text.startswith("chain "):
            chain = text.split()[1]
            require(chain in ("prerouting", "intel_drop_check"), "unexpected chain")
            commands.append(f"flush chain inet vpskit_edge {chain}")
        elif text == "}":
            chain = None
        elif chain and text and not text.startswith(("type ", "#")):
            commands.append(f"add rule inet vpskit_edge {chain} {text}")
    return "\n".join(commands) + "\n"
