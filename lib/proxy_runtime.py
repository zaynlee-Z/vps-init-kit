"""Data-only plans and private per-host state for the standalone proxy profile."""
import argparse
import base64
from contextlib import ExitStack, closing, contextmanager, suppress
from datetime import datetime, timezone
import fcntl
import hashlib
import http.client
import http.cookiejar
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

import docker_user_audit
import host_manifest
from proxy_backend import DockerBackend, NativeBackend, SUI_DEFAULT_IMAGE, SUI_PINNED_DIGEST, backend_for
from safe_paths import absolute_parts, directory, private_directory, regular, replace_file, trusted

TEMPLATES = Path(__file__).resolve().parents[1] / "templates/proxy"
STATE = Path("etc/vpskit/proxy")
COMPOSE = Path("srv/proxy/s-ui")
DATA = Path("srv/data/s-ui")
BACKUPS = Path("var/backups/vps-init-kit/proxy")
HOST = Path("etc/vpskit/host.json")
TAILSCALE = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")
RESCUE = ("127.0.0.0/8", "::1/128", *TAILSCALE)
PORTS = ("sui_panel_port", "reality_port")
DEFAULT_REALITY_PORT = 18475
CONFIG_OPTIONS = {
    "firewall-mode": "firewall_mode",
    "ssh-allowlist": "ssh_allowlist", "sui-allowlist": "sui_admin_allowlist",
    "reality-allowlist": "reality_allowlist", "komari-endpoint": "komari_endpoint",
    "sni": "reality_sni", "ssh-user": "ssh_user", "pubkey": "ssh_pubkeys",
    "pubkey-file": "ssh_pubkey_file", "pubkey-github": "ssh_pubkey_github",
    "sui-image": "sui_image", "sui-panel-path": "sui_panel_path",
    "sui-admin-user": "sui_admin_user", "swap-mb": "swap_mb", "node-remark": "node_remark",
    "port-min": "port_min", "port-max": "port_max", "timezone": "timezone",
    "runtime": "runtime", "sui-sha256": "sui_sha256",
}


def _parts(path):
    path = Path(path).absolute()
    return () if path == Path("/") else absolute_parts(str(path))


@contextmanager
def _folder(root, path, *, create=False):
    """Walk only fixed relative paths under the supplied root, never following links."""
    with directory(_parts(root)) as base, directory(path.parts, parent=base, create=create, check=trusted) as fd:
        if create and (path in (STATE, STATE.parent, COMPOSE, DATA, BACKUPS) or DATA in path.parents
                       or COMPOSE in path.parents or STATE in path.parents):
            os.fchmod(fd, 0o700)
        yield fd


def _private(fd):
    info = os.fstat(fd)
    trusted(info)
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("expected a private 0600 file")


def _read(path, *, private=False, limit=1048576):
    parts = _parts(path)
    with directory(parts[:-1]) as parent, os.fdopen(regular(parts[-1], parent), "rb") as stream:
        if private:
            _private(stream.fileno())
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("file too large")
        return raw.decode("utf-8")


def _destination(parent, name):
    try:
        fd = regular(name, parent)
    except FileNotFoundError:
        return
    try:
        trusted(os.fstat(fd))
    finally:
        os.close(fd)


def _publish(parent, name, source, mode=0o600):
    _destination(parent, name)
    replace_file(parent, name, source, mode, (-1, -1))
    os.fsync(parent)


def _write(root, path, text, mode=0o600):
    with _folder(root, path.parent, create=True) as parent:
        _publish(parent, path.name, io.BytesIO(text.encode()), mode)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _json(raw):
    obj = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    return obj


def _dump(data):
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def _assignments(path, *, private=False):
    result = {}
    for number, line in enumerate(_read(path, private=private).split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"""([A-Z][A-Z0-9_]*)=(?:"([^"]*)"|'([^']*)'|([^\s'"]+))""", line)
        if not match or match[1] in result:
            raise ValueError(f"invalid or duplicate assignment on line {number}")
        value = next(v for v in match.groups()[1:] if v is not None)
        if not value.isprintable() or any(c in value for c in "`$\\;|&<>"):
            raise ValueError(f"unsafe assignment on line {number}")
        result[match[1]] = value
    return result


def _list(value):
    if isinstance(value, list):
        return value
    return re.split(r"[,\s]+", value.strip()) if value.strip() else []


def _networks(value, *, reality=False):
    entries = _list(value)
    if reality and entries == ["any"]:
        return entries
    result = []
    for entry in entries:
        net = ipaddress.ip_network(entry, strict=False)
        if not isinstance(entry, str) or "%" in entry or not net.prefixlen:
            raise ValueError("invalid network or /0 (only REALITY accepts explicit any)")
        if str(net) not in result:
            result.append(str(net))
    if not reality:
        nets = [ipaddress.ip_network(net) for net in result]
        for family in (4, 6):
            if any(not n.prefixlen for n in ipaddress.collapse_addresses(n for n in nets if n.version == family)):
                raise ValueError("management allowlist covers the entire address family")
    return result


def _hostname(value):
    name = value.lower().rstrip(".")
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                                  for part in name.split(".")):
        raise ValueError("invalid hostname")
    return name


def _validate_config(plan):
    plan["ssh_allowlist"] = _networks(plan["ssh_allowlist"])
    if plan["sui_admin_inherit_ssh"]:
        plan["sui_admin_allowlist"] = list(plan["ssh_allowlist"])
    else:
        panel = _list(plan["sui_admin_allowlist"])
        plan["sui_admin_allowlist"] = _networks([] if panel == ["[]"] else panel)
    plan["reality_allowlist"] = _networks(plan["reality_allowlist"], reality=True)
    for key in ("komari_disable_web_ssh", "komari_ignore_cert", "enable_bbr"):
        if type(plan[key]) is not bool:
            if plan[key] not in ("true", "false"):
                raise ValueError(f"expected true or false for {key}")
            plan[key] = plan[key] == "true"
    for key in ("port_min", "port_max", "swap_mb"):
        if not re.fullmatch("[0-9]+", str(plan[key])):
            if key == "swap_mb":
                raise ValueError("swap_mb only supports 512, 1024, 2048 or 4096 MB")
            raise ValueError(f"invalid integer for {key}")
        plan[key] = int(plan[key])
    if plan["swap_mb"] not in (512, 1024, 2048, 4096):
        raise ValueError("swap_mb only supports 512, 1024, 2048 or 4096 MB")
    if not 1 <= plan["port_min"] < plan["port_max"] <= 65535:
        raise ValueError("expected 1 <= port_min < port_max <= 65535")
    plan["reality_sni"] = _hostname(plan["reality_sni"])
    plan["reality_sni_fallbacks"] = [_hostname(s) for s in _list(plan["reality_sni_fallbacks"])]
    for key, pattern in {
        "firewall_mode": r"host-ufw|cloud-sg",
        "runtime": r"docker|native",
        "ssh_user": r"[a-z_][a-z0-9_-]{0,31}",
        "sui_admin_user": r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}",
        "sui_client_name": r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}",
        "sui_panel_path": r"/(?:[\w-]+/)*",
        "reality_fingerprint": r"[a-zA-Z0-9_-]+",
        "timezone": r"(?:[a-zA-Z0-9_+-]+(?:/[a-zA-Z0-9_+-]+)*)?",
        "docker_mirror": r"auto|cn|official",
        "sui_image": r"[a-z0-9][a-z0-9./:_-]*(?::[\w][\w.-]*|@sha256:[0-9a-f]{64})",
        "ssh_pubkey_github": r"[a-zA-Z0-9-]{0,39}",
    }.items():
        if not re.fullmatch(pattern, plan[key], re.ASCII):
            raise ValueError(f"invalid {key}")
    if plan["ssh_user"] == "root" or plan["sui_image"].lower().endswith(":latest"):
        raise ValueError("use a non-root SSH user and a pinned image")
    if plan["runtime"] == "native" and plan.get("sui_sha256"):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", plan["sui_sha256"]):
            raise ValueError("sui_sha256 must be a 64-hex digest")
    if plan["runtime"] == "native" and plan["sui_image"] != SUI_DEFAULT_IMAGE and not plan.get("sui_sha256"):
        raise ValueError("custom native version requires --sui-sha256 <64-hex>")
    if plan["komari_endpoint"]:
        url = urllib.parse.urlsplit(plan["komari_endpoint"])
        if (url.scheme not in ("http", "https") or not url.hostname or url.username is not None
                or url.query or url.fragment or url.port == 0):
            raise ValueError("expected a credential-free Komari endpoint")
    if any(not isinstance(plan[k], str) for k in ("node_remark", "ssh_pubkeys", "ssh_pubkey_file", "komari_endpoint")):
        raise ValueError("expected plain text configuration")
    if any(isinstance(v, str) and (not v.isprintable() or "PRIVATE KEY" in v) for v in plan.values()):
        raise ValueError("invalid public configuration")
    return plan


def parse_config(config=None, *, secrets_file=None, allow_insecure_secrets_for_test=False,
                 caller_ip=None, overrides=None, saved=None):
    defaults = _assignments(TEMPLATES / "proxy.conf.example")
    plan = {k.removeprefix("PROXY_").lower(): v for k, v in defaults.items()}
    panel_explicit = False
    if saved:
        plan.update({k: saved[k] for k in plan if k in saved})
    if config:
        values = _assignments(config)
        if values.keys() - defaults.keys():
            raise ValueError("secret or unknown key in shared proxy config")
        plan.update({k.removeprefix("PROXY_").lower(): v for k, v in values.items()})
        panel_explicit = "PROXY_SUI_ADMIN_ALLOWLIST" in values
    if overrides:
        if overrides.keys() - plan.keys():
            raise ValueError("unknown proxy option")
        plan.update(overrides)
        panel_explicit |= "sui_admin_allowlist" in overrides
    if panel_explicit:
        panel = _list(plan["sui_admin_allowlist"])
        inherit = len(panel) == 1 and isinstance(panel[0], str) and panel[0].lower() == "same-as-ssh"
    else:
        inherit = bool(saved and saved.get("sui_admin_inherit_ssh") is True)
    plan["sui_admin_inherit_ssh"] = inherit
    _validate_config(plan)
    if secrets_file:
        values = _assignments(secrets_file, private=not allow_insecure_secrets_for_test)
        if len(values) != 1 or not (values.get("KOMARI_TOKEN") or values.get("PROXY_KOMARI_TOKEN")):
            raise ValueError("expected one Komari token in secrets file")
    plan["komari_token_provided"] = bool(secrets_file)
    plan["reality_any"] = plan["reality_allowlist"] == ["any"]
    plan["warnings"] = ["REALITY is open to all IPv4 and IPv6 sources"] if plan["reality_any"] else []
    caller = ipaddress.ip_address(caller_ip) if caller_ip else None
    plan["caller_covered"] = any(caller in ipaddress.ip_network(net)
                                 for net in (*plan["ssh_allowlist"], *RESCUE)) if caller else False
    return plan


def _settings(plan):
    # Caller coverage and token presence describe a single invocation only.
    return {key: value for key, value in plan.items()
            if key not in ("caller_covered", "komari_token_provided", "warnings", "reality_any")}


def _run(*args, data=None, timeout=20):
    proc = subprocess.run(args, input=data, capture_output=True, timeout=timeout,
                          env={**os.environ, "LC_ALL": "C"})
    if proc.returncode or (args[0] == "ss" and proc.stderr):
        raise RuntimeError(f"{args[0]} failed")
    return proc.stdout


def _listeners(raw):
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            raise ValueError("invalid ss socket inventory")
        host, _, port = fields[4].rpartition(":")
        yield fields[0], host.strip("[]").split("%")[0], int(port), line


def used_ports(root, extra=()):
    used = {22, 41641, 2096}
    for value in extra:
        used.update(int(port) for port in _list(value))
    try:
        sockets = _run("ss", "-Htuln").decode()
    except (OSError, RuntimeError):
        if root == Path("/"):
            raise
    else:
        used.update(port for _, _, port, _ in _listeners(sockets))
    with suppress(FileNotFoundError):
        raw = _read(root / "srv/ops/ports.env")
        used.update(int(port) for port in re.findall(r"\b[0-9]{1,5}\b", raw))
    ssh = root / "etc/ssh/sshd_config.d"
    try:
        with directory(_parts(ssh)) as fd:
            names = os.listdir(fd)
    except FileNotFoundError:
        names = []
    for name in names:
        if name.endswith(".conf"):
            raw = _read(ssh / name)
            used.update(int(p) for p in re.findall(r"(?im)^\s*Port[\s=]+(\d+)\b", raw))
    return used


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _x25519():
    # RFC 8410 PKCS#8 and SubjectPublicKeyInfo. No private key in argv or on disk.
    der = _run("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
    public = _run("openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", data=der)
    if (der[:-32] != bytes.fromhex("302e020100300506032b656e04220420")
            or public[:-32] != bytes.fromhex("302a300506032b656e032100")):
        raise ValueError("unexpected X25519 encoding")
    return _b64(der[-32:]), _b64(public[-32:])


def _validate_keys(state):
    keys = ("reality_private_key", "reality_public_key")
    if not any(k in state for k in keys):
        return False
    for key in keys:
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", state.get(key, "")):
            raise ValueError("invalid or incomplete REALITY keypair")
    return True


def _validate_ports(state):
    ports = [state[k] for k in PORTS if k in state]
    if len(set(ports)) != len(ports) or any(type(p) is not int or not 1 <= p <= 65535
                                            or p in (22, 2096, 41641) for p in ports):
        raise ValueError("invalid or conflicting proxy ports")


def _validate_state(state, *, require_complete=False):
    version = state.get("schema_version")
    if type(version) is not int or version != 1:
        raise ValueError("unsupported proxy instance schema")
    _validate_ports(state)
    runtime = state.get("runtime", "docker")
    if runtime not in ("docker", "native"):
        raise ValueError("invalid proxy runtime")
    if type(state.get("adopted", False)) is not bool:
        raise ValueError("invalid adopted flag")
    keys_ready = _validate_keys(state)
    if "reality_uuid" in state and str(uuid.UUID(state["reality_uuid"])) != state["reality_uuid"]:
        raise ValueError("invalid REALITY UUID")
    if "reality_short_id" in state and not re.fullmatch("[a-fA-F0-9]{16}", state["reality_short_id"]):
        raise ValueError("invalid short ID")
    if "sui_admin_password" in state and (not state["sui_admin_password"]
                                          or not state["sui_admin_password"].isprintable()):
        raise ValueError("invalid panel password")
    if require_complete:
        required = (*PORTS,)
        if not state.get("adopted"):
            required += ("reality_uuid", "reality_short_id", "sui_admin_password")
        if (not state.get("adopted") and not keys_ready) or not all(k in state for k in required) \
                or not isinstance(state.get("config"), dict):
            raise ValueError("incomplete proxy instance")
        return parse_config(saved=state["config"])


def _load(root, *, missing=False):
    # Only a missing entry permits first-time generation. Failure to reopen
    # a pinned file (e.g. an unavailable /proc/self/fd) is not evidence of absence.
    try:
        with _folder(root, STATE) as parent:
            os.stat("instance.json", dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if missing:
            return {}
        raise
    state = _json(_read(root / STATE / "instance.json", private=True))
    state.setdefault("runtime", "docker")
    state.setdefault("adopted", False)
    _validate_state(state)
    return state


def _save(root, state):
    _write(root, STATE / "instance.json", _dump(state))


@contextmanager
def _locked(root):
    with _folder(root, STATE.parent, create=True) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with _folder(root, STATE, create=True):
            yield


def _export(path, state, plan):
    parts = _parts(path)
    values = {"SUI_PANEL_PORT": state["sui_panel_port"], "SUI_REALITY_PORT": state["reality_port"],
              "SUI_ADMIN_PASSWORD": state["sui_admin_password"], "SUI_ADMIN_USER": plan["sui_admin_user"],
              "SUI_PANEL_PATH": plan["sui_panel_path"], "SUI_IMAGE": plan["sui_image"]}
    for key in ("reality_uuid", "reality_short_id", "reality_public_key", "reality_private_key"):
        if key in state:
            values[key.upper()] = state[key]
    raw = "".join(f"{k}={shlex.quote(str(v))}\n" for k, v in values.items())
    with directory(parts[:-1]) as fd:
        trusted(os.fstat(fd))
        _publish(fd, parts[-1], io.BytesIO(raw.encode()))


def ensure_instance(root, plan, *, extra_ports=(), gen_keys=False, mark_step=None, export=None):
    if export and Path(export).absolute() in {root / HOST, root / STATE / "instance.json",
                                             root / STATE / "delivery.json", root / STATE / "delivery.txt",
                                             root / COMPOSE / ".env", root / COMPOSE / "compose.yaml"}:
        raise ValueError("export would overwrite managed state")
    with _locked(root):
        state = _load(root, missing=True)
        if any(k not in state for k in PORTS):
            used = used_ports(root, extra_ports) | {state.get(k) for k in PORTS}
            available = [p for p in range(plan["port_min"], plan["port_max"] + 1) if p not in used]
            if "reality_port" not in state:
                if not available:
                    raise ValueError("insufficient free ports")
                if DEFAULT_REALITY_PORT in available:
                    state["reality_port"] = DEFAULT_REALITY_PORT
                    available.remove(DEFAULT_REALITY_PORT)
                else:
                    state["reality_port"] = available.pop(secrets.randbelow(len(available)))
            if "sui_panel_port" not in state:
                if not available:
                    raise ValueError("insufficient free ports")
                state["sui_panel_port"] = available.pop(secrets.randbelow(len(available)))
        if "sui_admin_password" not in state and not state.get("adopted"):
            state["sui_admin_password"] = secrets.token_urlsafe(18)
        if "reality_uuid" not in state:
            state["reality_uuid"] = str(uuid.uuid4())
        if "reality_short_id" not in state:
            state["reality_short_id"] = secrets.token_hex(8)
        if gen_keys and not _validate_keys(state):
            state["reality_private_key"], state["reality_public_key"] = _x25519()
        steps = state.setdefault("steps_completed", [])
        if mark_step and mark_step not in steps:
            steps.append(mark_step)
        if not isinstance(steps, list) or any(not re.fullmatch(r"[\w.-]{1,64}", s, re.ASCII) for s in steps):
            raise ValueError("invalid step name")
        state["schema_version"] = 1
        state["runtime"] = plan.get("runtime", state.get("runtime", "docker"))
        state["adopted"] = bool(state.get("adopted", False))
        state["config"] = _settings(plan)
        _save(root, state)
        if export:
            _export(export, state, plan)
        return {**{k: state[k] for k in PORTS}, "steps_completed": steps,
                "keys_ready": _validate_keys(state), "instance": str(root / STATE / "instance.json")}


def set_reality_port(root, port, *, extra_ports=(), check_only=False):
    if type(port) is not int or not 10000 <= port <= 60000 or port in (22, 2096, 41641):
        raise ValueError("REALITY port must be between 10000 and 60000")
    with _locked(root):
        state = _load(root)
        _validate_state(state, require_complete=True)
        if port == state["sui_panel_port"]:
            raise ValueError("REALITY port conflicts with S-UI panel port")
        old_port = state["reality_port"]
        if port == old_port:
            return {"changed": False, "old_port": old_port, "reality_port": port}
        used = used_ports(root, extra_ports) - {old_port}
        if port in used:
            raise ValueError(f"port {port} is already in use")
        if not check_only:
            state["reality_port"] = port
            _save(root, state)
        return {"changed": True, "old_port": old_port, "reality_port": port}


def _native_sqlite_values(database):
    """Read native S-UI settings and inbound records without taking a write lock."""
    values = []
    with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ("settings", "inbounds"):
            if table not in tables:
                continue
            columns = [row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')]
            query = f'SELECT {", ".join("\"" + c.replace("\"", "\"\"") + "\"" for c in columns)} FROM "{table}"'
            for row in connection.execute(query):
                record = dict(zip(columns, row))
                record["_table"] = table
                values.append(record)
    return values


_PANEL_PORT_KEYS = {"webport", "panel_port", "panelport", "port", "sui_panel_port"}
_REALITY_PORT_KEYS = {"listen_port", "reality_port", "inbound_port"}


def _native_ports(values):
    panel, reality = set(), set()

    def walk(value, key="", table=""):
        if isinstance(value, dict):
            for name, item in value.items():
                if name == "_table":
                    continue
                walk(item, str(name).lower(), table)
        elif isinstance(value, list):
            for item in value:
                walk(item, key, table)
        elif isinstance(value, int) and 1 <= value <= 65535:
            if key in _REALITY_PORT_KEYS or (table == "inbounds" and key == "port"):
                reality.add(value)
            elif table != "inbounds" and key in _PANEL_PORT_KEYS:
                panel.add(value)
        elif isinstance(value, str):
            with suppress(ValueError):
                parsed = json.loads(value)
                walk(parsed, key, table)
            if value.isdigit() and 1 <= int(value) <= 65535:
                if key in _REALITY_PORT_KEYS or (table == "inbounds" and key == "port"):
                    reality.add(int(value))
                elif table != "inbounds" and key in _PANEL_PORT_KEYS:
                    panel.add(int(value))

    for row in values:
        table = str(row.get("_table", "")) if isinstance(row, dict) else ""
        if isinstance(row, dict) and table != "inbounds":
            setting_key = str(row.get("key", row.get("name", ""))).lower()
            setting_value = row.get("value")
            if setting_key in _PANEL_PORT_KEYS and str(setting_value).isdigit() and 1 <= int(setting_value) <= 65535:
                panel.add(int(setting_value))
        walk(row, table=table)
    return panel, reality


def _native_service_discovery(root):
    details = {}
    with suppress(OSError, RuntimeError):
        raw = _run("systemctl", "show", "s-ui.service", "--property=ExecStart,WorkingDirectory,FragmentPath").decode()
        details = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    if details.get("FragmentPath") and not details["FragmentPath"].endswith("s-ui.service"):
        raise ValueError("s-ui.service unit path is not trusted")
    if details.get("WorkingDirectory") and not details["WorkingDirectory"].startswith("/"):
        raise ValueError("s-ui.service WorkingDirectory is invalid")
    if details.get("ExecStart") and "/sui" not in details["ExecStart"]:
        raise ValueError("s-ui.service ExecStart does not point to sui")
    listeners = []
    with suppress(OSError, RuntimeError):
        listeners = list(_listeners(_run("ss", "-Htnup").decode()))
    return details, listeners


def adopt_native(root, *, reality_port=None, panel_port=None, firewall_mode="host-ufw", with_guard=False):
    """Adopt an existing native S-UI installation without regenerating secrets."""
    root = Path(root)
    state_dir = root / STATE
    database_candidates = [root / "usr/local/s-ui/db/s-ui.db", root / "srv/data/s-ui/db/s-ui.db"]
    database = next((path for path in database_candidates if path.is_file()), None)
    if database is None:
        raise ValueError("native S-UI SQLite database was not found")
    _native_service_discovery(root)
    values = _native_sqlite_values(database)
    discovered_panel, discovered_reality = _native_ports(values)
    if panel_port is None:
        if len(discovered_panel) != 1:
            raise ValueError("ambiguous S-UI panel ports detected: " + ", ".join(map(str, sorted(discovered_panel))))
        panel_port = next(iter(discovered_panel))
    if reality_port is None:
        if len(discovered_reality) != 1:
            raise ValueError("ambiguous REALITY ports detected: " + ", ".join(map(str, sorted(discovered_reality))))
        reality_port = next(iter(discovered_reality))
    if type(panel_port) is not int or type(reality_port) is not int:
        raise ValueError("adopted panel and REALITY ports must be integers")
    _validate_ports({"sui_panel_port": panel_port, "reality_port": reality_port})
    plan = parse_config(overrides={"runtime": "native", "firewall_mode": firewall_mode})
    backup_dir = root / BACKUPS
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    db_backup = backup_dir / "adopted-s-ui.db"
    NativeBackend.sqlite_backup(database, db_backup)
    unit = root / "etc/systemd/system/s-ui.service"
    if not unit.exists():
        unit = Path("/etc/systemd/system/s-ui.service")
    if unit.is_file():
        shutil.copy2(unit, backup_dir / "s-ui.service")
    cert_dir = database.parent.parent / "cert"
    if cert_dir.is_dir():
        shutil.copytree(cert_dir, backup_dir / "cert", dirs_exist_ok=True)
    host_path = root / HOST
    if host_path.is_file():
        existing_manifest = host_manifest.validate_manifest(_json(host_path.read_text()))
        if existing_manifest["profile"] != "proxy":
            raise ValueError("cannot adopt proxy on an existing non-proxy managed host")
    state = {"schema_version": 1, "runtime": "native", "adopted": True,
             "sui_panel_port": panel_port, "reality_port": reality_port,
             "sui_dir": "/usr/local/s-ui", "sui_db": "/usr/local/s-ui/db/s-ui.db",
             "sui_service": "/etc/systemd/system/s-ui.service", "config": _settings(plan),
             "steps_completed": ["adopt"]}
    with _locked(root):
        _save(root, state)
    # write_manifest acquires its own flock on /etc/vpskit, so call it outside _locked().
    host_manifest.write_manifest(
        root,
        host_manifest.expand_profile("proxy", proxy_runtime="native", with_guard=with_guard),
    )
    return {"adopted": True, "runtime": "native", "sui_panel_port": panel_port,
            "reality_port": reality_port, "backup": str(db_backup)}


def verify_sni(sni, fallbacks=(), timeout=5):
    if not 0 < timeout <= 300:
        raise ValueError("expected a timeout between 0 and 300 seconds")
    context = ssl.create_default_context()
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2", "http/1.1"])
    result = dict(ok=False, sni=None, tls_version=None, alpn=None, latency_ms=None, tried=[])
    for host in dict.fromkeys(_hostname(n) for n in [sni, *fallbacks]):
        result["tried"].append(host)
        start = time.monotonic()
        try:
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    alpn = tls.selected_alpn_protocol()
                    if tls.version() == "TLSv1.3" and alpn in ("h2", "http/1.1"):
                        result.update(ok=True, sni=host, tls_version=tls.version(), alpn=alpn,
                                      latency_ms=round((time.monotonic() - start) * 1000, 1))
                        break
        except OSError:
            continue
    return result


def render_compose(root, plan, state):
    return backend_for(plan, state, root).render_compose(root, plan, state)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("S-UI redirect refused")


class SuiAPI:
    def __init__(self, state, plan, base_url=None):
        self.url = base_url or f"http://127.0.0.1:{state['sui_panel_port']}{plan['sui_panel_path']}"
        parts = urllib.parse.urlsplit(self.url)
        if (parts.scheme not in ("http", "https") or parts.hostname not in ("127.0.0.1", "::1", "localhost")
                or parts.username is not None or parts.query or parts.fragment):
            raise ValueError("expected a loopback S-UI URL")
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.request("login", {"user": plan["sui_admin_user"], "pass": state["sui_admin_password"]})

    def request(self, endpoint, form=None):
        request = urllib.request.Request(self.url.rstrip("/") + "/api/" + endpoint)
        if form is not None:
            request.data = urllib.parse.urlencode(form).encode()
            request.add_header("X-Requested-With", "XMLHttpRequest")
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        with self.opener.open(request, timeout=10) as response:
            payload = _json(response.read(8 * 1024 * 1024))
        if payload.get("success") is not True:
            raise ValueError(f"S-UI {endpoint} failed")
        return payload.get("obj")

    def records(self, kind):
        data = self.request(kind)
        if isinstance(data, dict):
            data = data[kind]
        if data is None:
            return []
        if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
            raise ValueError("invalid S-UI inventory")
        return data

    def save(self, kind, data, action="new"):
        if kind not in ("tls", "inbounds", "clients") or action not in ("new", "edit"):
            raise ValueError("unsupported S-UI object or action")
        return self.request("save", {"object": kind, "action": action, "data": json.dumps(data)})

    def running(self):
        status = self.request("status?r=sbd")
        status = status.get("sbd", status)
        if type(status.get("running")) is not bool:
            raise ValueError("missing sing-box status")
        return status["running"]

    def keypair(self):
        pair = {}
        for row in self.request("keypairs?k=reality"):
            name, _, key = row.partition(":")
            pair[name.strip()] = key.strip()
        return pair["PrivateKey"], pair["PublicKey"]


def _matches(actual, desired):
    # S-UI may return additional defaults and JSON columns encoded as strings.
    if isinstance(actual, str) and isinstance(desired, (dict, list)):
        actual = json.loads(actual, object_pairs_hook=_unique)
    if isinstance(desired, dict):
        return isinstance(actual, dict) and all(k in actual and _matches(actual[k], v)
                                                for k, v in desired.items())
    if type(desired) in (bool, int):
        return type(actual) is type(desired) and actual == desired
    return actual == desired


def _client_detail(api, row):
    if "config" in row:
        return row
    ident = row.get("id")
    if type(ident) is not int or ident <= 0:
        raise ValueError("invalid S-UI client ID")
    detail = api.request(f"clients?id={ident}")
    if isinstance(detail, dict):
        detail = detail.get("clients", detail.get("client", detail))
    records = detail if isinstance(detail, list) else [detail]
    if len(records) != 1 or not isinstance(records[0], dict) or not _matches(records[0].get("id", ident), ident):
        raise ValueError("invalid S-UI client detail")
    return {**row, **records[0]}


def _ensure_object(api, kind, desired, *, allow_port_update=False):
    key = "tag" if kind == "inbounds" else "name"
    for attempt in range(2):
        rows = api.records(kind)
        found = [row for row in rows if row[key] == desired[key]]
        if kind == "inbounds" and any(row[key] != desired[key] and row.get("listen_port") == desired["listen_port"]
                                      for row in rows):
            raise ValueError("S-UI inbound port already in use")
        if kind == "clients" and len(found) == 1:
            found = [_client_detail(api, found[0])]
        if found:
            # Never edit unrelated records, reset quotas, or replace a user's keys.
            required = {"tls": ("server", "client"),
                        "inbounds": ("type", "enable", "listen", "listen_port", "tls_id"),
                        "clients": ("enable", "config", "inbounds")}[kind]
            if len(found) != 1 or not _matches(found[0], {k: desired[k] for k in required}):
                if (kind == "inbounds" and allow_port_update and attempt == 0 and len(found) == 1
                        and "listen_port" in found[0]
                        and _matches(found[0], {k: desired[k] for k in required if k != "listen_port"})):
                    updated = {**found[0], "listen_port": desired["listen_port"]}
                    api.save("inbounds", updated, action="edit")
                    continue
                raise ValueError(f"conflicting S-UI {kind} record")
            if kind == "clients":
                return
            ident = found[0]["id"]
            if type(ident) is not int or ident <= 0:
                raise ValueError("invalid S-UI record ID")
            return ident
        if attempt == 0:
            api.save(kind, desired)
    raise ValueError(f"S-UI did not persist {kind}")


def _expected_sui_objects(plan, state):
    name, sni = plan["sui_client_name"], plan["reality_sni"]
    tls = {
        "name": "vpskit-" + name,
        "server": {"enabled": True, "server_name": sni, "reality": {
            "enabled": True, "short_id": [state["reality_short_id"]]}},
        "client": {"reality": {"public_key": state["reality_public_key"]},
                   "utls": {"enabled": True, "fingerprint": plan["reality_fingerprint"]}},
    }
    inbound = {"type": "vless", "tag": "vpskit-" + name, "enable": True,
               "listen_port": state["reality_port"]}
    client = {"enable": True, "name": name,
              "config": {"vless": {"uuid": state["reality_uuid"], "flow": "xtls-rprx-vision"}}}
    return tls, inbound, client


def _provision_records(api, plan, state, remark, *, update_reality_port=False):
    tls, inbound, client = _expected_sui_objects(plan, state)
    tls["server"]["reality"].update(handshake={"server": tls["server"]["server_name"], "server_port": 443},
                                    private_key=state["reality_private_key"], max_time_difference="1m")
    tls_id = _ensure_object(api, "tls", tls)
    inbound.update(listen="::", tls_id=tls_id, addrs=[], out_json={})
    inbound_id = _ensure_object(api, "inbounds", inbound, allow_port_update=update_reality_port)
    client["config"]["vless"]["name"] = client["name"]
    client.update(inbounds=[inbound_id], links=[], volume=0, expiry=0,
                  desc="Managed by vps-init-kit proxy profile", group="proxy", remark=remark)
    _ensure_object(api, "clients", client)
    if update_reality_port or not api.running():
        api.request("restartSb", {})
        for _ in range(10):
            if api.running():
                break
            time.sleep(0.5)
        else:
            raise ValueError("sing-box is not running")
    return inbound_id


def _server_name(host):
    if ":" in host:
        if "%" in host:
            raise ValueError("scoped addresses are not supported")
        return f"[{ipaddress.IPv6Address(host.removeprefix('[').removesuffix(']'))}]"
    return _hostname(host)


def _delivery(plan, state, host, remark):
    params = {"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality",
              "sni": plan["reality_sni"], "fp": plan["reality_fingerprint"],
              "pbk": state["reality_public_key"], "sid": state["reality_short_id"], "type": "tcp"}
    link = (f"vless://{state['reality_uuid']}@{host}:{state['reality_port']}?"
            + urllib.parse.urlencode(params) + "#" + urllib.parse.quote(remark, safe=""))
    return {"sui_panel_url": f"http://{host}:{state['sui_panel_port']}{plan['sui_panel_path']}",
            "sui_admin_user": plan["sui_admin_user"], "sui_admin_password": state["sui_admin_password"],
            "vless_uri": link}


def _panel_access_note(port, ssh_user, server, *, firewall_mode="host-ufw"):
    if firewall_mode == "cloud-sg":
        ssh_user = "<ssh_user>"
    return ("公网直连 S-UI 的 HTTP 流量未加密。建议使用 Tailscale 或 SSH 本地端口转发 "
            f"ssh -L {port}:127.0.0.1:{port} {ssh_user}@{server.strip('[]')}")


def _delivery_text(data, *, ssh_user="<ssh_user>", server="<server>", firewall_mode="host-ufw"):
    port = urllib.parse.urlsplit(data["sui_panel_url"]).port
    return (f"S-UI: {data['sui_panel_url']}\nUser: {data['sui_admin_user']}\n"
            f"{_panel_access_note(port, ssh_user, server, firewall_mode=firewall_mode)}\n"
            f"Password: {data['sui_admin_password']}\nVLESS: {data['vless_uri']}\n")


def _sui(*args, data=None, timeout=20):
    return _run("docker", "exec", *(("-i",) if data else ()), "s-ui", *args, data=data, timeout=timeout)


def _configure_panel(plan, state):
    db_dir = Path("/") / DATA / "db"
    database = db_dir / "s-ui.db"
    if "inbound_id" in state or os.path.lexists(database):
        return

    # Configure an unpublished DB. An interrupted CLI invocation must never
    # leave a live factory password or an ambiguous half-initialized database.
    folder = Path("/") / COMPOSE
    compose = ("docker", "compose", "--env-file", str(folder / ".env"), "-f", str(folder / "compose.yaml"))
    with tempfile.TemporaryDirectory(dir=db_dir) as stage:
        command = """
IFS= read -r pw
./sui >/dev/null 2>&1 &
server=$!
attempt=0
until ./sui healthcheck >/dev/null 2>&1; do
    kill -0 "$server"
    attempt=$((attempt + 1))
    [ "$attempt" -lt 20 ] || exit 1
    sleep 1
done
kill "$server"
wait "$server" || :
./sui setting -port "$1" -path "$2"
exec ./sui admin -username "$3" -password "$pw"
"""
        _run(*compose, "run", "--rm", "--no-deps", "-T", "-v", f"{stage}:/app/db",
             "--entrypoint", "sh", "s-ui", "-ec", command, "sui", str(state["sui_panel_port"]),
             plan["sui_panel_path"], plan["sui_admin_user"], data=(state["sui_admin_password"] + "\n").encode(),
             timeout=60)
        # SQLite backup includes committed WAL pages before publishing the DB.
        with closing(sqlite3.connect((Path(stage) / "s-ui.db").as_uri() + "?mode=ro", uri=True)) as source, \
                closing(sqlite3.connect(Path(stage) / "configured.db")) as destination:
            source.backup(destination)
        os.chmod(Path(stage) / "configured.db", 0o600)
        os.link(Path(stage) / "configured.db", database)
    _run(*compose, "up", "-d", timeout=90)
    _run("docker", "restart", "s-ui")
    deadline = time.monotonic() + 20
    while True:
        try:
            _sui("./sui", "healthcheck", timeout=max(0.01, deadline - time.monotonic()))
            return
        except (RuntimeError, subprocess.TimeoutExpired):
            if time.monotonic() >= deadline:
                raise ValueError("S-UI healthcheck failed after panel initialization") from None
            time.sleep(0.5)


def provision_sui(root, plan, *, host=None, base_url=None, configure_panel=False, update_reality_port=False):
    with _locked(root):
        state = _load(root)
        server = _server_name(host or state.get("server") or socket.gethostname())
        remark = plan["node_remark"] or server
        if configure_panel and "inbound_id" not in state:
            if base_url or root != Path("/"):
                raise ValueError("panel initialization requires a fresh live deployment")
            _configure_panel(plan, state)
        api = SuiAPI(state, plan, base_url)
        if not _validate_keys(state):
            state["reality_private_key"], state["reality_public_key"] = api.keypair()
            _validate_keys(state)
            _save(root, state)
        state["inbound_id"] = _provision_records(api, plan, state, remark, update_reality_port=update_reality_port)
        state.update(server=server, config=_settings(plan))
        _save(root, state)
        delivery = _delivery(plan, state, server, remark)
        _write(root, STATE / "delivery.json", _dump(delivery))
        _write(root, STATE / "delivery.txt", _delivery_text(
            delivery, ssh_user=plan["ssh_user"], server=server, firewall_mode=plan["firewall_mode"]))
        return {"ok": True, "sing_box_running": True, "delivery": str(root / STATE / "delivery.txt")}


def firewall_plan(plan, state):
    cloud_managed = plan["firewall_mode"] == "cloud-sg"
    rules, cloud = [], []
    docker_runtime = plan.get("runtime", "docker") == "docker"
    for label, port, sources, docker in (
        ("SSH", 22, plan["ssh_allowlist"], False),
        ("S-UI Panel", state["sui_panel_port"], plan["sui_admin_allowlist"], docker_runtime),
        ("REALITY", state["reality_port"], plan["reality_allowlist"], docker_runtime),
    ):
        networks = ["0.0.0.0/0", "::/0"] if sources == ["any"] else list(sources)
        tag = "VPSKit Proxy " + label
        cloud.append({"tag": tag, "port": port, "protocol": "tcp", "sources": networks.copy()})
        if cloud_managed:
            continue
        if label != "REALITY":
            networks.extend(TAILSCALE)
        for net in dict.fromkeys(networks):
            for chain in (("INPUT", "ROUTE") if docker else ("INPUT",)):
                rules.append({"tag": tag, "chain": chain, "docker_user": chain == "ROUTE",
                              "action": "allow", "protocol": "tcp", "port": port, "from": net,
                              "family": ipaddress.ip_network(net).version})
    if cloud_managed:
        order = ["Configure trusted admin sources for SSH 22/tcp in the cloud security group",
                 "Allow S-UI panel port only for trusted admin sources (or use SSH port forwarding / Tailscale)",
                 "Allow REALITY port for client or relay sources in the cloud security group",
                 "Komari Agent uses outbound connections only; no inbound port is required"]
    else:
        order = ["Keep a rescue session and allow trusted SSH sources first",
                 "Apply IPv4 and IPv6 UFW and DOCKER-USER protection",
                 "Allow panel and REALITY sources in the cloud firewall",
                 "Test a new SSH session and external access before removing old rules"]
    return {"rules": rules, "warnings": plan["warnings"], "firewall_mode": plan["firewall_mode"],
            "cloud_security_group": {"ingress": cloud, "default": "deny", "order": order}}


def _ufw_checks(raw, desired, protected_ports=()):
    """Check ordered ingress rules for both UFW chains and address families."""
    wanted = {(r["port"], r["chain"], str(ipaddress.ip_network(r["from"], strict=False)), r["tag"])
              for r in desired}
    ports = {r[0] for r in wanted} | set(protected_ports)
    denied_rules = {}
    found, unsafe = set(), set()
    lines = raw.splitlines()
    for line in lines:
        rule, _, tag = line.partition("#")
        match = re.fullmatch(r"(.+?)\s+(ALLOW|LIMIT|DENY|REJECT)(?:\s+(IN|FWD|OUT))?\s+(.+)", rule.strip())
        if not match or match[3] == "OUT":
            continue
        target, action, direction, source = match.groups()
        target, target_v6 = re.subn(r"(?<!\S)\(v6\)(?!\S)", "", target)
        source, source_v6 = re.subn(r"(?<!\S)\(v6\)(?!\S)", "", source)
        target, target_iface = re.subn(r"(?<!\S)on\s+\S+", "", target)
        source, source_iface = re.subn(r"(?<!\S)on\s+\S+", "", source)
        sources = source.split()
        if not sources:
            continue
        source = sources[0]
        scoped = bool(target_iface or source_iface or len(sources) > 1)

        tokens = target.split()
        if not tokens:
            continue
        destination = None
        with suppress(ValueError):
            destination = ipaddress.ip_network(tokens[0], strict=False)
        if destination is not None:
            scoped = True
            tokens.pop(0)
        target = " ".join(tokens).lower() or "anywhere"
        service, _, protocol = target.partition("/")
        if protocol not in ("", "tcp"):
            continue

        if service in ("openssh", "ssh"):
            service = "22"
        exact_port = int(service) if re.fullmatch(r"[0-9]{1,5}", service) else None
        ranges = [(int(low), int(high or low)) for low, high in
                  re.findall(r"(?:^|,)([0-9]{1,5})(?::([0-9]{1,5}))?(?=,|$)", service)]

        chain = "ROUTE" if direction == "FWD" else "INPUT"
        ipv6 = target_v6 or source_v6 or (destination is not None and destination.version == 6)
        if source == "Anywhere":
            source = "::/0" if ipv6 else "0.0.0.0/0"
        net = None
        with suppress(ValueError):
            address = ipaddress.ip_network(source, strict=False)
            if not ipv6 or address.version == 6:
                net = address

        for port in ports:
            if service != "anywhere" and not any(low <= port <= high for low, high in ranges):
                continue
            if action in ("DENY", "REJECT"):
                if net is not None:
                    denied_rules.setdefault((port, chain, net.version), []).append(net)
                continue
            entry = (port, chain, str(net), tag.strip())
            if action == "ALLOW" and not scoped and exact_port == port and entry in wanted:
                if any(deny.overlaps(net) for deny in denied_rules.get((port, chain, net.version), ())):
                    unsafe.add(port)
                else:
                    found.add(entry)
            else:
                unsafe.add(port)
    unsafe.update(r[0] for r in wanted - found)
    active = any(line.rstrip() == "Status: active" for line in lines)
    default = next((line for line in lines if line.startswith("Default: ")), "")
    return {"ufw_active": active and default.startswith("Default: deny (incoming)")
            and "allow (routed)" not in default,
            "ssh_allowlist_ok": 22 not in unsafe, "proxy_rules_ok": not (unsafe - {22}),
            "unsafe_ports": sorted(unsafe)}


def _ufw_tsv(path):
    rules = []
    for line in _read(path).splitlines():
        if not line.strip():
            continue
        chain, port, proto, cidr, tag = line.split("\t")
        port = int(port)
        if chain not in ("INPUT", "ROUTE") or proto != "tcp" or not 1 <= port <= 65535:
            raise ValueError("invalid UFW TSV chain, protocol, or port")
        rules.append({"chain": chain, "port": port, "from": cidr, "tag": tag})
    return rules


def _unexpected_listeners(listeners, state, *, cloud_managed):
    for proto, addr, port, line in listeners:
        if port == 5355 and re.search(r'"systemd-resolve(?:d)?"', line):
            continue
        if proto == "tcp" and (port in (22, state.get("sui_panel_port"), state.get("reality_port"))
                               or (cloud_managed and re.search(r'"sshd(-session)?"', line))):
            continue
        if addr != "*":
            address = ipaddress.ip_address(addr)
            if any(address in ipaddress.ip_network(n) for n in RESCUE):
                continue
            if proto == "udp" and port == 546 and address.version == 6 and address.is_link_local:
                continue
        if proto == "udp" and ((port == 41641 and "tailscaled" in line)
                               or (port in (68, 546) and re.search(r"dhclient|dhcpcd|systemd-network|networkd", line))
                               or (port == 123 and re.search(r"ntpd|chronyd|systemd-timesyn|timesyncd", line))):
            continue
        yield proto, port, line


def _unexpected(listeners, state, *, cloud_managed=False):
    return sorted({port for _, port, _ in _unexpected_listeners(listeners, state, cloud_managed=cloud_managed)})


def _unexpected_details(listeners, state, *, cloud_managed=False):
    unexpected = set()
    for proto, port, line in _unexpected_listeners(listeners, state, cloud_managed=cloud_managed):
        process = re.search(r'users:\(\("([^"]+)"', line)
        endpoint = f"{port}/{proto}"
        unexpected.add(f"{endpoint}({process[1]})" if process else endpoint)
    return sorted(unexpected)


PROBE_ERRORS = (OSError, RuntimeError, ValueError, TypeError, IndexError, KeyError, AttributeError,
                subprocess.SubprocessError, http.client.HTTPException)


def _komari_facts(status):
    installed = status.get("install_state")
    running = status.get("process_state")
    return {"komari_installed": (installed in ("installed", "binary-only") if installed is not None
                                 else status.get("komari_installed", status.get("installed")) is True),
            "komari_configured": installed not in (None, "not-installed"),
            "komari_running": (running == "running" if running is not None
                               else status.get("komari_running", status.get("running")) is True),
            "komari_endpoint": (status.get("endpoint") or "").strip().rstrip("/"),
            "komari_online": {"online": True, "error": False, "offline": False}.get(status.get("online_state"))}


def _komari_kv(raw):
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def _live_checks(plan, state, komari=None, *, skip_sni_check=False):
    facts = {}

    def output(*args):
        return _run(*args).decode().strip()

    with suppress(*PROBE_ERRORS):
        info = dict(re.findall(r"^(MemTotal|SwapTotal):\s+(\d+)", _read("/proc/meminfo"), re.M))
        facts.update(ram_mb=int(info["MemTotal"]) // 1024, swap_mb=int(info["SwapTotal"]) // 1024,
                     disk_free_mb=shutil.disk_usage("/srv" if Path("/srv").exists() else "/").free // 1048576)
    with suppress(*PROBE_ERRORS):
        facts["failed_units"] = output("systemctl", "--failed", "--no-legend", "--plain").splitlines()
    with suppress(*PROBE_ERRORS):
        config = output("sshd", "-T").splitlines()
        facts["password_authentication"] = "no" if "passwordauthentication no" in config else "yes"
        facts["key_only"] = ("pubkeyauthentication yes" in config and "kbdinteractiveauthentication no" in config)
    with suppress(*PROBE_ERRORS):
        listeners = list(_listeners(output("ss", "-Htulnp")))
        facts["listening_ports"] = sorted({p for proto, addr, p, _ in listeners if proto == "tcp"
                                           and (addr == "*" or not ipaddress.ip_address(addr).is_loopback)})
        cloud_managed = plan["firewall_mode"] == "cloud-sg"
        facts["unexpected_public_ports"] = _unexpected(listeners, state, cloud_managed=cloud_managed)
        facts["unexpected_public_port_details"] = _unexpected_details(listeners, state, cloud_managed=cloud_managed)
    if plan["firewall_mode"] == "host-ufw":
        with suppress(*PROBE_ERRORS):
            facts["ipv6_enabled"] = bool(re.search(r'^IPV6="?yes"?\s*$', _read("/etc/default/ufw"), re.M))
        with suppress(*PROBE_ERRORS):
            facts.update(_ufw_checks(output("ufw", "status", "verbose"), firewall_plan(plan, state)["rules"],
                                     (state["reality_port"],)))
        for family in ("4", "6"):
            with suppress(*PROBE_ERRORS):
                docker_user_audit.main(family)
                facts["docker_user_ipv" + family] = True
    if state.get("runtime", "docker") == "native":
        with suppress(*PROBE_ERRORS):
            facts["native_active"] = output("systemctl", "is-active", "s-ui.service") == "active"
            facts["native_db"] = any((root / path).is_file() for path in
                                      (Path("usr/local/s-ui/db/s-ui.db"), Path("srv/data/s-ui/db/s-ui.db")))
    else:
        with suppress(*PROBE_ERRORS):
            facts["docker_active"] = output("systemctl", "is-active", "docker") == "active"
            container = json.loads(output("docker", "inspect", "s-ui"))[0]
            facts.update(sui_running=container["State"]["Running"], sui_image=container["Config"]["Image"],
                         restart_policy=container["HostConfig"]["RestartPolicy"]["Name"])
            _sui("./sui", "healthcheck")
            facts["sui_healthy"] = True
    api = None
    if state.get("runtime", "docker") == "native":
        facts.update(tls_configured=True, inbound_configured=True, client_configured=True,
                     sing_box_running=facts.get("native_active") is True)
    else:
        facts.update(tls_configured=False, inbound_configured=False, client_configured=False)
        with suppress(*PROBE_ERRORS):
            api = SuiAPI(state, plan)
            facts["sing_box_running"] = api.running()
    if api is not None:
        with suppress(*PROBE_ERRORS):
            tls, inbound, client = _expected_sui_objects(plan, state)
            tls_id = None
            with suppress(*PROBE_ERRORS):
                tls_id = next((row["id"] for row in api.records("tls")
                               if type(row.get("id")) is int and row["id"] > 0 and _matches(row, tls)), None)
            facts["tls_configured"] = bool(tls_id)
            inbound_id = state.get("inbound_id")
            if type(inbound_id) is int and inbound_id > 0:
                with suppress(*PROBE_ERRORS):
                    if tls_id:
                        wanted = {**inbound, "id": inbound_id, "tls_id": tls_id}
                        facts["inbound_configured"] = any(_matches(row, wanted) for row in api.records("inbounds"))
                with suppress(*PROBE_ERRORS):
                    for row in api.records("clients"):
                        if row.get("name") != client["name"]:
                            continue
                        detail = _client_detail(api, row)
                        inbounds = detail.get("inbounds")
                        if isinstance(inbounds, str):
                            inbounds = json.loads(inbounds)
                        if (_matches(detail, client) and isinstance(inbounds, list)
                                and any(_matches(ident, inbound_id) for ident in inbounds)):
                            facts["client_configured"] = True
                            break
    if not skip_sni_check:
        with suppress(*PROBE_ERRORS):
            facts["sni_verified"] = verify_sni(plan["reality_sni"])["ok"]
    if komari is None:
        module = Path(__file__).resolve().parents[1] / "modules/06-komari.sh"
        with suppress(*PROBE_ERRORS):
            komari = _komari_kv(output("bash", "-c", 'source "$1" && komari_status_kv', "komari", str(module)))
    if komari is not None:
        facts.update(_komari_facts(komari))
    with suppress(*PROBE_ERRORS):
        interfaces = json.loads(output("ip", "-j", "address", "show", "scope", "global"))
        for family, key in (("inet", "server_ipv4"), ("inet6", "server_ipv6")):
            facts[key] = [a["local"] for iface in interfaces for a in iface["addr_info"]
                          if a["family"] == family and a["scope"] == "global" and ipaddress.ip_address(a["local"]).is_global]
    for key, family in (("server_ipv4", 4), ("server_ipv6", 6)):
        for value in (os.environ.get(f"PUBLIC_IPV{family}"), state.get("server")):
            if value:
                with suppress(ValueError):
                    address = ipaddress.ip_address(value.strip("[]"))
                    if address.version == family and str(address) not in facts.setdefault(key, []):
                        facts[key].insert(0, str(address))
    return facts


def _file_checks(root):
    facts = {}
    with suppress(*PROBE_ERRORS):
        with _folder(root, DATA / "db") as fd:
            with os.fdopen(regular("s-ui.db", fd), "rb") as stream:
                facts["db_exists"] = os.fstat(stream.fileno()).st_size > 0
    with suppress(*PROBE_ERRORS):
        with _folder(root, STATE) as fd:
            names = ["instance.json"]
            if not _json(_read(root / STATE / "instance.json", private=True)).get("adopted"):
                names.extend(("delivery.json", "delivery.txt"))
            for name in names:
                _read(root / STATE / name, private=True)
            facts["private_files_ok"] = stat.S_IMODE(os.fstat(fd).st_mode) == 0o700
    with suppress(*PROBE_ERRORS):
        with _folder(root, BACKUPS) as fd:
            for name in os.listdir(fd):
                adopted = False
                with suppress(Exception):
                    adopted = _json(_read(root / STATE / "instance.json", private=True)).get("adopted") is True
                if name.endswith(".tar.gz") or (adopted and name.startswith("adopted-")):
                    with os.fdopen(regular(name, fd), "rb") as stream:
                        _private(stream.fileno())
                        if name.startswith("adopted-") or stream.read(2) == b"\x1f\x8b":
                            facts["backup_exists"] = True
                            break
    return facts


def verify_host(root, plan, state, mock=None, komari=None, *, skip_sni_check=False):
    """Mock JSON supplies the same flat facts as the probes. Missing evidence fails closed."""
    if mock is None and root != Path("/"):
        raise ValueError("use --mock-state with an offline root")
    facts = _file_checks(root)
    facts.update(_live_checks(plan, state, komari, skip_sni_check=skip_sni_check) if mock is None else mock)
    if komari is not None:
        facts.update(_komari_facts(komari))
    cloud_managed = plan["firewall_mode"] == "cloud-sg"
    checks = {}

    def check(name, **tests):
        failed = [key for key, value in tests.items() if value is not True]
        checks[name] = {"status": "FAIL" if failed else "PASS", "failed": failed}

    def flags(*keys):
        return {k: facts.get(k) is True for k in keys}

    listening = facts.get("listening_ports", [])
    check("system_resources_and_services",
          memory=facts.get("ram_mb", 0) >= 512 or facts.get("swap_mb", 0) >= 512,
          disk=facts.get("disk_free_mb", 0) > 0, systemd=facts.get("failed_units") in ([], 0))
    if cloud_managed:
        checks["ssh_security"] = {
            "status": "MANUAL_CONFIRM", "cloud_managed": True,
            "verify": "cloud-sg 模式已跳过本机 SSH/UFW 改动，请在云安全组核对 SSH 22/tcp 访问限制及密钥登录",
        }
        if state.get("runtime", "docker") == "native":
            checks["ssh_security"]["warnings"] = [
                "[WARN] PubkeyAuthentication no / PasswordAuthentication yes must be reviewed in cloud-sg mode"
            ]
    else:
        check("ssh_security", password_disabled=facts.get("password_authentication") == "no",
              port_22=22 in listening, **flags("key_only", "ufw_active", "ipv6_enabled", "ssh_allowlist_ok"))
    if state.get("runtime", "docker") == "native":
        check("native_sui", service=facts.get("native_active") is True, database=facts.get("native_db") is True)
    else:
        check("docker_and_sui", restart=facts.get("restart_policy") == "unless-stopped",
              image=facts.get("sui_image") == plan["sui_image"], **flags("docker_active", "sui_running", "sui_healthy"))
    reality = flags("sing_box_running", "tls_configured", "inbound_configured", "client_configured")
    if not skip_sni_check:
        reality.update(flags("sni_verified"))
    check("reality_node", port=state.get("reality_port") in listening, **reality)
    if skip_sni_check and checks["reality_node"]["status"] == "PASS":
        checks["reality_node"] = {"status": "MANUAL_CONFIRM", "skipped_sni_check": True,
                                  "verify": "SNI TLS 1.3 verification skipped (--skip-sni-check)"}
    if cloud_managed:
        checks["ipv4_ipv6_access_control"] = {
            "status": "MANUAL_CONFIRM", "cloud_managed": True,
            "verify": "cloud-sg 模式由云厂商安全组托管 IPv4/IPv6 入站访问控制，请在云控制台核对规则",
        }
    else:
        check("ipv4_ipv6_access_control", **flags("ipv6_enabled", "ufw_active", "docker_user_ipv4",
                                                 "docker_user_ipv6", "proxy_rules_ok"))
    if not plan["komari_endpoint"] and not any(facts.get(k) for k in (
            "komari_configured", "komari_installed", "komari_running")):
        checks["komari_agent"] = {"status": "PASS", "skipped": True}
    elif (plan["komari_endpoint"] and not facts.get("komari_configured") and not facts.get("komari_installed")
          and not facts.get("komari_running") and facts.get("komari_online") is not False
          and (root / STATE / "komari-pending-token").is_file()):
        checks["komari_agent"] = {"status": "MANUAL_CONFIRM", "pending_token": True,
                                  "verify": "请在 Komari 探针菜单提供本机 Token 并接入"}
    else:
        check("komari_agent", **flags("komari_installed", "komari_running"))
        if facts.get("komari_online") is False:
            checks["komari_agent"]["status"] = "FAIL"
            checks["komari_agent"]["failed"].append("komari_online")
        elif checks["komari_agent"]["status"] == "PASS" and facts.get("komari_online") is not True:
            checks["komari_agent"] = {"status": "MANUAL_CONFIRM", "verify": "Komari controller online state"}
    agent = checks["komari_agent"]
    if plan["komari_endpoint"] and not (agent.get("skipped") or agent.get("pending_token")):
        expected_ep = plan["komari_endpoint"].strip().rstrip("/")
        actual_ep = (facts.get("komari_endpoint") or "").strip().rstrip("/")
        if actual_ep != expected_ep:
            agent["status"] = "FAIL"
            agent.setdefault("failed", []).append("komari_endpoint_mismatch")
    if state.get("runtime", "docker") == "native" and state.get("adopted"):
        check("persistence_and_backup", database=facts.get("native_db") is True,
              private_files_ok=facts.get("private_files_ok") is True, backup_exists=facts.get("backup_exists") is True)
    else:
        check("persistence_and_backup", **flags("db_exists", "private_files_ok", "backup_exists"))
    ports = facts.get("unexpected_public_ports")
    check("unexpected_public_ports", inventory=ports == [])
    if isinstance(ports, list):
        checks["unexpected_public_ports"]["ports"] = [p for p in ports if type(p) is int and 1 <= p <= 65535]
    details = facts.get("unexpected_public_port_details")
    if isinstance(details, list) and all(isinstance(detail, str) for detail in details):
        checks["unexpected_public_ports"]["details"] = details
    if cloud_managed and state.get("runtime", "docker") == "native":
        checks["unexpected_public_ports"].setdefault("warnings", []).append(
            "[WARN] public non-REALITY listeners are controlled by cloud-sg and require review")
    checks["external_connectivity"] = {"status": "MANUAL_CONFIRM",
                                       "verify": "External SSH, panel, REALITY client and cloud security group rules"}
    ssh_sources = list(plan["ssh_allowlist"])
    if not cloud_managed:
        ssh_sources = list(dict.fromkeys([*ssh_sources, *TAILSCALE]))
    report = {"checks": checks, "firewall_mode": plan["firewall_mode"], "delivery": str(root / STATE / "delivery.txt"),
              "server": state.get("server"), "ipv4": facts.get("server_ipv4", []),
              "ipv6": facts.get("server_ipv6", []), "ssh_port": 22, "ssh_user": plan["ssh_user"],
              "ssh_sources": ssh_sources,
              "config": str(root / STATE / "instance.json"), "backups": str(root / BACKUPS)}
    if all(k in state for k in PORTS):
        report["cloud_security_group"] = firewall_plan(plan, state)["cloud_security_group"]
        report["sui_panel_port"] = state["sui_panel_port"]
        if state.get("server"):
            report["sui_panel_url"] = f"http://{state['server']}:{state['sui_panel_port']}{plan['sui_panel_path']}"
    return report


def _text_report(report):
    firewall_mode = report.get("firewall_mode", "host-ufw")
    cloud_managed = firewall_mode == "cloud-sg"
    print("代理部署验证报告")
    print("服务器", report["server"] or "待确认", "  IPv4", ", ".join(report["ipv4"]) or "待确认",
          "  IPv6", ", ".join(report["ipv6"]) or "待确认")
    if cloud_managed:
        print("防火墙与 SSH 模式  cloud-sg（云厂商安全组托管，未改动本机 SSH 与 UFW）")
        print("SSH  未修改本机配置（请在云安全组限制 22/tcp 仅允许管理员来源）")
    else:
        print("SSH  22/tcp  仅密钥，允许来源", ", ".join(report["ssh_sources"]))
    print("S-UI 管理地址", report.get("sui_panel_url", "待确认"))
    print(_panel_access_note(report.get("sui_panel_port", "<panel_port>"),
                             report.get("ssh_user", "<ssh_user>"), report["server"] or "<server>",
                             firewall_mode=firewall_mode))
    print("REALITY", report.get("credentials", {}).get("vless_uri", report["delivery"]))
    print("配置", report["config"], "  备份", report["backups"])
    ingress = report.get("cloud_security_group", {}).get("ingress", [])
    if cloud_managed:
        print("云安全组端口")
        for rule in ingress:
            sources = ", ".join(rule["sources"])
            print(f"  {rule['tag']}  {rule['port']}/tcp" + (f"  {sources}" if sources else ""))
    else:
        print("云安全组操作顺序（IPv4 和 IPv6，默认拒绝入站）")
        print("  1. 保留救援会话，先放行 SSH 白名单。")
        print("  2. 应用主机 UFW 和 DOCKER-USER 规则。")
        print("  3. 按下列来源放行面板和 REALITY。")
        for rule in ingress:
            print(f"     {rule['tag']}  {rule['port']}/tcp  {', '.join(rule['sources']) or '无公网来源'}")
        print("  4. 用新会话验证 SSH、面板及 REALITY，再移除旧规则。")
    labels = {"system_resources_and_services": "系统资源与服务", "ssh_security": "SSH 安全",
              "docker_and_sui": "Docker 与 S-UI", "reality_node": "REALITY 节点",
              "ipv4_ipv6_access_control": "双栈访问控制", "komari_agent": "Komari 探针",
              "persistence_and_backup": "持久化与备份", "unexpected_public_ports": "额外公网监听",
              "external_connectivity": "外部连通性与云安全组"}
    counts = dict.fromkeys(("PASS", "FAIL", "MANUAL_CONFIRM"), 0)
    for key, item in report["checks"].items():
        counts[item["status"]] += 1
        detail = ", ".join(item.get("failed", []))
        if item.get("skipped"):
            detail = "（未配置）"
        elif item.get("skipped_sni_check"):
            detail = "已跳过 SNI 校验，请确认外网 TLS 1.3 握手可用"
        elif item["status"] == "MANUAL_CONFIRM" and item.get("cloud_managed"):
            detail = "云安全组托管，请在云控制台核对"
        elif key == "komari_agent" and item["status"] == "MANUAL_CONFIRM":
            detail = ("请在探针菜单提供本机 Token" if item.get("pending_token")
                      else "请在主控面板确认探针在线")
        elif key == "unexpected_public_ports" and item["status"] == "FAIL":
            if item.get("details"):
                detail = "发现未预期监听: " + ", ".join(item["details"])
            elif item.get("ports"):
                detail = "发现未预期端口: " + ", ".join(map(str, item["ports"]))
            else:
                detail = "inventory"
        print(f"  [{item['status']}] {labels[key]}", detail)
    print("汇总 ", "  ".join(f"{key} {count}" for key, count in counts.items()))



ARCHIVE_DIRS = (DATA, COMPOSE, STATE)
COMPOSE_FILES = (COMPOSE / "compose.yaml", COMPOSE / ".env")
ARCHIVE_DB = DATA / "db/s-ui.db"


def _archive_path(name, is_dir, *, allow_native=False):
    parts = absolute_parts("/" + name)
    path = Path(*parts)
    native_db = Path("usr/local/s-ui/db/s-ui.db")
    native_unit = Path("etc/systemd/system/s-ui.service")
    if allow_native and (
        (not is_dir and path in (native_db, native_unit))
        or (is_dir and path in (native_db.parent, native_unit.parent))
    ):
        return path
    if not (any(base in path.parents or (is_dir and path == base) for base in (DATA, STATE))
            or (path == COMPOSE and is_dir) or (path in COMPOSE_FILES and not is_dir)
            or (path == HOST and not is_dir)):
        raise ValueError("unexpected proxy archive path")
    return path


def _digest(stream):
    digest = hashlib.sha256()
    while chunk := stream.read(1048576):
        digest.update(chunk)
    return digest.hexdigest()


def _add_tree(archive, hashes, parent, path):
    info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
    item = tarfile.TarInfo(str(path))
    if stat.S_ISDIR(info.st_mode):
        _archive_path(item.name, True)
        item.type, item.mode = tarfile.DIRTYPE, 0o700
        archive.addfile(item)
        with directory((path.name,), parent=parent, check=trusted) as fd:
            for name in sorted(os.listdir(fd)):
                _add_tree(archive, hashes, fd, path / name)
        return
    _archive_path(item.name, False)
    with os.fdopen(regular(path.name, parent), "rb") as stream:
        before = os.fstat(stream.fileno())
        trusted(before)
        item.size, item.mode = before.st_size, 0o600
        hashes[item.name] = _digest(stream)
        stream.seek(0)
        archive.addfile(item, stream)
        if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
            raise ValueError("file changed during backup, retry with S-UI stopped")


def _native_archive_db_path(state):
    raw = state.get("sui_db") or str(Path(state.get("sui_dir") or "/usr/local/s-ui") / "db/s-ui.db")
    return Path(raw.lstrip("/"))


def _add_file(archive, hashes, arcname, source_path):
    data = Path(source_path).read_bytes()
    item = tarfile.TarInfo(str(arcname))
    item.mode, item.size = 0o600, len(data)
    archive.addfile(item, io.BytesIO(data))
    hashes[str(arcname)] = hashlib.sha256(data).hexdigest()


def backup_archive(root, plan, output=None, *, sui_backup_output=None):
    now = datetime.now(timezone.utc)
    if output is None:
        with _folder(root, BACKUPS, create=True):
            pass
        output = root / BACKUPS / (now.strftime("proxy-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".tar.gz")
    parts = _parts(output)
    if Path(output).absolute() == root / HOST or any(root / p in Path(output).absolute().parents for p in ARCHIVE_DIRS):
        raise ValueError("backup output overlaps proxy data")
    state = _load(root)
    runtime = state.get("runtime", plan.get("runtime", "docker"))
    manifest = {"schema_version": 1, "created_at": now.isoformat(), "runtime": runtime,
                "sui_image": plan["sui_image"], "sha256s": {}}
    with _locked(root), directory(parts[:-1]) as parent, tempfile.TemporaryFile() as staging:
        trusted(os.fstat(parent))
        if runtime == "native":
            db_rel = Path("usr/local/s-ui/db/s-ui.db")
            db_src = root / _native_archive_db_path(state)
            if not db_src.is_file():
                raise ValueError("native S-UI SQLite database was not found")
            with tempfile.TemporaryDirectory() as tmpdir, tarfile.open(fileobj=staging, mode="w:gz") as archive:
                hot_db = Path(tmpdir) / "s-ui.db"
                NativeBackend.sqlite_backup(db_src, hot_db)
                db_dir = tarfile.TarInfo(str(db_rel.parent))
                db_dir.type, db_dir.mode = tarfile.DIRTYPE, 0o700
                archive.addfile(db_dir)
                _add_file(archive, manifest["sha256s"], db_rel, hot_db)
                for path in (STATE, HOST):
                    with _folder(root, path.parent) as fd:
                        _add_tree(archive, manifest["sha256s"], fd, path)
                unit_rel = Path("etc/systemd/system/s-ui.service")
                unit_src = root / unit_rel
                if unit_src.is_file() and not unit_src.is_symlink():
                    unit_dir = tarfile.TarInfo(str(unit_rel.parent))
                    unit_dir.type, unit_dir.mode = tarfile.DIRTYPE, 0o755
                    archive.addfile(unit_dir)
                    _add_file(archive, manifest["sha256s"], unit_rel, unit_src)
                payload = _dump(manifest).encode()
                item = tarfile.TarInfo("manifest.json")
                item.mode, item.size = 0o600, len(payload)
                archive.addfile(item, io.BytesIO(payload))
            staging.seek(0)
            _publish(parent, parts[-1], staging)
            return {"archive": str(output), "files": len(manifest["sha256s"]), "runtime": "native"}
        if sui_backup_output:
            if root != Path("/") or not re.fullmatch(r"/app/db/[A-Za-z0-9_-]+\.bak", sui_backup_output):
                raise ValueError("expected a live S-UI backup path /app/db/NAME.bak")
            _sui("./sui", "backup", "-output", sui_backup_output)
        with tarfile.open(fileobj=staging, mode="w:gz") as archive:
            for path in (*ARCHIVE_DIRS, HOST):
                with _folder(root, path.parent) as fd:
                    _add_tree(archive, manifest["sha256s"], fd, path)
            payload = _dump(manifest).encode()
            item = tarfile.TarInfo("manifest.json")
            item.mode, item.size = 0o600, len(payload)
            archive.addfile(item, io.BytesIO(payload))
        staging.seek(0)
        _publish(parent, parts[-1], staging)
    return {"archive": str(output), "files": len(manifest["sha256s"]), "runtime": "docker"}


def _validate_archive(archive):
    seen, hashes, manifest, items = set(), {}, None, []
    total = 0
    for item in archive:
        if (item.name in seen or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                or item.issparse() or item.linkname or item.size < 0 or (item.isdir() and item.size)):
            raise ValueError("unsafe or duplicate tar member")
        total += item.size
        if len(seen) >= 100000 or total > 16 * 1024 ** 3:
            raise ValueError("oversized proxy archive")
        seen.add(item.name)
        if item.name == "manifest.json":
            if not item.isfile() or item.size > 16 * 1024 ** 2:
                raise ValueError("invalid archive manifest")
            manifest = _json(archive.extractfile(item).read())
            continue
        items.append((item.name, item.isdir()))
        if item.isfile():
            with archive.extractfile(item) as stream:
                hashes[item.name] = _digest(stream)
    runtime = (manifest or {}).get("runtime", "docker")
    if runtime not in ("docker", "native"):
        raise ValueError("invalid archive runtime")
    for name, is_dir in items:
        path = _archive_path(name, is_dir, allow_native=runtime == "native")
        if any(str(parent) in hashes for parent in path.parents):
            raise ValueError("invalid archive parent")
    native_db = Path("usr/local/s-ui/db/s-ui.db")
    required_files = {str(HOST), str(STATE / "instance.json"), str(native_db if runtime == "native" else ARCHIVE_DB)}
    if (not manifest or manifest.get("schema_version") != 1 or not manifest.get("created_at")
            or not manifest.get("sui_image") or manifest.get("sha256s") != hashes
            or not required_files <= hashes.keys()):
        raise ValueError("incomplete archive or invalid checksums")
    dirs = seen - hashes.keys() - {"manifest.json"}
    required_dirs = (STATE, native_db.parent) if runtime == "native" else ARCHIVE_DIRS
    if (not all(str(p) in dirs for p in required_dirs)
            or any(str(parent) not in dirs for name in seen for parent in Path(name).parents
                   if any(parent == base or base in parent.parents for base in required_dirs))):
        raise ValueError("missing or conflicting archive directory")

    doc = host_manifest.validate_manifest(_archive_json(archive, HOST, 65536))
    if doc["profile"] != "proxy":
        raise ValueError("archive must contain a proxy host manifest")
    state = _archive_json(archive, STATE / "instance.json", 1048576)
    plan = _validate_state(state, require_complete=True)
    _validate_archive_db(archive, native_db if runtime == "native" else ARCHIVE_DB)
    return hashes, plan, state, runtime


def _archive_json(archive, path, limit):
    member = archive.getmember(str(path))
    if member.size > limit:
        raise ValueError("oversized proxy archive metadata")
    with archive.extractfile(member) as stream:
        return _json(stream.read())


def _validate_archive_db(archive, member_path=ARCHIVE_DB):
    with archive.extractfile(str(member_path)) as src, tempfile.TemporaryDirectory() as staging:
        header = b"SQLite format 3\x00"
        if src.read(len(header)) != header:
            raise ValueError("missing or invalid archived S-UI SQLite database header")
        path = Path(staging) / "s-ui.db"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as dest:
            dest.write(header)
            shutil.copyfileobj(src, dest)
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("archived S-UI database failed SQLite quick_check")
        except sqlite3.Error as exc:
            raise ValueError("invalid archived S-UI SQLite database") from exc


def _restore_files(root, archive, hashes, plan, state, *, runtime="docker"):
    # Stage on each destination filesystem before replacing anything. A failed
    # rename can then be rolled back without copying a potentially large DB.
    with ExitStack() as stack:
        folders, committed = {}, []
        for name in hashes:
            target = Path(name)
            if target.parent not in folders:
                parent = stack.enter_context(_folder(root, target.parent))
                staging = stack.enter_context(private_directory(parent))
                previous = stack.enter_context(private_directory(parent))
                folders[target.parent] = parent, staging, previous
            _, staging, _ = folders[target.parent]
            with archive.extractfile(name) as stream:
                _publish(staging, target.name, stream,
                         0o644 if str(target) == "etc/systemd/system/s-ui.service" else 0o600)
            stack.callback(_unlink, staging, target.name)

        compose_originals = []
        if runtime != "native":
            compose_dir = stack.enter_context(_folder(root, COMPOSE))
            compose_previous = stack.enter_context(private_directory(compose_dir))
            for target in COMPOSE_FILES:
                try:
                    fd = regular(target.name, compose_dir)
                except FileNotFoundError:
                    existed = False
                else:
                    existed = True
                    with os.fdopen(fd, "rb") as stream:
                        info = os.fstat(stream.fileno())
                        trusted(info)
                        _publish(compose_previous, target.name, stream, stat.S_IMODE(info.st_mode))
                    stack.callback(_unlink, compose_previous, target.name)
                compose_originals.append((compose_dir, compose_previous, target.name, existed))

        try:
            for name in hashes:
                target = Path(name)
                parent, staging, previous = folders[target.parent]
                _destination(parent, target.name)
                try:
                    os.link(target.name, target.name, src_dir_fd=parent, dst_dir_fd=previous, follow_symlinks=False)
                except FileNotFoundError:
                    existed = False
                else:
                    existed = True
                    stack.callback(_unlink, previous, target.name)
                os.replace(target.name, target.name, src_dir_fd=staging, dst_dir_fd=parent)
                committed.append((parent, previous, target.name, existed))
                os.fsync(parent)
            if runtime != "native":
                # Keep the archive files and regenerated Compose files in the same rollback scope.
                committed.extend(compose_originals)
                render_compose(root, plan, state)
        except BaseException:
            for parent, previous, name, existed in reversed(committed):
                if existed:
                    os.replace(name, name, src_dir_fd=previous, dst_dir_fd=parent)
                else:
                    _unlink(parent, name)
                os.fsync(parent)
            raise


def _unlink(fd, name):
    with suppress(FileNotFoundError):
        os.unlink(name, dir_fd=fd)


@contextmanager
def _open_archive_copy(root, path):
    parts = _parts(path)
    # Pin a private copy across verification and publication. No extractall, tar
    # metadata, ownership or link targets are ever applied to the host.
    with directory(parts[:-1]) as fd, os.fdopen(regular(parts[-1], fd), "rb") as src, \
            tempfile.TemporaryFile() as copy:
        info = os.fstat(src.fileno())
        mode = stat.S_IMODE(info.st_mode)
        if root == Path("/"):
            trusted(info)
            if mode != 0o600:
                raise ValueError("expected a private 0600 archive")
        elif mode & 0o077:
            raise ValueError("archive must exclude group and other access")
        shutil.copyfileobj(src, copy)
        copy.seek(0)
        with tarfile.open(fileobj=copy, mode="r:gz") as archive:
            yield archive


def validate_archive(root, path):
    with _open_archive_copy(root, path) as archive:
        hashes, plan, _, runtime = _validate_archive(archive)
    return {"ok": True, "files": len(hashes), "sui_image": plan["sui_image"], "runtime": runtime}


def restore_archive(root, path):
    with _open_archive_copy(root, path) as archive:
        hashes, restored_plan, restored_state, runtime = _validate_archive(archive)
        restore_hashes = (hashes if runtime == "native"
                          else {name: digest for name, digest in hashes.items() if Path(name).parent != COMPOSE})
        dirs = {Path(m.name) for m in archive.getmembers() if m.isdir()}
        check_files = set() if runtime == "native" else set(COMPOSE_FILES)
        for target in dirs | {Path(name) for name in restore_hashes} | check_files:
            with suppress(FileNotFoundError):
                with _folder(root, target if target in dirs else target.parent) as parent:
                    if target not in dirs:
                        _destination(parent, target.name)
        with _locked(root):
            for target in sorted(dirs):
                with _folder(root, target, create=True):
                    pass
            _restore_files(root, archive, restore_hashes, restored_plan, restored_state, runtime=runtime)
    return {"restored": len(hashes), "runtime": runtime}


def stage_native_release(root, target, *, version="v1.6.11", arch=None, sha256=None, url=None):
    if arch is None:
        machine = os.uname().machine.lower()
        arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    backend = NativeBackend(root)
    staged = backend.download_and_extract(url=url, version=version, arch=arch, sha256=sha256, target=Path(target))
    return {"ok": True, "staged": str(staged), "version": version, "arch": arch}


def parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="command", required=True)

    def command(name, help_text, *, config=True):
        sub = commands.add_parser(name, help=help_text, allow_abbrev=False)
        sub.add_argument("--root", type=Path, default=Path("/"), help="filesystem root for managed files")
        if config:
            sub.add_argument("--config", type=Path, help="data-only proxy.conf")
            sub.add_argument("--plan", "--plan-file", type=Path, help="parse-config JSON")
            option_help = {
                "sui-allowlist": "S-UI source CIDRs, empty for private access, or same-as-ssh",
                "firewall-mode": "host-ufw (default) or cloud-sg (cloud security group managed)",
            }
            for flag, key in CONFIG_OPTIONS.items():
                sub.add_argument("--" + flag, dest=key, help=option_help.get(flag))
        return sub

    config = command("parse-config", "validate shared settings and print a public JSON plan")
    config.add_argument("--secrets-file", type=Path)
    config.add_argument("--allow-insecure-secrets-for-test", action="store_true")
    config.add_argument("--caller-ip")
    instance = command("ensure-instance", "allocate missing ports and credentials, preserving existing state")
    instance.add_argument("--used-ports", action="append", default=[], help="additional occupied ports, CSV")
    instance.add_argument("--gen-keys", action="store_true", help="use OpenSSL instead of deferring to S-UI")
    instance.add_argument("--mark-step")
    instance.add_argument("--export-shell-safe", type=Path, help="private 0600 shell export")
    set_port = command("set-reality-port", "validate or save a new REALITY port in instance state", config=False)
    set_port.add_argument("--port", required=True, type=int, help="new REALITY port (10000–60000)")
    set_port.add_argument("--used-ports", action="append", default=[], help="additional occupied ports, CSV")
    set_port.add_argument("--check-only", action="store_true", help="check availability without saving")
    sni = command("verify-sni", "verify TLS 1.3 and ALPN", config=False)
    sni.add_argument("--sni", required=True)
    sni.add_argument("--fallbacks", default="")
    sni.add_argument("--timeout", type=float, default=5)
    command("render-compose", "write standalone S-UI compose.yaml and .env")
    provision = command("provision-sui", "create missing S-UI records and private client delivery files")
    provision.add_argument("--base-url", help="loopback test URL including panel path")
    provision.add_argument("--public-host", "--public-ip", "--server", "--host", help="client-facing DNS name or IP")
    provision.add_argument("--configure-panel", action="store_true", help="initialize fresh live panel settings and admin")
    provision.add_argument("--update-reality-port", action="store_true",
                           help="apply the saved REALITY port to the managed inbound and restart sing-box")
    command("firewall-plan", "print UFW and cloud ingress plans without changing host rules")
    adopt = command("adopt-native", "adopt an existing native S-UI installation without changing it", config=False)
    adopt.add_argument("--reality-port", type=int)
    adopt.add_argument("--panel-port", type=int)
    adopt.add_argument("--firewall-mode", choices=("host-ufw", "cloud-sg"), default="host-ufw")
    adopt.add_argument("--with-guard", action="store_true")
    ufw = command("check-ufw", "verify effective ingress rules from ufw status verbose")
    ufw.add_argument("--rules-tsv", type=Path, help="expected chain, port, protocol, CIDR and tag columns")
    ufw.add_argument("--tag", help="check only planned rules with this tag")
    ufw.add_argument("--protected-ports", help="additional TCP ports to check, CSV")
    ufw.add_argument("--status-file", type=Path, help="ufw status verbose output (default: stdin)")
    verify = command("verify-host", "check proxy configuration, services and access controls")
    verify.add_argument("--format", choices=("text", "json"), default="json")
    verify.add_argument("--skip-sni-check", action="store_true", help="leave the SNI TLS 1.3 handshake for manual verification")
    status = verify.add_mutually_exclusive_group()
    status.add_argument("--komari-status-json", type=Path)
    status.add_argument("--komari-kv", type=Path)
    verify.add_argument("--mock-state", type=Path, help="offline JSON object of probe facts")
    verify.add_argument("--show-secrets", action="store_true", help="show delivery details on a terminal only")
    backup = command("backup-archive", "write a private proxy tar.gz")
    backup.add_argument("--output", type=Path)
    backup.add_argument("--sui-backup-output", help="first run ./sui backup -output /app/db/NAME.bak on the live host")
    restore = command("restore-archive", "verify and restore a private proxy tar.gz", config=False)
    restore.add_argument("--archive", "--input", required=True, type=Path)
    validate = command("validate-archive", "verify a private proxy tar.gz without restoring it", config=False)
    validate.add_argument("--archive", required=True, type=Path)
    native_stage = command("native-stage", "download, verify SHA256, and stage a native S-UI release", config=False)
    native_stage.add_argument("--dest", required=True, type=Path)
    native_stage.add_argument("--version", default="v1.6.11")
    native_stage.add_argument("--arch")
    native_stage.add_argument("--sha256")
    native_stage.add_argument("--url")
    return cli


def main():
    args = parser().parse_args()
    root = args.root.absolute()
    cmd = args.command
    if cmd == "adopt-native":
        result = adopt_native(root, reality_port=args.reality_port, panel_port=args.panel_port,
                              firewall_mode=args.firewall_mode, with_guard=args.with_guard)
    elif cmd == "restore-archive":
        result = restore_archive(root, args.archive)
    elif cmd == "validate-archive":
        result = validate_archive(root, args.archive)
    elif cmd == "native-stage":
        result = stage_native_release(root, args.dest, version=args.version, arch=args.arch,
                                      sha256=args.sha256, url=args.url)
    elif cmd == "verify-sni":
        result = verify_sni(args.sni, _list(args.fallbacks), args.timeout)
    elif cmd == "set-reality-port":
        result = set_reality_port(root, args.port, extra_ports=args.used_ports, check_only=args.check_only)
    else:
        state = {}
        if cmd == "verify-host":
            with suppress(*PROBE_ERRORS):
                state = _load(root)
        elif cmd not in ("parse-config", "adopt-native") and not (cmd == "check-ufw" and args.rules_tsv):
            state = _load(root, missing=cmd == "ensure-instance")
        if args.plan == root / STATE / "instance.json":
            saved = _load(root)["config"]
        else:
            saved = _json(_read(args.plan)) if args.plan else state.get("config")
        overrides = {key: getattr(args, key) for key in CONFIG_OPTIONS.values() if getattr(args, key) is not None}
        plan = parse_config(args.config, saved=saved, overrides=overrides,
                            caller_ip=getattr(args, "caller_ip", None), secrets_file=getattr(args, "secrets_file", None),
                            allow_insecure_secrets_for_test=getattr(args, "allow_insecure_secrets_for_test", False))
        if cmd == "parse-config":
            result = plan
        elif cmd == "ensure-instance":
            result = ensure_instance(root, plan, extra_ports=args.used_ports, gen_keys=args.gen_keys,
                                     mark_step=args.mark_step, export=args.export_shell_safe)
        elif cmd == "render-compose":
            result = render_compose(root, plan, state)
        elif cmd == "provision-sui":
            result = provision_sui(root, plan, host=args.public_host, base_url=args.base_url,
                                   configure_panel=args.configure_panel, update_reality_port=args.update_reality_port)
        elif cmd == "firewall-plan":
            result = firewall_plan(plan, state)
        elif cmd == "check-ufw":
            ports = {int(port) for port in args.protected_ports.split(",")} if args.protected_ports else set()
            if any(not 1 <= port <= 65535 for port in ports):
                raise ValueError("protected ports must be between 1 and 65535")
            if args.rules_tsv:
                desired = _ufw_tsv(args.rules_tsv)
            else:
                desired = firewall_plan(plan, state)["rules"]
                if args.tag is not None:
                    desired = [r for r in desired if r["tag"] == args.tag]
                if args.tag != "VPSKit Proxy SSH":
                    ports.add(state["reality_port"])
            raw = _read(args.status_file) if args.status_file else sys.stdin.read()
            result = _ufw_checks(raw, desired, ports)
        elif cmd == "verify-host":
            komari = None
            if args.komari_kv:
                komari = _komari_kv(_read(args.komari_kv))
            elif args.komari_status_json:
                komari = _json(_read(args.komari_status_json))
            result = verify_host(root, plan, state, _json(_read(args.mock_state)) if args.mock_state else None,
                                 komari, skip_sni_check=args.skip_sni_check)
            if args.show_secrets and sys.stdout.isatty():
                delivery = _json(_read(root / STATE / "delivery.json", private=True))
                result["credentials"] = {k: delivery[k] for k in
                                         ("sui_panel_url", "sui_admin_user", "sui_admin_password", "vless_uri")}
        elif cmd == "backup-archive":
            result = backup_archive(root, plan, args.output, sui_backup_output=args.sui_backup_output)
    if cmd == "verify-host" and args.format == "text":
        _text_report(result)
    else:
        print(_dump(result), end="")
    if cmd == "check-ufw":
        return int(not all(result[key] for key in ("ufw_active", "ssh_allowlist_ok", "proxy_rules_ok")))
    if result.get("ok") is False or any(c["status"] == "FAIL" for c in result.get("checks", {}).values()):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError) as exc:
        sys.exit(f"proxy: {exc}")
    except (OSError, TypeError, AttributeError, KeyError, IndexError, EOFError,
            subprocess.SubprocessError, http.client.HTTPException, tarfile.TarError, sqlite3.Error) as exc:
        sys.exit(f"proxy: {type(exc).__name__} during {sys.argv[1]}")
