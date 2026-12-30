"""Unix peer-authenticated broker for a fixed set of VPSKit edge operations."""

import asyncio
from contextlib import asynccontextmanager, nullcontext, redirect_stdout, suppress
from dataclasses import asdict
import io
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
from threading import RLock
import time

from edge_policy import (DNS_NAME, ISO, PUBLIC_ROLES, SRV_STACKS, STACK_SERVICES, blacklist,
                         countries, is_global_unicast, read_json, whitelist)
import edge_runtime
from edge_runtime import BAN_KINDS, lock, whitelist_source
import host_fw_whitelist
import live_inbound
import shield_lifecycle as lifecycle
from py_compat import async_timeout
from shield_auth import AuthError, Locked, TOKEN_RE
from shield_collector import read_collector_status
from shield_store import DEFAULT_DB, address, canonical, database_usage, network, quota_check, whitelist_matcher

BROKER_SOCKET = Path("/run/vpskit-shield/broker.sock")
MAX_FRAME = 256 * 1024
FRAME = struct.Struct(">I")
CREDENTIALS = struct.Struct("3i")
MAX_LIVE_STREAMS = 3
LIVE_HEARTBEAT = 5
PROFILE = re.compile(r"[a-zA-Z0-9_-]{1,48}")
ERROR_NUMBERS = {"method": -32601, "invalid": -32602, "peer": -32001, "auth": -32002,
                 "locked": -32003, "inactive": -32004, "audit": -32005, "operation_failed": -32006,
                 "stream_limit": -32007}


class RPCError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def error_response(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {
        "code": ERROR_NUMBERS.get(code, -32603), "message": message, "data": {"code": code},
    }}


def peer_uid(writer):
    sock = writer.get_extra_info("socket")
    _, uid, _ = CREDENTIALS.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CREDENTIALS.size))
    return uid


async def read_frame(reader):
    length = FRAME.unpack(await reader.readexactly(FRAME.size))[0]
    if not 0 < length <= MAX_FRAME:
        raise ValueError("invalid message length")
    return json.loads(await reader.readexactly(length))


async def write_frame(writer, payload):
    payload = canonical(payload).encode()
    if len(payload) > MAX_FRAME:
        raise ValueError("response exceeds broker limit")
    writer.write(FRAME.pack(len(payload)) + payload)
    await writer.drain()


async def until_disconnect(reader, serve):
    """Cancel the connection's work on EOF, including while opening upstream streams."""
    disconnect = asyncio.create_task(reader.read(1))
    work = asyncio.create_task(serve())
    try:
        done, _ = await asyncio.wait((disconnect, work), return_when=asyncio.FIRST_COMPLETED)
        if work in done:
            return work.result()
    finally:
        for task in (disconnect, work):
            if not task.done():
                task.cancel()
        await asyncio.gather(disconnect, work, return_exceptions=True)


def activation_socket(path):
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return None
    if os.environ.get("LISTEN_FDS") != "1":
        raise ValueError("expected exactly one systemd activation socket")
    for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(name, None)
    sock = socket.socket(fileno=3)
    try:
        if (sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM or
                not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) or sock.getsockname() != str(path)):
            raise ValueError("unexpected systemd activation socket")
        return sock
    except Exception:
        sock.close()
        raise


def fields(values, required=(), optional=()):
    if not isinstance(values, dict) or set(required) - values.keys() or values.keys() - set((*required, *optional)):
        raise ValueError("unexpected or missing parameters")
    return values


def string(value, size=256, pattern=None):
    if not isinstance(value, str) or len(value) > size or (pattern and not re.fullmatch(pattern, value)):
        raise ValueError("invalid string parameter")
    return value


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("integer parameter out of range")
    return value


def boolean(value):
    if type(value) is not bool:
        raise ValueError("expected a Boolean")
    return value


def live_filters(values, root=Path("/")):
    fields(values, (), ("sources", "ip", "deny_only", "whitelist_only"))
    sources = values["sources"] if "sources" in values else live_inbound.core_sources(root)
    if (not isinstance(sources, list) or not 1 <= len(sources) <= len(live_inbound.ALL_KNOWN_SOURCES)
            or any(source not in live_inbound.ALL_KNOWN_SOURCES for source in sources)
            or len(set(sources)) != len(sources)):
        raise ValueError("invalid live sources")
    ip = str(address(string(values["ip"], 64))) if "ip" in values else None
    return sources, ip, boolean(values.get("deny_only", False)), boolean(values.get("whitelist_only", False))


def whitelist_capabilities(row):
    if row.get("target") == "ssh":
        return ("firewall",)
    return ("web", "web_drop") if row["scope"] == "source-exempt" else ("web",)


def requested_scopes(params):
    if "scopes" in params:
        values = params["scopes"]
        if ("target" in params or "exempt" in params or "old_target" in params
                or not isinstance(values, list) or not values
                or any(not isinstance(value, str) or value not in ("web", "web_drop", "firewall")
                       for value in values) or len(set(values)) != len(values)):
            raise ValueError("invalid whitelist scopes")
        selected = set(values)
        if "web_drop" in selected:
            selected.add("web")
        return selected
    if ("target" not in params and "exempt" not in params) or params.get("target", "public-web") != "public-web":
        raise ValueError("select whitelist scopes")
    return {"web", "web_drop"} if boolean(params.get("exempt", False)) else {"web"}


def whitelist_note(params):
    note = string(params.get("note", ""), 200)
    if not all(ch.isprintable() for ch in note):
        raise ValueError("invalid note")
    return note


def context(value, *, session=False, csrf=False):
    fields(value, ("ip", "channel"), ("session", "csrf", "step"))
    ip = str(address(string(value["ip"], 64)))
    channel = string(value["channel"], 48, PROFILE)
    items = [ip, channel]
    if session:
        token = value.get("session")
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise AuthError("authentication required")
        items.insert(0, token)
    if csrf:
        token = value.get("csrf")
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise AuthError("invalid CSRF token")
        items.append(token)
    return items


READS = {
    "edge.status", "edge.bans", "edge.whitelist", "edge.blacklist", "edge.geo",
    "edge.sites", "edge.diagnose", "edge.suggestions", "history.list", "history.priors", "audit.verify",
    "edge.stacks", "edge.compliance", "audit.list",
    "edge.whitelist_networks",
}
WRITES = {
    "ban", "unban", "blacklist.add", "blacklist.del", "whitelist.add", "whitelist.edit", "whitelist.del",
    "geo.deny", "geo.allow", "geo.allow-only", "geo.reset", "geo.set-deny", "policy.sync", "drop.sync",
    "unban.whitelist", "site.add", "site.del", "blacklist.auto", "blacklist.clear_auto",
    "collector.clear_unparsed",
}

def running_containers(root):
    if root != Path("/"):
        return None
    with suppress(OSError, subprocess.SubprocessError):
        result = subprocess.run(
            ["docker", "--host", "unix:///var/run/docker.sock", "ps", "--format", "{{.Names}}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2, check=True,
        )
        return set(result.stdout.splitlines())
    return None


def shield_running(root):
    if root == Path("/"):
        with suppress(OSError, subprocess.SubprocessError):
            result = subprocess.run(["systemctl", "is-active", lifecycle.UNITS[2]], text=True,
                                    capture_output=True, timeout=2)
            return result.stdout.strip() == "active"
    return None


def stack_installed(edge, stack):
    if stack == "vpskit-shield":
        return (edge.etc / "systemd/system" / lifecycle.UNITS[2]).is_file()
    folder = edge.root / "srv/stacks" / stack
    return any((folder / name).is_file() for name in ("compose.yaml", "compose.yml"))


def stack_inventory(edge):
    config = edge.conf() if (edge.ops / "edge.json").is_file() else {}
    origin = lifecycle.configured_origin(edge.root)
    registered = {}
    if config:
        explicit = config.get("site_stacks", {})
        for site in sorted(edge.site_inventory(config), key=lambda row: (row["host"] not in explicit, row["host"])):
            if site["stack"] and site["url"] and site.get("exists_in_npm") is not False:
                registered.setdefault(site["stack"], site["url"])
    if origin:
        registered["vpskit-shield"] = origin
    inventory = [
        {"id": stack, "service": service, "uid": uid,
         "installed": stack_installed(edge, stack),
         "running": None, "url": None}
        for stack, service, uid, _ in SRV_STACKS
    ]
    if any(row["installed"] for row in inventory):
        running = running_containers(edge.root)
        if running is not None:
            for row in inventory:
                if row["installed"]:
                    row["running"] = row["service"] in running
    shield = {"id": "vpskit-shield", "service": "vpskit-shield", "uid": None,
              "installed": stack_installed(edge, "vpskit-shield"),
              "running": None, "url": None}
    if shield["installed"]:
        shield["running"] = shield_running(edge.root)
    inventory.append(shield)
    for row in inventory:
        if row["installed"] and row["running"]:
            row["url"] = registered.get(row["id"])
    return inventory


def compliance(edge, *, enrolled, verify):
    checks = []

    def check(key, probe):
        try:
            result = probe()
            state = "pass" if result else "warn"
            detail = None if result else "check returned false"
        except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError, TypeError) as error:
            state = "warn"
            detail = re.sub(r"(?i)(?:token|secret|password|totp|csrf)[^;\n]*", "[redacted]", str(error))[:300]
        item = {"id": key, "state": state}
        if detail:
            item["detail"] = detail
        checks.append(item)

    def permissions():
        unit_dir = edge.etc / "systemd/system"
        lifecycle.audit_units(unit_dir)
        lifecycle.audit_web(edge.root / lifecycle.RUNTIME.relative_to("/"))
        env = lifecycle.audit_proxy_env(edge.root / lifecycle.PROXY_ENV.relative_to("/"))
        _, _, gid = lifecycle.proxy_settings(env=env)
        lifecycle.audit_proxy_group(edge_runtime.run if edge.root == Path("/") else None, unit_dir, gid)
        lifecycle.audit_managed_file(edge.root / lifecycle.NPM_TIMEZONE_ENV.relative_to("/"),
                                     lifecycle.npm_timezone_config(edge.root))
        return not lifecycle.collector_input_permissions(edge.root)

    def sockets():
        user = lifecycle.service_user()
        proxy_gid = None
        if edge.root == Path("/"):
            proxy_gid = lifecycle.audit_proxy_gid(edge_runtime.run, lifecycle.audit_proxy_env())
        for path in (lifecycle.BROKER_SOCKET, lifecycle.PANEL_SOCKET):
            panel = path == lifecycle.PANEL_SOCKET
            lifecycle.audit_socket(edge.root / path.relative_to("/"), user, panel=panel,
                                   proxy_gid=proxy_gid if panel else None)
        return True

    def rescue():
        config = read_json(edge.ops / "edge.json", {})
        snippets = edge.ops / "nginx-snippets"
        if not isinstance(config, dict) or not config.get("admin_sites"):
            return False
        for name, stack in (("admin-rescue-guard.conf", "01-npmplus"), ("admin-cpa-guard.conf", "03-cpa"),
                            ("admin-sui-guard.conf", "02-s-ui")):
            if stack not in edge.stacks():
                continue
            contents = (snippets / name).read_text()
            if ("__SUI_NET_IP__" in contents or "return 444;" not in contents or
                    r'^100\.' not in contents or "set $admin_rescue_allowed 1;" not in contents):
                return False
        guard = snippets / "admin-shield-guard.conf"
        if guard.is_symlink() or not guard.is_file():
            return False
        contents = re.sub(r"(?m)#.*$", "", guard.read_text())
        if "__SUI_NET_IP__" in contents or "__SRV_DOMAIN__" in contents:
            return False
        allowed = r"\s*\{\s*set\s+\$admin_shield_allowed\s+1\s*;\s*\}"
        reset = re.search(r"(?m)^\s*set\s+\$admin_shield_allowed\s+0\s*;", contents)
        deny = re.search(r"(?m)^\s*if\s*\(\s*\$admin_shield_allowed\s*=\s*0\s*\)\s*\{\s*return\s+444\s*;\s*\}",
                         contents)
        if not reset or not deny or reset.end() >= deny.start():
            return False
        rules = contents[reset.end():deny.start()]
        peers = re.findall(r'(?m)^\s*if\s*\(\s*\$vpskit_peer\s*=\s*"([0-9.]+)"\s*\)' + allowed, rules)
        addresses = {IPv4Address(peer) for peer in peers}
        sui_addresses = {address for address in addresses if not address.is_loopback}
        expected_sui = lifecycle.srv_ports(edge.root).get("SUI_NET_IP")
        if "02-s-ui" not in edge.stacks():
            if sui_addresses or "^fd7a:115c:a1e0:" not in rules:
                return False
        elif not sui_addresses or (expected_sui and sui_addresses != {IPv4Address(expected_sui)}):
            return False
        tailscale = r'^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.'
        return (
            lifecycle.live_sse_location(contents)
            and re.search(r'(?m)^\s*if\s*\(\s*\$vpskit_peer\s*~\s*"' + re.escape(tailscale) + r'"\s*\)' + allowed,
                      rules)
            and re.search(
                r"(?m)^\s*location\s+(?:~\s+\^/|/)\s*\{[^}]*?\bproxy_pass\s+http://unix:/run/vpskit-shield-http/http\.sock:?;",
                contents[deny.end():],
            )
        )

    check("kernel", lambda: edge.root == Path("/") and edge_runtime.table_exists())
    check("rescue", rescue)
    check("units", permissions)
    check("sockets", sockets)
    check("two_factor", lambda: enrolled)
    check("audit_chain", verify)
    checks.append(quota_check(database_usage(edge.root / DEFAULT_DB.relative_to("/"))))
    return checks


class Broker:
    def __init__(self, edge, auth, ledger, *, allowed_uids, path=BROKER_SOCKET, idle=120):
        self.edge, self.auth, self.ledger = edge, auth, ledger
        self.allowed_uids = frozenset(allowed_uids)
        self.path, self.idle = Path(path), idle
        self.server = None
        self.active = 0
        self.live_streams = 0
        self.last_request = 0
        self.connections = set()
        self.live_connections = set()
        self.stopping = False
        self.tasks = set()
        self.sync = RLock()
        self.socket_identity = None

    def _whitelist_scopes(self, source):
        rows = whitelist(self.edge.whitelist_text())
        result = set()
        try:
            target = network(source, strict=False)
        except (TypeError, ValueError):
            target = None
        try:
            ddns = read_json(self.edge.state / "ddns.json", {})
        except (OSError, ValueError, TypeError):
            ddns = {}
        for row in rows:
            matches = row["source"] == source
            if not matches and target is not None and row.get("target") == "ssh":
                try:
                    matches = target.subnet_of(network(row["source"], strict=False))
                except (TypeError, ValueError):
                    cache_row = ddns.get(row["source"], {}) if isinstance(ddns, dict) else {}
                    answers = cache_row.get("answers", ()) if isinstance(cache_row, dict) else ()
                    for answer in answers:
                        try:
                            if target.subnet_of(network(str(answer), strict=False)):
                                matches = True
                                break
                        except (TypeError, ValueError):
                            continue
            if matches:
                result.update(whitelist_capabilities(row))
        return result

    def _requires_fresh_2fa(self, method, params, target):
        if method != "unban.whitelist" and not method.startswith("whitelist."):
            return False
        if not getattr(getattr(self.edge, "plan", None), "web", True):
            return True
        sources = set()
        for candidate in (target, params.get("ip"), params.get("source"), params.get("old_source")):
            if isinstance(candidate, str) and candidate:
                try:
                    sources.add(whitelist_source(candidate))
                except (ValueError, TypeError):
                    pass
        if "scopes" not in params:
            if params.get("target") == "ssh":
                return True
            try:
                return any("firewall" in self._whitelist_scopes(source) for source in sources)
            except (OSError, ValueError, TypeError, KeyError):
                return False
        requested = set(params.get("scopes", ()))
        if "firewall" in requested:
            return True
        if method != "whitelist.del":
            # Explicit Web-only add/edit operations do not touch an existing
            # SSH rescue grant. Fresh 2FA is required only when the request
            # itself selects the firewall capability.
            return False
        try:
            source = whitelist_source(params["source"])
            rows = [row for row in whitelist(self.edge.whitelist_text()) if row["source"] == source]
            removing_firewall = any(
                row.get("target") == "ssh" and "firewall" in requested for row in rows
            )
            return removing_firewall
        except (OSError, ValueError, TypeError, KeyError):
            return False

    def dispatch(self, method, params):
        if not isinstance(method, str) or not isinstance(params, dict):
            raise ValueError("invalid RPC call")
        if method == "auth.status":
            fields(params)
            return {"enrolled": self.auth.ssh_status()["enrolled"]}
        request = dict(params)
        ctx = request.pop("context", None)
        if method == "auth.login":
            fields(request, ("password",))
            return self.auth.login(string(request["password"], 1024), *context(ctx))
        if method == "auth.factor":
            fields(request, ("challenge", "code"), ("recovery",))
            return self.auth.factor(
                string(request["challenge"], 43), string(request["code"], 32), *context(ctx),
                recovery=boolean(request.get("recovery", False)),
            )
        if method == "auth.session":
            fields(request, (), ("touch",))
            return self.auth.session(*context(ctx, session=True), touch=boolean(request.get("touch", True)))
        if method in ("step.unlock", "step.lock", "auth.logout"):
            args = context(ctx, session=True, csrf=True)
            if method == "step.unlock":
                fields(request, ("code",))
                return self.auth.step_up(*args, string(request["code"], 6))
            fields(request)
            with self.sync:
                self.auth.lock_step(*args, logout=method == "auth.logout")
            return {}
        if method in READS:
            if method == "edge.stacks":
                self.auth.session(*context(ctx, session=True))
                fields(request)
                return stack_inventory(self.edge)
            with self.sync:
                self.auth.session(*context(ctx, session=True))
                return self._read(method, request, ctx)
        if method in WRITES:
            collector_reset = method == "collector.clear_unparsed"
            # Edge mutations share the CLI and timer publication lock.
            args = context(ctx, session=True, csrf=True)
            with self.sync, (nullcontext() if collector_reset else lock(self.edge.state / "publish.lock")):
                self.auth.session(*args[:3], csrf=args[3], touch=False)
                # Validate the legacy grant before parsing operation-specific
                # fields so an unauthorised legacy request consistently returns
                # 401 instead of exposing a 400 validation detail.
                actor = None
                if not (method.startswith("whitelist.") or method == "unban.whitelist") or "scopes" not in request:
                    grant = ctx.get("step", "")
                    if not isinstance(grant, str) or not re.fullmatch(r"[a-f0-9]{64}", grant):
                        raise AuthError("step-up required")
                    actor = self.auth.require_step(*args, grant)
                target, action = self._write(method, request, ctx)
                if method != "unban" and not collector_reset and (
                    not (self.edge.state / "enabled").is_file() or (self.edge.state / "rollback.json").exists()
                ):
                    raise RPCError("inactive", "edge protection is inactive or rolling back")
                if self._requires_fresh_2fa(method, request, target):
                    actor = self.auth.verify_fresh_totp(*args, request.get("totp_code"))
                elif actor is None:
                    grant = ctx.get("step", "")
                    if not isinstance(grant, str) or not re.fullmatch(r"[a-f0-9]{64}", grant):
                        raise AuthError("step-up required")
                    actor = self.auth.require_step(*args, grant)
                audit_request = dict(request)
                audit_request.pop("totp_code", None)
                try:
                    operation = self.ledger.record_operation(method, target, actor, "pending", details=audit_request)
                except (OSError, ValueError, sqlite3.Error):
                    raise RPCError("audit", "audit write failed") from None
                output = io.StringIO()
                try:
                    with redirect_stdout(output):
                        response = action()
                    result = "applied"
                    details = None
                except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
                    result = "failed"
                    details = {"error": type(error).__name__}
                try:
                    self.ledger.record_operation(method, target, actor, result, operation=operation, details=details)
                except (OSError, ValueError, sqlite3.Error):
                    raise RPCError("audit", "audit write failed") from None
                if result == "failed":
                    raise RPCError("operation_failed", "edge operation failed")
                if collector_reset:
                    return response
                return {"operation": operation, "result": result}
        raise RPCError("method", "unknown broker method")

    def _read(self, method, params, ctx):
        if method in ("history.list", "history.priors"):
            fields(params, ("target",) if method.endswith("priors") else (), ("limit",) if method.endswith("list") else ())
            target = string(params["target"], 128) if "target" in params else None
            if target:
                try:
                    target = str(network(target))
                except ValueError:
                    pass
            if method.endswith("priors"):
                return self.ledger.priors(target)
            return self.ledger.history(target=target, limit=integer(params.get("limit", 100), 1, 200))
        if method == "audit.verify":
            fields(params)
            return {"valid": self.ledger.verify_audit_chain()}
        if method == "audit.list":
            fields(params)
            return self.ledger.audit_list()
        edge = self.edge
        if method == "edge.compliance":
            fields(params)
            result = {"items": compliance(edge, enrolled=self.auth.ssh_status()["enrolled"],
                                          verify=self.ledger.verify_audit_chain)}
            path = edge.root / lifecycle.COLLECTOR_STATUS.relative_to("/")
            if path.exists():
                try:
                    result["collector_gaps"] = read_collector_status(path, lifecycle.service_user().pw_uid)
                except (KeyError, ValueError):
                    result["collector_gaps"] = {"collector_status_unavailable": 1}
            return result
        if method == "edge.status":
            fields(params)
            enabled = (edge.state / "enabled").exists()
            policy = read_json(edge.state / "migration.json", {})
            return {"enabled": enabled, "phase": policy.get("phase", "observation"),
                    "rollback_pending": (edge.state / "rollback.json").exists(), "broker": True,
                    "client_ip": context(ctx)[0], "pools": tuple(dict.fromkeys(edge_runtime.managed_jails(edge.root).values())),
                    "sui_net_ip": lifecycle.sui_net_ip(edge.root)}
        if method == "edge.whitelist_networks":
            fields(params)
            return edge.source_whitelist_networks()
        if method == "edge.bans":
            fields(params, (), ("ip", "pool", "q", "limit"))
            ip_filter = string(params["ip"], 64) if "ip" in params else None
            pool = string(params["pool"], 16) if "pool" in params else None
            query = string(params["q"], 256).lower() if "q" in params else None
            limit = integer(params.get("limit", 300), 1, 1000)

            def parsed_filter(value):
                if value is None:
                    return None
                try:
                    return network(value, strict=False)
                except (TypeError, ValueError):
                    return None

            ip_target = parsed_filter(ip_filter)
            query_target = parsed_filter(query) if query is not None else None
            try:
                rows = edge.bans(include_all_kernel=True)
            except TypeError:
                rows = edge.bans()
            filtered = []
            for row in rows:
                row_ip = str(row.get("ip", ""))
                row_kind = str(row.get("kind", ""))
                try:
                    row_address = address(row_ip)
                except (TypeError, ValueError):
                    row_address = None
                if pool is not None and row_kind != pool:
                    continue
                if ip_target is not None:
                    if row_address is None or row_address not in ip_target:
                        continue
                elif (ip_filter is not None and ip_filter.lower() not in row_ip.lower()
                      and ip_filter.lower() not in row_kind.lower()):
                    continue
                if query is not None:
                    if query_target is not None:
                        if row_address is None or row_address not in query_target:
                            continue
                    elif query not in row_ip.lower() and query not in row_kind.lower():
                        continue
                filtered.append(row)

            def expiry_value(row):
                expiry = row.get("expiry")
                return expiry if isinstance(expiry, (int, float)) else 0

            filtered.sort(key=lambda row: (
                row.get("expiry") != -1, -expiry_value(row), str(row.get("ip", "")),
            ))
            return filtered[:limit]
        if method == "edge.whitelist":
            fields(params, (), ("q",))
            query = string(params["q"], 256).lower() if "q" in params else None
            grouped = {}
            state_path = edge.state / host_fw_whitelist.STATE_NAME
            try:
                synced_sources = {
                    source for source, _port in host_fw_whitelist._state_rules(
                        host_fw_whitelist._load_state(state_path)
                    )
                }
            except (OSError, ValueError, TypeError):
                synced_sources = set()
            try:
                ddns = read_json(edge.state / "ddns.json", {})
            except (OSError, ValueError, TypeError):
                ddns = {}
            for row in whitelist(edge.whitelist_text()):
                item = grouped.setdefault(row["source"], {"source": row["source"], "scopes": set(),
                    "scope": row.get("scope", "geo"), "target": row.get("target", "public-web"),
                    "expiry": row.get("expiry"), "note": row.get("note", ""), "firewall_synced": False})
                target = row.get("target", "public-web")
                if target == "ssh":
                    item["scopes"].add("firewall")
                    try:
                        candidates = {row["source"]}
                        try:
                            candidates.add(str(network(row["source"], strict=False)))
                        except (TypeError, ValueError):
                            pass
                        cache_row = ddns.get(row["source"], {}) if isinstance(ddns, dict) else {}
                        answers = cache_row.get("answers", ()) if isinstance(cache_row, dict) else ()
                        for answer in answers:
                            try:
                                candidates.add(str(network(str(answer), strict=False)))
                            except (TypeError, ValueError):
                                pass
                        item["firewall_synced"] = bool(candidates & synced_sources)
                    except (OSError, ValueError, TypeError):
                        item["firewall_synced"] = False
                elif row.get("scope") == "source-exempt":
                    item["scopes"].update(("web", "web_drop"))
                else:
                    item["scopes"].add("web")
                if row.get("expiry") is None or item["expiry"] is None:
                    item["expiry"] = None
                else:
                    item["expiry"] = max(item["expiry"], row["expiry"])
                if target == "public-web" or (row.get("scope") == "source-exempt" and item["target"] != "public-web"):
                    item["scope"] = row.get("scope")
                    item["target"] = target
                    item["note"] = row.get("note", "")
            result = [{**item, "scopes": sorted(item["scopes"])} for item in grouped.values()]
            if query is not None:
                result = [row for row in result if query in row["source"].lower() or query in row.get("note", "").lower()]
            return result[:300]
        if method == "edge.blacklist":
            fields(params, (), ("q",))
            query = string(params["q"], 256).lower() if "q" in params else None
            sources = edge.sources if edge.standalone is True else edge.ops
            raw = (sources / "source-blacklist.conf").read_text()
            rows = blacklist(raw)
            notes = []
            for line in raw.splitlines():
                body, _, comment = line.partition("#")
                if body.strip():
                    notes.append("".join(ch for ch in comment.replace("\t", " ") if ch.isprintable()).strip())
            entries = [(index, row, notes[index] if index < len(notes) else "")
                       for index, row in enumerate(rows)]
            if query is not None:
                entries = [entry for entry in entries if any(
                    query in str(value).lower() for value in (entry[1].get("source", ""),
                                                              entry[1].get("mode", ""), entry[2])
                )]
            now = time.time()
            entries.sort(key=lambda entry: (
                not (entry[1].get("expiry") is None or entry[1]["expiry"] > now), -entry[0],
            ))
            return [row for _index, row, _note in entries[:300]]
        if method == "edge.suggestions":
            fields(params, (), ("hours", "min_ips"))
            return edge.bl_suggest(hours=integer(params.get("hours", 24), 1, 48),
                                   min_ips=integer(params.get("min_ips", 4), 3, 100), quiet=True)[:30]
        if method == "edge.sites":
            fields(params)
            config = edge.conf()
            sites = [row for row in edge.site_inventory(config) if row["exists_in_npm"] is not False]
            bound = set(config.get("site_stacks", {}).values())
            bound.update(row["stack"] for row in sites if row["exists_in_npm"] is True)
            stacks = {stack: service for stack, service in STACK_SERVICES.items()
                      if stack in bound or stack_installed(edge, stack)}
            return {"items": sites, "stacks": stacks,
                    "summary": "".join(f"{row['role']} {row['host']}\n" for row in sites)}
        if method == "edge.geo":
            fields(params)
            raw = (edge.ops / "geo-deny-countries.conf").read_text()
            denied = countries(raw)
            allowed = sorted(ISO - set(denied))
            allow_only = any(line.lstrip().startswith("!") for line in raw.splitlines())
            policy = read_json(edge.web_state / "policy.json", {})
            publication = read_json(edge.web_state / "publish.json", {})
            active = (bool(policy.get("version")) and (edge.state / "enabled").is_file() and
                      not (edge.state / "rollback.json").exists() and
                      (edge.ng / "current").resolve().name == policy["version"] and
                      policy.get("countries") == denied and publication.get("stage") == "active" and
                      publication.get("desired") == policy["version"])
            with redirect_stdout(io.StringIO()) as output:
                edge.geo("list")
            return {"mode": "allow-only" if allow_only else "blacklist" if denied else "global",
                    "allowed": allowed if allow_only else [], "denied": denied if not allow_only else [],
                    "countries": sorted(ISO), "published": active,
                    "probes": [{"name": name, "country": country, "status": 451 if deny else 200}
                               for name, _, country, deny in policy.get("probes", [])] if active else [],
                    "summary": output.getvalue()[:12000]}
        fields(params, ("ip",))
        addr = address(string(params["ip"], 64))
        ip = str(addr)
        with redirect_stdout(io.StringIO()) as output:
            layers = edge.diagnose(ip)
        trusted_layer = layers[2] if len(layers) > 2 and isinstance(layers[2], dict) else {}
        if (trusted_layer.get("state") in ("exempt", "ssh") or
                trusted_layer.get("ssh_allowed")):
            block_disabled = "allowlisted"
        elif not (edge.state / "enabled").is_file() or (edge.state / "rollback.json").exists():
            block_disabled = "unavailable"
        else:
            try:
                allowed = is_global_unicast(addr) and not edge_runtime.in_networks(
                    addr, edge.shield_protected_sources(context(ctx)[0]))
                block_disabled = "" if allowed else "protected"
            except (OSError, ValueError, RuntimeError, KeyError, TypeError):
                block_disabled = "unavailable"
        try:
            config = edge.conf()
            backend = getattr(edge.plan, "firewall_backend", None) or "none"
            host_firewall = host_fw_whitelist.inspect_host_ssh_access(
                backend, config.get("ssh_tcp", ()), ip, root=edge.root,
                state_path=edge.state / host_fw_whitelist.STATE_NAME,
                wan_ifaces=config.get("wan", ()),
            )
            crowdsec = host_fw_whitelist.detect_external_crowdsec()
            ssh_ports = tuple(config.get("ssh_tcp", ()))
            ssh_allowed = any(host_firewall.get("allowed", {}).get(port, False) for port in ssh_ports)
            layers.append({"id": "host_firewall", "state": "allowed" if ssh_allowed else "clear",
                           "ssh_allowed": ssh_allowed, "host_firewall": host_firewall, "crowdsec": crowdsec})
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            layers.append({"id": "host_firewall", "state": "unavailable", "ssh_allowed": False,
                           "host_firewall": {}, "crowdsec": {}})
        return {"ip": ip, "layers": layers, "host_firewall": layers[-1].get("host_firewall"),
                "crowdsec": layers[-1].get("crowdsec"), "block_disabled": block_disabled,
                "summary": output.getvalue()[:12000]}

    def _write(self, method, params, ctx):
        edge = self.edge
        if method == "collector.clear_unparsed":
            fields(params)
            # The HTTP service owns the event database and applies the authorized reset.
            return "", lambda: {"cleared": True}
        if method == "unban":
            fields(params, ("ip",))
            addr = str(address(string(params["ip"], 64)))
            return str(network(addr)), lambda: edge.unban(addr, strict=True, publish_locked=True)
        if method == "unban.whitelist":
            fields(params, ("ip",), ("days", "note", "target", "exempt", "scopes", "totp_code"))
            addr = str(address(string(params["ip"], 64)))
            days = integer(params.get("days", 7), 1, 90)
            note = whitelist_note(params)
            if "scopes" not in params:
                return str(network(addr)), lambda: edge.unban_whitelist(
                    addr, days=days, note=note, exempt=boolean(params.get("exempt", False)))
            scopes = requested_scopes(params)
            return str(network(addr)), lambda: edge.unban_whitelist(addr, days=days, note=note, scopes=scopes)
        if method.startswith("site."):
            operation = method.split(".")[1]
            fields(params, ("host", "role") if operation == "add" else ("host",),
                   ("role",) if operation == "del" else ("stack",))
            host = string(params["host"], 253, DNS_NAME).lower()
            role = string(params["role"], 12) if "role" in params else None
            if role is not None and role not in PUBLIC_ROLES and (operation != "del" or role != "other"):
                raise ValueError("invalid site role")
            stack = string(params["stack"], 32) if "stack" in params else None
            if stack is not None and stack not in STACK_SERVICES:
                raise ValueError("invalid managed stack ID")
            return host, lambda: edge.sites(operation, host, role, stack=stack)
        if method == "blacklist.clear_auto":
            fields(params)
            return "", lambda: edge.shield_policy_change("source-blacklist.conf", edge.bl_clear_auto)
        if method == "blacklist.auto":
            fields(params, (), ("source", "days", "max_add"))
            target = network(string(params["source"], 64)) if "source" in params else None
            if target is not None and (target.version, target.prefixlen) != (4, 24):
                raise ValueError("expected an IPv4 /24")
            days = integer(params.get("days", 30), 1, 90)
            cap = integer(params.get("max_add", 20), 1, 20)

            def aggregate():
                is_safe = edge.shield_block_check(context(ctx)[0], require_access_logs=True)
                edge.shield_policy_change("source-blacklist.conf", lambda: edge.bl_auto(
                    days=days, max_add=cap, include_ips=False, source=str(target) if target else None,
                    candidate_check=lambda net: net.version == 4 and net.prefixlen == 24 and is_safe(net),
                ))

            return str(target) if target else "", aggregate
        if method == "ban":
            fields(params, ("ip",), ("seconds", "kind"))
            addr = str(address(string(params["ip"], 64)))
            duration = integer(params.get("seconds", 3600), 1, 86400)
            kind = string(params.get("kind", "guard"), 16)
            if kind not in edge_runtime.managed_jails(edge.root).values():
                raise ValueError("invalid ban kind")
            target = network(addr)

            def ban():
                edge.shield_block_guard(target, context(ctx)[0])
                edge.ticket("ban", kind, addr, duration, source="shield")

            return str(target), ban
        if method.startswith("whitelist."):
            operation = method.split(".")[1]
            required = ("old_source", "source") if operation == "edit" else ("source",)
            optional = ("target", "scopes", "totp_code")
            if operation != "del":
                optional += ("days", "exempt", "note")
            if operation == "edit":
                optional += ("old_target",)
            fields(params, required, optional)
            source = whitelist_source(string(params["source"], 253))
            old_source = whitelist_source(string(params["old_source"], 253)) if operation == "edit" else None
            if operation == "del":
                target = params.get("target")
                if "target" in params and target != "public-web":
                    raise ValueError("use scopes to select firewall")
                if "scopes" in params:
                    removing = requested_scopes(params)
                    if "web" in removing and "firewall" in removing:
                        target = None
                    elif "web" in removing or "web_drop" in removing:
                        target = "public-web"
                    else:
                        target = "ssh"
                    def change():
                        edge.wl("del", source, target_scope=target)
                else:
                    # Legacy delete is deliberately limited to the public-web
                    # row, preserving a separate SSH rescue entry.
                    target = "public-web"
                    def change():
                        edge.wl("del", source, target_scope=target)
                return source, lambda: edge.shield_policy_change("source-whitelist.conf", change)

            if "scopes" not in params:
                target_scope = params.get("target", "public-web")
                if target_scope != "public-web":
                    raise ValueError("use scopes to select firewall")
                days = integer(params["days"], 1, 365) if "days" in params else None
                note = whitelist_note(params)
                exempt = boolean(params.get("exempt", False))
                return old_source or source, lambda: edge.shield_policy_change(
                    "source-whitelist.conf", lambda: edge.wl(
                        operation, source, exempt=exempt, days=days, note=note,
                        old_source=old_source, target_scope="public-web", old_target="public-web" if operation == "edit" else None,
                    )
                )

            scopes = requested_scopes(params)
            days = integer(params["days"], 1, 365) if "days" in params else None
            note = whitelist_note(params)
            if params.get("old_target", "public-web") != "public-web":
                raise ValueError("use scopes to select firewall")
            return old_source or source, lambda: edge.shield_policy_change(
                "source-whitelist.conf", lambda: edge.wl_set_scopes(
                    source, scopes, old_source=old_source, days=days, note=note,
                )
            )
        if method.startswith("blacklist."):
            operation = method.split(".")[1]
            optional = ("days", "note") if operation == "add" else ()
            fields(params, ("source",), optional)
            net = network(string(params["source"], 253))
            source = str(net)
            days = integer(params["days"], 1, 90) if "days" in params else None
            note = string(params.get("note", ""), 200)
            if any(not ch.isprintable() for ch in note):
                raise ValueError("invalid note")
            def block():
                if operation == "add":
                    edge.shield_block_guard(net, context(ctx)[0])
                edge.shield_policy_change("source-blacklist.conf", lambda: edge.bl(operation, source, days=days, note=note))

            return source, block
        if method.startswith("geo."):
            operation = method.split(".")[1]
            fields(params, () if operation == "reset" else ("countries",))
            countries = params.get("countries", [])
            if not isinstance(countries, list) or len(countries) > len(ISO) or any(
                string(cc, 2) not in ISO for cc in countries
            ):
                raise ValueError("invalid ISO country codes")
            return ",".join(countries), lambda: edge.shield_policy_change(
                "geo-deny-countries.conf", lambda: edge.geo(operation, countries)
            )
        fields(params)
        return "", edge.policy if method == "policy.sync" else edge.drop

    async def _live(self, writer, request_id, params):
        fields(params, ("context",), ("sources", "ip", "deny_only", "whitelist_only"))
        args = context(params["context"], session=True)
        selected, ip, deny_only, whitelist_only = live_filters(
            {key: value for key, value in params.items() if key != "context"}, self.edge.root)
        await asyncio.to_thread(self.auth.session, *args, touch=False)
        if self.live_streams >= MAX_LIVE_STREAMS:
            raise RPCError("stream_limit", "too many live inbound streams")
        self.live_streams += 1

        async def send(event, data):
            await asyncio.wait_for(write_frame(writer, {
                "jsonrpc": "2.0", "id": request_id, "result": {"event": event, "data": data},
            }), 5)

        def matcher():
            nets = self.edge.source_whitelist_networks() if whitelist_only else ()
            return whitelist_matcher(nets)

        try:
            matches = await asyncio.to_thread(matcher)
            async with live_inbound.follow_sources(selected, root=self.edge.root) as (active, pending):
                await send("sources", active)
                next_auth = time.monotonic() + LIVE_HEARTBEAT
                while True:
                    if time.monotonic() >= next_auth:
                        await asyncio.to_thread(self.auth.session, *args, touch=False)
                        if whitelist_only:
                            matches = await asyncio.to_thread(matcher)
                        await send("heartbeat", None)
                        next_auth = time.monotonic() + LIVE_HEARTBEAT
                    try:
                        source, event = await asyncio.wait_for(pending.get(), max(0, next_auth - time.monotonic()))
                    except asyncio.TimeoutError:
                        continue
                    if event is None:
                        active.remove(source)
                        await send("sources", active)
                        continue
                    try:
                        addr = address(event.peer)
                        peer = str(addr)
                        whitelisted = matches(addr.packed)
                    except ValueError:
                        peer = ""
                        whitelisted = False
                    if ((not ip or ip == peer) and (not deny_only or event.is_deny)
                            and (not whitelist_only or whitelisted)):
                        data = {**asdict(event), "peer": peer, "ts": int(time.time())}
                        if not event.service:
                            data.pop("service")
                        if whitelist_only:
                            data["whitelisted"] = True
                        await send("inbound", data)
        finally:
            self.live_streams -= 1

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        self.connections.add(writer)
        request_id = None
        try:
            if peer_uid(writer) not in self.allowed_uids:
                with suppress(OSError):
                    await write_frame(writer, error_response(None, "peer", "peer denied"))
                return
            if self.active >= 16:
                return
            self.active += 1
            try:
                request = await asyncio.wait_for(read_frame(reader), timeout=5)
                fields(request, ("jsonrpc", "id", "method", "params"))
                if request["jsonrpc"] != "2.0" or type(request["id"]) is not int:
                    raise ValueError("invalid RPC envelope")
                request_id = request["id"]
                if request["method"] == "live-inbound":
                    if self.stopping:
                        return
                    self.live_connections.add(writer)
                    try:
                        await until_disconnect(reader, lambda: self._live(writer, request_id, request["params"]))
                    finally:
                        self.live_connections.discard(writer)
                else:
                    result = await asyncio.to_thread(self.dispatch, request["method"], request["params"])
                    await asyncio.wait_for(write_frame(writer, {"jsonrpc": "2.0", "id": request_id, "result": result}), 5)
            finally:
                self.active -= 1
                self.last_request = time.monotonic()
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        except (AuthError, RPCError, ValueError, sqlite3.Error, RuntimeError, RecursionError, TypeError, KeyError) as error:
            if isinstance(error, Locked):
                code, message = "locked", str(error)
            elif isinstance(error, AuthError):
                code, message = "auth", str(error)
            elif isinstance(error, RPCError):
                code, message = error.code, str(error)
            elif isinstance(error, (sqlite3.Error, RuntimeError)):
                code, message = "unavailable", "broker operation unavailable"
            else:
                code, message = "invalid", "invalid broker parameters"
            with suppress(OSError, asyncio.TimeoutError):
                await asyncio.wait_for(write_frame(
                    writer, error_response(request_id, code, message)
                ), 5)
        finally:
            self.tasks.discard(task)
            self.connections.discard(writer)
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    async def start(self, inherited=None):
        self.stopping = False
        if inherited is None:
            # A systemd socket survives broker exit. Direct mode owns and removes its own socket.
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.bind(str(self.path))
                self.path.chmod(0o600)
                info = self.path.lstat()
                self.socket_identity = (info.st_dev, info.st_ino)
                sock.listen(32)
            except Exception:
                sock.close()
                raise
        else:
            sock = inherited
        options = {"cleanup_socket": False} if sys.version_info >= (3, 13) else {}
        self.server = await asyncio.start_unix_server(self.handle, sock=sock, limit=MAX_FRAME, **options)
        self.last_request = time.monotonic()
        return self.server

    async def run(self, inherited=None, terminate=None):
        await self.start(inherited)
        terminate = terminate or asyncio.Event()
        cleanup = time.monotonic() + 3600
        try:
            while not terminate.is_set():
                with suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(terminate.wait(), min(1, self.idle))
                if self.active == 0 and time.monotonic() - self.last_request >= self.idle:
                    break
                if time.monotonic() >= cleanup:
                    with suppress(OSError, sqlite3.Error):
                        await asyncio.to_thread(self.ledger.maintain_ledger)
                    cleanup = time.monotonic() + 3600
        finally:
            await self.close()

    async def close(self):
        self.stopping = True
        if self.server is not None:
            self.server.close()
        for writer in tuple(self.live_connections):
            writer.close()
        if self.tasks:
            await asyncio.gather(*tuple(self.tasks), return_exceptions=True)
        for writer in tuple(self.connections):
            writer.close()
        if self.server is not None:
            await self.server.wait_closed()
        if self.socket_identity is not None:
            with suppress(FileNotFoundError):
                info = self.path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self.socket_identity:
                    self.path.unlink()


class BrokerClient:
    def __init__(self, path=BROKER_SOCKET, *, timeout=30, expected_uid=None):
        self.path, self.timeout = path, timeout
        self.expected_uid = expected_uid

    async def call(self, method, **params):
        timeout = max(self.timeout, 240) if method in WRITES else self.timeout
        try:
            async with async_timeout(timeout), self._connect(method, params) as reader:
                return await self._response(reader, timeout=timeout)
        except TimeoutError as error:
            raise RPCError("unavailable", "broker unavailable") from error

    @asynccontextmanager
    async def _connect(self, method, params):
        try:
            async with async_timeout(self.timeout):
                reader, writer = await asyncio.open_unix_connection(str(self.path), limit=MAX_FRAME)
            try:
                async with async_timeout(self.timeout):
                    if self.expected_uid is not None and peer_uid(writer) != self.expected_uid:
                        raise RPCError("peer", "unexpected broker UID")
                    await write_frame(writer, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                yield reader
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()
        except (OSError, ValueError, TimeoutError) as error:
            raise RPCError("unavailable", "broker unavailable") from error

    @asynccontextmanager
    async def live(self, **params):
        async with self._connect("live-inbound", params) as reader:
            async def receive():
                return await self._response(reader)
            yield receive

    async def _response(self, reader, *, timeout=None):
        try:
            async with async_timeout(self.timeout if timeout is None else timeout):
                response = await read_frame(reader)
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError) as error:
            raise RPCError("unavailable", "broker unavailable") from error
        if not isinstance(response, dict) or response.get("id") not in (None, 1) or response.get("jsonrpc") != "2.0":
            raise RPCError("unavailable", "invalid broker response")
        if "error" in response:
            error = response["error"]
            raise RPCError(error["data"]["code"], error["message"])
        if response["id"] != 1 or "result" not in response:
            raise RPCError("unavailable", "invalid broker response")
        return response["result"]
