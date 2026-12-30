"""Small HTTP/1.1 and SSE server for a local Unix socket."""

import asyncio
from contextlib import suppress
import fcntl
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import sys
import time
from urllib.parse import parse_qs, unquote

from edge_policy import is_global_unicast
from py_compat import async_timeout
from shield_broker import MAX_LIVE_STREAMS, WRITES, RPCError, fields, integer, live_filters, peer_uid, until_disconnect
from shield_collector import gaps_with_unparsed_count
from shield_lifecycle import parse_origin, proxy_settings
from shield_store import WINDOWS, address, canonical, network, quota_check

HTTP_SOCKET = Path("/run/vpskit-shield-http/http.sock")
SESSION_COOKIE = "__Host-shield"
CSRF_COOKIE = "__Host-shield-csrf"
COOKIE_FLAGS = "; Path=/; Secure; SameSite=Strict"
SECURITY = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Connection": "close",
}
TYPES = {
    ".css": "text/css; charset=utf-8", ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
    ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2",
}
READ_ROUTES = {
    "status": "edge.status", "bans": "edge.bans", "whitelist": "edge.whitelist",
    "blacklist": "edge.blacklist", "geo": "edge.geo", "sites": "edge.sites",
    "diagnose": "edge.diagnose", "suggestions": "edge.suggestions", "history": "history.list",
    "priors": "history.priors", "audit": "audit.verify",
    "stacks": "edge.stacks", "compliance": "edge.compliance", "audit-log": "audit.list",
}
COUNTRY_FIELDS = {"bans": "ip", "whitelist": "source", "blacklist": "source", "suggestions": "cidr", "history": "target"}
SPA_ROUTES = {"", "login", "overview", "traffic", "radar", "regions", "audit"}
AUTH_ROUTES = {
    "auth/status": "auth.status", "auth/login": "auth.login", "auth/2fa": "auth.factor",
    "auth/session": "auth.session", "auth/logout": "auth.logout", "step-up": "auth.session",
    "step-up/unlock": "step.unlock", "step-up/lock": "step.lock",
}
GET_AUTH = {"auth/status", "auth/session", "step-up"}
MAX_HEADERS = 16 * 1024
MAX_BODY = 8 * 1024
MAX_CONNECTIONS = 64
HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]+")


class HTTPError(ValueError):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code = status, code


def reject(status, code, message):
    raise HTTPError(status, code, message)


def query_values(raw):
    values = parse_qs(raw, keep_blank_values=True, strict_parsing=True, max_num_fields=12)
    if any(len(v) != 1 or not v[0] or len(v[0]) > 256 for v in values.values()):
        raise ValueError("invalid query parameter")
    return {key: v[0] for key, v in values.items()}


def number(text, low=0, high=2 ** 53 - 1):
    if not re.fullmatch(r"[0-9]{1,16}", text):
        raise ValueError("expected numeric search parameter")
    return integer(int(text), low, high)


def query_parameters(route, raw):
    values = query_values(raw)
    if route in ("live-inbound", "search"):
        for key in (("deny_only", "whitelist_only") if route == "live-inbound" else
                    ("blocked", "whitelist_only", "hide_local")):
            if key in values:
                if values[key] not in ("true", "false"):
                    raise ValueError("invalid Boolean")
                values[key] = values[key] == "true"
    if route == "live-inbound":
        if "sources" in values:
            values["sources"] = values["sources"].split(",")
        live_filters(values)
    elif route == "search":
        fields(values, (), ("ip", "service", "status", "blocked", "start", "end", "limit", "before",
                            "whitelist_only", "hide_local"))
        if "status" in values and values["status"] not in ("1xx", "2xx", "3xx", "4xx", "5xx", "other"):
            values["status"] = number(values["status"], 0, 599)
        if "before" in values:
            parts = values["before"].split(",")
            if len(parts) != 2:
                raise ValueError("invalid pagination cursor")
            values["before"] = tuple(number(v) for v in parts)
    elif route == "analytics":
        fields(values, (), ("start", "end", "interval", "group", "limit"))
        if "interval" in values and values["interval"] not in ("hour", "day"):
            raise ValueError("invalid analytics interval")
    elif route == "top":
        fields(values, (), ("group", "days", "limit"))
    elif route == "overview":
        fields(values, (), ("window",))
        if "window" in values and values["window"] not in WINDOWS:
            raise ValueError("invalid overview window")
    elif route in ("history", "priors"):
        fields(values, ("target",) if route == "priors" else (), ("target", "limit") if route == "history" else ())
    elif route == "diagnose":
        fields(values, ("ip",))
    elif route == "bans":
        fields(values, (), ("ip", "pool", "q", "limit"))
    elif route in ("whitelist", "blacklist"):
        fields(values, (), ("q",))
    elif route == "suggestions":
        fields(values, (), ("hours", "min_ips"))
    else:
        fields(values)
    for key in ("start", "end", "days", "limit", "hours", "min_ips"):
        if key in values:
            values[key] = number(values[key])
    if "start" in values and "end" in values and values["start"] >= values["end"]:
        raise ValueError("invalid time range")
    return values


class HTTPServer:
    def __init__(self, store, broker, broadcast, *, path=HTTP_SOCKET, static=None,
                 origin=None, proxy_uids=(), proxy_gid=None, collector=None, heartbeat=5):
        self.store, self.broker, self.broadcast = store, broker, broadcast
        self.path, self.static = Path(path), Path(static).resolve() if static else None
        self.origin = origin
        self.authority = parse_origin(origin) if origin else None
        self.proxy_uids = frozenset(proxy_uids)
        _, _, self.proxy_gid = proxy_settings(origin, proxy_uids, proxy_gid)
        self.collector = collector
        self.heartbeat = heartbeat
        self.server, self.socket_identity = None, None
        self.connections, self.tasks = set(), set()
        self.live_streams = 0

    def _bind(self, sock):
        uid = os.geteuid()
        group = self.proxy_gid if self.proxy_uids else os.getegid()
        if uid != 0 and group != os.getegid() and group not in os.getgroups():
            raise PermissionError(f"Shield service is missing supplementary socket group {group}")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.fstat(directory).st_uid != uid:
                raise PermissionError(f"Shield must own the socket directory: {self.path.parent}")
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                info = self.path.lstat()
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
                    raise PermissionError(f"Shield cannot replace {self.path}")
                # A crash can leave the socket inode in the preserved bind mount.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                    probe.setblocking(False)
                    try:
                        probe.connect(str(self.path))
                    except ConnectionRefusedError:
                        self.path.unlink(missing_ok=True)
                    else:
                        raise OSError(f"Shield socket already listening: {self.path}")
            os.fchown(directory, -1, group)
            os.fchmod(directory, 0o750 if self.proxy_uids else 0o700)
            sock.bind(str(self.path))
            info = self.path.lstat()
            self.socket_identity = (info.st_dev, info.st_ino)
            os.chown(self.path, -1, group, follow_symlinks=False)
            self.path.chmod(0o660 if self.proxy_uids else 0o600)
            sock.listen(64)
        finally:
            os.close(directory)

    async def start(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._bind(sock)
            options = {"cleanup_socket": False} if sys.version_info >= (3, 13) else {}
            self.server = await asyncio.start_unix_server(self.handle, sock=sock, limit=MAX_HEADERS, **options)
            return self.server
        except Exception:
            sock.close()
            raise

    async def close(self):
        if self.server is not None:
            self.server.close()
        for writer in tuple(self.connections):
            writer.close()
        if self.tasks:
            await asyncio.gather(*tuple(self.tasks), return_exceptions=True)
        if self.server is not None:
            await self.server.wait_closed()
        if self.socket_identity:
            with suppress(FileNotFoundError):
                info = self.path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self.socket_identity:
                    self.path.unlink()

    async def _headers(self, writer, status, headers):
        values = list(SECURITY.items()) + list(headers)
        lines = "".join(f"{key}: {value}\r\n" for key, value in values)
        writer.write(f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n{lines}\r\n".encode("ascii"))

    async def _send(self, writer, status, content, *, headers=(), mime="application/json; charset=utf-8", head=False):
        await self._headers(writer, status, (("Content-Type", mime), ("Content-Length", len(content)), *headers))
        if not head:
            writer.write(content)
        await asyncio.wait_for(writer.drain(), timeout=5)

    async def _json(self, writer, status, data=None, *, error=None, headers=()):
        payload = {"ok": error is None}
        if error is None:
            payload["data"] = data
        else:
            payload["error"] = {"code": error[0], "message": error[1]}
        await self._send(writer, status, canonical(payload).encode("utf-8"), headers=headers)

    async def _read_request(self, reader):
        async with async_timeout(6):
            raw = await reader.readuntil(b"\r\n\r\n")
            if len(raw) > MAX_HEADERS:
                reject(431, "headers", "headers too large")
            request, *lines = raw[:-4].decode("ascii").split("\r\n")
            match = re.fullmatch(r"(GET|POST|HEAD) ([\x21-\x7e]{1,4096}) HTTP/1\.1", request)
            if not match:
                reject(400, "request", "invalid request line")
            method, target = match.groups()
            if not target.startswith("/") or target.startswith("//") or "\\" in target or "#" in target:
                reject(400, "request", "invalid request target")
            headers = {}
            for line in lines:
                name, sep, value = line.partition(":")
                name = name.lower()
                if (not sep or not HEADER.fullmatch(name) or name in headers or
                        any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value)):
                    reject(400, "headers", "invalid or duplicate header")
                headers[name] = value.strip()
            if not headers.get("host") or "transfer-encoding" in headers or "expect" in headers:
                reject(400, "headers", "invalid HTTP framing")
            if self.authority and headers["host"].lower() != self.authority:
                reject(403, "host", "unexpected host")
            body = {}
            length = number(headers.get("content-length", "0"))
            if length > MAX_BODY:
                reject(413, "body", "request body too large")
            if method == "POST":
                self._check_origin(headers)
                if headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
                    reject(415, "body", "expected application/json")
                body = json.loads(await reader.readexactly(length))
                if not isinstance(body, dict):
                    reject(400, "body", "expected a JSON object")
            elif length:
                reject(400, "body", "unexpected request body")
            path, _, query = target.partition("?")
            return method, path, query, headers, body

    def _check_origin(self, headers):
        supplied = headers.get("origin")
        if headers.get("sec-fetch-site") == "cross-site" or (
            supplied and (not self.origin or supplied != self.origin)
        ):
            reject(403, "origin", "unexpected origin")

    def _context(self, headers, uid):
        client = {"ip": "127.0.0.1", "channel": f"local-{uid}"}
        if uid in self.proxy_uids:
            if headers.get("x-forwarded-proto") != "https" or "x-real-ip" not in headers:
                reject(403, "proxy", "expected an HTTPS proxy peer")
            client = {"ip": str(address(headers["x-real-ip"])), "channel": f"proxy-{uid}"}
        cookies = SimpleCookie()
        with suppress(CookieError):
            cookies.load(headers.get("cookie", ""))
        if SESSION_COOKIE in cookies:
            client["session"] = cookies[SESSION_COOKIE].value
        for key, header in (("csrf", "x-csrf-token"), ("step", "x-shield-step-up")):
            if header in headers:
                client[key] = headers[header]
        return client

    async def _sse(self, reader, writer, context):
        await self.broker.call("auth.session", context=context, touch=False)
        with self.broadcast.subscribe() as queue:
            await self._headers(writer, 200, (("Content-Type", "text/event-stream; charset=utf-8"),
                                              ("X-Accel-Buffering", "no")))
            writer.write(b"retry: 2000\n: connected\n\n")
            await asyncio.wait_for(writer.drain(), 5)
            disconnect = asyncio.create_task(reader.read(1))
            next_auth = time.monotonic() + self.heartbeat
            try:
                while not writer.is_closing():
                    data = asyncio.create_task(queue.get())
                    try:
                        timeout = max(0, next_auth - time.monotonic())
                        done, _ = await asyncio.wait((disconnect, data), timeout=timeout,
                                                     return_when=asyncio.FIRST_COMPLETED)
                        if disconnect in done:
                            return
                        if time.monotonic() >= next_auth:
                            await self.broker.call("auth.session", context=context, touch=False)
                            next_auth = time.monotonic() + self.heartbeat
                        if data in done:
                            message = data.result()
                            event = "reset" if message is None else "access"
                            if message is not None and "collector_gaps" in message:
                                event, message = "collector-gaps", message["collector_gaps"]
                            writer.write(f"event: {event}\ndata: {canonical(message)}\n\n".encode())
                        else:
                            writer.write(b": heartbeat\n\n")
                        await asyncio.wait_for(writer.drain(), 5)
                    finally:
                        data.cancel()
                        with suppress(asyncio.CancelledError):
                            await data
            except (RPCError, OSError, asyncio.TimeoutError):
                return
            finally:
                disconnect.cancel()
                with suppress(asyncio.CancelledError, OSError):
                    await disconnect

    async def _live_sse(self, writer, context, params):
        await self.broker.call("auth.session", context=context, touch=False)
        if self.live_streams >= MAX_LIVE_STREAMS:
            reject(429, "stream_limit", "too many live inbound streams")
        self.live_streams += 1
        try:
            async with self.broker.live(context=context, **params) as receive:
                frame = await receive()
                await self._headers(writer, 200, (("Content-Type", "text/event-stream; charset=utf-8"),
                                                  ("X-Accel-Buffering", "no")))
                writer.write(b"retry: 2000\n\n")
                with suppress(RPCError, OSError, asyncio.TimeoutError):
                    while not writer.is_closing():
                        event, data = frame["event"], frame["data"]
                        if event == "inbound":
                            data["country"] = self._country(data["peer"])
                            if not data.get("service"):
                                data.pop("service", None)
                        if event == "heartbeat":
                            writer.write(b": heartbeat\n\n")
                        else:
                            writer.write(f"event: {event}\ndata: {canonical(data)}\n\n".encode())
                        await asyncio.wait_for(writer.drain(), 5)
                        frame = await receive()
        finally:
            self.live_streams -= 1

    def _static_file(self, path):
        if self.static is None:
            return None
        decoded = unquote(path, errors="strict")
        parts = decoded.lstrip("/").split("/")
        if any(part in ("..", ".") or part.startswith(".") or "\x00" in part for part in parts):
            return None
        key = decoded.strip("/")
        file = (self.static / ("index.html" if key in SPA_ROUTES else decoded.lstrip("/"))).resolve()
        if not file.is_relative_to(self.static) or file.suffix not in TYPES or not file.is_file():
            return None
        with file.open("rb") as stream:
            data = stream.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            return None
        return data, TYPES[file.suffix]

    async def _api(self, route, method, query, headers, body, context, reader, writer):
        if route == "live-inbound":
            if method != "GET":
                reject(405, "method", "expected GET")
            self._check_origin(headers)
            # Same-origin EventSource GETs can omit Origin.
            if ("origin" in headers and headers["origin"] != self.origin or
                    self.origin and "origin" not in headers and headers.get("sec-fetch-site") != "same-origin"):
                reject(403, "origin", "unexpected origin")
            params = query_parameters(route, query)
            await until_disconnect(reader, lambda: self._live_sse(writer, context, params))
            return
        if route in ("events", "stream"):
            if method != "GET":
                reject(405, "method", "expected GET")
            fields(query_values(query))
            self._check_origin(headers)
            await self._sse(reader, writer, context)
            return
        if route in AUTH_ROUTES:
            expected = "GET" if route in GET_AUTH else "POST"
            if method != expected:
                reject(405, "method", f"expected {expected}")
            fields(query_values(query))
            if "context" in body:
                raise ValueError("reserved request field")
            rpc = AUTH_ROUTES[route]
            result = await self.broker.call(rpc, **({} if rpc == "auth.status" else {"context": context}), **body)
            cookies = []
            if rpc == "auth.factor":
                cookies = [
                    ("Set-Cookie", SESSION_COOKIE + "=" + result.pop("session") + COOKIE_FLAGS + "; HttpOnly"),
                    ("Set-Cookie", CSRF_COOKIE + "=" + result["csrf"] + COOKIE_FLAGS),
                ]
            elif rpc == "auth.logout":
                cookies = [("Set-Cookie", name + "=" + COOKIE_FLAGS + "; Max-Age=0" + extra)
                           for name, extra in ((SESSION_COOKIE, "; HttpOnly"), (CSRF_COOKIE, ""))]
            await self._json(writer, 200, result, headers=cookies)
            return
        if route.startswith("operations/") and route.split("/", 1)[1] in WRITES:
            if method != "POST":
                reject(405, "method", "expected POST")
            fields(query_values(query))
            if "context" in body:
                raise ValueError("reserved request field")
            result = await self.broker.call(route.split("/", 1)[1], context=context, **body)
            if route == "operations/collector.clear_unparsed" and result.get("cleared") is True:
                if self.collector:
                    try:
                        await self.collector.clear_unparsed()
                    except OSError:
                        reject(503, "storage", "collector status unavailable")
                else:
                    await asyncio.to_thread(self.store.clear_unparsed_npm_lines)
        elif route in READ_ROUTES:
            if method != "GET":
                reject(405, "method", "expected GET")
            params = query_parameters(route, query)
            result = await self.broker.call(READ_ROUTES[route], context=context, **params)
            if route in COUNTRY_FIELDS:
                for row in result:
                    row["country"] = self._country(row.get(COUNTRY_FIELDS[route]))
            elif route == "diagnose":
                result["country"] = self._country(result["ip"])
            elif route == "priors":
                with suppress(ValueError):
                    target = network(params["target"])
                    if target.num_addresses == 1:
                        result["fail2ban"] = await asyncio.to_thread(self.store.fail2ban_priors, str(target))
            if route in ("status", "compliance") and self.collector:
                result["collector_errors"] = dict(self.collector.last_errors)
                count = await asyncio.to_thread(self.store.unparsed_npm_lines)
                result["collector_gaps"] = gaps_with_unparsed_count(self.collector.collector_gaps, count)
            if route == "compliance":
                result["items"] = [item for item in result["items"] if item["id"] != "storage"]
                result["items"].append(quota_check(
                    self.store.usage(), soft_limit=self.store.soft_limit, hard_limit=self.store.hard_limit,
                ))
        elif route in ("overview", "analytics", "search", "top"):
            if method != "GET":
                reject(405, "method", "expected GET")
            params = query_parameters(route, query)
            trusted = params.pop("whitelist_only", False)
            status = None
            if route == "overview" or params.get("hide_local"):
                status = await self.broker.call("edge.status", context=context)
            if trusted:
                params["whitelist_nets"] = await self.broker.call("edge.whitelist_networks", context=context)
            elif status is None:
                await self.broker.call("auth.session", context=context)
            if params.get("hide_local"):
                params["sui_net_ip"] = status["sui_net_ip"]
            result = await asyncio.to_thread(getattr(self.store, route), **params)
            if route == "overview":
                result["sui_net_ip"] = status["sui_net_ip"]
                for row in result["top_subnets"]:
                    row["country"] = self._country(row["cidr"])
        else:
            reject(404, "route", "unknown API route")
        await self._json(writer, 200, result)

    def _country(self, value):
        if not self.collector or not self.collector.country_lookup or not isinstance(value, str):
            return ""
        try:
            peer = network(value).network_address
        except ValueError:
            return ""
        if not is_global_unicast(peer):
            return ""
        code = self.collector.country_lookup(str(peer))
        return code if isinstance(code, str) and re.fullmatch(r"[A-Z]{2}", code) else ""

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.connections.add(writer)
        self.tasks.add(task)
        try:
            if len(self.connections) > MAX_CONNECTIONS:
                return
            method, path, query, headers, body = await self._read_request(reader)
            if path == "/api" or path.startswith("/api/"):
                context = self._context(headers, peer_uid(writer))
                await self._api(path[5:], method, query, headers, body, context, reader, writer)
            elif method in ("GET", "HEAD"):
                result = await asyncio.to_thread(self._static_file, path)
                if result is None:
                    reject(404, "route", "unknown resource")
                data, mime = result
                await self._send(writer, 200, data, mime=mime, head=method == "HEAD")
            else:
                reject(404, "route", "unknown resource")
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        except (HTTPError, RPCError, ValueError, asyncio.LimitOverrunError, sqlite3.Error, RecursionError) as error:
            if isinstance(error, HTTPError):
                status, code, message = error.status, error.code, str(error)
            elif isinstance(error, RPCError):
                code, message = error.code, str(error)
                status = {"auth": 401, "locked": 429, "stream_limit": 429, "peer": 403, "invalid": 400, "inactive": 409,
                          "unavailable": 503, "audit": 503, "operation_failed": 409}.get(code, 502)
            elif isinstance(error, asyncio.LimitOverrunError):
                status, code, message = 431, "headers", "headers too large"
            elif isinstance(error, sqlite3.Error):
                status, code, message = 503, "storage", "storage unavailable"
            else:
                status, code, message = 400, "request", "invalid request parameters"
            with suppress(OSError, asyncio.TimeoutError):
                await self._json(writer, status, error=(code, message))
        finally:
            self.connections.discard(writer)
            self.tasks.discard(task)
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
