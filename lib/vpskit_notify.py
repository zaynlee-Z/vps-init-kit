#!/usr/bin/env python3
"""Merged host health, security and VPN notifications for vps-init-kit.

The module deliberately uses only Python's standard library.  All external
operations are injectable through :class:`PatrolDeps`, which keeps the patrol
engine deterministic in offline tests and previews.
"""
from __future__ import annotations

import argparse
import copy
import email.message
import ipaddress
import json
import os
import re
import shutil
import shlex
import smtplib
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    from edge_policy import parse_ports_env
except Exception:  # pragma: no cover - module is also usable from an installed copy
    def parse_ports_env(raw: str) -> dict[str, str]:
        result: dict[str, str] = {}
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip().strip("'\"")
        return result

CONFIG_REL = Path("etc/vpskit/notify.json")
STATE_REL = Path("var/lib/vpskit/notify/state.json")
SERVICE_NAME = "vpskit-alert-patrol.service"
TIMER_NAME = "vpskit-alert-patrol.timer"
CORE_UNITS = (
    "docker.service", "fail2ban.service", "vpskit-edge-nft.service",
    "vpskit-shield.service", "vpskit-shield-broker.socket",
)
DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": 1,
    "enabled": False,
    "host_label": "",
    "cooldown_minutes": 360,
    "send_recovery": True,
    "channels": {
        "smtp": {"enabled": False, "mode": "local-relay", "host": "127.0.0.1", "port": 0,
                 "security": "none", "username": "", "password": "", "from_addr": "", "to_addrs": []},
        "telegram": {"enabled": False, "bot_token": "", "chat_id": "", "api_base": "https://api.telegram.org"},
        "bark": {"enabled": False, "server_url": "", "group": "vps-init-kit"},
        "webhook": {"enabled": False, "url": "", "headers": {}},
    },
    "patrol": {"enabled": True, "interval_minutes": 15, "disk_threshold_pct": 85,
               "mem_available_min_pct": 10, "swap_threshold_pct": 85, "mem_hard_used_pct": 92,
               "check_systemd": True, "check_docker": True, "check_security": True,
               "ban_window_minutes": 15, "ban_spike_threshold": 50,
               "ban_hard_spike_threshold": 150, "load_per_cpu_threshold": 1.5},
    "ssh_login": {"enabled": False, "ignore_tailscale": True, "ignore_whitelist": False,
                  "always_alert_root": True},
    "vpn": {"enabled": False, "fail_threshold": 2, "recover_threshold": 2,
            "probe_timeout_sec": 4, "global_v4_targets": ["1.1.1.1:443", "8.8.8.8:443"],
            "global_v6_targets": ["[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"],
            "cn_v4_targets": ["223.5.5.5:443", "119.29.29.29:443", "114.114.114.114:53"],
            "cn_v6_targets": ["[2400:3200::1]:443", "[2402:4e00::1]:443"],
            "external_probe_url": "", "check_warp": True,
            "warp_restart_on_v6_or_warp_fail": True, "warp_restart_cooldown_min": 15,
            "warp_max_restarts_per_hour": 3,
            "cf_failover": {"enabled": False, "api_token": "", "zone_id": "", "record_name": "", "auto_restore": False}},
}
SECRET_KEYS = {"password", "pass", "token", "api_token", "bot_token", "secret", "authorization", "cookie"}
SECRET_URL_RE = re.compile(r"(?i)(://[^/@\s]+):[^/@\s]+@")


def utc_now() -> float:
    return time.time()


def iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(utc_now() if ts is None else ts, timezone.utc).isoformat().replace("+00:00", "Z")


def redact_text(value: Any) -> str:
    text = str(value)
    text = SECRET_URL_RE.sub(r"\1:[REDACTED]@", text)
    text = re.sub(r"(?i)(bearer\s+)[^\s,;]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(password|token|secret|api[_-]?key)\s*[=:]\s*([^\s,;]+)", r"\1=[REDACTED]", text)
    return text


def redact(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if str(k).lower() in SECRET_KEYS or any(x in str(k).lower() for x in ("password", "token", "secret", "api_key")) else redact(v, str(k))) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key) for v in value]
    if isinstance(value, str):
        if key.lower() in {"server_url", "url", "webhook_url"}:
            try:
                parsed = urllib.parse.urlsplit(value)
                if parsed.scheme and parsed.netloc:
                    safe_netloc = parsed.netloc.rsplit("@", 1)[-1]
                    return urllib.parse.urlunsplit((parsed.scheme, safe_netloc, "/[REDACTED]", "", ""))
            except ValueError:
                pass
        return redact_text(value)
    return value


def _safe_target(root: Path, relative: Path) -> Path:
    if relative.is_absolute() or any(p in ("", ".", "..") for p in relative.parts):
        raise ValueError("invalid relative path")
    target = root / relative
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise OSError(f"refusing symlink path: {current}")
    return target


def _atomic_json(path: Path, data: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError(f"refusing symlink: {path}")
    temp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _load_json(path: Path, default: Any) -> Any:
    if path.is_symlink():
        raise OSError(f"refusing symlink: {path}")
    if not path.exists():
        return copy.deepcopy(default)
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def config_path(root: Path) -> Path:
    return _safe_target(root, CONFIG_REL)


def state_path(root: Path) -> Path:
    return _safe_target(root, STATE_REL)


def load_config(root: Path) -> dict[str, Any]:
    cfg = _load_json(config_path(root), DEFAULT_CONFIG)
    merged = copy.deepcopy(DEFAULT_CONFIG)
    _deep_merge(merged, cfg if isinstance(cfg, dict) else {})
    return merged


def save_config(root: Path, cfg: dict[str, Any]) -> None:
    _atomic_json(config_path(root), cfg)


def load_state(root: Path) -> dict[str, Any]:
    default = {"active": {}, "last_sent": {}, "vpn": {}, "history": []}
    state = _load_json(state_path(root), default)
    if not isinstance(state, dict):
        state = default
    for key, value in default.items():
        state.setdefault(key, copy.deepcopy(value))
    return state


def save_state(root: Path, state: dict[str, Any]) -> None:
    state = copy.deepcopy(state)
    state["history"] = list(state.get("history", []))[-50:]
    _atomic_json(state_path(root), state)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> None:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


@dataclass
class AlertItem:
    key: str
    severity: str
    category: str
    title: str
    detail: str

    def public(self) -> dict[str, str]:
        result = asdict(self)
        result["detail"] = redact_text(result["detail"])
        result["title"] = redact_text(result["title"])
        return result


@dataclass
class PatrolDeps:
    now_fn: Callable[[], float] = utc_now
    run_cmd: Callable[..., Any] | None = None
    tcp_probe: Callable[[str, int, float], bool] | None = None
    http_request: Callable[..., Any] | None = None
    smtp_send: Callable[..., Any] | None = None
    warp_probe: Callable[..., Any] | None = None
    disk_usage_fn: Callable[[str], Any] | None = None
    meminfo_fn: Callable[[], dict[str, int]] | None = None
    loadavg_fn: Callable[[], tuple[float, ...]] | None = None
    ban_count_fn: Callable[[int], int] | None = None


def _default_run_cmd(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=10, check=False, **kwargs)
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(args, 124, "", str(exc))
    except OSError as exc:
        return subprocess.CompletedProcess(args, 127, "", str(exc))


def _default_tcp_probe(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _default_http_request(url: str, *, method: str = "GET", data: Any = None, headers: dict[str, str] | None = None, timeout: float = 10) -> tuple[int, bytes]:
    payload = data
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload).encode()
    elif isinstance(payload, str):
        payload = payload.encode()
    request = urllib.request.Request(url, data=payload, headers=headers or {}, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return int(response.status), response.read()


def _default_disk(path: str) -> Any:
    return shutil.disk_usage(path)


def _default_meminfo() -> dict[str, int]:
    result: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, raw = line.partition(":")
            if raw.strip():
                result[key] = int(raw.split()[0]) * (1024 if "kB" in raw else 1)
    except (OSError, ValueError):
        pass
    return result


def _default_bans(window: int) -> int:
    cutoff = datetime.fromtimestamp(time.time() - window * 60)
    stamp_re = re.compile(r"^(?P<stamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")
    for log in (Path("/var/log/fail2ban.log"),):
        if log.is_file():
            count = 0
            try:
                for line in log.read_text(errors="replace").splitlines()[-10000:]:
                    match = stamp_re.match(line)
                    if " Ban " in line and match:
                        try:
                            if datetime.strptime(match.group("stamp"), "%Y-%m-%d %H:%M:%S") < cutoff:
                                continue
                        except ValueError:
                            continue
                        count += 1
                return count
            except OSError:
                pass
    result = _default_run_cmd("journalctl", "-u", "fail2ban", "--since", f"-{window} min", "--no-pager", "-o", "short-iso")
    return sum(1 for line in _result_text(result).splitlines() if " Ban " in line)


def _result_text(result: Any) -> str:
    if result is None:
        return ""
    if isinstance(result, bytes):
        return result.decode(errors="replace")
    if isinstance(result, str):
        return result
    if isinstance(result, tuple) and len(result) > 1:
        return str(result[1] or "")
    return str(getattr(result, "stdout", result) or "")


def _result_ok(result: Any) -> bool:
    if isinstance(result, bool):
        return result
    if isinstance(result, tuple) and result and isinstance(result[0], int):
        return result[0] == 0
    return bool(getattr(result, "returncode", 0) == 0) if result is not None else False


class Notifier:
    def __init__(self, root: str | Path = "/", *, config: dict[str, Any] | None = None, state: dict[str, Any] | None = None,
                 deps: PatrolDeps | None = None, **kwargs: Any):
        self.root = Path(root)
        self.config = config if config is not None else load_config(self.root)
        self.state = state if state is not None else load_state(self.root)
        self.deps = deps or PatrolDeps()
        self.now_fn = kwargs.get("now_fn", self.deps.now_fn)
        self.run_cmd = kwargs.get("run_cmd", self.deps.run_cmd or _default_run_cmd)
        self.tcp_probe = kwargs.get("tcp_probe", self.deps.tcp_probe or _default_tcp_probe)
        self.http_request = kwargs.get("http_request", self.deps.http_request or _default_http_request)
        self.smtp_send = kwargs.get("smtp_send", self.deps.smtp_send or self._smtp_default)
        self.warp_probe = kwargs.get("warp_probe", self.deps.warp_probe or self._warp_default)
        self.disk_usage_fn = kwargs.get("disk_usage_fn", self.deps.disk_usage_fn or _default_disk)
        self.meminfo_fn = kwargs.get("meminfo_fn", self.deps.meminfo_fn or _default_meminfo)
        self.loadavg_fn = kwargs.get("loadavg_fn", self.deps.loadavg_fn or os.getloadavg)
        self.ban_count_fn = kwargs.get("ban_count_fn", self.deps.ban_count_fn or _default_bans)

    def persist(self) -> None:
        save_state(self.root, self.state)

    def _ports(self) -> dict[str, str]:
        path = self.root / "srv/ops/ports.env"
        try:
            return parse_ports_env(path.read_text()) if path.is_file() and not path.is_symlink() else {}
        except OSError:
            return {}

    def _channel_enabled(self, name: str) -> bool:
        return bool(self.config.get("channels", {}).get(name, {}).get("enabled"))

    def _smtp_default(self, **kwargs: Any) -> None:
        cfg = kwargs["config"]
        host, port = cfg.get("host", "127.0.0.1"), int(cfg.get("port") or 0)
        security = cfg.get("security", "none")
        msg = kwargs["message"]
        if security == "ssl":
            client = smtplib.SMTP_SSL(host, port or 465, timeout=10)
        else:
            client = smtplib.SMTP(host, port or 25, timeout=10)
        with client:
            if security == "starttls":
                client.starttls(context=ssl.create_default_context())
            if cfg.get("username"):
                client.login(cfg["username"], cfg.get("password", ""))
            client.send_message(msg)

    def _send_smtp(self, subject: str, body: str) -> None:
        cfg = copy.deepcopy(self.config["channels"]["smtp"])
        if cfg.get("mode") == "local-relay" and not cfg.get("port"):
            raw = self._ports().get("SMTP_RELAY_LOCAL_PORT", "")
            try:
                cfg["port"] = int(raw)
            except ValueError:
                cfg["port"] = 0
            cfg["port"] = cfg["port"] or 25
        msg = email.message.EmailMessage()
        msg["Subject"] = redact_text(subject)
        msg["From"] = cfg.get("from_addr") or "vpskit@localhost"
        recipients = cfg.get("to_addrs") or []
        if isinstance(recipients, str):
            recipients = [recipients]
        msg["To"] = ", ".join(recipients)
        msg.set_content(redact_text(body))
        self.smtp_send(config=cfg, message=msg, timeout=10)

    def _send_http_json(self, url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        self.http_request(url, method="POST", data=payload, headers={"Content-Type": "application/json", **(headers or {})}, timeout=10)

    def send(self, subject: str, body: str, *, severity: str = "warning", keys: Iterable[str] = ()) -> list[dict[str, str]]:
        errors: list[dict[str, str]] = []
        channels = self.config.get("channels", {})
        for name in ("smtp", "telegram", "bark", "webhook"):
            cfg = channels.get(name, {})
            if not cfg.get("enabled"):
                continue
            try:
                if name == "smtp":
                    self._send_smtp(subject, body)
                elif name == "telegram":
                    token, chat = cfg.get("bot_token", ""), cfg.get("chat_id", "")
                    if not token or not chat:
                        raise ValueError("telegram is missing configuration")
                    base = str(cfg.get("api_base", "https://api.telegram.org")).rstrip("/")
                    self._send_http_json(f"{base}/bot{token}/sendMessage", {"chat_id": chat, "text": redact_text(f"{subject}\n{body}")})
                elif name == "bark":
                    url = str(cfg.get("server_url", "")).rstrip("/")
                    if not url:
                        raise ValueError("bark is missing configuration")
                    key = str(cfg.get("key", ""))
                    if key and key not in urllib.parse.urlsplit(url).path.strip("/").split("/"):
                        url += "/" + key
                    self._send_http_json(url, {"title": redact_text(subject), "body": redact_text(body), "group": cfg.get("group", "vps-init-kit")})
                else:
                    url = cfg.get("url", "")
                    if not url:
                        raise ValueError("webhook is missing configuration")
                    host_label = self.config.get("host_label") or (socket.gethostname() if self.root == Path("/") else self.root.name)
                    self._send_http_json(url, {"host": host_label, "severity": severity,
                                               "title": redact_text(subject), "body": redact_text(body), "timestamp": iso(self.now_fn()), "keys": list(keys)}, cfg.get("headers") or {})
            except Exception as exc:  # isolate channel failures
                errors.append({"channel": name, "error": redact_text(exc)})
        return errors

    def _default_warp_probe(self, **_: Any) -> bool:
        kwargs = _
        ports = self._ports()
        raw_port = ports.get("WARP_LOCAL_PORT") or ports.get("WARP_PORT")
        if not raw_port:
            return False
        try:
            port = int(raw_port)
            timeout = float(kwargs.get("timeout", 4))
            sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
            sock.settimeout(timeout)
            with sock:
                sock.sendall(b"\x05\x01\x00")
                if sock.recv(2) != b"\x05\x00":
                    return False
                host = b"cloudflare.com"
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + (443).to_bytes(2, "big"))
                reply = sock.recv(10)
                if len(reply) < 2 or reply[1] != 0:
                    return False
                tls = ssl.create_default_context().wrap_socket(sock, server_hostname="cloudflare.com")
                with tls:
                    tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n")
                    payload = b""
                    while len(payload) < 65536:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        payload += chunk
                text = payload.decode(errors="replace").lower()
                return "warp=on" in text or "warp=plus" in text
        except (OSError, ssl.SSLError, ValueError):
            return False

    def _warp_default(self, **kwargs: Any) -> bool:
        # The probe is intentionally conservative.  A deployment can provide a
        # SOCKS-aware probe through the injectable dependency.
        return self._default_warp_probe(**kwargs)

    def system_findings(self) -> list[AlertItem]:
        cfg = self.config.get("patrol", {})
        findings: list[AlertItem] = []
        paths = ["/"]
        try:
            if os.path.ismount("/srv"):
                paths.append("/srv")
        except OSError:
            pass
        for path in paths:
            try:
                usage = self.disk_usage_fn(path)
                if isinstance(usage, (int, float)):
                    pct = float(usage)
                else:
                    total, used = int(usage.total), int(usage.used)
                    pct = (used * 100 / total) if total else 0
                if pct >= float(cfg.get("disk_threshold_pct", 85)):
                    findings.append(AlertItem(f"disk.{path}", "warning", "system", f"Disk usage high on {path}", f"{pct:.1f}% used"))
            except (OSError, AttributeError, ValueError):
                pass
        mem = self.meminfo_fn() or {}
        total = mem.get("MemTotal", 0)
        available = mem.get("MemAvailable", mem.get("MemFree", 0))
        swap_total, swap_free = mem.get("SwapTotal", 0), mem.get("SwapFree", 0)
        if total:
            avail_pct = available * 100 / total
            used_pct = 100 - avail_pct
            swap_pct = ((swap_total - swap_free) * 100 / swap_total) if swap_total else 0
            if ((avail_pct < float(cfg.get("mem_available_min_pct", 10)) and
                 (swap_total == 0 or swap_pct >= float(cfg.get("swap_threshold_pct", 85)))) or
                    used_pct >= float(cfg.get("mem_hard_used_pct", 92))):
                findings.append(AlertItem("memory.pressure", "warning", "system", "Memory pressure", f"MemAvailable {avail_pct:.1f}%"))
        try:
            load_value = self.loadavg_fn()
            load = (float(load_value) if isinstance(load_value, (int, float)) else float(load_value[0])) / max(os.cpu_count() or 1, 1)
            if load >= float(cfg.get("load_per_cpu_threshold", 1.5)):
                findings.append(AlertItem("load.pressure", "warning", "system", "Load pressure", f"load per CPU {load:.2f}"))
        except (OSError, IndexError, TypeError, ZeroDivisionError):
            pass
        if cfg.get("check_systemd", True):
            for unit in CORE_UNITS:
                enabled_result = self.run_cmd("systemctl", "is-enabled", unit)
                enabled_text = _result_text(enabled_result).strip().lower()
                if not (_result_ok(enabled_result) or enabled_text in {"static", "indirect", "enabled-runtime", "generated"}):
                    continue
                result = self.run_cmd("systemctl", "is-active", "--quiet", unit)
                if not _result_ok(result):
                    findings.append(AlertItem(f"systemd.{unit}", "critical", "systemd", f"Unit inactive: {unit}", "enabled core unit is not active"))
        if cfg.get("check_docker", True):
            result = self.run_cmd("docker", "ps", "-a", "--format", "{{.Names}}\\t{{.Status}}")
            if _result_ok(result):
                seen = set(self.state.setdefault("docker_seen_running", []))
                for line in _result_text(result).splitlines():
                    name, _, status = line.partition("\t")
                    if not name or name == "cpa-session-collector":
                        continue
                    low = status.lower()
                    if "up " in low or low.startswith("up"):
                        seen.add(name)
                    elif "exited" in low and name not in seen:
                        continue
                    if any(word in low for word in ("unhealthy", "restarting", "exited")):
                        findings.append(AlertItem(f"docker.{name}", "warning", "docker", f"Container problem: {name}", redact_text(status)))
                self.state["docker_seen_running"] = sorted(seen)
        return findings

    def security_findings(self, host_under_pressure: bool) -> list[AlertItem]:
        findings: list[AlertItem] = []
        cfg = self.config.get("patrol", {})
        if not cfg.get("check_security", True):
            return findings
        enabled = self.run_cmd("systemctl", "is-enabled", "fail2ban.service")
        enabled_text = _result_text(enabled).strip().lower()
        result = self.run_cmd("systemctl", "is-active", "--quiet", "fail2ban.service")
        if ( _result_ok(enabled) or enabled_text in {"enabled", "enabled-runtime", "static", "indirect", "generated"}) and not _result_ok(result):
            findings.append(AlertItem("security.fail2ban_down", "critical", "security", "Fail2ban is inactive", "structural security service failure"))
        ports = self._ports()
        for service in ("WARP", "SUBBOOST", "SMTP_RELAY"):
            port = ports.get(f"{service}_PORT") or ports.get(f"{service}_LOCAL_PORT")
            exposed = False
            if port:
                ss = self.run_cmd("ss", "-ltn")
                text = _result_text(ss)
                exposed = _result_ok(ss) and (f"0.0.0.0:{port}" in text or f":::{port}" in text)
            docker_name = {"WARP": "warp", "SUBBOOST": "subboost", "SMTP_RELAY": "smtp-relay"}[service]
            docker = self.run_cmd("docker", "port", docker_name)
            docker_text = _result_text(docker)
            exposed = exposed or (_result_ok(docker) and ("0.0.0.0:" in docker_text or ":::" in docker_text))
            if exposed:
                detail_port = port or "docker mapping"
                findings.append(AlertItem(f"security.public_{service.lower()}", "critical", "security", f"Public port exposure: {service.lower()}", f"port {detail_port}"))
        recent = int(self.ban_count_fn(int(cfg.get("ban_window_minutes", 15))) or 0)
        hard = int(cfg.get("ban_hard_spike_threshold", 150))
        spike = int(cfg.get("ban_spike_threshold", 50))
        if recent >= hard or (recent >= spike and host_under_pressure):
            findings.append(AlertItem("security.ban_spike", "critical", "security", "High-impact Fail2ban ban surge", f"{recent} bans in recent window"))
        rollback = self.root / "srv/ops/edge-runtime/state/rollback.json"
        rollback_guard = self.root / "var/lib/vpskit/guard/state/rollback.json"
        if rollback.is_file() or rollback_guard.is_file():
            findings.append(AlertItem("security.edge_rollback_stuck", "critical", "security", "Edge rollback is in progress", "rollback state remains present"))
        return findings

    @staticmethod
    def _parse_target(target: str) -> tuple[str, int]:
        target = target.strip()
        if target.startswith("["):
            host, _, port = target[1:].partition("]:")
            return host, int(port)
        host, _, port = target.rpartition(":")
        return host or target, int(port or 443)

    def _probe_targets(self, targets: Iterable[str], timeout: float) -> bool:
        values = list(targets)
        return bool(values) and any(self.tcp_probe(*self._parse_target(value), timeout) for value in values)

    def _cf_request(self, method: str, cfg: dict[str, Any], path: str, payload: Any = None) -> Any:
        url = "https://api.cloudflare.com/client/v4" + path
        headers = {"Authorization": f"Bearer {cfg.get('api_token', '')}", "Content-Type": "application/json"}
        status, data = self.http_request(url, method=method, data=payload, headers=headers, timeout=10)
        if status < 200 or status >= 300:
            raise RuntimeError(f"Cloudflare HTTP {status}")
        if isinstance(data, bytes):
            return json.loads(data or b"{}")
        return data if isinstance(data, dict) else json.loads(data)

    def vpn_check(self, no_action: bool = False) -> list[AlertItem]:
        cfg = self.config.get("vpn", {})
        if not cfg.get("enabled"):
            return []
        timeout = float(cfg.get("probe_timeout_sec", 4))
        vpn_state = self.state.setdefault("vpn", {})
        findings: list[AlertItem] = []
        global_v4 = self._probe_targets(cfg.get("global_v4_targets", []), timeout)
        global_v6 = self._probe_targets(cfg.get("global_v6_targets", []), timeout)
        vpn_state["global_v4_ok"], vpn_state["global_v6_ok"] = global_v4, global_v6
        if not global_v4:
            findings.append(AlertItem("vpn.global_v4_down", "critical", "vpn", "Global IPv4 is unavailable", "network baseline failed; Cloudflare failover was not attempted"))
            if not getattr(self, "_suppress_persist", False):
                self.persist()
            return findings
        cn4 = self._probe_targets(cfg.get("cn_v4_targets", []), timeout)
        external = cfg.get("external_probe_url", "")
        external_v6: bool | None = None
        if external:
            try:
                response = self.http_request(external, timeout=10)
                status, body = response if isinstance(response, tuple) else (0, response)
                if isinstance(body, dict):
                    payload = body
                else:
                    payload = json.loads(body.decode() if isinstance(body, bytes) else body) if body else {}
                if isinstance(payload, dict) and isinstance(payload.get("v4_ok"), bool):
                    cn4 = payload["v4_ok"]
                else:
                    cn4 = cn4 or 200 <= int(status) < 400
                if isinstance(payload, dict) and isinstance(payload.get("v6_ok"), bool):
                    external_v6 = payload["v6_ok"]
                    vpn_state["external_v6_ok"] = external_v6
            except Exception:
                pass
        cn6 = external_v6 if external_v6 is not None else (self._probe_targets(cfg.get("cn_v6_targets", []), timeout) if global_v6 else False)
        warp_ok = True
        if cfg.get("check_warp", True):
            # Do not treat an optional WARP stack as unhealthy when its
            # container is absent.  A running container is probed directly.
            container_result = self.run_cmd("docker", "ps", "--filter", "name=^/warp$", "--filter", "status=running", "-q")
            container_text = _result_text(container_result).strip()
            if hasattr(container_result, "stdout") and not _result_ok(container_result):
                warp_ok = True
            elif hasattr(container_result, "stdout") and _result_ok(container_result) and not container_text:
                warp_ok = True
            else:
                try:
                    warp_ok = bool(self.warp_probe(root=self.root, config=cfg, timeout=timeout))
                except Exception:
                    warp_ok = False
        fail_threshold = int(cfg.get("fail_threshold", 2))
        recover_threshold = int(cfg.get("recover_threshold", 2))
        vpn_state["cn_v4_fail_streak"] = 0 if cn4 else int(vpn_state.get("cn_v4_fail_streak", 0)) + 1
        vpn_state["cn_v4_recover_streak"] = int(vpn_state.get("cn_v4_recover_streak", 0)) + 1 if cn4 else 0
        vpn_state["cn_v6_fail_streak"] = 0 if cn6 else int(vpn_state.get("cn_v6_fail_streak", 0)) + 1
        vpn_state["warp_fail_streak"] = 0 if warp_ok else int(vpn_state.get("warp_fail_streak", 0)) + 1
        cf = cfg.get("cf_failover", {})
        downgraded = bool(vpn_state.get("downgraded"))
        if not cn4 and vpn_state["cn_v4_fail_streak"] >= fail_threshold:
            if global_v6 and cn6 and cf.get("enabled"):
                if not downgraded and not no_action:
                    try:
                        path = f"/zones/{cf.get('zone_id')}/dns_records?type=A&name={urllib.parse.quote(str(cf.get('record_name', '')))}"
                        response = self._cf_request("GET", cf, path)
                        records = response.get("result", [])
                        vpn_state["saved_cf_a_records"] = records
                        if not getattr(self, "_suppress_persist", False):
                            self.persist()
                        for record in records:
                            self._cf_request("DELETE", cf, f"/zones/{cf.get('zone_id')}/dns_records/{record.get('id')}")
                        vpn_state["downgraded"] = True
                        downgraded = True
                    except Exception as exc:
                        findings.append(AlertItem("vpn.cf_failover_error", "critical", "vpn", "Cloudflare failover failed", redact_text(exc)))
                if downgraded or no_action:
                    detail = ("dry-run: Cloudflare A records would be saved and removed" if no_action and not downgraded
                              else "Cloudflare A records were removed after being saved")
                    findings.append(AlertItem("vpn.v4_blocked_downgraded_v6", "critical", "vpn", "IPv4 path blocked, downgraded to IPv6", detail))
            else:
                findings.append(AlertItem("vpn.v4_blocked", "critical", "vpn", "IPv4 path to CN targets is blocked", "global IPv4 baseline is healthy"))
        if (global_v6 and not cn6 and vpn_state["cn_v6_fail_streak"] >= fail_threshold) or (not warp_ok and vpn_state["warp_fail_streak"] >= fail_threshold):
            restarted = False
            if cfg.get("warp_restart_on_v6_or_warp_fail") and not no_action:
                now = self.now_fn()
                history = [float(x) for x in vpn_state.get("warp_restarts", []) if now - float(x) < 3600]
                last = max(history, default=0)
                if len(history) < int(cfg.get("warp_max_restarts_per_hour", 3)) and now - last >= int(cfg.get("warp_restart_cooldown_min", 15)) * 60:
                    result = self.run_cmd("docker", "restart", "warp")
                    restarted = _result_ok(result)
                    if restarted:
                        history.append(now)
                        vpn_state["warp_restarts"] = history[-10:]
                        try:
                            warp_ok = bool(self.warp_probe(root=self.root, config=cfg, timeout=timeout))
                        except Exception:
                            warp_ok = False
            detail = "WARP recovered after restart" if restarted and warp_ok else "WARP remains degraded. Native VPS IPv6 inbound blocking cannot be bypassed by WARP restart alone."
            findings.append(AlertItem("vpn.v6_or_warp_degraded", "critical", "vpn", "IPv6 or WARP path degraded", detail))
        if downgraded and cn4 and vpn_state["cn_v4_recover_streak"] >= recover_threshold:
            if not no_action and cf.get("auto_restore"):
                self._restore_cf_records(cf, vpn_state)
            findings.append(AlertItem("vpn.recovered", "info", "vpn", "VPN connectivity recovered", "IPv4 probes recovered"))
        if not getattr(self, "_suppress_persist", False):
            self.persist()
        return findings

    def _restore_cf_records(self, cf: dict[str, Any], vpn_state: dict[str, Any]) -> bool:
        records = vpn_state.get("saved_cf_a_records", [])
        if not records:
            return False
        for record in records:
            payload = {k: record[k] for k in ("type", "name", "content", "ttl", "proxied") if k in record}
            try:
                existing = self._cf_request("GET", cf, f"/zones/{cf.get('zone_id')}/dns_records?type=A&name={urllib.parse.quote(str(record.get('name', '')))}")
                if not existing.get("result"):
                    self._cf_request("POST", cf, f"/zones/{cf.get('zone_id')}/dns_records", payload)
            except Exception:
                return False
        vpn_state["downgraded"] = False
        vpn_state["saved_cf_a_records"] = []
        return True

    def patrol(self, *, dry_run: bool = False) -> dict[str, Any]:
        original_state = copy.deepcopy(self.state) if dry_run else None
        self._suppress_persist = dry_run
        if not self.config.get("patrol", {}).get("enabled", True):
            value = {"timestamp": iso(self.now_fn()), "alerts": [], "active": [], "recovered": [], "send_errors": [], "dry_run": dry_run, "disabled": True}
            if not dry_run:
                self.persist()
            return value
        findings = self.system_findings()
        host_pressure = any(item.key in {"memory.pressure", "swap.pressure", "load.pressure"} for item in findings)
        findings.extend(self.security_findings(host_pressure))
        findings.extend(self.vpn_check(no_action=dry_run))
        now = self.now_fn()
        active = self.state.setdefault("active", {})
        previous_active = dict(active)
        last_sent = self.state.setdefault("last_sent", {})
        current = {item.key: item for item in findings}
        fresh = []
        cooldown = int(self.config.get("cooldown_minutes", 360)) * 60
        for key, item in current.items():
            if now - float(last_sent.get(key, 0)) >= cooldown:
                fresh.append(item)
                last_sent[key] = now
            active[key] = item.public()
        recovered = [value for key, value in previous_active.items() if key not in current]
        active.clear()
        active.update({key: item.public() for key, item in current.items()})
        sent_errors: list[dict[str, str]] = []
        should_send = bool(fresh or (recovered and self.config.get("send_recovery", True)))
        if should_send and not dry_run and self.config.get("enabled"):
            parts = [f"[{item.severity}] {item.title}: {item.detail}" for item in fresh]
            if recovered and self.config.get("send_recovery", True):
                parts.append("Recovered: " + ", ".join(str(item.get("title", item.get("key", ""))) for item in recovered))
            label = self.config.get("host_label") or (socket.gethostname() if self.root == Path("/") else self.root.name)
            sent_errors = self.send(f"vpskit patrol ({label})", "\n".join(parts), keys=[item.key for item in fresh])
        if fresh or recovered:
            self.state.setdefault("history", []).append({"timestamp": iso(now), "alerts": [x.public() for x in fresh], "recovered": recovered})
        if not dry_run:
            self.persist()
        elif original_state is not None:
            self.state = original_state
        self._suppress_persist = False
        return {"timestamp": iso(now), "alerts": [item.public() for item in fresh], "active": list(current), "recovered": recovered, "send_errors": sent_errors, "dry_run": dry_run}

    def ssh_event(self, env: dict[str, str] | None = None) -> int:
        env = env or os.environ
        if env.get("PAM_TYPE", "") != "open_session" or not self.config.get("ssh_login", {}).get("enabled"):
            return 0
        user, source = env.get("PAM_USER", ""), env.get("PAM_RHOST", "").strip()
        try:
            ip = ipaddress.ip_address(source)
        except ValueError:
            if not source or source.lower() == "localhost":
                return 0
            ip = None
        if ip and (ip.is_loopback or ip.is_unspecified):
            return 0
        sshcfg = self.config.get("ssh_login", {})
        tailscale = False
        if ip:
            tailscale = ip in ipaddress.ip_network("100.64.0.0/10") or ip in ipaddress.ip_network("fd7a:115c:a1e0::/48")
        if tailscale and sshcfg.get("ignore_tailscale", True):
            return 0
        if sshcfg.get("ignore_whitelist") and ip and any(ip in network for network in self._whitelist_sources()) and not (user == "root" and sshcfg.get("always_alert_root", True)):
            return 0
        item = AlertItem("ssh.login", "warning", "ssh", f"SSH login: {user}", f"source {source} service {env.get('PAM_SERVICE', 'sshd')}")
        if self.config.get("enabled"):
            label = self.config.get("host_label") or (socket.gethostname() if self.root == Path("/") else self.root.name)
            try:
                self.send(f"vpskit SSH login ({label})", item.detail, severity="warning", keys=[item.key])
            except Exception:
                pass
        return 0

    def _whitelist_sources(self) -> list[ipaddress._BaseNetwork]:
        result: list[ipaddress._BaseNetwork] = []
        for path in (self.root / "srv/ops/source-whitelist.conf", self.root / "etc/vpskit/guard/source-whitelist.conf"):
            if path.is_file() and not path.is_symlink():
                try:
                    for line in path.read_text().splitlines():
                        line = line.split("#", 1)[0].strip()
                        if line:
                            try:
                                result.append(ipaddress.ip_network(line.split()[0], strict=False))
                            except ValueError:
                                continue
                except OSError:
                    pass
        return result


def patrol(root: str | Path = "/", *, dry_run: bool = False, **kwargs: Any) -> dict[str, Any]:
    """Run one merged patrol with optional injected dependencies."""
    return Notifier(root, **kwargs).patrol(dry_run=dry_run)


def vpn_check(root: str | Path = "/", *, no_action: bool = False, **kwargs: Any) -> list[AlertItem]:
    """Run the VPN state machine with optional injected dependencies."""
    return Notifier(root, **kwargs).vpn_check(no_action=no_action)


def ssh_event(root: str | Path = "/", *, env: dict[str, str] | None = None, **kwargs: Any) -> int:
    """Handle a PAM open_session event and always fail open."""
    return Notifier(root, **kwargs).ssh_event(env)


def refresh_installed_units(root: str | Path, repo_root: str | Path) -> list[Path]:
    root, repo = Path(root), Path(repo_root)
    cfg = load_config(root)
    dest = _safe_target(root, Path("etc/systemd/system"))
    dest.mkdir(mode=0o755, parents=True, exist_ok=True)
    replacements = {"__PYTHON__": sys.executable, "__VPSKIT_ROOT__": str(repo), "__PATROL_INTERVAL__": str(cfg.get("patrol", {}).get("interval_minutes", 15))}
    written: list[Path] = []
    for name in (SERVICE_NAME, TIMER_NAME):
        source = repo / "templates/srv/systemd" / name
        text = source.read_text()
        for marker, value in replacements.items():
            text = text.replace(marker, value)
        target = _safe_target(root, Path("etc/systemd/system") / name)
        target.write_text(text)
        os.chmod(target, 0o644)
        written.append(target)
    hook = _safe_target(root, Path("usr/local/libexec/vpskit-ssh-notify"))
    pam = _safe_target(root, Path("etc/pam.d/sshd"))
    ssh_cfg = cfg.get("ssh_login", {})
    if ssh_cfg.get("enabled") or hook.exists() or (pam.is_file() and "# vpskit-ssh-notify" in pam.read_text(errors="replace")):
        hook.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        hook.write_text(f"#!/bin/sh\npython3 {shlex.quote(str(repo / 'lib/vpskit_notify.py'))} --root {shlex.quote(str(root))} ssh-event </dev/null >/dev/null 2>&1 &\nexit 0\n")
        os.chmod(hook, 0o755)
        written.append(hook)
    return written


def audit(root: Path) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    for label, path in (("config", config_path(root)), ("state", state_path(root))):
        checks[f"{label}_exists"] = path.is_file()
        checks[f"{label}_mode_0600"] = path.is_file() and stat.S_IMODE(path.stat().st_mode) == 0o600
        checks[f"{label}_symlink"] = path.is_symlink()
    timer = root / "etc/systemd/system" / TIMER_NAME
    checks["patrol_timer_present"] = timer.is_file()
    checks["patrol_timer_enabled"] = (root / "etc/systemd/system/timers.target.wants" / TIMER_NAME).is_symlink()
    pam_candidates = [root / "etc/pam.d/sshd", root / "etc/pam.d/common-session"]
    pam = next((p for p in pam_candidates if p.is_file()), None)
    hook = root / "usr/local/libexec/vpskit-ssh-notify"
    checks["pam_hook_present"] = bool(pam and ("# vpskit-ssh-notify" in pam.read_text(errors="replace") or "vpskit_notify.py" in pam.read_text(errors="replace")))
    fallback = root / "lib/vpskit_notify.py"
    checks["pam_hook_exec"] = (hook.is_file() and os.access(hook, os.X_OK)) or (fallback.is_file() and os.access(fallback, os.X_OK))
    try:
        checks["cloudflare_downgraded"] = bool(load_state(root).get("vpn", {}).get("downgraded"))
    except Exception:
        checks["cloudflare_downgraded"] = False
    checks["warnings"] = ["Cloudflare DNS is currently downgraded"] if checks["cloudflare_downgraded"] else []
    return checks


def _json_print(value: Any) -> None:
    print(json.dumps(redact(value), ensure_ascii=False, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    # Accept the convenient ``patrol --root DIR`` spelling as well as the
    # argparse-global ``--root DIR`` form used by the systemd/offline helpers.
    for index, value in enumerate(list(argv)):
        if value == "--root" and index + 1 < len(argv) and index > 0:
            root_value = argv[index + 1]
            argv = ["--root", root_value] + argv[:index] + argv[index + 2:]
            break
        if value.startswith("--root=") and index > 0:
            argv = ["--root", value.split("=", 1)[1]] + argv[:index] + argv[index + 1:]
            break
    parser = argparse.ArgumentParser(description="vps-init-kit merged alert patrol")
    parser.add_argument("--root", default="/", help="offline host root")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-config")
    status = sub.add_parser("status"); status.add_argument("--json", action="store_true")
    test = sub.add_parser("test"); test.add_argument("--channel", choices=("smtp", "telegram", "bark", "webhook"))
    patrol = sub.add_parser("patrol"); patrol.add_argument("--dry-run", action="store_true"); patrol.add_argument("--json", action="store_true")
    vpn = sub.add_parser("vpn-check"); vpn.add_argument("--no-action", action="store_true"); vpn.add_argument("--json", action="store_true")
    restore = sub.add_parser("vpn-restore"); restore.add_argument("--json", action="store_true")
    sub.add_parser("ssh-event")
    aud = sub.add_parser("audit"); aud.add_argument("--json", action="store_true")
    refresh = sub.add_parser("refresh-units"); refresh.add_argument("--repo-root", required=True)
    args = parser.parse_args(argv)
    root = Path(args.root)
    if args.command == "init-config":
        path = config_path(root)
        if path.exists() and not path.is_symlink():
            cfg = load_config(root)
            save_config(root, cfg)
        else:
            cfg = copy.deepcopy(DEFAULT_CONFIG)
            save_config(root, cfg)
        print(path)
        return 0
    if args.command == "audit":
        value = audit(root)
        if args.json: _json_print(value)
        else:
            for key, val in value.items(): print(f"{key}: {val}")
        return 0
    if args.command == "refresh-units":
        for path in refresh_installed_units(root, args.repo_root): print(path)
        return 0
    notifier = Notifier(root)
    if args.command == "status":
        value = {"config": notifier.config, "state": notifier.state}
        if args.json: _json_print(value)
        else: print(json.dumps(redact(value), ensure_ascii=False, indent=2))
    elif args.command == "test":
        channels = [args.channel] if args.channel else [name for name in notifier.config.get("channels", {}) if notifier._channel_enabled(name)]
        if not channels:
            _json_print({"channels": [], "errors": [{"error": "no notification channel is enabled"}]})
            return 1
        original = {name: notifier.config.get("channels", {}).get(name, {}).get("enabled") for name in channels}
        for name in channels: notifier.config.setdefault("channels", {}).setdefault(name, {})["enabled"] = True
        errors = notifier.send("vpskit test", "notification test", keys=["test"])
        for name, enabled in original.items(): notifier.config["channels"][name]["enabled"] = enabled
        _json_print({"channels": channels, "errors": errors})
        return 1 if errors else 0
    elif args.command == "patrol":
        value = notifier.patrol(dry_run=args.dry_run); _json_print(value) if args.json else print(json.dumps(redact(value), ensure_ascii=False, indent=2))
    elif args.command == "vpn-check":
        value = [item.public() for item in notifier.vpn_check(no_action=args.no_action)]; _json_print(value) if args.json else print(json.dumps(value, ensure_ascii=False, indent=2))
    elif args.command == "vpn-restore":
        ok = notifier._restore_cf_records(notifier.config.get("vpn", {}).get("cf_failover", {}), notifier.state.setdefault("vpn", {})); notifier.persist()
        value = {"restored": ok}; _json_print(value) if args.json else print(value)
    elif args.command == "ssh-event":
        return notifier.ssh_event()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
