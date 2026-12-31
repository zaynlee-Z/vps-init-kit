#!/usr/bin/env python3
"""Real-time inbound request and security event monitor for vps-init-kit.

Captures only new events starting from invocation time (-n 0 / --tail 0) across
SSH, NPMplus, s-ui, Fail2ban, UFW/kernel firewall, CPA, DERP, and optional
Docker services, with secret redaction and clean Ctrl+C teardown.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass, replace
from datetime import datetime
from ipaddress import ip_address
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

from py_compat import async_timeout
from edge_access_log import NPM_LOG_DIR, discover_npm_logs, parse_access_log
from guard_engine import GuardPlan, parse_firewall_log

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
REDACT_PATTERNS = (
    (re.compile(r"""(?i)\b((?:Bearer|Basic)(?:\s+|%20|\\t|\\u0020))([^\s"'<>;,\\]+)"""), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|x-api-key|x-goog-api-key|token|access_token|secret|password|passwd|auth|key)"
            r"([\"']?\s*[=:]\s*[\"']?)([^&\s\"',;\}]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"(?i)\bsk-[A-Za-z0-9_-]+"), "sk-[REDACTED]"),
)
# Request targets can carry opaque credentials under a custom subscription path.
PRIVATE_TARGET = re.compile(
    r"""(?i)(?:\b[a-z][a-z0-9+.-]*://|\b(?:sub|subscriptions?|subscribe)(?=/|%2f)|"""
    r"""\b(?:[a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]*(?=/|%2f)|"""
    r"""(?<![\w./])(?:\\?/|%2f|\\u002f))[^\s"'<>]+"""
)
MAX_LINE_BYTES = 8192

CORE_SOURCES = ("ssh", "npm", "sui", "f2b", "fw", "cpa", "derp")
PROXY_CORE_SOURCES = ("ssh", "sui", "reality", "f2b", "fw")
EXTRA_CONTAINERS = ("filebrowser", "subboost", "vaultwarden", "dockge", "komari", "cpa-keeper")
ALL_KNOWN_SOURCES = CORE_SOURCES + ("reality",) + EXTRA_CONTAINERS

IP_EXTRACT_RE = re.compile(
    r"(?:\bfrom\s+\[?(?P<from>[0-9a-fA-F:.]+)\]?|"
    r"\bSRC=(?P<src>[0-9a-fA-F:.]+)|"
    r"\bclient:\s*(?P<client>[0-9a-fA-F:.]+)|"
    r"\bpeer=(?P<peer>[0-9a-fA-F:.]+)|"
    r"\bip=\[?(?P<ipkv>[0-9a-fA-F:.]+)\]?|"
    r"\b(?:Ban|Unban|Found)\s+(?P<f2b>[0-9a-fA-F:.]+))"
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSH_KEEP_RE = re.compile(
    r"(?:Accepted\s+\S+|Failed\s+\S+|Invalid user|not allowed|refused|Connection closed|"
    r"Disconnected|Unable to negotiate|maximum authentication|Did not receive identification|"
    r"banner exchange|Connection from|Connection reset|Authentication failure|"
    r"pam_unix\((?:su|su-l|sudo):|Successful su|FAILED SU|COMMAND=)",
    re.IGNORECASE,
)
SSH_DENY_RE = re.compile(
    r"(?:Failed|Invalid user|not allowed|refused|Unable to negotiate|maximum authentication|"
    r"Did not receive identification|banner exchange|Authentication failure|FAILED SU|"
    r"Connection closed by authenticating user|Disconnected from authenticating user|"
    r"Connection reset by authenticating user)",
    re.IGNORECASE,
)
F2B_KEEP_RE = re.compile(r"\b(?:Found|Ban|Unban|Restore Ban|Already banned|WARNING|ERROR)\b")
F2B_DENY_RE = re.compile(r"\b(?:Ban|Restore Ban|ERROR)\b")
FW_KEEP_RE = re.compile(r"(?:\[UFW\s+|\bIN=\S+.*\bSRC=|\bVPSKIT)")
FW_DENY_RE = re.compile(r"(?:\[UFW(?:6?\s+DOCKER)?\s+BLOCK\]|\bVPSKIT\b.*\b(?:DROP|BLOCK)\b)")
SUI_DENY_RE = re.compile(
    r"(?:ERROR|REALITY:\s+processed invalid connection|\breject(?:ed)?\b|handshake.*(?:fail|invalid|eof)|unauthorized|forbidden)",
    re.IGNORECASE,
)
HTTP_ERR_STATUS_RE = (
    r"(?:\bstatus=[45]\d\d\b|\|\s*[45]\d\d\s*\||"
    r'"\s+[45]\d\d\b|' r"\bHTTP/[0-9.]+\s+[45]\d\d\b)"
)
CPA_KEEP_RE = re.compile(
    rf"(?:\[GIN\]|\b(?:GET|POST|PUT|DELETE|PATCH|OPTIONS)\s+/|\bstatus=[0-9]{{3}}\b|"
    rf"{HTTP_ERR_STATUS_RE}|\[\s*(?:error|warn)\s*\]|\blevel=(?:error|warn)\b|\b(?:ERROR|WARN)\b|inbound|connection refused)",
)
CPA_DENY_RE = re.compile(
    rf"(?:{HTTP_ERR_STATUS_RE}|\[\s*(?:error|warn)\s*\]|\blevel=(?:error|warn)\b|\b(?:ERROR|WARN)\b|connection refused|unauthorized|forbidden)",
)
NPM_ERR_KEEP_RE = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[(?:emerg|alert|crit|error|warn)\]")
GENERIC_DENY_RE = re.compile(
    rf"(?:{HTTP_ERR_STATUS_RE}|\[\s*(?:error|warn|crit|emerg)\s*\]|\b(?:ERROR|CRIT|EMERG|DENY|REJECT|BLOCK|FAIL|FAILED|BAN)\b|connection refused|unauthorized|forbidden)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SourceSpec:
    name: str
    cmd: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class FormattedEvent:
    source: str
    severity: str  # "ok" | "info" | "warn" | "deny"
    badge: str
    peer: str
    summary: str
    is_deny: bool
    service: str = ""


def source_whitelist(root):
    from edge_runtime import Edge
    from edge_policy import address, whitelist_matcher

    matches = whitelist_matcher(Edge(root).source_whitelist_networks())

    def contains(peer):
        with suppress(ValueError):
            return matches(address(peer).packed)
        return False

    return contains


class Colors:
    RESET = "\033[0m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"


TAG_COLORS = {
    "ssh": Colors.BLUE,
    "npm": Colors.CYAN,
    "sui": Colors.MAGENTA,
    "reality": Colors.YELLOW,
    "f2b": Colors.RED,
    "fw": Colors.RED,
    "cpa": Colors.GREEN,
    "derp": Colors.YELLOW,
}


def sanitize_text(line: str, *, max_len: int | None = 280) -> str:
    clean = ANSI_RE.sub("", line).replace("\r", "").strip()
    for pattern, repl in REDACT_PATTERNS:
        clean = pattern.sub(repl, clean)
    if max_len is not None and len(clean) > max_len:
        clean = clean[: max_len - 3] + "..."
    return clean


def _clean_ip_token(val: str) -> str:
    v = val.strip().rstrip(",;")
    if v.startswith("["):
        end = v.find("]")
        if end > 1:
            return v[1:end]
    with suppress(ValueError):
        return str(ip_address(v))
    # A colon can delimit a log field or a port.
    v = v.removesuffix(":")
    if v.count(":") == 1 and "." in v:
        host, port = v.split(":", 1)
        if port.isdigit():
            return host
    return v


def extract_ip(text: str) -> str:
    m = IP_EXTRACT_RE.search(text)
    if m:
        for val in m.groupdict().values():
            if val:
                return _clean_ip_token(val)
    m4 = IPV4_RE.search(text)
    return m4.group(0) if m4 else "-"


def _extract_kv(text: str, key: str) -> str:
    m = re.search(rf"\b{re.escape(key)}=(\S+)", text)
    return m.group(1) if m else ""


def format_event(source: str, raw_line: str, *, raw_mode: bool = False,
                 max_len: int | None = 280) -> FormattedEvent | None:
    event = _format_event(source, raw_line, raw_mode=raw_mode)
    if event:
        summary = PRIVATE_TARGET.sub("[REDACTED]", event.summary)
        return replace(event, summary=sanitize_text(summary, max_len=None if raw_mode else max_len))
    return None


def _format_event(source: str, raw_line: str, *, raw_mode: bool) -> FormattedEvent | None:
    if source == "npm":
        access = parse_access_log(raw_line)
        if access and access.time is not None and access.status is not None:
            status, reason = access.status, access.reason
            note = ""
            if status == 0:
                reason = "client_close" if reason == "none" else reason
                sev, is_deny = "ok", False
            elif status == 451:
                note = " (地区拒绝)"
                sev, is_deny = "warn", True
            elif status == 444 or reason == "guard":
                note = " (安全断连)"
                sev, is_deny = "deny", True
            elif status in (401, 403) or reason == "auth":
                note = " (鉴权失败)"
                sev, is_deny = "warn", True
            elif status >= 500:
                note = " (上游异常)"
                sev, is_deny = "deny", True
            elif status >= 400:
                sev, is_deny = "warn", True
            else:
                sev, is_deny = "ok", False
            summary = f"site={access.site} service={access.service} method={access.method} reason={reason}{note}"
            return FormattedEvent("npm", sev, f"{status:03d} ", access.ip, summary, is_deny, service=access.service)
        if raw_line[:4].isdigit():
            if "handshake rejected while SSL handshaking" in raw_line or "WRONG_VERSION_NUMBER" in raw_line:
                return FormattedEvent("npm", "warn", "TLS ", extract_ip(raw_line), "TLS 握手失败", True)
            if NPM_ERR_KEEP_RE.match(raw_line):
                return FormattedEvent("npm", "deny", "ERR ", extract_ip(raw_line), "Nginx 错误", True)
        return None

    text = sanitize_text(raw_line, max_len=None)
    if not text:
        return None

    if raw_mode:
        if source == "fw":
            is_deny = bool(parse_firewall_log(text) or FW_DENY_RE.search(text))
        else:
            is_deny = bool(GENERIC_DENY_RE.search(text))
        return FormattedEvent(
            source=source,
            severity="deny" if is_deny else "info",
            badge="DENY" if is_deny else "RAW ",
            peer=extract_ip(text),
            summary=text,
            is_deny=is_deny,
        )

    if source == "ssh":
        if not SSH_KEEP_RE.search(text):
            return None
        # Strip leading syslog timestamp + host + sshd[pid]: prefix if present
        body = re.sub(r"^\S+\s+\S+\s+(?:sshd(?:-session)?|ssh|su|sudo)(?:\[\d+\])?:\s*", "", text)
        peer = extract_ip(body)
        if "Accepted " in body:
            return FormattedEvent("ssh", "ok", "OK  ", peer, body, False)
        if SSH_DENY_RE.search(body):
            return FormattedEvent("ssh", "deny", "DENY", peer, body, True)
        return FormattedEvent("ssh", "info", "CONN", peer, body, False)

    if source == "sui":
        peer = extract_ip(text)
        if SUI_DENY_RE.search(text):
            badge = "SCAN" if "REALITY: processed invalid connection" in text else "ERR "
            return FormattedEvent("sui", "deny", badge, peer, text, True)
        if "inbound/" in text or "connection from" in text.lower():
            return FormattedEvent("sui", "ok", "IN  ", peer, text, False)
        if "[GIN]" in text or re.search(r"\b(?:GET|POST|PUT|DELETE)\s+/", text):
            m_code = re.search(r"\|\s*(\d{3})\s*\|", text)
            if m_code:
                code = int(m_code.group(1))
                is_deny = code >= 400
                return FormattedEvent("sui", "warn" if is_deny else "ok", f"{code:<4d}", peer, text, is_deny)
            return FormattedEvent("sui", "info", "HTTP", peer, text, False)
        return FormattedEvent("sui", "info", "LOG ", peer, text, False)

    if source == "f2b":
        if not F2B_KEEP_RE.search(text):
            return None
        peer = extract_ip(text)
        m_jail = re.search(r"\[([A-Za-z0-9_.-]+)\]\s+(?:Restore\s+)?(Ban|Unban|Found|Already banned)\s+(\S+)", text)
        if m_jail:
            jail, action, ip_val = m_jail.group(1), m_jail.group(2), m_jail.group(3)
            peer = ip_val
            if action == "Ban":
                return FormattedEvent("f2b", "deny", "BAN ", peer, f"jail={jail} ({action})", True)
            if action == "Unban":
                return FormattedEvent("f2b", "ok", "UNBN", peer, f"jail={jail} (Unban)", False)
            return FormattedEvent("f2b", "warn", "HIT ", peer, f"jail={jail} ({action})", True)
        is_deny = bool(F2B_DENY_RE.search(text))
        return FormattedEvent("f2b", "deny" if is_deny else "warn", "F2B ", peer, text, is_deny)

    if source == "reality":
        peer = extract_ip(text)
        if text.startswith("BAN ") or "BAN kind=" in text:
            return FormattedEvent("reality", "deny", "BAN ", peer, text, True)
        if text.startswith("WARN ") or "WARN " in text:
            return FormattedEvent("reality", "warn", "WARN", peer, text, True)
        return FormattedEvent("reality", "info", "REAL", peer, text, False)

    if source == "fw":
        event = parse_firewall_log(text)
        if event:
            summary = f"in={event.interface} proto={event.protocol} dpt={event.port}"
            if event.backend == "firewalld":
                summary += f" {event.prefix.rstrip(':')}"
            return FormattedEvent("fw", "deny", "DROP", event.source, summary, True)
        if not FW_KEEP_RE.search(text):
            return None
        src = _extract_kv(text, "SRC") or extract_ip(text)
        proto = _extract_kv(text, "PROTO") or "?"
        dpt = _extract_kv(text, "DPT") or "?"
        iface = _extract_kv(text, "IN") or "?"
        is_deny = bool(FW_DENY_RE.search(text))
        summary = f"in={iface} proto={proto} dpt={dpt}"
        reason_match = re.search(r"\bVPSKIT DROP (CN|PANEL|BAN|BL)\b", text)
        if reason_match:
            label = {
                "CN": "非CN拦截",
                "PANEL": "面板拦截",
                "BAN": "封禁拦截",
                "BL": "黑名单拦截",
            }[reason_match.group(1)]
            summary = f"{summary} ({label})"
        if "UFW AUDIT" in text:
            summary = f"{summary} (audit)"
        return FormattedEvent("fw", "deny" if is_deny else "info", "DROP" if is_deny else "FW  ", src, summary, is_deny)

    if source == "cpa":
        if not CPA_KEEP_RE.search(text):
            return None
        is_deny = bool(CPA_DENY_RE.search(text))
        sev = "deny" if is_deny else "ok"
        badge = "ERR " if is_deny else "API "
        return FormattedEvent("cpa", sev, badge, extract_ip(text), text, is_deny)

    if source == "derp":
        is_deny = bool(GENERIC_DENY_RE.search(text))
        sev = "deny" if is_deny else "info"
        badge = "DENY" if is_deny else "DERP"
        return FormattedEvent("derp", sev, badge, extract_ip(text), text, is_deny)

    # Extra containers
    is_deny = bool(GENERIC_DENY_RE.search(text))
    return FormattedEvent(
        source=source,
        severity="deny" if is_deny else "info",
        badge="ERR " if is_deny else "LOG ",
        peer=extract_ip(text),
        summary=text,
        is_deny=is_deny,
    )


def render_event(event: FormattedEvent, *, use_color: bool, ts: str | None = None) -> str:
    now_str = ts or datetime.now().strftime("%H:%M:%S")
    tag = f"[{event.source.upper():<4}]"
    peer_col = f"{event.peer:<15}"
    if not use_color:
        return f"{now_str} {tag} {event.badge} {peer_col} {event.summary}"

    tag_color = TAG_COLORS.get(event.source, Colors.CYAN)
    sev_color = {
        "ok": Colors.GREEN,
        "info": Colors.DIM,
        "warn": Colors.YELLOW,
        "deny": Colors.RED,
    }.get(event.severity, Colors.RESET)
    return (
        f"{Colors.DIM}{now_str}{Colors.RESET} "
        f"{tag_color}{Colors.BOLD}{tag}{Colors.RESET} "
        f"{sev_color}{event.badge}{Colors.RESET} "
        f"{peer_col} {event.summary}"
    )


def _running_docker_containers() -> set[str]:
    if not shutil.which("docker"):
        return set()
    try:
        out = subprocess.check_output(
            ["docker", "ps", "--format", "{{.Names}}"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return {line.strip() for line in out.splitlines() if line.strip()}
    except (OSError, subprocess.SubprocessError):
        return set()


def core_sources(root=Path("/")):
    from host_manifest import resolve_host, runtime_selection
    from stack_registry import STACKS

    host = resolve_host(root)
    if host.get("profile") == "proxy":
        return list(PROXY_CORE_SOURCES)
    stacks, _ = runtime_selection(root)
    disabled = {s.live_source for k, s in STACKS.items() if stacks is not None and k not in stacks}
    return [name for name in CORE_SOURCES if name not in disabled]


def parse_source_selection(raw: str | None, *, root=Path("/")) -> list[str]:
    if not raw or raw.strip().lower() in ("default", "core"):
        return core_sources(root)
    items = [item.strip().lower() for item in raw.split(",") if item.strip()]
    if "all" in items:
        return list(ALL_KNOWN_SOURCES)
    aliases = {
        "sshd": "ssh",
        "npmplus": "npm",
        "nginx": "npm",
        "s-ui": "sui",
        "reality-guard": "reality",
        "fail2ban": "f2b",
        "ufw": "fw",
        "firewalld": "fw",
        "firewall": "fw",
        "nft": "fw",
        "derper": "derp",
    }
    resolved: list[str] = []
    for item in items:
        name = aliases.get(item, item)
        if name not in resolved:
            resolved.append(name)
    return resolved


def discover_sources(
    selected: list[str],
    *,
    root: Path = Path("/"),
    running_containers: set[str] | None = None,
    which_fn=shutil.which,
) -> tuple[list[SourceSpec], list[str]]:
    """Build non-historical (-n 0 / --tail 0) stream commands for available sources."""
    active: list[SourceSpec] = []
    skipped: list[str] = []
    from host_manifest import resolve_host
    host = resolve_host(root)
    instance = root / "etc/vpskit/proxy/instance.json"
    native_sui = False
    try:
        import json
        native_sui = json.loads(instance.read_text()).get("runtime") == "native"
    except (OSError, ValueError, TypeError):
        pass
    if not native_sui and which_fn("systemctl") and which_fn("journalctl"):
        try:
            native_sui = subprocess.run(
                ["systemctl", "is-active", "--quiet", "s-ui.service"],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
            ).returncode == 0
        except (OSError, subprocess.SubprocessError):
            native_sui = False
    is_proxy_host = host.get("profile") == "proxy"
    host_only = (host["mode"] == "orphaned-guard" or host.get("profile") == "guard-only"
                 or (not host.get("capabilities", {}).get("docker", True) and not native_sui))
    if host_only:
        allowed = {"ssh", "fw", "f2b"}
        if native_sui or is_proxy_host:
            allowed.add("sui")
        if is_proxy_host:
            allowed.add("reality")
        selected = [s for s in selected if s in allowed]
        running_containers = set()
    containers = _running_docker_containers() if running_containers is None else running_containers
    has_journalctl = bool(which_fn("journalctl"))
    has_tail = bool(which_fn("tail"))
    has_docker = not host_only and bool(which_fn("docker"))

    for name in selected:
        if name == "ssh":
            if has_journalctl:
                active.append(
                    SourceSpec(
                        "ssh",
                        ("journalctl", "-f", "-n", "0", "-o", "short-iso", "-t", "sshd", "-t", "sshd-session", "-t", "ssh", "-t", "su", "-t", "sudo"),
                        "journald (sshd/su/sudo)",
                    )
                )
            else:
                skipped.append("ssh(无 journalctl)")
        elif name == "npm":
            logs, _ = discover_npm_logs(root / NPM_LOG_DIR)
            files = [str(path) for path in logs if not path.is_symlink() and path.is_file()]
            if files and has_tail:
                active.append(SourceSpec("npm", ("tail", "-n", "0", "-F", *files), f"{len(files)} 个日志文件"))
            elif has_docker and "npmplus" in containers:
                active.append(SourceSpec("npm", ("docker", "logs", "--tail", "0", "-f", "npmplus"), "docker logs npmplus"))
            else:
                skipped.append("npm(无日志且容器未运行)")
        elif name == "sui":
            if native_sui and has_journalctl:
                active.append(SourceSpec("sui", ("journalctl", "-f", "-n", "0", "-o", "cat", "-u", "s-ui.service"), "journald s-ui.service"))
            elif has_docker and "s-ui" in containers:
                active.append(SourceSpec("sui", ("docker", "logs", "--tail", "0", "-f", "s-ui"), "docker logs s-ui"))
            elif has_journalctl:
                active.append(SourceSpec("sui", ("journalctl", "-f", "-n", "0", "-o", "cat", "CONTAINER_NAME=s-ui"), "journald CONTAINER_NAME=s-ui"))
            else:
                skipped.append("sui(容器未运行)")
        elif name == "reality":
            if has_journalctl:
                active.append(SourceSpec("reality", ("journalctl", "-f", "-n", "0", "-o", "cat", "-u", "vpskit-reality-guard.service"), "journald vpskit-reality-guard.service"))
            else:
                skipped.append("reality(无 journalctl)")
        elif name == "f2b":
            f2b_log = root / "var/log/fail2ban.log"
            if f2b_log.is_file() and not f2b_log.is_symlink() and has_tail:
                active.append(SourceSpec("f2b", ("tail", "-n", "0", "-F", str(f2b_log)), str(f2b_log)))
            elif has_journalctl:
                active.append(SourceSpec("f2b", ("journalctl", "-f", "-n", "0", "-o", "short-iso", "-u", "fail2ban"), "journald fail2ban"))
            else:
                skipped.append("f2b(未检测到日志)")
        elif name == "fw":
            if has_journalctl:
                fw_backend = GuardPlan.resolve(root).firewall_backend
                backend = "firewalld" if host_only and fw_backend == "firewalld" else ("nftables" if fw_backend == "nftables" else "UFW")
                active.append(SourceSpec("fw", ("journalctl", "-k", "-f", "-n", "0", "-o", "short-iso"), f"kernel/{backend} 日志"))
            else:
                skipped.append("fw(无 journalctl)")
        elif name == "cpa":
            if has_docker and "cpa" in containers:
                active.append(SourceSpec("cpa", ("docker", "logs", "--tail", "0", "-f", "cpa"), "docker logs cpa"))
            else:
                skipped.append("cpa(容器未运行)")
        elif name == "derp":
            if has_docker and "derper" in containers:
                active.append(SourceSpec("derp", ("docker", "logs", "--tail", "0", "-f", "derper"), "docker logs derper"))
            else:
                skipped.append("derp(容器未运行)")
        else:
            # Allow any running Docker container name directly
            if has_docker and name in containers:
                active.append(SourceSpec(name, ("docker", "logs", "--tail", "0", "-f", name), f"docker logs {name}"))
            else:
                skipped.append(f"{name}(容器未运行)")
    return active, skipped


@asynccontextmanager
async def _follow_process(cmd, *, stderr=subprocess.STDOUT):
    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr,
        start_new_session=True, limit=MAX_LINE_BYTES,
    ))
    try:
        yield await asyncio.shield(spawn)
    finally:
        # Ownership includes cancellation during process creation.
        with suppress(OSError):
            proc = await spawn
            if proc.returncode is None or not proc.stdout.at_eof():
                _kill_group(proc, signal.SIGTERM)
                try:
                    await asyncio.wait_for(_reap(proc), .3)
                except asyncio.TimeoutError:
                    _kill_group(proc, signal.SIGKILL)
                    await _reap(proc)


async def _reap(proc):
    # Drain a paused pipe in bounded chunks so asyncio can reap the child.
    while await proc.stdout.read(MAX_LINE_BYTES):
        pass
    await proc.wait()


async def _new_lines(reader):
    oversized = False
    while True:
        try:
            line = await reader.readuntil(b"\n")
        except asyncio.LimitOverrunError as error:
            await reader.readexactly(error.consumed)
            oversized = True
            continue
        except asyncio.IncompleteReadError:
            return
        if not oversized and len(line) <= MAX_LINE_BYTES:
            yield line.decode("utf-8", "replace")
        oversized = False


async def _listen(spec, stdout, pending):
    async for line in _new_lines(stdout):
        event = format_event(spec.name, line, max_len=None)
        if event is not None:
            await pending.put((spec.name, event))
    await pending.put((spec.name, None))


async def _discover_running_containers():
    known = {*ALL_KNOWN_SOURCES, "npmplus", "s-ui", "derper"}
    if shutil.which("docker"):
        try:
            async with async_timeout(5), _follow_process(
                ("docker", "ps", "--format", "{{.Names}}"), stderr=subprocess.DEVNULL,
            ) as proc:
                names = {name async for line in _new_lines(proc.stdout) if (name := line.strip()) in known}
                if await proc.wait() == 0:
                    return names
        except (OSError, TimeoutError):
            pass
    return set()


@asynccontextmanager
async def follow_sources(sources, *, root=Path("/")):
    """Follow allowlisted sources with bounded memory and connection-owned readers."""
    if not set(sources).issubset(ALL_KNOWN_SOURCES):
        raise ValueError("unknown inbound source")
    containers = await _discover_running_containers() if set(sources) - {"ssh", "f2b", "fw"} else set()
    specs, _ = discover_sources(sources, root=root, running_containers=containers)
    pending = asyncio.Queue(maxsize=64)
    workers = {}
    children = []
    async with AsyncExitStack() as processes:
        try:
            for spec in specs:
                try:
                    proc = await processes.enter_async_context(_follow_process(spec.cmd))
                except OSError:
                    continue
                children.append(proc)
                workers[spec.name] = asyncio.create_task(_listen(spec, proc.stdout, pending))
            yield list(workers), pending
        finally:
            for proc in children:
                if proc.returncode is None:
                    _kill_group(proc, signal.SIGTERM)
            for task in workers.values():
                task.cancel()
            await asyncio.gather(*workers.values(), return_exceptions=True)


def _reader_worker(spec: SourceSpec, out_q: queue.Queue, stop_event: threading.Event, procs: list[subprocess.Popen], proc_lock: threading.Lock):
    try:
        proc = subprocess.Popen(
            spec.cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
    except OSError:
        return

    with proc_lock:
        if stop_event.is_set():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            return
        procs.append(proc)

    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            if stop_event.is_set():
                break
            out_q.put((spec.name, line))
    except (OSError, ValueError):
        pass
    finally:
        with proc_lock:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    proc.terminate()


def _kill_group(proc: subprocess.Popen, sig: int):
    try:
        os.killpg(proc.pid, sig)
    except OSError:
        try:
            proc.send_signal(sig)
        except OSError:
            pass


def _stop_all(procs: list[subprocess.Popen], proc_lock: threading.Lock, *, force: bool = False):
    with proc_lock:
        snapshot = list(procs)
    first_sig = signal.SIGKILL if force else signal.SIGTERM
    for proc in snapshot:
        if proc.poll() is None:
            _kill_group(proc, first_sig)
    if not force:
        deadline = time.monotonic() + 0.3
        while time.monotonic() < deadline:
            if all(proc.poll() is not None for proc in snapshot):
                break
            time.sleep(0.03)
    for proc in snapshot:
        if proc.poll() is None:
            _kill_group(proc, signal.SIGKILL)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.15)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _stdin_quit_watcher(out_q: queue.Queue, stop_event: threading.Event):
    try:
        for line in sys.stdin:
            if stop_event.is_set():
                break
            if line.strip().lower() in ("q", "quit", "exit"):
                stop_event.set()
                out_q.put(None)
                break
    except (OSError, ValueError):
        pass


def run_monitor(
    *,
    sources: list[str],
    ip_filter: str = "",
    deny_only: bool = False,
    whitelist_only: bool = False,
    raw_mode: bool = False,
    use_color: bool = True,
    root: Path = Path("/"),
) -> int:
    active, skipped = discover_sources(sources, root=root)
    if not active:
        print("未找到可用的实时监听来源（跳过: " + (", ".join(skipped) or "无") + "）。", file=sys.stderr)
        return 1

    filters = []
    if deny_only:
        filters.append("仅拦截/异常")
    if whitelist_only:
        filters.append("仅白名单")
    matches = source_whitelist(root) if whitelist_only else None
    refresh_at = time.monotonic() + 5
    if ip_filter:
        filters.append(f"IP/关键字={ip_filter}")
    if raw_mode:
        filters.append("原始输出")
    filter_desc = "，".join(filters) if filters else "全部入站事件"

    bar = "═" * 72
    print(f"\n{bar}")
    print("  VPSKit 实时入站请求监控（从此刻起实时捕获 | 按 Ctrl+C 或输入 q 回车退出）")
    print("  监听来源: " + ", ".join(s.name for s in active))
    if skipped:
        print("  跳过来源: " + ", ".join(skipped))
    print(f"  过滤模式: {filter_desc}")
    print(f"{bar}", flush=True)

    stop_event = threading.Event()
    out_q: queue.Queue[tuple[str, str] | None] = queue.Queue()
    procs: list[subprocess.Popen] = []
    proc_lock = threading.Lock()
    counts: Counter[str] = Counter()
    started = time.monotonic()

    def _force_exit(_signum, _frame):
        _stop_all(procs, proc_lock, force=True)
        os._exit(0)

    def _handle_sig(_signum, _frame):
        if stop_event.is_set():
            _force_exit(_signum, _frame)
        stop_event.set()
        out_q.put(None)
        raise KeyboardInterrupt

    prev_int = signal.signal(signal.SIGINT, _handle_sig)
    prev_term = signal.signal(signal.SIGTERM, _handle_sig)

    threads = [
        threading.Thread(target=_reader_worker, args=(spec, out_q, stop_event, procs, proc_lock), daemon=True)
        for spec in active
    ]
    for t in threads:
        t.start()
    if sys.stdin.isatty():
        threading.Thread(target=_stdin_quit_watcher, args=(out_q, stop_event), daemon=True).start()

    try:
        while not stop_event.is_set():
            try:
                item = out_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if item is None:
                break
            src, line = item
            event = format_event(src, line, raw_mode=raw_mode)
            if event is None:
                continue
            if deny_only and not event.is_deny:
                continue
            if ip_filter and ip_filter not in event.peer and ip_filter not in event.summary:
                continue
            if whitelist_only:
                if time.monotonic() >= refresh_at:
                    matches = source_whitelist(root)
                    refresh_at = time.monotonic() + 5
                if not matches(event.peer):
                    continue
            counts[event.source] += 1
            print(render_event(event, use_color=use_color), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        signal.signal(signal.SIGINT, _force_exit)
        signal.signal(signal.SIGTERM, _force_exit)
        _stop_all(procs, proc_lock)
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        elapsed = int(time.monotonic() - started)
        total = sum(counts.values())
        breakdown = " ".join(f"{k.upper()}={v}" for k, v in counts.most_common()) or "无"
        print(f"\n{'─' * 72}")
        print(f"  已停止实时监控（耗时 {elapsed}s，共捕获 {total} 条：{breakdown}）")
        print(f"{'─' * 72}", flush=True)

    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="VPSKit 实时入站请求监控（从进入时刻起捕获）")
    p.add_argument(
        "--sources",
        default="",
        help="逗号分隔监听来源，默认 ssh,npm,sui,f2b,fw,cpa,derp；传 all 包含全部已知容器",
    )
    p.add_argument("--ip", default="", help="仅显示匹配指定 IP 或关键字的事件")
    p.add_argument("--deny-only", action="store_true", help="仅显示拒绝/失败/444/451/封禁/异常事件")
    p.add_argument("--whitelist-only", action="store_true", help="只显示命中当前来源白名单的事件")
    p.add_argument("--raw", action="store_true", help="输出脱敏后的原始日志行，NPMplus 始终仅显示脱敏字段")
    p.add_argument("--no-color", action="store_true", help="禁用 ANSI 终端颜色")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    use_color = (not args.no_color) and sys.stdout.isatty()
    return run_monitor(
        root=Path(os.environ.get("VPSKIT_HOST_ROOT", "/")),
        sources=parse_source_selection(args.sources, root=Path(os.environ.get("VPSKIT_HOST_ROOT", "/"))),
        ip_filter=args.ip.strip(),
        deny_only=args.deny_only,
        whitelist_only=args.whitelist_only,
        raw_mode=args.raw,
        use_color=use_color,
    )


if __name__ == "__main__":
    raise SystemExit(main())
