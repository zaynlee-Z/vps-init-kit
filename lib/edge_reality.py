"""Small, testable REALITY handshake guard.

The daemon deliberately keeps parsing and state transitions independent from
journald.  ``RealityGuard.handle_line`` is also the entry point used by the
offline tests and by the foreground ``run`` command.
"""

from __future__ import annotations

from collections import OrderedDict
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from edge_policy import atomic, ip, read_json, require
from edge_runtime import lock

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
INVALID_RE = re.compile(
    r"(?:ERROR\s+-\s+inbound/vless\[(?P<tag>[^\]]+)\]\s+process connection from\s+\[?(?P<ip>[\da-fA-F:.]+)\]?:(?P<port>\d+):\s+TLS handshake:\s+REALITY:\s+processed invalid connection|"
    r"TLS handshake:.*first record does not look like a TLS handshake|REALITY:\s+processed invalid connection)",
    re.I,
)
ACCEPT_RE = re.compile(
    r"INFO\s+-\s+inbound/vless\[(?P<tag>[^\]]+)\]\s+inbound connection from\s+\[?(?P<ip>[\da-fA-F:.]+)\]?:(?P<port>\d+)",
    re.I,
)
VALID_RE = re.compile(
    r"INFO\s+-\s+inbound/vless\[(?P<tag>[^\]]+)\]\s+\[[^\]]+\]\s+inbound connection to\s+(?P<dest>\S+)",
    re.I,
)
IGNORED_RE = re.compile(
    r"(?:mux connection closed|read frame header:\s*EOF|connection reset by peer|i/o timeout|broken pipe)",
    re.I,
)
IP_FROM_RE = re.compile(
    r"(?:from\s+|\[)(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)\]?(?::\d+)?",
    re.I,
)

FINDTIME = 600.0
BURST = 2.0
AUTH_TTL = 5.0
VALID_TTL = 86400.0
STRIKE_DECAY = {1: 86400.0, 2: 7 * 86400.0}


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def parse_line(text: str):
    """Return ``(kind, tag, ip)`` for a relevant s-ui line."""
    text = strip_ansi(text)
    if IGNORED_RE.search(text):
        return None
    match = ACCEPT_RE.search(text)
    if match:
        return "accept", match["tag"], str(ip.ip_address(match["ip"]))
    match = VALID_RE.search(text)
    if match:
        return "valid", match["tag"], None
    match = INVALID_RE.search(text)
    if not match:
        return None
    address = match.groupdict().get("ip")
    if not address:
        source = IP_FROM_RE.search(text)
        address = source["ip"] if source else None
    return "invalid", match.groupdict().get("tag"), str(ip.ip_address(address)) if address else None


def journal_command(runtime="docker", cursor=None):
    base = ["journalctl", "-f"]
    if cursor:
        return base + ["--after-cursor", str(cursor), "-o", "json"] + (
            ["CONTAINER_NAME=s-ui"] if runtime != "native" else ["-u", "s-ui.service"]
        )
    return base + ["-n", "0", "-o", "json"] + (
        ["CONTAINER_NAME=s-ui"] if runtime != "native" else ["-u", "s-ui.service"]
    )


build_journal_command = journal_command
parse_reality_log = parse_line
strip_ansi_sequences = strip_ansi


class RealityGuard:
    def __init__(self, edge, *, clock=time.time):
        self.edge = edge
        self.clock = clock
        self.state_path = edge.state / "reality-strikes.json"
        self.cursor_path = edge.state / "reality.cursor"
        self.pending_accept = OrderedDict()
        self.edge.state.mkdir(mode=0o700, parents=True, exist_ok=True)

    @property
    def state(self):
        value = read_json(self.state_path, {})
        return value if isinstance(value, dict) else {}

    def _save(self, value):
        self.edge.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(self.state_path, value, 0o600)

    def _protected(self, address):
        try:
            return any(address in network for network in self.edge._ticket_protected(self.edge.conf()))
        except (OSError, RuntimeError, ValueError, TypeError, KeyError):
            return False

    def _ticket(self, op, kind, address, seconds=0, *, tickets_locked=False):
        self.edge.ticket(op, kind, address, seconds, source="reality", tickets_locked=tickets_locked)

    def _valid(self, address, now):
        with lock(self.edge.state / "tickets.lock"):
            current = self.state
            row = dict(current.get(address, {}))
            row.update(consecutive_failures=0, valid_until=now + VALID_TTL)
            row.pop("last_fail_ts", None)
            current[address] = row
            self._save(current)

    def _failure(self, address, now):
        if self._protected(ip.ip_address(address)):
            return None
        action = None
        with lock(self.edge.state / "tickets.lock"):
            current = self.state
            row = dict(current.get(address, {}))
            previous = float(row.get("last_fail_ts", 0) or 0)
            if "last_fail_ts" in row and now - previous > FINDTIME:
                row["consecutive_failures"] = 0
            if "last_fail_ts" in row and now - previous <= BURST:
                return row
            strike = int(row.get("strike", 0) or 0)
            last_strike = float(row.get("last_strike_ts", 0) or 0)
            decay = STRIKE_DECAY.get(strike)
            if strike and decay and "last_strike_ts" in row and now - last_strike >= decay:
                strike = 0
            failures = int(row.get("consecutive_failures", 0) or 0) + 1
            row.update(consecutive_failures=failures, last_fail_ts=now, strike=strike)
            if failures >= 3:
                strike += 1
                row.update(strike=strike, consecutive_failures=0, last_strike_ts=now)
                valid = float(row.get("valid_until", 0) or 0) > now
                if strike == 1:
                    action = ("proxy", 600)
                elif strike == 2:
                    action = ("proxy", 3600)
                elif valid:
                    row["strike"] = 2
                    action = ("proxy", 3600)
                    print(f"WARN REALITY authenticated {address} reached third strike; capped at 3600s", file=sys.stderr)
                else:
                    action = ("proxy_perm", -1)
            current[address] = row
            self._save(current)
            if action:
                kind, seconds = action
                self._ticket("ban", kind, address, seconds, tickets_locked=True)
                if kind == "proxy_perm":
                    self._ticket("unban", "proxy", address, tickets_locked=True)
                duration = "PERM" if seconds == -1 else f"{seconds}s"
                print(f"BAN kind={kind} ip={address} duration={duration} strike={row['strike']}", flush=True)
        return row

    def handle_line(self, text: str, *, now=None):
        now = self.clock() if now is None else float(now)
        parsed = parse_line(text)
        if not parsed:
            return None
        kind, tag, address = parsed
        if kind == "accept":
            self.pending_accept[tag] = (address, now)
            while self.pending_accept and now - next(iter(self.pending_accept.values()))[1] > AUTH_TTL:
                self.pending_accept.popitem(last=False)
            return "accept"
        if kind == "valid":
            pending = self.pending_accept.get(tag)
            if pending and now - pending[1] <= AUTH_TTL:
                self.pending_accept.pop(tag, None)
                self._valid(pending[0], now)
                return "valid"
            return None
        pending = self.pending_accept.get(tag)
        if pending and address and pending[0] == address:
            self.pending_accept.pop(tag, None)
        if address:
            return self._failure(address, now)
        return None

    def reset(self, address=None):
        with lock(self.edge.state / "tickets.lock"):
            current = self.state
            if address is None:
                current = {}
            else:
                current.pop(str(ip.ip_address(address)), None)
            self._save(current)

    def strikes(self):
        return self.state

    def cursor(self):
        try:
            return self.cursor_path.read_text().strip() or None
        except OSError:
            return None

    def command(self, runtime="docker"):
        return journal_command(runtime, self.cursor())

    def journal_commands(self, runtime="docker"):
        """Return the cursor command followed by its clean-start fallback."""
        cursor = self.cursor()
        return [journal_command(runtime, cursor), journal_command(runtime)] if cursor else [journal_command(runtime)]

    def run(self):
        runtime = "docker"
        instance = self.edge.root / "etc/vpskit/proxy/instance.json"
        try:
            if json.loads(instance.read_text()).get("runtime") == "native":
                runtime = "native"
        except (OSError, ValueError, TypeError):
            pass
        commands = self.journal_commands(runtime)
        for index, command in enumerate(commands):
            try:
                process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
            except OSError:
                return 1
            for line in process.stdout or ():
                message = line
                with __import__("contextlib").suppress(ValueError, TypeError):
                    record = json.loads(line)
                    message = record.get("MESSAGE", line)
                    value = record.get("__CURSOR")
                    if value:
                        atomic(self.cursor_path, value, 0o600)
                self.handle_line(message)
            status = process.wait()
            if status == 0 or index == len(commands) - 1:
                return status
            self.cursor_path.unlink(missing_ok=True)
        return 1


RealityGuardDaemon = RealityGuard


def guard_for_root(root):
    from edge_runtime import Edge
    return RealityGuard(Edge(Path(root)))

