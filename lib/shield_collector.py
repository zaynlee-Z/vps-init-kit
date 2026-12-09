"""Consume allowlisted edge log fields and publish only committed events."""

import asyncio
from contextlib import contextmanager, suppress
from dataclasses import asdict, replace
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from edge_access_log import NPM_ACCESS_LOG, access_service
from edge_runtime import (
    NPM_PROTOCOL_LOG, SSH_INTRUSION_LOG, SSH_PEER_LOG, SSH_PROBE_LOG, SUI_PEER_LOG,
    UFW_SCAN_LOG,
)
from shield_store import Cursor, Event, address

F2B_ACTION = re.compile(
    r"^(?:(?P<time>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[,.]\d+)?)\s+)?"
    r"(?:fail2ban\.actions\s*(?:\[\d+\])?:?\s+NOTICE\s+)?"
    r"\[(?P<jail>[a-z][a-z0-9-]{0,63})\]\s+(?:Restore\s+)?"
    r"(?P<action>Ban|Unban)\s+(?P<ip>[\da-fA-F:.]+)$"
)
SSH_ACCEPTED = re.compile(r"^Accepted (?:publickey|password|keyboard-interactive(?:/pam)?) for \S+ from ([\da-fA-F:.]+) port \d+\b")
SUI_ACCEPTED = re.compile(r"\bINFO\s+-\s+inbound/\S+\[[^\]]+\]\s+inbound(?:\s+packet)?\s+connection\s+from\s+")
SYSLOG = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)"
    r"\s+\S+\s+(?P<program>sshd(?:-session)?|kernel|s-ui)(?:\[\d+\])?:\s+(?P<message>.*)$"
)
MAX_LINE = 8192


def timestamp(value, zone):
    dt = datetime.fromisoformat(value.replace(",", "."))
    return int((dt if dt.tzinfo else dt.replace(tzinfo=zone)).timestamp())


def parse_event(source, line, ts=None, *, zone=timezone.utc, country_lookup=None):
    if len(line) > MAX_LINE:
        return None
    line = line.rstrip("\r\n")
    ts = int(time.time()) if ts is None else ts
    try:
        if source in ("npm", "npm-fallback"):
            m = NPM_ACCESS_LOG.fullmatch(line)
            if m is None:
                return None
            status = int(m["status"])
            if not 100 <= status <= 599:
                return None
            reason = {451: "geo", 429: "rate_limit", 499: "client_cancel"}.get(status, m["reason"])
            if reason == "none" and status == 400 and m["site"] == "fallback" and m["method"] == "OTHER":
                reason = "malformed"
            denied = status == 451 or (status == 444 and reason == "guard") or (
                status in (401, 403) and reason == "auth"
            )
            event = Event(timestamp(m["time"], zone), m["ip"], source, access_service(m),
                          m["site"], m["method"], status, reason, blocked=denied)
        elif source == "npm-error":
            m = NPM_PROTOCOL_LOG.fullmatch(line)
            if m is None:
                return None
            ts = timestamp(m["time"].replace("/", "-"), zone)
            event = Event(ts, m["ip"], source, "fallback", "fallback", reason="tls_probe", blocked=True)
        elif source == "fail2ban":
            m = F2B_ACTION.fullmatch(line)
            if m is None:
                return None
            if m["time"]:
                ts = timestamp(m["time"], zone)
            event = Event(ts, m["ip"], source, "fail2ban", reason=m["action"].lower(), blocked=m["action"] == "Ban")
        else:
            if m := SYSLOG.fullmatch(line):
                expected = {"sshd": ("sshd", "sshd-session"), "ufw": ("kernel",), "s-ui": ("s-ui",)}
                if m["program"] not in expected.get(source, ()):
                    return None
                date = m["time"]
                if date[0].isdigit():
                    ts = timestamp(date, zone)
                else:
                    current = datetime.fromtimestamp(ts, zone)
                    parsed = datetime.strptime(f"{current.year} {date}", "%Y %b %d %H:%M:%S").replace(tzinfo=zone)
                    ts = int((parsed.replace(year=current.year - 1) if parsed > current else parsed).timestamp())
                line = m["message"]
            if source == "ufw":
                m = UFW_SCAN_LOG.search(line)
                if not m or not 1 <= int(m["port"]) <= 65535 or int(m["port"]) in (80, 443, 123, 41641):
                    return None
                event = Event(ts, m["ip"], source, "firewall", reason="port_scan", blocked=True)
            elif source == "sshd":
                if m := SSH_ACCEPTED.match(line):
                    event = Event(ts, m[1], source, "ssh", reason="accepted")
                else:
                    reason = ("auth_failed" if SSH_INTRUSION_LOG.search(line) else
                              "ssh_probe" if SSH_PROBE_LOG.search(line) else None)
                    m = SSH_PEER_LOG.search(line) if reason else None
                    if not m:
                        return None
                    event = Event(ts, m[1], source, "ssh", reason=reason, blocked=True)
            elif source == "s-ui":
                invalid = "REALITY: processed invalid connection" in line
                m = SUI_PEER_LOG.search(line) if invalid or SUI_ACCEPTED.search(line) else None
                if not m:
                    return None
                event = Event(ts, m[1].strip("[]"), source, "s-ui",
                              reason="reality_probe" if invalid else "accepted", blocked=invalid)
            else:
                return None
        peer = str(address(event.ip))
        country = country_lookup(peer) if country_lookup else None
        if not isinstance(country, str) or not re.fullmatch(r"[A-Z]{2}", country):
            country = "--"
        return replace(event, ip=peer, country=country)
    except (ValueError, OverflowError):
        return None


class Broadcast:
    def __init__(self, *, size=256, max_subscribers=32):
        self.size = size
        self.max_subscribers = max_subscribers
        self.subscribers = set()

    @contextmanager
    def subscribe(self):
        if len(self.subscribers) >= self.max_subscribers:
            raise ValueError("SSE subscriber limit reached")
        queue = asyncio.Queue(self.size)
        self.subscribers.add(queue)
        try:
            yield queue
        finally:
            self.subscribers.remove(queue)

    def publish(self, records):
        for event in records:
            message = asdict(event) | {"status_class": event.status_class}
            for queue in self.subscribers:
                if queue.full():
                    while not queue.empty():
                        queue.get_nowait()
                    queue.put_nowait(None)  # The client must requery the stored history.
                else:
                    queue.put_nowait(message)


def fingerprint(stream, offset):
    stream.seek(0)
    first = stream.read(min(offset, 64))
    stream.seek(max(0, offset - 128))
    tail = stream.read(min(offset, 128))
    if len(first) != min(offset, 64) or len(tail) != min(offset, 128):
        return None
    return hashlib.sha256(first + b"\0" + tail).hexdigest()


class FileSource:
    def __init__(self, source, path, *, zone=None):
        self.source, self.path = source, Path(path)
        self.zone = zone
        self.key = f"{source}:{self.path}"
        self.finished = {}

    def _paths(self):
        pattern = re.compile(re.escape(self.path.name) + r"\.(\d+)(?:\.gz)?$")
        rotations = {}
        for item in self.path.parent.glob(self.path.name + ".*"):
            if match := pattern.fullmatch(item.name):
                slot = int(match[1])
                if slot not in rotations or item.suffix != ".gz":
                    rotations[slot] = item
        return [rotations[slot] for slot in sorted(rotations, reverse=True)] + [self.path]

    def read(self, store, limit):
        records, cursors = [], []
        seen = 0
        for path in self._paths():
            if seen >= limit:
                break
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.EISDIR, errno.ELOOP):
                    continue
                raise
            with os.fdopen(fd, "rb") as raw:
                info = os.fstat(raw.fileno())
                if not stat.S_ISREG(info.st_mode):
                    continue
                identity = (info.st_dev, info.st_ino)
                snapshot = (*identity, info.st_size, info.st_mtime_ns)
                original = store.cursor(self.key, *identity)
                if self.finished.get(path) == (snapshot, original):
                    continue
                compressed = path.suffix == ".gz"
                with (gzip.GzipFile(fileobj=raw) if compressed else raw) as stream:
                    def matches(candidate):
                        return (
                            candidate.offset > 0
                            and (compressed or candidate.offset <= info.st_size)
                            and fingerprint(stream, candidate.offset) == candidate.fingerprint.removeprefix("discard:")
                        )

                    prev = original if original and matches(original) else None
                    if prev is None and path != self.path:
                        for candidate in store.stream_cursors(self.key):
                            if matches(candidate):
                                prev = candidate
                                break
                    offset = prev.offset if prev else 0
                    skipping = prev is not None and prev.fingerprint.startswith("discard:")
                    stream.seek(offset)
                    committed = offset
                    pending = []
                    for _ in range(limit - seen):
                        line = stream.readline(MAX_LINE + 1)
                        if not line:
                            break
                        seen += 1
                        complete = line.endswith(b"\n")
                        discard = skipping or len(line) > MAX_LINE
                        if not discard and not complete:
                            break
                        skipping = discard and not complete
                        committed = stream.tell()
                        if not discard:
                            try:
                                pending.append(line.decode("utf-8"))
                            except UnicodeDecodeError:
                                pass
                    if committed != (original.offset if original else 0) or prev is not original:
                        signature = fingerprint(stream, committed)
                        if signature is None:
                            continue  # Concurrent truncation. Revisit with a fresh cursor.
                        if skipping:
                            signature = "discard:" + signature
                        cursors.append(Cursor(self.key, *identity, committed, signature))
                        records.extend(pending)
                    elif path != self.path:
                        self.finished[path] = (snapshot, original)
        return records, cursors


class JournalSource:
    CLEANUP_TIMEOUT = 2
    FILTERS = {
        "sshd": ("-t", "sshd", "-t", "sshd-session"),
        "ufw": ("_TRANSPORT=kernel",),
        "s-ui": ("CONTAINER_NAME=s-ui",),
    }

    def __init__(self, source):
        self.source = source
        self.key = f"journal:{source}"

    async def read(self, store, limit):
        previous = await asyncio.to_thread(store.cursor, self.key, 0, 0)
        position = ("--after-cursor", previous.fingerprint) if previous else ("--since=-24h",)
        proc = await asyncio.create_subprocess_exec(
            "/usr/bin/journalctl", "--no-pager", "-o", "json", "--output-fields=MESSAGE",
            *position, *self.FILTERS[self.source], stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=128 * 1024,
        )
        rows, latest = [], None
        try:
            async with asyncio.timeout(10):
                for _ in range(limit):
                    line = await proc.stdout.readline()
                    if not line:
                        if await proc.wait():
                            raise OSError("journalctl failed")
                        break
                    row = json.loads(line)
                    latest = Cursor(self.key, 0, 0, 0, row["__CURSOR"])
                    message = row.get("MESSAGE")
                    if isinstance(message, str):
                        rows.append((message, int(row["__REALTIME_TIMESTAMP"]) // 1_000_000))
        finally:
            if proc.returncode is None:
                with suppress(ProcessLookupError):
                    proc.kill()
            # asyncio can defer wait() until stdout disconnects. Drain in bounded
            # chunks to resume a paused pipe even when the child already exited.
            async with asyncio.timeout(self.CLEANUP_TIMEOUT):
                while await proc.stdout.read(64 * 1024):
                    pass
                await proc.wait()
        return rows, [latest] if latest else []


class Collector:
    def __init__(self, store, sources, broadcast, *, interval=.25, batch=200, zone=timezone.utc, country_lookup=None):
        self.store, self.sources, self.broadcast = store, list(sources), broadcast
        self.interval, self.batch, self.zone = interval, batch, zone
        self.country_lookup = country_lookup
        self.last_errors = {}
        self.next_source = 0

    async def poll(self):
        events, cursors = [], []
        for n in range(len(self.sources)):
            index = (self.next_source + n) % len(self.sources)
            source = self.sources[index]
            limit = max(1, self.batch - len(events))
            try:
                if isinstance(source, JournalSource):
                    rows, positions = await source.read(self.store, limit)
                    zone = self.zone
                else:
                    lines, positions = await asyncio.to_thread(source.read, self.store, limit)
                    rows = [(line, None) for line in lines]
                    zone = source.zone or self.zone
            except (OSError, EOFError, ValueError, TimeoutError, KeyError) as error:
                self.last_errors[source.source] = type(error).__name__
                continue
            self.last_errors.pop(source.source, None)
            for line, ts in rows:
                event = parse_event(source.source, line, ts, zone=zone, country_lookup=self.country_lookup)
                if event is not None:
                    events.append(event)
            cursors.extend(positions)
            if len(events) >= self.batch:
                self.next_source = (index + 1) % len(self.sources)
                break
        if events or cursors:
            committed = await asyncio.to_thread(self.store.ingest, events, cursors)
            self.broadcast.publish(committed)
        self.last_errors.pop("database", None)
        return len(events)

    async def run(self):
        last_cleanup = time.monotonic()
        while True:
            deadline = time.monotonic() + self.interval
            count = 0
            try:
                count = await self.poll()
                if time.monotonic() - last_cleanup >= 3600:
                    await asyncio.to_thread(self.store.maintain)
                    last_cleanup = time.monotonic()
            except (sqlite3.Error, OSError) as error:
                self.last_errors["database"] = type(error).__name__
            await asyncio.sleep(0 if count >= self.batch else max(0, deadline - time.monotonic()))
