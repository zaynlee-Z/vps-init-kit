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
import zlib

from edge_access_log import log_rotations, parse_access_log, safe_npm_files
from edge_runtime import NPM_PROTOCOL_LOG, SSH_INTRUSION_LOG, SSH_PEER_LOG, SSH_PROBE_LOG, SUI_PEER_LOG
from guard_engine import parse_firewall_log
from py_compat import async_timeout, parse_iso_utc
from shield_store import Cursor, Event, address

F2B_ACTION = re.compile(
    r"^(?:(?P<time>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[,.]\d+)?)\s+)?"
    r"(?:fail2ban\.(?:actions|filter)\s*(?:\[\d+\])?:?\s+(?:NOTICE|INFO)\s+)?"
    r"\[(?P<jail>[a-z][a-z0-9_.-]{0,63})\]\s+"
    r"(?P<action>Ban|Restore Ban|Unban|Found)\s+(?P<ip>[\da-fA-F:.]+)"
    r"(?:\s+-\s+\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:[,.]\d+)?)?\s*$"
)
SSH_ACCEPTED = re.compile(r"^Accepted (?:publickey|password|keyboard-interactive(?:/pam)?) for \S+ from ([\da-fA-F:.]+) port \d+\b")
SUI_ACCEPTED = re.compile(r"\bINFO\s+-\s+inbound/\S+\[[^\]]+\]\s+inbound(?:\s+packet)?\s+connection\s+from\s+")
SYSLOG = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)"
    r"\s+\S+\s+(?P<program>sshd(?:-session)?|kernel|s-ui)(?:\[\d+\])?:\s+(?P<message>.*)$"
)
MAX_LINE = 8192
NPM_ACCESS_SOURCES = frozenset(("npm", "npm-fallback"))
COLLECTOR_GAP_KEYS = frozenset((
    "missing_npm_access_log", "unreadable_npm_directory", "uncovered_npm_access_files",
    "uncovered_npm_error_files", "unreadable_npm_streams", "unparsed_npm_lines",
))


def validated_collector_gaps(gaps):
    if not isinstance(gaps, dict):
        raise ValueError("invalid Shield collector gaps")
    gaps = dict(gaps)
    names = gaps.pop("unreadable_npm_files", None)
    if any(key not in COLLECTOR_GAP_KEYS or type(count) is not int or not 0 < count < 2**63
           for key, count in gaps.items()):
        raise ValueError("invalid Shield collector gaps")
    if names is not None:
        if not isinstance(names, list) or "unreadable_npm_streams" not in gaps:
            raise ValueError("invalid Shield collector log files")
        gaps["unreadable_npm_files"] = safe_npm_files(names)
    return gaps


def read_collector_status(path, uid):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_size <= 16384 and info.st_uid == uid):
                raise ValueError("invalid Shield collector status file")
            return validated_collector_gaps(json.loads(stream.read(16385)))
    except (OSError, ValueError, KeyError):
        return {"collector_status_unavailable": 1}


def gaps_with_unparsed_count(gaps, count):
    result = {key: value for key, value in gaps.items() if key != "unparsed_npm_lines"}
    if count:
        result["unparsed_npm_lines"] = count
    return result


def timestamp(value, zone):
    dt = parse_iso_utc(value.replace(",", "."))
    return int((dt if dt.tzinfo else dt.replace(tzinfo=zone)).timestamp())


def parse_event(source, line, ts=None, *, zone=timezone.utc, country_lookup=None):
    if len(line) > MAX_LINE:
        return None
    line = line.rstrip("\r\n")
    ts = int(time.time()) if ts is None else ts
    try:
        if source in NPM_ACCESS_SOURCES:
            access = parse_access_log(line)
            if access is None or access.time is None or access.status is None:
                return None
            status = access.status
            reason = {451: "geo", 429: "rate_limit", 499: "client_cancel"}.get(status, access.reason)
            if reason == "none":
                if status == 0:
                    reason = "client_close"
                elif status == 400 and access.site == "fallback" and access.method == "OTHER":
                    reason = "malformed"
            denied = status == 451 or (status == 444 and reason == "guard") or (
                status in (401, 403) and reason == "auth"
            )
            event = Event(int(access.time.timestamp()), access.ip, source, access.service,
                          access.site, access.method, status, reason, blocked=denied)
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
            action = m["action"]
            event = Event(ts, m["ip"], source, "fail2ban", reason=action.lower().replace(" ", "_"),
                          blocked=action in ("Ban", "Restore Ban"))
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
                firewall = parse_firewall_log(line)
                if not firewall or firewall.backend != "ufw" or not firewall.scan:
                    return None
                event = Event(ts, firewall.source, source, "firewall", reason="port_scan", blocked=True)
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
            self._publish(asdict(event) | {"status_class": event.status_class})

    def publish_coverage(self, gaps):
        self._publish({"collector_gaps": gaps})

    def _publish(self, message):
        for queue in self.subscribers:
            if queue.full():
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(None)  # The client must requery the current data.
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
        self.errors = {}

    def _paths(self):
        paths = log_rotations(self.path) + [self.path]
        # A rotated path may disappear between polls. Retain only active cache keys.
        self.finished = {path: self.finished[path] for path in paths if path in self.finished}
        return paths

    def read(self, store, limit):
        records, cursors = [], []
        seen = 0
        paths = self._paths()
        self.errors = {path: self.errors[path] for path in paths if path in self.errors}
        for path in paths:
            if seen >= limit:
                break
            seen_before = seen
            self.errors.pop(path, None)
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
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
                            if discard and not skipping:
                                pending.append(None)
                            skipping = discard and not complete
                            committed = stream.tell()
                            if not discard:
                                try:
                                    pending.append(line.decode("utf-8"))
                                except UnicodeDecodeError:
                                    pending.append(None)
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
            except (OSError, EOFError, zlib.error) as error:
                if not isinstance(error, OSError) or error.errno not in (errno.ENOENT, errno.EISDIR, errno.ELOOP):
                    self.errors[path] = type(error).__name__
                    seen = seen_before
        return records, cursors, {path.name: error for path, error in self.errors.items()}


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
            async with async_timeout(10):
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
            async with async_timeout(self.CLEANUP_TIMEOUT):
                while await proc.stdout.read(64 * 1024):
                    pass
                await proc.wait()
        return rows, [latest] if latest else []


class Collector:
    def __init__(self, store, sources, broadcast, *, interval=.25, batch=200, zone=timezone.utc,
                 country_lookup=None, refresh_sources=None, publish_gaps=None):
        self.store, self.sources, self.broadcast = store, list(sources), broadcast
        self.interval, self.batch, self.zone = interval, batch, zone
        self.country_lookup = country_lookup
        self.refresh_sources, self.publish_gaps = refresh_sources, publish_gaps
        self.last_errors = {}
        self.collector_gaps = {}
        self.published_gaps = None
        self.gaps_lock = asyncio.Lock()
        self.npm_errors = {}
        self.next_source = 0

    async def _publish_status(self, *, force=False):
        if not self.publish_gaps or (not force and self.published_gaps == self.collector_gaps):
            return

        def publish(count):
            gaps = gaps_with_unparsed_count(self.collector_gaps, count)
            self.publish_gaps(gaps)
            return gaps

        try:
            self.collector_gaps = await asyncio.to_thread(self.store.publish_collector_status, publish)
        except (OSError, sqlite3.Error) as error:
            self.published_gaps = None
            self.last_errors["collector_status"] = type(error).__name__
            if force:
                raise
        else:
            self.published_gaps = self.collector_gaps
            self.last_errors.pop("collector_status", None)

    async def clear_unparsed(self):
        async with self.gaps_lock:
            previous = self.collector_gaps
            await asyncio.to_thread(self.store.clear_unparsed_npm_lines)
            self.collector_gaps = gaps_with_unparsed_count(previous, 0)
            try:
                await self._publish_status(force=True)
            finally:
                if previous != self.collector_gaps:
                    self.broadcast.publish_coverage(self.collector_gaps)

    async def poll(self):
        gaps = {}
        if self.refresh_sources:
            sources, gaps = await asyncio.to_thread(self.refresh_sources)
            previous = {source.key: source for source in self.sources}
            self.sources = [previous.get(source.key, source) for source in sources]
            self.npm_errors = {source.key: self.npm_errors[source.key]
                               for source in self.sources if source.key in self.npm_errors}
        events, cursors = [], []
        unparsed = 0
        for n in range(len(self.sources)):
            index = (self.next_source + n) % len(self.sources)
            source = self.sources[index]
            npm_access = source.source in NPM_ACCESS_SOURCES
            npm_file = npm_access or source.source == "npm-error"
            limit = max(1, self.batch - len(events))
            read_error = None
            files = {}
            try:
                if isinstance(source, JournalSource):
                    rows, positions = await source.read(self.store, limit)
                    zone = self.zone
                else:
                    lines, positions, files = await asyncio.to_thread(source.read, self.store, limit)
                    read_error = next(iter(files.values()), None)
                    rows = [(line, None) for line in lines]
                    zone = source.zone or self.zone
            except (OSError, EOFError, ValueError, TimeoutError, KeyError) as error:
                read_error = type(error).__name__
                rows, positions = [], []
                zone = self.zone
            if npm_file:
                if read_error:
                    self.npm_errors[source.key] = safe_npm_files(files)
                else:
                    self.npm_errors.pop(source.key, None)
            elif read_error:
                self.last_errors[source.source] = read_error
            else:
                self.last_errors.pop(source.source, None)
            for line, ts in rows:
                event = parse_event(source.source, line, ts, zone=zone, country_lookup=self.country_lookup) if line else None
                if event is not None:
                    events.append(event)
                elif npm_access and (line is None or line.strip()):
                    unparsed += 1
            cursors.extend(positions)
            if len(events) >= self.batch:
                self.next_source = (index + 1) % len(self.sources)
                break
        if events or cursors:
            committed = await asyncio.to_thread(self.store.ingest, events, cursors, unparsed_npm_lines=unparsed)
            self.broadcast.publish(committed)
        if self.npm_errors:
            gaps["unreadable_npm_streams"] = len(self.npm_errors)
            gaps["unreadable_npm_files"] = safe_npm_files(name for files in self.npm_errors.values() for name in files)
        async with self.gaps_lock:
            previous = self.collector_gaps
            self.collector_gaps = gaps_with_unparsed_count(gaps, await asyncio.to_thread(self.store.unparsed_npm_lines))
            await self._publish_status()
            if previous != self.collector_gaps:
                self.broadcast.publish_coverage(self.collector_gaps)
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
