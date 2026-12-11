"""Bounded event storage and an authenticated, append-only operation ledger."""

from bisect import bisect_right
from collections import Counter
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
import fcntl
from functools import wraps
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from threading import RLock
import time

DAY = 86400
GIB = 1024 ** 3
DEFAULT_DB = Path("/var/lib/vpskit-shield/events.sqlite3")
EMPTY_HASH = "0" * 64
DIMENSIONS = ("service", "site_role", "status_class", "reason", "country")
WINDOWS = {"24h": (3600, 24), "7d": (DAY, 7), "30d": (DAY, 30), "90d": (DAY, 90)}
MITIGATIONS = ("444", "451", "401-403", "reality", "ssh-portscan", "other")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, pulse INTEGER NOT NULL, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, ip TEXT NOT NULL, packed BLOB NOT NULL,
    source TEXT NOT NULL, service TEXT NOT NULL, site_role TEXT NOT NULL,
    method TEXT NOT NULL, status INTEGER NOT NULL, status_class TEXT NOT NULL,
    reason TEXT NOT NULL, country TEXT NOT NULL, blocked INTEGER NOT NULL,
    hits INTEGER NOT NULL,
    UNIQUE(pulse, ip, service, site_role, status, reason)
);
CREATE INDEX IF NOT EXISTS event_time ON events(last_seen DESC, id DESC);
CREATE INDEX IF NOT EXISTS event_ip_time ON events(packed, last_seen DESC);
CREATE INDEX IF NOT EXISTS event_service_time ON events(service, last_seen DESC);
CREATE TABLE IF NOT EXISTS cursors (
    stream TEXT NOT NULL, device INTEGER NOT NULL, inode INTEGER NOT NULL,
    offset INTEGER NOT NULL, fingerprint TEXT NOT NULL, updated INTEGER NOT NULL,
    PRIMARY KEY(stream, device, inode)
);
CREATE TABLE IF NOT EXISTS operation_history (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    actor TEXT NOT NULL, result TEXT NOT NULL, audit_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS history_target ON operation_history(target, ts);
CREATE INDEX IF NOT EXISTS history_time ON operation_history(ts);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_state (
    name TEXT PRIMARY KEY, id INTEGER NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS subnet_daily (
    bucket INTEGER NOT NULL, prefix BLOB NOT NULL, category TEXT NOT NULL,
    hits INTEGER NOT NULL, PRIMARY KEY(bucket, prefix, category)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS event_state (
    name TEXT PRIMARY KEY, value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fail2ban_bans (
    packed BLOB NOT NULL, ts INTEGER NOT NULL, hits INTEGER NOT NULL,
    PRIMARY KEY(packed, ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fail2ban_bans_time ON fail2ban_bans(ts);
"""
for table in ("hourly", "daily"):
    SCHEMA += f"""
    CREATE TABLE IF NOT EXISTS {table} (
        bucket INTEGER NOT NULL, service TEXT NOT NULL, site_role TEXT NOT NULL,
        status_class TEXT NOT NULL, reason TEXT NOT NULL, country TEXT NOT NULL,
        hits INTEGER NOT NULL, blocked INTEGER NOT NULL,
        PRIMARY KEY(bucket, service, site_role, status_class, reason, country)
    ) WITHOUT ROWID;
    """


@dataclass(frozen=True, slots=True)
class Event:
    ts: int
    ip: str
    source: str
    service: str
    site_role: str = "other"
    method: str = "OTHER"
    status: int = 0
    reason: str = "none"
    country: str = "--"
    blocked: bool = False

    @property
    def status_class(self):
        return f"{self.status // 100}xx" if self.status else "other"


@dataclass(frozen=True, slots=True)
class Cursor:
    stream: str
    device: int
    inode: int
    offset: int
    fingerprint: str


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def mitigation(reason):
    return {
        "guard": "444", "geo": "451", "auth": "401-403", "reality_probe": "reality",
        "auth_failed": "ssh-portscan", "ssh_probe": "ssh-portscan", "port_scan": "ssh-portscan",
    }.get(reason, "other")


def address(value):
    if "%" in value:
        raise ValueError("scoped addresses are unsupported")
    addr = ipaddress.ip_address(value)
    return getattr(addr, "ipv4_mapped", None) or addr


def network(value, *, strict=True):
    if "/" not in value:
        return ipaddress.ip_network(address(value))
    if "%" in value:
        raise ValueError("scoped networks are unsupported")
    net = ipaddress.ip_network(value, strict=strict)
    if net.version == 6 and net.subnet_of(ipaddress.ip_network("::ffff:0:0/96")):
        return ipaddress.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96))
    return net


def whitelist_matcher(values):
    families = {4: [], 6: []}
    for value in values:
        net = network(value)
        families[net.version].append(net)
    ranges = {
        version: sorted((net.network_address.packed, net.broadcast_address.packed)
                        for net in ipaddress.collapse_addresses(nets))
        for version, nets in families.items()
    }
    by_size = {size: (tuple(start for start, _ in ranges[version]), tuple(end for _, end in ranges[version]))
               for size, version in ((4, 4), (16, 6))}

    def matches(packed):
        starts, ends = by_size[len(packed)]
        index = bisect_right(starts, packed) - 1
        return index >= 0 and packed <= ends[index]

    return matches


def private_file(path, *, create=True):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise PermissionError(f"expected a private file owned by the service: {path}")
        if stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def private_wal_files(path):
    for suffix in ("-wal", "-shm"):
        with suppress(FileNotFoundError):
            private_file(path.with_name(path.name + suffix), create=False)


def database_usage(path):
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            attrs = Path(str(path) + suffix).lstat()
            if stat.S_ISREG(attrs.st_mode):
                total += attrs.st_size
        except FileNotFoundError:
            pass
    return total


def quota_check(used, *, soft_limit=8 * GIB, hard_limit=10 * GIB):
    return {"id": "storage", "state": "warn" if used >= soft_limit else "pass",
            "db_bytes": used, "quota_bytes": hard_limit}


def serialized(method):
    @wraps(method)
    def call(self, *args, **kwargs):
        with self.lock:
            return method(self, *args, **kwargs)
    return call


class Store:
    def __init__(self, path=DEFAULT_DB, *, soft_limit=8 * GIB, hard_limit=10 * GIB,
                 audit_key=None, clock=time.time):
        if not 0 < soft_limit < hard_limit:
            raise ValueError("invalid storage watermarks")
        self.path = Path(path)
        self.soft_limit, self.hard_limit = soft_limit, hard_limit
        self.audit_key = audit_key
        self.audit_pin = self.path.with_suffix(self.path.suffix + ".head")
        self.audit_lock = self.path.with_suffix(self.path.suffix + ".lock")
        self.clock = clock
        self.lock = RLock()
        private_file(self.path)
        private_wal_files(self.path)
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA auto_vacuum=INCREMENTAL")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.execute("PRAGMA wal_autocheckpoint=256")
            self.db.execute("PRAGMA journal_size_limit=0")
            self.db.executescript(SCHEMA)
            page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
            pages = self.db.execute("PRAGMA page_count").fetchone()[0]
            reserve = min(hard_limit // 4, 2 * 1024 ** 2)
            self.db.execute(f"PRAGMA max_page_count={max(pages, (hard_limit - reserve) // page_size)}")
            private_wal_files(self.path)
        except Exception:
            self.db.close()
            raise

    @serialized
    def close(self):
        self.db.close()

    def _rows(self, sql, args=()):
        with closing(self.db.execute(sql, args)) as cursor:
            return [dict(row) for row in cursor]

    @serialized
    def cursor(self, stream, device, inode):
        row = self.db.execute(
            "SELECT offset,fingerprint FROM cursors WHERE stream=? AND device=? AND inode=?",
            (stream, device, inode),
        ).fetchone()
        return Cursor(stream, device, inode, *row) if row else None

    @serialized
    def stream_cursors(self, stream):
        return [Cursor(*row) for row in self.db.execute(
            "SELECT stream,device,inode,offset,fingerprint FROM cursors WHERE stream=? ORDER BY offset DESC LIMIT 16",
            (stream,),
        )]

    @serialized
    def unparsed_npm_lines(self):
        row = self.db.execute("SELECT value FROM event_state WHERE name='unparsed_npm_lines'").fetchone()
        return row[0] if row else 0

    @serialized
    def clear_unparsed_npm_lines(self):
        with self.db:
            self.db.execute("""INSERT INTO event_state VALUES ('unparsed_npm_lines',0)
                               ON CONFLICT(name) DO UPDATE SET value=0""")

    @serialized
    def publish_collector_status(self, publish):
        # Order status publications across the daemon and local CLI with counter writes.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            return publish(self.unparsed_npm_lines())

    @serialized
    def ingest(self, events, cursors=(), *, unparsed_npm_lines=0):
        now = int(self.clock())
        recent = []
        pulses = {}
        subnets = Counter()
        bans = Counter()
        rollups = {"hourly": Counter(), "daily": Counter()}
        denied = {"hourly": Counter(), "daily": Counter()}
        for event in events:
            addr = address(event.ip)
            pulse = event.ts // 10 * 10
            dims = tuple(getattr(event, k) for k in DIMENSIONS)
            if event.blocked and event.status != 451 and addr.version == 4 and event.ts >= now - 90 * DAY:
                subnets[(event.ts // DAY * DAY, addr.packed[:3], mitigation(event.reason))] += 1
            if event.ts >= now - 90 * DAY and event.service == "fail2ban" and event.reason == "ban" and event.blocked:
                bans[(addr.packed, event.ts)] += 1
            for table, span, days in (("hourly", 3600, 30), ("daily", DAY, 90)):
                if event.ts >= now - days * DAY:
                    key = (event.ts // span * span, *dims)
                    rollups[table][key] += 1
                    denied[table][key] += event.blocked
            if event.ts < now - 30 * DAY:
                continue
            recent.append(event)
            key = (pulse, str(addr), event.service, event.site_role, event.status, event.reason)
            row = pulses.get(key)
            if row is None:
                pulses[key] = [
                    pulse, event.ts, event.ts, str(addr), addr.packed, event.source, event.service,
                    event.site_role, event.method, event.status, event.status_class, event.reason,
                    event.country, event.blocked, 1,
                ]
            else:
                row[1] = min(row[1], event.ts)
                row[2] = max(row[2], event.ts)
                row[14] += 1
        if self.usage() >= self.soft_limit:
            self.maintain()
        if self.usage() >= self.hard_limit:
            raise sqlite3.OperationalError("Shield storage hard limit reached")
        with self.db:
            self._initialize_subnets(now)
            self._initialize_fail2ban_bans(now)
            self.db.executemany(
                """INSERT INTO events
                   (pulse,first_seen,last_seen,ip,packed,source,service,site_role,method,status,
                    status_class,reason,country,blocked,hits) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(pulse,ip,service,site_role,status,reason) DO UPDATE SET
                     first_seen=min(first_seen,excluded.first_seen),
                     last_seen=max(last_seen,excluded.last_seen), hits=hits+excluded.hits""",
                pulses.values(),
            )
            for table, counts in rollups.items():
                self.db.executemany(
                    f"""INSERT INTO {table} VALUES (?,?,?,?,?,?,?,?)
                        ON CONFLICT DO UPDATE SET hits=hits+excluded.hits,
                        blocked=blocked+excluded.blocked""",
                    [(*k, count, denied[table][k]) for k, count in counts.items()],
                )
            self.db.executemany(
                "INSERT INTO subnet_daily VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET hits=hits+excluded.hits",
                [(*key, count) for key, count in subnets.items()],
            )
            self.db.executemany(
                "INSERT INTO fail2ban_bans VALUES (?,?,?) ON CONFLICT DO UPDATE SET hits=hits+excluded.hits",
                [(*key, count) for key, count in bans.items()],
            )
            self.db.executemany(
                """INSERT INTO cursors VALUES (?,?,?,?,?,?)
                   ON CONFLICT(stream,device,inode) DO UPDATE SET offset=excluded.offset,
                   fingerprint=excluded.fingerprint,updated=excluded.updated""",
                [(c.stream, c.device, c.inode, c.offset, c.fingerprint, now) for c in cursors],
            )
            if unparsed_npm_lines:
                self.db.execute(
                    """INSERT INTO event_state VALUES ('unparsed_npm_lines',?)
                       ON CONFLICT(name) DO UPDATE SET value=value+excluded.value""",
                    (unparsed_npm_lines,),
                )
            if self.usage() >= self.hard_limit:
                raise sqlite3.OperationalError("Shield storage hard limit reached")
        if self.usage() >= self.soft_limit:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        return recent

    def _initialize_subnets(self, now):
        # Stage 1 retained source detail for 30 days. Backfill once before ingesting
        # more events, in the same transaction as the rollup and cursor updates.
        if self.db.execute(
            "INSERT OR IGNORE INTO event_state VALUES ('subnet_since',?)", (now - 30 * DAY,)
        ).rowcount:
            self.db.create_function("mitigation", 1, mitigation, deterministic=True)
            self.db.execute(
                """INSERT INTO subnet_daily
                   SELECT pulse / ? * ?, substr(packed,1,3), mitigation(reason), sum(hits)
                   FROM events WHERE last_seen>=? AND blocked=1 AND status!=451 AND length(packed)=4
                   GROUP BY 1,2,3""",
                (DAY, DAY, now - 30 * DAY),
            )

    def usage(self):
        return database_usage(self.path)

    def _initialize_fail2ban_bans(self, now):
        if self.db.execute("INSERT OR IGNORE INTO event_state VALUES ('fail2ban_bans_since',?)", (now,)).rowcount:
            self.db.execute(
                """INSERT INTO fail2ban_bans
                   SELECT packed,last_seen,sum(hits) FROM events
                   WHERE service='fail2ban' AND reason='ban' AND blocked=1 AND last_seen>=?
                   GROUP BY packed,last_seen""",
                (now - 90 * DAY,),
            )

    @serialized
    def fail2ban_priors(self, target):
        net = network(target)
        if net.num_addresses != 1:
            raise ValueError("expected one IP address")
        now = int(self.clock())
        with self.db:
            self._initialize_fail2ban_bans(now)
        return self.db.execute(
            "SELECT coalesce(sum(hits),0) FROM fail2ban_bans WHERE packed=? AND ts BETWEEN ? AND ?",
            (net.network_address.packed, now - 90 * DAY, now),
        ).fetchone()[0]

    @serialized
    def maintain(self, *, batch=1000, batches=16):
        now = int(self.clock())
        if batch < 1 or batches < 1:
            raise ValueError("invalid cleanup batch")
        with self.db:
            self._initialize_fail2ban_bans(now)
            self.db.execute("DELETE FROM fail2ban_bans WHERE ts<?", (now - 90 * DAY,))
        for _ in range(batches):
            with self.db:
                removed = self.db.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE last_seen<? ORDER BY last_seen LIMIT ?)",
                    (now - 30 * DAY, batch),
                ).rowcount
            if removed < batch:
                break
        with self.db:
            for table, days, span in (("hourly", 30, 3600), ("daily", 90, DAY), ("subnet_daily", 90, DAY)):
                self.db.execute(f"DELETE FROM {table} WHERE bucket<?", ((now - days * DAY) // span * span,))
            self.db.execute("DELETE FROM operation_history WHERE ts<?", (now - 90 * DAY,))
            # A rotation can be revisited until its file disappears, even if its contents are old.
            self.db.execute("DELETE FROM cursors WHERE updated<?", (now - 180 * DAY,))
        self.db.execute(f"PRAGMA incremental_vacuum({min(batch, 1000)})")
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        return self.usage()

    @serialized
    def analytics(self, *, start=None, end=None, interval="hour", group="service", limit=1000):
        if interval not in ("hour", "day") or group not in (*DIMENSIONS, "total"):
            raise ValueError("invalid analytics interval or dimension")
        span, table = (3600, "hourly") if interval == "hour" else (DAY, "daily")
        end = int(self.clock()) + 1 if end is None else end
        start = end - (30 if interval == "hour" else 90) * DAY if start is None else start
        if start >= end:
            raise ValueError("invalid time window")
        field = "'all'" if group == "total" else group
        return self._rows(
            f"""SELECT bucket,{field} AS dimension,sum(hits) AS hits,sum(blocked) AS blocked
                FROM {table} WHERE bucket>=? AND bucket<?
                GROUP BY bucket,dimension ORDER BY bucket DESC,dimension LIMIT ?""",
            (start // span * span, end, page_limit(limit, 5000)),
        )

    @serialized
    def search(self, *, ip=None, service=None, status=None, blocked=None,
               start=None, end=None, limit=100, before=None, whitelist_nets=None,
               hide_local=False, sui_net_ip=None):
        where, args = [], []
        if whitelist_nets is not None:
            where.append("shield_whitelisted(packed)" if whitelist_nets else "0")
        if hide_local:
            where.append("""NOT (blocked=0 AND
                ((status IN (200,204,304) AND reason='none') OR (status=0 AND reason IN ('none','accepted')))
                AND (ip IN ('127.0.0.1','::1',?) OR service='vpskit-shield'))""")
            args.append(sui_net_ip or "")
        if ip is not None:
            net = network(ip, strict=False)
            where.extend(("length(packed)=?", "packed BETWEEN ? AND ?"))
            args.extend((len(net.network_address.packed), net.network_address.packed, net.broadcast_address.packed))
        if service is not None:
            where.append("service=?")
            args.append(service)
        if status is not None:
            where.append("status_class=?" if status in ("1xx", "2xx", "3xx", "4xx", "5xx", "other") else "status=?")
            args.append(status)
        if blocked is not None:
            where.append("blocked=?")
            args.append(int(blocked))
        if start is not None:
            where.append("last_seen>=?")
            args.append(start)
        if end is not None:
            where.append("first_seen<?")
            args.append(end)
        if before is not None:
            where.append("(last_seen,id)<(?,?)")
            args.extend(before)
        n = page_limit(limit, 500)
        args.append(n + 1)
        fields = ("id,first_seen,last_seen,ip,source,service,site_role,method,status,"
                  "status_class,reason,country,blocked,hits")
        if whitelist_nets:
            self.db.create_function("shield_whitelisted", 1, whitelist_matcher(whitelist_nets), deterministic=True)
        try:
            rows = self._rows(
                f"SELECT {fields} FROM events WHERE {' AND '.join(where) or '1'} ORDER BY last_seen DESC,id DESC LIMIT ?",
                args,
            )
        finally:
            if whitelist_nets:
                self.db.create_function("shield_whitelisted", 1, None)
        if whitelist_nets:
            for row in rows:
                row["whitelisted"] = True
        cursor = [rows[n - 1][key] for key in ("last_seen", "id")] if len(rows) > n else None
        return {"items": rows[:n], "next": cursor}

    @serialized
    def overview(self, *, window="90d"):
        if window not in WINDOWS:
            raise ValueError("invalid overview window")
        now = int(self.clock())
        span, buckets = WINDOWS[window]
        start = now // span * span - (buckets - 1) * span
        table = "hourly" if span == 3600 else "daily"
        counts = self._rows(
            f"""SELECT bucket,reason,sum(hits) AS hits,sum(blocked) AS blocked FROM {table}
                WHERE bucket BETWEEN ? AND ? GROUP BY bucket,reason""",
            (start, now),
        )
        activity, blocked, categories = Counter(), Counter(), Counter()
        for item in counts:
            activity[item["bucket"]] += item["hits"]
            blocked[item["bucket"]] += item["blocked"]
            categories[mitigation(item["reason"])] += item["blocked"]
        total, denied = activity.total(), blocked.total()
        if span == 3600:
            self.db.create_function("mitigation", 1, mitigation, deterministic=True)
            subnet_counts = """SELECT substr(packed,1,3) AS prefix, mitigation(reason) AS category,
                               sum(hits) AS hits FROM events
                               WHERE last_seen BETWEEN ? AND ? AND blocked=1 AND status!=451 AND length(packed)=4
                               GROUP BY 1,2"""
        else:
            with self.db:
                self._initialize_subnets(now)
            subnet_counts = """SELECT prefix,category,sum(hits) AS hits FROM subnet_daily
                               WHERE bucket BETWEEN ? AND ? GROUP BY 1,2"""
        top = self._rows(
            f"""WITH counts AS ({subnet_counts}), ranked AS (
                SELECT prefix,category,sum(hits) OVER (PARTITION BY prefix) AS hits,
                       row_number() OVER (PARTITION BY prefix ORDER BY hits DESC,category) AS rank
                FROM counts)
                SELECT prefix,category,hits FROM ranked WHERE rank=1 ORDER BY hits DESC,prefix LIMIT 8""",
            (start, now),
        )
        for item in top:
            item["cidr"] = ".".join(map(str, (*item.pop("prefix"), 0))) + "/24"
        bytes_used = self.usage()
        row = self.db.execute(
            "SELECT coalesce(sum(hits),0),coalesce(sum(blocked),0) FROM daily WHERE bucket>=?",
            ((now - 90 * DAY) // DAY * DAY,),
        ).fetchone()
        return {
            "window": window, "start": start, "end": now, "db_bytes": bytes_used, "quota_bytes": self.hard_limit,
            "blocked_total": denied, "allowed_total": total - denied, "total_requests": total,
            "trend": [{"bucket": ts, "hits": activity[ts], "blocked": blocked[ts]}
                      for ts in range(start, now + 1, span)],
            "top_subnets": top,
            "mitigation_share": [{"category": key, "hits": categories[key],
                                  "share": categories[key] / denied if denied else 0} for key in MITIGATIONS],
            "hits_90d": row[0], "blocked_90d": row[1], "bytes": bytes_used,
        }

    @serialized
    def top(self, *, group="service", days=30, limit=20):
        now = int(self.clock())
        if group == "ip":
            if not 1 <= days <= 30:
                raise ValueError("source IP details cover at most 30 days")
            return self._rows(
                """SELECT ip AS dimension,sum(hits) AS hits,sum(blocked * hits) AS blocked
                   FROM events WHERE last_seen>=? GROUP BY ip ORDER BY hits DESC,ip LIMIT ?""",
                (now - days * DAY, page_limit(limit, 100)),
            )
        if group not in DIMENSIONS or not 1 <= days <= 90:
            raise ValueError("invalid group or days")
        return self._rows(
            f"""SELECT {group} AS dimension,sum(hits) AS hits,sum(blocked) AS blocked
                FROM daily WHERE bucket>=? GROUP BY dimension ORDER BY hits DESC,dimension LIMIT ?""",
            ((now // DAY - days + 1) * DAY, page_limit(limit, 100)),
        )

    @serialized
    def history(self, *, target=None, limit=100):
        return self._rows(
            "SELECT * FROM operation_history WHERE (? IS NULL OR target=?) ORDER BY id DESC LIMIT ?",
            (target, target, page_limit(limit, 500)),
        )

    @serialized
    def priors(self, target):
        return dict(self.db.execute(
            """SELECT action,count(*) FROM operation_history
               WHERE target=? AND result='applied' AND ts>=? GROUP BY action""",
            (target, int(self.clock()) - 90 * DAY),
        ))

    @serialized
    def audit_list(self):
        rows = self._rows(
            """SELECT a.id,a.ts,a.payload,h.id AS operation
               FROM audit_log a LEFT JOIN operation_history h ON h.audit_id=a.id
               WHERE a.ts>=? ORDER BY a.id DESC LIMIT 50""",
            (int(self.clock()) - 180 * DAY,),
        )
        result = []
        for row in rows:
            data = json.loads(row.pop("payload"))
            row.update(operation=data.get("operation") or row["operation"],
                       action=data["action"], result=data["result"])
            result.append(row)
        return result

    def _sign(self, row_id, ts, previous, payload):
        if not self.audit_key or len(self.audit_key) < 32:
            raise ValueError("missing audit signing key")
        body = canonical([row_id, ts, previous, payload]).encode()
        return hmac.new(self.audit_key, body, hashlib.sha256).hexdigest()

    def _audit_position(self, name):
        row = self.db.execute("SELECT id,hash FROM audit_state WHERE name=?", (name,)).fetchone()
        return tuple(row) if row else (0, EMPTY_HASH)

    @contextmanager
    def _audit_guard(self):
        private_file(self.audit_lock)
        with self.audit_lock.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def _pin_signature(self, body, *, legacy=False):
        context = b"head\0" if legacy else b"retention\0"
        return hmac.new(self.audit_key, context + canonical(body).encode(), hashlib.sha256).hexdigest()

    def _read_pin(self):
        try:
            *body, signature = json.loads(self.audit_pin.read_bytes())
        except FileNotFoundError:
            return (0, EMPTY_HASH), {(0, EMPTY_HASH)}
        legacy = len(body) == 2
        if not hmac.compare_digest(signature, self._pin_signature(body, legacy=legacy)):
            raise ValueError("invalid audit head checkpoint")
        if legacy:
            # Old pins attest the head only. An unpruned chain can still be
            # verified from genesis, but a prior trim has no trusted boundary.
            return tuple(body), {(0, EMPTY_HASH)}
        head, anchor, pending = body
        anchors = {tuple(anchor)}
        if pending is not None:
            anchors.add(tuple(pending))
        return tuple(head), anchors

    def _pin(self, head, anchor, *, pending=None):
        body = [head, anchor, pending]
        with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as handle:
            try:
                handle.write(canonical([*body, self._pin_signature(body)]).encode())
                handle.flush()
                os.fsync(handle.fileno())
                os.replace(handle.name, self.audit_pin)
                directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                Path(handle.name).unlink(missing_ok=True)

    @serialized
    def record_operation(self, action, target, actor, result, *, operation=None, details=None):
        """Commit the audit entry before publishing the operation history in the same transaction."""
        with self._audit_guard():
            op_id, head, anchor = self._append(action, target, actor, result, operation, details)
            self._pin(head, anchor)
            return op_id

    def _append(self, action, target, actor, result, operation, details):
        ts = int(self.clock())
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not self._verify_chain():
                raise sqlite3.DatabaseError("audit verification failed")
            anchor = self._audit_position("anchor")
            head_id, previous = self._audit_position("head")
            payload = canonical(dict(action=action, target=target, actor=actor, result=result,
                                     operation=operation, details=details))
            row_id = head_id + 1
            digest = self._sign(row_id, ts, previous, payload)
            self.db.execute("INSERT INTO audit_log VALUES (?,?,?,?,?)", (row_id, ts, payload, previous, digest))
            self.db.execute(
                "INSERT INTO audit_state VALUES ('head',?,?) ON CONFLICT(name) DO UPDATE SET id=excluded.id,hash=excluded.hash",
                (row_id, digest),
            )
            if operation is None:
                operation = self.db.execute(
                    "INSERT INTO operation_history(ts,action,target,actor,result,audit_id) VALUES (?,?,?,?,?,?)",
                    (ts, action, target, actor, result, row_id),
                ).lastrowid
            else:
                updated = self.db.execute(
                    "UPDATE operation_history SET result=? WHERE id=? AND result='pending'",
                    (result, operation),
                )
                if updated.rowcount != 1:
                    raise sqlite3.DatabaseError("operation history mismatch")
        return operation, (row_id, digest), anchor

    @serialized
    def verify_audit_chain(self):
        with self._audit_guard(), self.db:
            self.db.execute("BEGIN")
            return self._verify_chain()

    def _verify_chain(self):
        if not self.audit_key or len(self.audit_key) < 32:
            raise ValueError("missing audit signing key")
        try:
            pin, anchors = self._read_pin()
        except (ValueError, TypeError):
            return False
        row_id, previous = self._audit_position("anchor")
        if (row_id, previous) not in anchors:
            return False
        pinned = pin == (0, EMPTY_HASH) or pin == (row_id, previous)
        with closing(self.db.execute("SELECT * FROM audit_log ORDER BY id")) as rows:
            for row in rows:
                row_id += 1
                if row["id"] != row_id or row["prev_hash"] != previous:
                    return False
                expected = self._sign(row_id, row["ts"], previous, row["payload"])
                if not hmac.compare_digest(expected, row["entry_hash"]):
                    return False
                previous = expected
                pinned |= pin == (row_id, previous)
        return pinned and (row_id, previous) == self._audit_position("head")

    @serialized
    def expire_audit(self, *, batch=1000):
        cutoff = int(self.clock()) - 180 * DAY
        with self._audit_guard():
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                if not self._verify_chain():
                    raise sqlite3.DatabaseError("audit chain verification failed")
                first_live = self.db.execute("SELECT min(id) FROM audit_log WHERE ts>=?", (cutoff,)).fetchone()[0]
                last = self.db.execute(
                    "SELECT id,entry_hash FROM audit_log WHERE (? IS NULL OR id<?) ORDER BY id LIMIT 1 OFFSET ?",
                    (first_live, first_live, page_limit(batch, 1000) - 1),
                ).fetchone()
                if last is None:
                    last = self.db.execute(
                        "SELECT id,entry_hash FROM audit_log WHERE (? IS NULL OR id<?) ORDER BY id DESC LIMIT 1",
                        (first_live, first_live),
                    ).fetchone()
                if last is None:
                    return False
                head, anchor = self._audit_position("head"), tuple(last)
                # Authorize both sides of the SQLite commit before deleting rows.
                self._pin(head, self._audit_position("anchor"), pending=anchor)
                self.db.execute(
                    "INSERT INTO audit_state VALUES ('anchor',?,?) ON CONFLICT(name) DO UPDATE SET id=excluded.id,hash=excluded.hash",
                    anchor,
                )
                self.db.execute("DELETE FROM audit_log WHERE id<=?", (last["id"],))
            self._pin(head, anchor)
            return True

    @serialized
    def maintain_ledger(self):
        if self.verify_audit_chain():
            self.expire_audit()
            self.maintain()


def page_limit(value, maximum):
    if type(value) != int or not 1 <= value <= maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")
    return value
