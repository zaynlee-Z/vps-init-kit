"""Offline validation of the Shield backend, web release, and toolbox integration."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager, closing
import configparser
from datetime import datetime, timezone
import fcntl
import gzip
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from xml.etree import ElementTree
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import edge_cli
import edge_policy
import edge_runtime as edge_runtime
import host_manifest
import live_inbound
import shield_cli
import shield_lifecycle as lifecycle
from edge_access_log import LEGACY_FORMAT, SERVICE_FORMAT, NPM_ACCESS_LOG, parse_access_log
from shield_auth import Auth, AuthError, Locked, new_seed, otpauth_uri, totp, totp_counter
from shield_broker import MAX_LIVE_STREAMS, Broker, BrokerClient, RPCError, compliance, stack_inventory
from shield_collector import Broadcast, Collector, FileSource, JournalSource, parse_event
from shield_geo import CountryDB, CountryLookup, MARKER
from shield_http import HTTPServer, SECURITY
from shield_lifecycle import UNITS, WEB_ROOT, install, stop
from shield_qr import SIZE, codewords, product, qr_matrix, svg_qr, terminal_qr
from shield_store import DAY, GIB, Cursor, Event, Store, canonical

PEER = "45.141.233.18"
SEED = b"12345678901234567890"
PASSWORD = "12345678"
KEY = b"a" * 32


class ShieldHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.inline = []
        self.script = False

    def handle_starttag(self, tag, values):
        attrs = dict(values)
        self.tags.append((tag, attrs))
        if tag == "style" or any(key == "style" or key.startswith("on") for key in attrs):
            self.inline.append(tag)
        if tag == "script":
            self.script = True
            if not attrs.get("src"):
                self.inline.append(tag)

    def handle_endtag(self, tag):
        if tag == "script":
            self.script = False

    def handle_data(self, data):
        if self.script and data.strip():
            self.inline.append("script body")


class Clock:
    def __init__(self):
        self.now = 1780646400

    def __call__(self):
        return self.now


class Workspace:
    def setup_workspace(self):
        temp = tempfile.TemporaryDirectory(prefix="shield-", dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.clock = Clock()


async def inline_thread(fn, /, *args, **kwargs):
    # Restricted runners can deny the event loop's cross-thread socket wakeup.
    return fn(*args, **kwargs)


class MemoryWriter:
    """Exercise complete framed RPC and HTTP handlers when Unix I/O is restricted."""

    def __init__(self, reader):
        self.reader, self.closed = reader, False

    def get_extra_info(self, name):
        return self if name == "socket" else None

    def getsockopt(self, level, option, size):
        assert (level, option, size) == (socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        return struct.pack("3i", os.getpid(), os.geteuid(), os.getegid())

    def write(self, message):
        self.reader.feed_data(message)

    async def drain(self):
        pass

    def is_closing(self):
        return self.closed

    def close(self):
        if not self.closed:
            self.closed = True
            self.reader.feed_eof()

    async def wait_closed(self):
        pass


class StorageTests(Workspace, unittest.TestCase):
    def setUp(self):
        self.setup_workspace()
        self.store = Store(self.root / "test.sqlite", audit_key=KEY, clock=self.clock)
        self.addCleanup(self.store.close)

    def event(self, ago=0, **kwargs):
        return Event(self.clock() - ago, kwargs.pop("ip", PEER), "npm",
                     kwargs.pop("service", "cpa-api"), "api", **kwargs)

    def test_fail2ban_priors_backfill_pulses_and_survive_access_retention(self):
        def event(days, reason="ban", blocked=True):
            return Event(self.clock() - days * DAY, PEER, "fail2ban", "fail2ban", reason=reason, blocked=blocked)

        self.store.ingest([event(8), event(8), event(32), event(2, "unban", False),
                           event(4, "found", False), event(1, "restore_ban"), event(91)])
        self.assertEqual(self.store.fail2ban_priors(PEER), 3)
        with self.store.db:
            # A pre-upgrade database has the access records and no Fail2ban retention marker.
            self.store.db.execute("DELETE FROM fail2ban_bans")
            self.store.db.execute("DELETE FROM event_state WHERE name='fail2ban_bans_since'")
        self.assertEqual(self.store.fail2ban_priors(f"{PEER}/32"), 2)
        self.assertEqual(self.store.fail2ban_priors(PEER), 2)
        self.clock.now += 30 * DAY
        self.store.maintain()
        self.assertEqual(self.store.fail2ban_priors(PEER), 2)
        self.clock.now += 53 * DAY
        self.store.maintain()
        self.assertEqual(self.store.fail2ban_priors(PEER), 0)

    def test_wal_ten_second_pulse_and_search_pagination(self):
        self.assertEqual(self.store.hard_limit, 10 * GIB)
        self.assertEqual(self.store.db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(self.store.db.execute("PRAGMA auto_vacuum").fetchone()[0], 2)
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.store.ingest([self.event(status=444, reason="guard", blocked=True, country="US")] * 200)
        self.clock.now += 9
        self.store.ingest([self.event(status=444, reason="guard", blocked=True, country="US"),
                           self.event(status=200, country="JP")])
        self.clock.now += 1
        self.store.ingest([self.event(status=444, reason="guard", blocked=True, country="US")])
        rows = self.store.search(ip="45.141.233.0/24", service="cpa-api", status="4xx", blocked=True, limit=1)
        self.assertEqual(rows["items"][0]["hits"], 1)
        self.assertEqual(self.store.search(before=rows["next"], status=444)["items"][0]["hits"], 201)
        self.assertEqual(self.store.search(ip="2001:db8::/32")["items"], [])
        self.assertEqual(self.store.overview()["hits_90d"], 203)
        analytics = self.store.analytics(group="country")
        self.assertEqual({row["dimension"]: row["hits"] for row in analytics}, {"US": 202, "JP": 1})

    def test_30_90_day_retention_and_historical_archive(self):
        self.store.ingest([self.event(29 * DAY), self.event(31 * DAY), self.event(89 * DAY), self.event(91 * DAY)])
        self.assertEqual(len(self.store.search()["items"]), 1)
        self.assertEqual(sum(row["hits"] for row in self.store.analytics(interval="day")), 3)
        self.clock.now += 2 * DAY
        self.store.maintain(batch=1)
        self.assertEqual(self.store.search()["items"], [])
        self.assertEqual(self.store.analytics(interval="hour"), [])
        self.assertEqual(self.store.top(days=90)[0]["hits"], 2)

    def test_quota_cleanup_and_atomic_failure(self):
        limited = Store(self.root / "quota.sqlite", soft_limit=220_000, hard_limit=550_000, clock=self.clock)
        self.addCleanup(limited.close)
        cursor = Cursor("log", 1, 2, 30, "fingerprint")
        self.store.db.execute("CREATE TRIGGER stop_cursor BEFORE INSERT ON cursors BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.ingest([self.event()], [cursor])
        self.assertIsNone(self.store.cursor("log", 1, 2))
        self.assertEqual(self.store.overview()["hits_90d"], 0)

        limited.ingest([self.event()] * 200, [cursor])
        self.clock.now += 32 * DAY
        self.assertEqual(limited.maintain(batch=1), limited.usage())
        self.assertEqual(limited.search()["items"], [])
        self.assertEqual(limited.overview()["hits_90d"], 200)
        self.assertEqual(limited.cursor("log", 1, 2), cursor)
        limited.hard_limit = limited.usage() - 1
        with self.assertRaisesRegex(sqlite3.OperationalError, "hard limit"):
            limited.ingest([self.event()], [Cursor("log", 1, 2, 60, "updated")])
        self.assertEqual(limited.cursor("log", 1, 2), cursor)

    def test_audit_chain_retention_pinning_and_tampering(self):
        for action in ("ban", "unban", "blacklist.add"):
            self.store.record_operation(action, PEER, "operator", "applied")
        self.assertEqual(self.store.priors(PEER), {"ban": 1, "unban": 1, "blacklist.add": 1})
        self.assertTrue(self.store.verify_audit_chain())
        self.clock.now += 179 * DAY
        self.store.record_operation("whitelist.add", PEER, "operator", "applied")
        self.clock.now += 2 * DAY
        self.assertTrue(self.store.expire_audit(batch=2))
        self.assertTrue(self.store.expire_audit())
        self.assertTrue(self.store.verify_audit_chain())
        self.store.maintain()
        self.assertEqual(self.store.priors(PEER), {"whitelist.add": 1})
        with self.store.db:
            self.store.db.execute("UPDATE audit_log SET payload='{}'")
        self.assertFalse(self.store.verify_audit_chain())
        with self.assertRaises(sqlite3.DatabaseError):
            self.store.record_operation("ban", PEER, "operator", "pending")
        with self.store.db:
            self.store.db.execute("DELETE FROM audit_log")
            self.store.db.execute("DELETE FROM audit_state")
        self.assertFalse(self.store.verify_audit_chain())

    def test_audit_retention_rejects_moving_the_anchor_to_a_valid_row(self):
        self.store.record_operation("ban", PEER, "operator", "applied")
        self.clock.now += 181 * DAY
        self.store.record_operation("unban", PEER, "operator", "applied")
        self.store.record_operation("ban", PEER, "operator", "applied")
        self.assertTrue(self.store.expire_audit())
        self.assertTrue(self.store.verify_audit_chain())
        with self.store.db:
            self.store.db.execute("UPDATE audit_state SET id=2,hash=(SELECT entry_hash FROM audit_log WHERE id=2) "
                                  "WHERE name='anchor'")
            self.store.db.execute("DELETE FROM audit_log WHERE id<=2")
        self.assertFalse(self.store.verify_audit_chain())

    def test_audit_append_pins_the_anchor_from_its_verified_transaction(self):
        self.store.record_operation("ban", PEER, "operator", "applied")
        append = self.store._append

        def tamper_after_append(*args):
            result = append(*args)
            with sqlite3.connect(self.store.path) as db:
                db.execute("INSERT INTO audit_state SELECT 'anchor',id,entry_hash FROM audit_log WHERE id=1")
                db.execute("DELETE FROM audit_log WHERE id=1")
            return result

        with patch.object(self.store, "_append", side_effect=tamper_after_append):
            self.store.record_operation("unban", PEER, "operator", "applied")
        self.assertFalse(self.store.verify_audit_chain())

    def test_audit_retention_pin_recovers_after_commit_and_authenticates_its_anchor(self):
        self.store.record_operation("ban", PEER, "operator", "applied")
        self.clock.now += 181 * DAY
        self.store.record_operation("unban", PEER, "operator", "applied")
        pin = self.store._pin

        def interrupted(head, anchor, *, pending=None):
            if pending is None:
                raise OSError("pin finalization interrupted")
            pin(head, anchor, pending=pending)

        with patch.object(self.store, "_pin", side_effect=interrupted), self.assertRaises(OSError):
            self.store.expire_audit()
        self.assertTrue(self.store.verify_audit_chain())
        self.store.record_operation("ban", PEER, "operator", "applied")
        self.assertTrue(self.store.verify_audit_chain())
        data = json.loads(self.store.audit_pin.read_bytes())
        data[1][0] += 1
        self.store.audit_pin.write_text(canonical(data))
        self.assertFalse(self.store.verify_audit_chain())

    def test_audit_legacy_unpruned_pin_is_upgraded_but_cannot_authorize_a_trim(self):
        self.store.record_operation("ban", PEER, "operator", "applied")
        head = self.store._audit_position("head")
        legacy = canonical([*head, self.store._pin_signature(head, legacy=True)])
        self.store.audit_pin.write_text(legacy)
        self.assertTrue(self.store.verify_audit_chain())
        self.store.record_operation("unban", PEER, "operator", "applied")
        self.assertNotEqual(self.store.audit_pin.read_text(), legacy)
        self.clock.now += 181 * DAY
        self.assertTrue(self.store.expire_audit())
        head = self.store._audit_position("head")
        self.store.audit_pin.write_text(canonical([*head, self.store._pin_signature(head, legacy=True)]))
        self.assertFalse(self.store.verify_audit_chain())

    def test_country_db_no_network_and_immutable_version_swap(self):
        def encode(value):
            if isinstance(value, str):
                data = value.encode()
                return bytes([64 | len(data)]) + data
            if isinstance(value, int):
                return bytes([0xc1, value])
            return bytes([0xe0 | len(value)]) + b"".join(encode(k) + encode(v) for k, v in value.items())

        path = self.root / "geo.mmdb"
        metadata = dict(node_count=1, record_size=24, ip_version=4, binary_format_major_version=2)
        path.write_bytes(b"\x00\x00\x11\x00\x00\x01" + b"\x00" * 16 +
                         encode({"country": {"iso_code": "JP"}}) + MARKER + encode(metadata))
        lookup = CountryLookup(path)
        self.addCleanup(lookup.close)
        self.assertEqual(lookup(PEER), "JP")
        self.assertIsNone(lookup("2001:4860::1"))
        replacement = path.with_name("new.mmdb")
        replacement.write_bytes(path.read_bytes().replace(b"JP", b"US"))
        replacement.replace(path)
        lookup.check_after = 0
        self.assertEqual(lookup(PEER), "US")
        sample_path = self.root / "sample.mmdb"
        sample_path.write_bytes(b"\x00\x00\x01\x00\x00\x11" + b"\x00" * 16 +
                                encode({"country": {"iso_code": "NZ"}}) + MARKER + encode(metadata))
        sample_db = CountryDB(sample_path)
        self.addCleanup(sample_db.close)
        self.assertEqual(sample_db.probe_address({"NZ"}, [ipaddress.ip_network("128.0.0.0/24")]),
                         ["128.0.1.0", "NZ"])
        self.assertIsNone(sample_db.probe_address({"US"}, []))


class AuthTests(Workspace, unittest.TestCase):
    def setUp(self):
        self.setup_workspace()
        self.path = self.root / "auth.sqlite"
        self.auth = Auth(self.path, clock=self.clock)
        self.addCleanup(self.auth.close)
        self.codes = self.auth.enroll(PASSWORD, SEED)
        self.identity = (PEER, "ssh-test")

    def login(self):
        return self.auth.login(PASSWORD, *self.identity)["challenge"]

    def factor(self):
        return self.auth.factor(self.login(), totp(SEED, self.clock()), *self.identity)

    def test_database_rejects_duplicate_enrollment_without_changing_credentials(self):
        with self.assertRaisesRegex(ValueError, "already enrolled"):
            self.auth.enroll("different-password", b"x" * 20)
        self.assertTrue(self.factor()["session"])
        self.assertEqual(self.auth.ssh_status()["recovery_remaining"], 8)

    def test_totp_rfc_replay_and_hashed_recovery(self):
        self.assertEqual(totp(SEED, 59), "287082")
        self.assertEqual(totp(SEED, 1111111109), "081804")
        self.assertEqual(totp_counter(SEED, totp(SEED, self.clock() - 30), self.clock()), self.clock() // 30 - 1)
        self.assertIsNone(totp_counter(SEED, totp(SEED, self.clock() - 60), self.clock()))
        old = self.factor()
        with self.assertRaises(AuthError):
            self.auth.factor(self.login(), totp(SEED, self.clock()), *self.identity)
        self.assertEqual(len(set(self.codes)), 8)
        recovery = self.auth.factor(self.login(), self.codes[0], *self.identity, recovery=True)
        with self.assertRaises(AuthError):
            self.auth.session(old["session"], *self.identity)
        with self.assertRaises(AuthError):
            self.auth.factor(self.login(), self.codes[0], *self.identity, recovery=True)
        self.assertEqual(self.auth.ssh_status()["recovery_remaining"], 7)
        with sqlite3.connect(self.path) as db:
            values = dict(db.execute("SELECT name,value FROM settings"))
            self.assertEqual(len(bytes.fromhex(values["salt"])), 16)
            self.assertNotEqual(values["password"], PASSWORD)
            self.assertNotIn(self.codes[0], [row[0] for row in db.execute("SELECT digest FROM recovery")])
        self.assertTrue(self.auth.session(recovery["session"], *self.identity)["authenticated"])
        self.assertNotIn("step_up", recovery)
        self.assertNotIn("step_up_expires", recovery)

    def test_session_limits_context_csrf_and_step_revocation(self):
        data = self.factor()
        token, csrf = data["session"], data["csrf"]
        with self.assertRaises(AuthError):
            self.auth.session(token, "1.1.1.1", self.identity[1])
        with self.assertRaises(AuthError):
            self.auth.session(token, PEER, "other")
        with self.assertRaises(AuthError):
            self.auth.step_up(token, *self.identity, csrf, totp(SEED, self.clock()))
        self.assertEqual(data["step_up_expires"], self.clock() + 300)
        self.assertTrue(self.auth.require_step(token, *self.identity, csrf, data["step_up"]))
        self.clock.now += 299
        self.assertTrue(self.auth.require_step(token, *self.identity, csrf, data["step_up"]))
        self.clock.now += 1
        with self.assertRaises(AuthError):
            self.auth.require_step(token, *self.identity, csrf, data["step_up"])
        with self.assertRaises(AuthError):
            self.auth.step_up(token, *self.identity, "x" * 43, totp(SEED, self.clock()))
        grant = self.auth.step_up(token, *self.identity, csrf, totp(SEED, self.clock()))
        self.assertEqual(grant["expires"], self.clock() + 300)
        self.clock.now += 299
        self.assertTrue(self.auth.require_step(token, *self.identity, csrf, grant["token"]))
        self.clock.now += 1
        with self.assertRaises(AuthError):
            self.auth.require_step(token, *self.identity, csrf, grant["token"])
        grant = self.auth.step_up(token, *self.identity, csrf, totp(SEED, self.clock()))
        self.auth.lock_step(token, *self.identity, csrf)
        with self.assertRaises(AuthError):
            self.auth.require_step(token, *self.identity, csrf, grant["token"])
        for _ in range(47):
            self.clock.now += 900
            self.auth.session(token, *self.identity)
        self.clock.now += 570
        with self.assertRaises(AuthError):
            self.auth.session(token, *self.identity)

    def test_ssh_recovery_lockout_password_2fa_and_idle_expiry(self):
        with self.assertRaisesRegex(ValueError, "at least 8"):
            self.auth.ssh_reset_password("short")
        for _ in range(5):
            with self.assertRaises(AuthError):
                self.auth.login("bad-password", *self.identity)
        with self.assertRaises(Locked):
            self.login()
        self.auth.ssh_unlock(PEER)
        old = self.factor()
        self.auth.ssh_reset_password("new-password")
        with self.assertRaises(AuthError):
            self.auth.session(old["session"], *self.identity)
        seed = new_seed()
        self.assertEqual(len(self.auth.ssh_reset_2fa(seed)), 8)
        challenge = self.auth.login("new-password", *self.identity)["challenge"]
        fresh = self.auth.factor(challenge, totp(seed, self.clock()), *self.identity)
        self.clock.now += 1800
        with self.assertRaises(AuthError):
            self.auth.session(fresh["session"], *self.identity)
        self.clock.now += 30
        challenge = self.auth.login("new-password", *self.identity)["challenge"]
        fresh = self.auth.factor(challenge, totp(seed, self.clock()), *self.identity)
        self.auth.ssh_revoke_sessions()
        with self.assertRaises(AuthError):
            self.auth.session(fresh["session"], *self.identity)

    def test_qr_codewords_and_renderers(self):
        uri = otpauth_uri(SEED, "shield-admin")
        words = codewords(uri.encode())
        self.assertEqual(len(words), 172)
        for block in (words[::2], words[1::2]):
            root = 1
            for _ in range(18):
                syndrome = 0
                for word in block:
                    syndrome = product(syndrome, root) ^ word
                self.assertEqual(syndrome, 0)
                root = product(root, 2)
        matrix = qr_matrix(uri)
        self.assertEqual((len(matrix), len(matrix[0])), (SIZE, SIZE))
        self.assertTrue(all(type(v) is bool for row in matrix for v in row))
        self.assertTrue(matrix[SIZE - 8][8])
        self.assertIn("▀", terminal_qr(uri))
        self.assertIn('viewBox="0 0 49 49"', svg_qr(uri))
        self.assertNotIn(SEED.decode(), svg_qr(uri))


def access_line(ts, *, service="cpa-api", code=200):
    when = datetime.fromtimestamp(ts, timezone.utc).isoformat()
    field = f" service={service}" if service is not None else ""
    return f"[{when}] peer={PEER} site=api{field} method=GET reason=none status={code:03d}\n"


class LiveInboundTests(unittest.TestCase):
    def test_npm_service_is_structured_without_changing_the_summary(self):
        for service in ("komari", "vaultwarden", "vpskit-shield", "cpa-api", "fallback", None):
            with self.subTest(service=service):
                event = live_inbound.format_event("npm", access_line(Clock().now, service=service))
                expected = service or "unknown"
                self.assertEqual(event.service, expected)
                self.assertEqual(event.summary, f"site=api service={expected} method=GET reason=none")
        for message, badge in (("[error] upstream timed out", "ERR "),
                               ("[info] handshake rejected while SSL handshaking", "TLS ")):
            with self.subTest(badge=badge):
                event = live_inbound.format_event("npm", f"2026/06/05 12:00:00 {message}, client: {PEER}")
                self.assertEqual((event.badge, event.service), (badge, ""))


class CollectorTests(Workspace, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.setup_workspace()
        worker = patch("asyncio.to_thread", inline_thread)
        worker.start()
        self.addCleanup(worker.stop)
        self.store = Store(self.root / "test.sqlite", clock=self.clock)
        self.addCleanup(self.store.close)
        self.path = self.root / "access.log"
        self.broadcast = Broadcast()
        self.collector = Collector(self.store, [FileSource("npm", self.path)], self.broadcast)

    async def test_client_close_is_ingested_without_a_coverage_gap(self):
        line = access_line(self.clock(), code=0)
        self.assertEqual(parse_access_log(line).status, 0)
        for source in ("npm", "npm-fallback"):
            event = parse_event(source, line)
            self.assertEqual((event.status, event.reason, event.blocked), (0, "client_close", False))
        event = parse_event("npm", line.replace("reason=none", "reason=guard"))
        self.assertEqual((event.status, event.reason, event.blocked), (0, "guard", False))
        self.path.write_text(line)
        self.assertEqual(await self.collector.poll(), 1)
        self.assertEqual(self.store.unparsed_npm_lines(), 0)
        self.assertNotIn("unparsed_npm_lines", self.collector.collector_gaps)
        stored, = self.store.search()["items"]
        self.assertEqual((stored["status"], stored["reason"], stored["blocked"]), (0, "client_close", 0))
        live = live_inbound.format_event("npm", line)
        self.assertEqual((live.badge.strip(), live.is_deny), ("000", False))

    async def test_rotation_restart_copytruncate_and_sse_event_order(self):
        record = access_line(self.clock())
        old_format = access_line(self.clock(), service=None)
        self.path.write_text(record)
        with self.broadcast.subscribe() as subscriber:
            self.assertEqual(await self.collector.poll(), 1)
            self.assertEqual((await subscriber.get())["service"], "cpa-api")
        one = self.path.with_name("access.log.1")
        self.path.rename(one)
        self.path.write_text(old_format)
        with one.open("a") as stream:
            stream.write(record)
        restarted = Collector(self.store, [FileSource("npm", self.path)], self.broadcast)
        self.assertEqual(await restarted.poll(), 2)
        with gzip.open(self.path.with_name("access.log.2.gz"), "wb") as stream:
            stream.write(one.read_bytes())
        one.unlink()
        self.assertEqual(await restarted.poll(), 0)
        shutil.copyfile(self.path, one)
        self.path.write_text(access_line(self.clock(), service="komari"))
        self.assertEqual(await restarted.poll(), 1)
        self.assertEqual(self.store.overview()["hits_90d"], 4)
        self.assertEqual(self.store.search(service="unknown")["items"][0]["hits"], 1)

    async def test_partial_and_overlong_lines_resume_safely(self):
        record = access_line(self.clock())
        self.path.write_text(record[:-1])
        self.assertEqual(await self.collector.poll(), 0)
        with self.path.open("a") as stream:
            stream.write("\n" + "x" * 8193 + record)
        self.assertEqual(await self.collector.poll(), 1)
        self.assertEqual(await self.collector.poll(), 0)
        self.assertEqual(self.collector.collector_gaps, {"unparsed_npm_lines": 1})

    async def test_npm_rotations_dynamic_discovery_and_collector_gaps(self):
        def sources():
            files, gaps = shield_cli.http_sources(self.root, timezone.utc)
            return [file for file in files if file.source.startswith("npm")], gaps

        collector = Collector(self.store, [], self.broadcast, refresh_sources=sources)
        self.assertEqual(await collector.poll(), 0)
        self.assertEqual(collector.collector_gaps, {"missing_npm_access_log": 1})
        self.path.write_text(access_line(self.clock()).replace(" service=", " svc="))
        date = datetime.fromtimestamp(self.clock(), timezone.utc).strftime("%d/%b/%Y:%H:%M:%S %z")
        (self.root / "fallback_access.log.2026-12-08").touch()
        with gzip.open(self.root / "proxy-host-2_access.log.1.gz", "wt") as log:
            log.write(f'[{date}] sub.example {PEER} 0.001 "GET /sub/path-only-token HTTP/2.0" 302 5\n')
        (self.root / "proxy-host-1_access.log").write_bytes(b'unknown request /sub/path-only-token\n\xff\n')
        # A valid gzip header followed by an invalid deflate block.
        (self.root / "proxy-host-3_access.log.1.gz").write_bytes(bytes.fromhex("1f 8b 08 00 00 00 00 00 00 ff 07"))
        (self.root / "proxy-host-3_access.log").write_text(access_line(self.clock(), code=204))
        with self.broadcast.subscribe() as queue:
            self.assertEqual(await collector.poll(), 3)
            self.assertNotIn("path-only-token", repr([queue.get_nowait() for _ in range(3)]))
        expected = {"unparsed_npm_lines": 2, "uncovered_npm_access_files": 1,
                    "unreadable_npm_streams": 1, "unreadable_npm_files": []}
        self.assertEqual(collector.collector_gaps, expected)
        self.assertEqual(await collector.poll(), 0)
        self.assertEqual(collector.collector_gaps, expected)
        restarted = Collector(self.store, [], self.broadcast, refresh_sources=sources)
        self.assertEqual(await restarted.poll(), 0)
        self.assertEqual(restarted.collector_gaps, expected)
        self.assertEqual({row["service"] for row in self.store.search()["items"]}, {"cpa-api", "unknown"})

    async def test_unreadable_managed_npm_streams_report_safe_basenames(self):
        logs = ("error.log", "fallback_error.log.1.gz", "proxy-secret_access.log")
        for name in logs:
            (self.root / name).touch()
        sources, _ = shield_cli.http_sources(self.root, timezone.utc)
        collector = Collector(self.store, [source for source in sources if source.source.startswith("npm")],
                              self.broadcast)
        original = os.open

        def refuse(path, flags, *args, **kwargs):
            if Path(path).name in logs:
                raise PermissionError("private path must be suppressed")
            return original(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=refuse):
            self.assertEqual(await collector.poll(), 0)
        self.assertEqual(collector.collector_gaps,
                         {"unreadable_npm_streams": 3, "unreadable_npm_files": list(logs[:2])})
        (self.root / logs[1]).unlink()
        await collector.poll()
        self.assertEqual(collector.collector_gaps, {})

    async def test_journal_cursor_moves_only_with_committed_events(self):
        source = JournalSource("sshd")
        row = {"__CURSOR": "cursor-fixture", "__REALTIME_TIMESTAMP": str(self.clock() * 1_000_000),
               "MESSAGE": f"Accepted publickey for admin from {PEER} port 49152 ssh2"}
        invocations = []

        async def spawn(*args, **_):
            invocations.append(args)
            stdout = asyncio.StreamReader()
            if len(invocations) == 1:
                stdout.feed_data(json.dumps(row).encode() + b"\n")
            stdout.feed_eof()
            async def wait():
                return 0
            return Mock(stdout=stdout, wait=wait, returncode=0)

        collector = Collector(self.store, [source], self.broadcast)
        with patch("asyncio.create_subprocess_exec", spawn):
            self.assertEqual(await collector.poll(), 1)
            self.assertEqual(await collector.poll(), 0)
        self.assertIn("--since=-24h", invocations[0])
        self.assertIn("--after-cursor", invocations[1])
        self.assertIn("cursor-fixture", invocations[1])
        self.assertEqual(self.store.search()["items"][0]["reason"], "accepted")

    async def test_journal_batch_limit_drains_stdout_before_waiting_for_exit(self):
        source = JournalSource("sshd")
        row = {"__CURSOR": "in-batch", "__REALTIME_TIMESTAMP": str(self.clock() * 1_000_000),
               "MESSAGE": f"Accepted publickey for admin from {PEER} port 49152 ssh2"}
        drained = asyncio.Event()
        proc = Mock(returncode=None)
        stdout = asyncio.StreamReader()
        stdout.feed_data(json.dumps(row).encode() + b"\n" + b"x" * (256 * 1024))
        stdout.feed_eof()
        proc.stdout = stdout

        async def wait():
            if stdout.at_eof():
                drained.set()
            await drained.wait()
            return -9

        proc.wait = wait
        with patch("asyncio.create_subprocess_exec", return_value=proc):
            records, positions = await asyncio.wait_for(source.read(self.store, 1), .5)
        proc.kill.assert_called_once()
        self.assertEqual(records, [(row["MESSAGE"], self.clock())])
        self.assertEqual(positions[0].fingerprint, "in-batch")
        self.assertTrue(stdout.at_eof())

    async def test_journal_cleanup_timeout_does_not_stop_other_sources(self):
        journal = JournalSource("sshd")
        self.path.write_text(access_line(self.clock()))
        stdout = asyncio.StreamReader()
        stdout.feed_data(b"invalid JSON\n")
        stdout.feed_eof()
        proc = Mock(returncode=None, stdout=stdout, wait=asyncio.Event().wait)
        collector = Collector(self.store, [journal, FileSource("npm", self.path)], self.broadcast)
        with (patch("asyncio.create_subprocess_exec", return_value=proc),
              patch.object(journal, "CLEANUP_TIMEOUT", .01)):
            self.assertEqual(await asyncio.wait_for(collector.poll(), .5), 1)
        self.assertEqual(collector.last_errors, {"sshd": "TimeoutError"})
        self.assertIsNone(self.store.cursor(journal.key, 0, 0))

    async def test_file_sources_parse_naive_times_in_their_own_zones(self):
        npm = self.root / "error.log"
        fail2ban = self.root / "fail2ban.log"
        npm.write_text(f"2026/06/05 09:00:00 [info] 20#20: *11 handshake rejected while SSL handshaking, "
                       f"client: {PEER}, server: _\n")
        fail2ban.write_text(f"2026-06-05 08:00:00,001 fail2ban.actions [31]: NOTICE [sshd] Ban {PEER}\n")
        instant = int(datetime(2026, 6, 5, tzinfo=timezone.utc).timestamp())
        self.clock.now = instant + 60
        self.path.write_text(access_line(instant))
        sources = [FileSource("npm-error", npm, zone=ZoneInfo("Asia/Tokyo")),
                   FileSource("fail2ban", fail2ban, zone=ZoneInfo("Asia/Shanghai")),
                   FileSource("npm", self.path, zone=ZoneInfo("Asia/Tokyo"))]
        collector = Collector(self.store, sources, self.broadcast)
        self.assertEqual(await collector.poll(), 3)
        self.assertEqual({row["last_seen"] for row in self.store.search()["items"]}, {instant})

    def test_only_structured_redacted_fields_and_multi_source_reasons(self):
        fixtures = (
            ("npm", access_line(self.clock(), service=None, code=451), "geo", "unknown"),
            ("npm-fallback", access_line(self.clock(), service="fallback", code=429), "rate_limit", "fallback"),
            ("npm-error", f"2026/12/06 19:30:00 [info] 20#20: *11 handshake rejected while SSL handshaking, client: {PEER}, server: _, request: \"secret\"", "tls_probe", "fallback"),
            ("sshd", f"Accepted publickey for secret-user from {PEER} port 49152 ssh2", "accepted", "ssh"),
            ("sshd", f"Failed password for invalid user secret-user from {PEER} port 4100 ssh2", "auth_failed", "ssh"),
            ("ufw", f"[UFW BLOCK] IN=eth0 OUT= SRC={PEER} DST=8.8.8.8 PROTO=TCP DPT=3389", "port_scan", "firewall"),
            ("s-ui", f"REALITY: processed invalid connection from {PEER}:8443", "reality_probe", "s-ui"),
            ("fail2ban", f"2026-12-06 19:30:00,120 fail2ban.actions [31]: NOTICE [sshd] Restore Ban {PEER}", "restore_ban", "fail2ban"),
        )
        for source, message, reason, service in fixtures:
            with self.subTest(source=source, reason=reason):
                event = parse_event(source, message, self.clock())
                self.assertEqual((event.ip, event.reason, event.service), (PEER, reason, service))
                self.assertNotIn("secret", repr(event))
        for port in (80, 443, 123):
            self.assertIsNone(parse_event("ufw", f"[UFW BLOCK] IN=eth0 SRC={PEER} PROTO=UDP DPT={port}"))
        self.assertIsNone(parse_event("npm", access_line(self.clock(), service="private.example.com")))
        self.assertIsNone(parse_event("npm", access_line(self.clock()).rstrip() + " request=/secret"))

    def test_fail2ban_notice_and_found_use_distinct_statuses(self):
        for action, level, reason, blocked in (("Ban", "NOTICE", "ban", True),
                                               ("Unban", "NOTICE", "unban", False),
                                               ("Found", "INFO", "found", False)):
            suffix = " - 2026-12-06 19:30:00" if action == "Found" else ""
            logger = "filter" if action == "Found" else "actions"
            event = parse_event("fail2ban", f"2026-12-06 19:30:00,120 fail2ban.{logger} [31]: "
                                f"{level} [sshd] {action} {PEER}{suffix}")
            self.assertEqual((event.reason, event.blocked), (reason, blocked))


class UnixServiceTests(Workspace, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = .5
        self.setup_workspace()
        self.auth = Auth(self.root / "auth.sqlite", clock=self.clock)
        self.codes = self.auth.enroll(PASSWORD, SEED)
        self.store = Store(self.root / "events.sqlite", clock=self.clock)
        self.ledger = Store(self.root / "ledger.sqlite", clock=self.clock, audit_key=KEY)
        for store in (self.auth, self.store, self.ledger):
            self.addCleanup(store.close)
        self.edge = Mock()
        self.edge.root = self.root
        self.edge.state = self.root / "state"
        self.edge.state.mkdir()
        (self.edge.state / "enabled").touch()
        self.edge.bans.return_value = [{"ip": PEER, "kind": "guard"}]
        self.broker = Broker(self.edge, self.auth, self.ledger, allowed_uids=[os.geteuid()],
                             path=self.root / "broker.sock")
        self.addAsyncCleanup(self.broker.close)
        self.rpc = BrokerClient(self.broker.path, timeout=5)
        self.broadcast = Broadcast()
        self.http = HTTPServer(self.store, self.rpc, self.broadcast, path=self.root / "http.sock",
                               static=ROOT / WEB_ROOT)
        self.addAsyncCleanup(self.http.close)
        self.memory = False
        self.handlers = {}
        self.tasks = []
        try:
            await self.broker.start()
        except PermissionError:
            self.memory = True
            for target, value in (("asyncio.to_thread", inline_thread),
                                  ("asyncio.open_unix_connection", self.memory_connect)):
                worker = patch(target, value)
                worker.start()
                self.addCleanup(worker.stop)
        await self.register(self.broker, started=not self.memory)
        await self.register(self.http)

    async def register(self, component, *, started=False):
        if self.memory:
            self.handlers[str(component.path)] = component.handle
        elif not started:
            await component.start()

    async def memory_connect(self, path, **_):
        server, client = asyncio.StreamReader(), asyncio.StreamReader()
        task = asyncio.create_task(self.handlers[path](server, MemoryWriter(client)))
        self.tasks.append(task)
        return client, MemoryWriter(server)

    async def asyncTearDown(self):
        if self.tasks:
            await asyncio.wait_for(asyncio.gather(*self.tasks), 5)

    async def request(self, method, path, body=None, headers=None, *, stream=False, raw_body=False, host="localhost"):
        reader, writer = await asyncio.open_unix_connection(str(self.http.path))
        content = json.dumps(body).encode() if body is not None else b""
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
        if body is not None:
            lines += ["Content-Type: application/json", f"Content-Length: {len(content)}"]
        lines += [f"{key}: {value}" for key, value in (headers or {}).items()]
        writer.write("\r\n".join(lines).encode() + b"\r\n\r\n" + content)
        await writer.drain()
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        status = int(raw.split()[1])
        if stream:
            return status, raw, reader, writer
        result = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        await writer.wait_closed()
        return status, raw, result if raw_body else json.loads(result)

    async def session(self, *, recovery=False, **request_options):
        status, _, response = await self.request("POST", "/api/auth/login", {"password": PASSWORD}, **request_options)
        self.assertEqual(status, 200)
        challenge = response["data"]["challenge"]
        status, raw, response = await self.request("POST", "/api/auth/2fa", {
            "challenge": challenge, "code": self.codes[0] if recovery else totp(SEED, self.clock()),
            "recovery": recovery,
        }, **request_options)
        self.assertEqual(status, 200)
        cookie = next(row for row in raw.decode().splitlines() if row.startswith("Set-Cookie: __Host-shield="))
        self.assertIn("Secure; SameSite=Strict; HttpOnly", cookie)
        data = response["data"]
        headers = {"Cookie": cookie.split(": ", 1)[1].split(";", 1)[0], "X-CSRF-Token": data["csrf"]}
        if recovery:
            self.assertNotIn("step_up", data)
            self.assertNotIn("step_up_expires", data)
        else:
            self.assertEqual(data["step_up_expires"], self.clock() + 300)
            self.assertEqual(data["step_up_ttl_seconds"], 300)
            headers["X-Shield-Step-Up"] = data["step_up"]
        return headers

    async def test_proxy_auth_static_and_both_sse_paths(self):
        self.http.origin = "https://ops-kit.example.org"
        self.http.authority = "ops-kit.example.org"
        self.http.proxy_uids = {20010}
        forwarded = {"X-Real-IP": "100.64.0.9", "X-Forwarded-Proto": "https", "Origin": self.http.origin}
        host = self.http.authority
        with patch("shield_http.peer_uid", return_value=20010):
            status, _, page = await self.request("GET", "/", host=host, raw_body=True)
            self.assertEqual(status, 200)
            self.assertIn(b"/app.js", page)
            self.assertEqual((await self.request("GET", "/api/auth/status", headers=forwarded))[0], 403)
            self.assertEqual((await self.request("GET", "/api/auth/status", host=host))[0], 403)
            auth = await self.session(host=host, headers=forwarded)
            for path in ("/api/events", "/api/stream"):
                status, raw, reader, writer = await self.request(
                    "GET", path, headers=forwarded | auth, host=host, stream=True,
                )
                try:
                    self.assertEqual(status, 200)
                    self.assertIn(b"Content-Type: text/event-stream", raw)
                    self.assertIn(b"X-Accel-Buffering: no", raw)
                    self.assertIn(b": connected", await asyncio.wait_for(reader.readuntil(b"\n\n"), 2))
                finally:
                    writer.close()
                    await writer.wait_closed()
        with patch("shield_http.peer_uid", return_value=20011):
            status, _, _ = await self.request("GET", "/api/auth/session", headers=forwarded | auth, host=host)
            self.assertEqual(status, 401)

    async def test_live_inbound_rejects_unauthorized_and_invalid_requests(self):
        self.http.origin = "https://ops-kit.example.org"
        self.http.authority = "ops-kit.example.org"
        host = self.http.authority
        origin = {"Origin": self.http.origin}
        path = "/api/live-inbound"
        with patch.object(live_inbound, "discover_sources") as discover:
            self.assertEqual((await self.request("GET", path, host=host, headers=origin))[0], 401)
            auth = await self.session(host=host, headers=origin)
            for headers in ({}, {"Origin": ""}, {"Origin": "https://outside.invalid"},
                            {"Sec-Fetch-Site": "same-site"}, origin | {"Sec-Fetch-Site": "cross-site"}):
                self.assertEqual((await self.request("GET", path, host=host, headers=auth | headers))[0], 403)
            for query in ("sources=nginx", "sources=npm,ssh,unknown", "sources=ssh,ssh", "sources=",
                          "sources=--help", "ip=8.8.8.0/24", "ip=fe80::1%25eth0", "ip=8.8.8.8,1.1.1.1",
                          "deny_only=1", "argv=tail", "sources=npm&sources=ssh"):
                with self.subTest(query=query):
                    self.assertEqual((await self.request("GET", path + "?" + query, host=host,
                                                         headers=auth | origin))[0], 400)
            self.assertEqual((await self.request("POST", path, {}, auth | origin, host=host))[0], 405)
            ctx = {"ip": "127.0.0.1", "channel": f"local-{os.geteuid()}",
                   "session": auth["Cookie"].split("=", 1)[1]}
            for params in ({"sources": ["unlisted-container"]}, {"sources": ["ssh"], "argv": ["echo"]},
                           {"ip": "8.8.8.0/24"}, {"deny_only": "true"}):
                async with self.rpc.live(context=ctx, **params) as receive:
                    with self.assertRaises(RPCError) as error:
                        await receive()
                    self.assertEqual(error.exception.code, "invalid")
            discover.assert_not_called()

    async def test_live_inbound_sse_includes_service_for_npm_access(self):
        headers = await self.session()

        @asynccontextmanager
        async def follow(sources, *, root):
            queue = asyncio.Queue()
            for line in (access_line(self.clock(), service="komari"),
                         f"2026/06/05 12:00:00 [error] upstream timed out, client: {PEER}"):
                queue.put_nowait(("npm", live_inbound.format_event("npm", line)))
            yield list(sources), queue

        with patch.object(live_inbound, "follow_sources", follow):
            status, _, reader, writer = await self.request(
                "GET", "/api/live-inbound?sources=npm", headers=headers, stream=True)
            try:
                self.assertEqual(status, 200)
                for prefix in (b"retry: ", b"event: sources\n"):
                    self.assertTrue((await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)).startswith(prefix))
                for badge, service in (("200", "komari"), ("ERR", None)):
                    frame = await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)
                    self.assertTrue(frame.startswith(b"event: inbound\ndata: "), frame)
                    data = json.loads(frame.split(b"data: ", 1)[1])
                    self.assertEqual((data["source"], data["badge"].strip(), data["peer"]), ("npm", badge, PEER))
                    if service:
                        self.assertEqual(data["service"], service)
                    else:
                        self.assertNotIn("service", data)
            finally:
                writer.close()
                await writer.wait_closed()

    async def test_live_inbound_sse_filters_redacts_and_reaps_children(self):
        self.http.origin = "https://ops-kit.example.org"
        self.http.authority = "ops-kit.example.org"
        host = self.http.authority
        headers = await self.session(host=host, headers={"Origin": self.http.origin})
        headers["Sec-Fetch-Site"] = "same-origin"
        lookup = Mock(return_value="SG")
        self.http.collector = SimpleNamespace(country_lookup=lookup)
        path = f"/api/live-inbound?sources=ssh&ip={PEER}&deny_only=true"
        processes = []
        original_spawn = asyncio.create_subprocess_exec

        async def track_spawn(*args, **kwargs):
            proc = await original_spawn(*args, **kwargs)
            processes.append(proc)
            return proc

        script = "\n".join((
            "import signal, time",
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
            f"print('Accepted publickey for ops from {PEER}')",
            "print('Failed password for ops from 8.8.8.8')",
            f"print('x' * 17000 + ' Failed password for ops from {PEER}')",
            f"print('Failed password for ops from {PEER} Bearer abc sk-private /custom-prefix/path-secret '",
            "      'details=' + 'x' * 320 + ' end-of-summary')",
            "time.sleep(60)",
        ))
        fixture = live_inbound.SourceSpec("ssh", (sys.executable, "-u", "-c", script), "offline fixture")

        async def event(reader, kind):
            frame = await asyncio.wait_for(reader.readuntil(b"\n\n"), 5)
            self.assertTrue(frame.startswith(f"event: {kind}\ndata: ".encode()), frame)
            return json.loads(frame.split(b"data: ", 1)[1])

        async def cleanup(writer):
            writer.close()
            await writer.wait_closed()

        with (patch.object(live_inbound, "discover_sources", return_value=([fixture], [])),
              patch.object(asyncio, "create_subprocess_exec", side_effect=track_spawn),
              patch("shield_broker.LIVE_HEARTBEAT", .5),
              patch.object(self.store, "ingest", side_effect=AssertionError("live stream wrote to SQLite"))):
            async with AsyncExitStack() as streams:
                readers, writers = [], []
                for _ in range(MAX_LIVE_STREAMS):
                    status, raw, reader, writer = await self.request("GET", path, headers=headers, host=host, stream=True)
                    streams.push_async_callback(cleanup, writer)
                    self.assertEqual(status, 200)
                    self.assertIn(b"Content-Type: text/event-stream", raw)
                    self.assertIn(b"X-Accel-Buffering: no", raw)
                    self.assertEqual(await asyncio.wait_for(reader.readuntil(b"\n\n"), 5), b"retry: 2000\n\n")
                    self.assertEqual(await event(reader, "sources"), ["ssh"])
                    readers.append(reader)
                    writers.append(writer)

                result = await event(readers[0], "inbound")
                self.assertEqual(set(result), {"ts", "source", "severity", "badge", "peer", "country", "summary", "is_deny"})
                self.assertEqual((result["source"], result["severity"], result["badge"], result["peer"],
                                  result["country"], result["is_deny"]), ("ssh", "deny", "DENY", PEER, "SG", True))
                self.assertIsInstance(result["ts"], int)
                self.assertTrue(result["summary"].endswith("end-of-summary"))
                for secret in ("abc", "private", "path-secret"):
                    self.assertNotIn(secret, result["summary"])
                lookup.assert_any_call(PEER)
                status, _, reply = await self.request("GET", path, headers=headers, host=host)
                self.assertEqual((status, reply["error"]["code"]), (429, "stream_limit"))
                ctx = {"ip": "127.0.0.1", "channel": f"local-{os.geteuid()}",
                       "session": headers["Cookie"].split("=", 1)[1]}
                async with self.rpc.live(context=ctx, sources=["ssh"]) as receive:
                    with self.assertRaises(RPCError) as error:
                        await receive()
                    self.assertEqual(error.exception.code, "stream_limit")

                await cleanup(writers[0])
                async with asyncio.timeout(3):
                    while self.broker.live_streams == MAX_LIVE_STREAMS:
                        await asyncio.sleep(.01)
                self.assertIsNotNone(processes[0].returncode)
                self.assertEqual(self.http.live_streams, MAX_LIVE_STREAMS - 1)

                self.auth.ssh_revoke_sessions()
                for reader in readers[1:]:
                    await asyncio.wait_for(reader.read(), 5)
                self.assertEqual(self.broker.live_streams, 0)
                self.assertTrue(all(proc.returncode is not None for proc in processes))
                self.assertEqual(self.http.live_streams, 0)
        self.assertEqual(self.store.search()["items"], [])

    async def test_search_and_live_whitelist_filters_with_cached_ddns(self):
        edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        self.broker.edge = edge
        (edge.ops / "ports.env").write_text("SUI_NET_IP=172.22.0.20\nPRIVATE_TOKEN=not-for-the-api\n")
        (edge.ops / "source-whitelist.conf").write_text(
            f"# managed test sources\n{PEER}\n10.23.0.0/24 scope=source-exempt\ntrusted.example.net\n"
            "8.8.8.8 expires=2000-01-01T00:00:00Z\nunresolved.example.net\n"
        )
        (edge.state / "ddns.json").write_text(json.dumps({
            "trusted.example.net": {"time": int(edge_runtime.time.time()), "answers": ["2001:db8:12::/48"]}
        }))
        self.assertTrue(live_inbound.source_whitelist(self.root)("::ffff:" + PEER))
        self.assertFalse(live_inbound.source_whitelist(self.root)("8.8.8.8"))
        ts = self.clock()
        events = [
            Event(ts - 10, PEER, "npm", "cpa-api", status=200),
            Event(ts - 9, "2001:db8:12::9", "npm", "cpa-api", status=200),
            Event(ts - 8, "10.23.0.17", "npm", "cpa-api", status=451, reason="geo", blocked=True),
            Event(ts - 7, "8.8.8.8", "npm", "cpa-api", status=200),
            Event(ts - 6, "172.22.0.20", "npm", "cpa-api", status=204, reason="none"),
            Event(ts - 5, "::1", "npm", "cpa-api", status=304, reason="none"),
            Event(ts - 4, "127.0.0.1", "sshd", "ssh", reason="accepted"),
            Event(ts - 3, "1.1.1.1", "npm", "vpskit-shield", status=200, reason="none"),
            Event(ts - 2, "::1", "npm", "vpskit-shield", status=499, reason="client_cancel"),
            Event(ts - 1, "172.22.0.20", "npm", "vpskit-shield", status=503, reason="none"),
        ]
        self.store.ingest(events)
        headers = await self.session()
        for path in ("status", "overview"):
            status, _, reply = await self.request("GET", "/api/" + path, headers=headers)
            self.assertEqual(status, 200)
            self.assertEqual(reply["data"]["sui_net_ip"], "172.22.0.20")
            self.assertNotIn("PRIVATE_TOKEN", json.dumps(reply))
        for route in ("search", "live-inbound"):
            url = f"/api/{route}?whitelist_only=1"
            self.assertEqual((await self.request("GET", url, headers=headers))[0], 400)
        url = "/api/search?whitelist_only=true&limit=2"
        status, _, reply = await self.request("GET", url, headers=headers)
        self.assertEqual(status, 200)
        result = reply["data"]
        self.assertEqual([r["ip"] for r in result["items"]], ["10.23.0.17", "2001:db8:12::9"])
        self.assertTrue(all(r["whitelisted"] is True for r in result["items"]))
        before = ",".join(map(str, result["next"]))
        _, _, reply = await self.request("GET", url + "&before=" + before, headers=headers)
        self.assertEqual([r["ip"] for r in reply["data"]["items"]], [PEER])
        _, _, reply = await self.request("GET", "/api/search?hide_local=true", headers=headers)
        self.assertEqual({r["status"] for r in reply["data"]["items"]}, {200, 451, 499, 503})
        self.assertEqual(len(reply["data"]["items"]), 6)

        @asynccontextmanager
        async def follow(sources, *, root):
            queue = asyncio.Queue()
            for peer in ("8.8.8.8", "10.23.0.17", "2001:db8:12::9", PEER):
                await queue.put(("ssh", live_inbound.FormattedEvent("ssh", "warn", "DENY", peer, "fixture", True)))
            yield list(sources), queue

        with patch.object(live_inbound, "follow_sources", follow):
            url = "/api/live-inbound?whitelist_only=true&sources=ssh"
            status, _, reader, writer = await self.request("GET", url, headers=headers, stream=True)
            try:
                self.assertEqual(status, 200)
                peers = []
                for _ in range(5):
                    frame = await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)
                    if frame.startswith(b"event: inbound\n"):
                        data = json.loads(frame.split(b"data: ", 1)[1])
                        self.assertIs(data["whitelisted"], True)
                        peers.append(data["peer"])
                self.assertEqual(peers, ["10.23.0.17", "2001:db8:12::9", PEER])
            finally:
                writer.close()
                await writer.wait_closed()
        self.assertEqual(len(self.store.search()["items"]), len(events))

    async def test_live_inbound_disconnect_during_process_start(self):
        headers = await self.session()
        command = (sys.executable, "-c", "import time; time.sleep(60)")
        fixture = live_inbound.SourceSpec("ssh", command, "offline fixture")
        spawned, resume = asyncio.Event(), asyncio.Event()
        original_spawn = asyncio.create_subprocess_exec
        proc = None

        async def tracked_spawn(*args, **kwargs):
            nonlocal proc
            proc = await original_spawn(*args, **kwargs)
            spawned.set()
            await resume.wait()
            return proc

        with (patch.object(live_inbound, "discover_sources", return_value=([fixture], [])),
              patch.object(asyncio, "create_subprocess_exec", side_effect=tracked_spawn)):
            _, writer = await asyncio.open_unix_connection(str(self.http.path))
            try:
                writer.write((f"GET /api/live-inbound?sources=ssh HTTP/1.1\r\n"
                              f"Host: localhost\r\nCookie: {headers['Cookie']}\r\n\r\n").encode())
                await writer.drain()
                await asyncio.wait_for(spawned.wait(), 5)
                writer.close()
                await writer.wait_closed()
                async with asyncio.timeout(2):
                    while self.http.live_streams:
                        await asyncio.sleep(.01)
                resume.set()
                async with asyncio.timeout(2):
                    while self.broker.live_streams:
                        await asyncio.sleep(.01)
                self.assertIsNotNone(proc.returncode)
            finally:
                resume.set()
                writer.close()
                await writer.wait_closed()

    async def test_http_auth_sse_and_audited_write_flow(self):
        status, _, _ = await self.request("GET", "/api/search")
        self.assertEqual(status, 401)
        denied, _, _ = await self.request("POST", "/api/auth/login", {"password": PASSWORD},
                                          {"Origin": "https://elsewhere.invalid"})
        self.assertEqual(denied, 403)
        headers = await self.session()
        status, raw, _ = await self.request("GET", "/api/auth/session", headers=headers)
        self.assertEqual(status, 200)
        for header in (b"Content-Security-Policy:", b"X-Frame-Options: DENY", b"Referrer-Policy: no-referrer"):
            self.assertIn(header, raw)

        def guard(target, caller):
            self.assertEqual(str(target.network_address), PEER)
            self.assertEqual(caller, "127.0.0.1")
            self.assertEqual(self.ledger.history()[0]["result"], "pending")

        self.edge.shield_block_guard.side_effect = guard
        status, _, result = await self.request("POST", "/api/operations/ban", {"ip": PEER}, headers)
        self.assertEqual(status, 200)
        self.assertEqual(result["data"]["result"], "applied")
        self.edge.ticket.assert_called_once_with("ban", "guard", PEER, 3600, source="shield")
        self.assertTrue(self.ledger.verify_audit_chain())

        event = Event(self.clock(), PEER, "npm", "cpa-api", "api", status=200)
        self.store.ingest([event])
        status, _, result = await self.request("GET", "/api/search?service=cpa-api&status=2xx", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(result["data"]["items"][0]["ip"], PEER)
        status, raw, reader, writer = await self.request("GET", "/api/events", headers=headers, stream=True)
        try:
            self.assertEqual(status, 200)
            self.assertIn(b"X-Accel-Buffering: no", raw)
            await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)
            self.broadcast.publish([event])
            output = await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)
            self.assertIn(b"event: access", output)
            self.assertIn(b'"service":"cpa-api"', output)
        finally:
            writer.close()
            await writer.wait_closed()

        status, _, _ = await self.request("POST", "/api/step-up/lock", {}, headers)
        self.assertEqual(status, 200)
        status, _, _ = await self.request("POST", "/api/operations/unban", {"ip": PEER}, headers)
        self.assertEqual(status, 401)
        self.edge.unban.assert_not_called()

    async def test_strict_unban_reports_static_publication_failure(self):
        headers = await self.session()

        def unban(addr, *, strict=False, publish_locked=False):
            if strict:
                raise RuntimeError("static blacklist synchronization failed")

        self.edge.unban.side_effect = unban
        status, _, reply = await self.request("POST", "/api/operations/unban", {"ip": PEER}, headers)
        self.assertEqual(status, 409)
        self.assertEqual(reply["error"]["code"], "operation_failed")
        self.edge.unban.assert_called_once_with(PEER, strict=True, publish_locked=True)
        self.assertEqual(self.ledger.history()[0]["result"], "failed")
        self.assertTrue(self.ledger.verify_audit_chain())

    async def test_peer_credential_rejection_and_audit_fail_closed(self):
        denied = Broker(self.edge, self.auth, self.ledger, allowed_uids=[os.geteuid() + 1],
                        path=self.root / "deny.sock")
        await self.register(denied)
        self.addAsyncCleanup(denied.close)
        with self.assertRaises(RPCError) as error:
            await BrokerClient(denied.path).call("auth.status")
        self.assertEqual(error.exception.code, "peer")
        context = {"ip": PEER, "channel": "test"}
        with self.assertRaises(RPCError):
            await self.rpc.call("shell", context=context, argv=["echo"])
        login = await self.rpc.call("auth.login", context=context, password=PASSWORD)
        session = await self.rpc.call("auth.factor", context=context, challenge=login["challenge"],
                                      code=totp(SEED, self.clock()))
        context.update(session=session["session"], csrf=session["csrf"])
        self.clock.now += 30
        grant = await self.rpc.call("step.unlock", context=context, code=totp(SEED, self.clock()))
        context["step"] = grant["token"]
        with patch.object(self.ledger, "record_operation", side_effect=sqlite3.OperationalError):
            with self.assertRaises(RPCError) as error:
                await self.rpc.call("unban", context=context, ip=PEER)
            self.assertEqual(error.exception.code, "audit")
        self.edge.unban.assert_not_called()

    async def test_stage_two_spa_http_and_asset_mime(self):
        status, headers, index = await self.request("GET", "/", raw_body=True)
        self.assertEqual(status, 200)
        self.assertIn(f"Content-Security-Policy: {SECURITY['Content-Security-Policy']}\r\n".encode(), headers)
        self.assertIn(b"Content-Type: text/html; charset=utf-8", headers)
        self.assertIn(b'<script src="/app.js" type="module"></script>', index)
        for path in ("/login", "/overview", "/traffic", "/radar", "/regions", "/audit"):
            status, _, data = await self.request("GET", path, raw_body=True)
            self.assertEqual((status, data), (200, index))
        for filename, mime in (("app.js", "text/javascript"), ("styles.css", "text/css"), ("icons.svg", "image/svg+xml")):
            status, headers, data = await self.request("HEAD", "/" + filename, raw_body=True)
            self.assertEqual((status, data), (200, b""))
            self.assertIn(f"Content-Type: {mime}".encode(), headers)
        for path in ("/api", "/api/typo", "/missing.js", "/%2e%2e/lib/shield_auth.py"):
            self.assertEqual((await self.request("GET", path))[0], 404)

    async def test_stage_two_authenticated_reads_and_redacted_audit(self):
        edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        self.broker.edge = edge
        stack = edge.root / "srv/stacks/03-cpa"
        stack.mkdir(parents=True)
        (stack / "compose.yaml").write_text("services: {}\n")
        (stack / ".env").write_text("API_SECRET=never-display-this")
        for path in ("stacks", "compliance", "audit-log", "overview"):
            self.assertEqual((await self.request("GET", "/api/" + path))[0], 401)
        headers = await self.session()
        status, _, reply = await self.request("GET", "/api/stacks", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(len(reply["data"]), 11)
        self.assertEqual(reply["data"][3], {"id": "03-cpa", "installed": True, "running": None, "uid": 20030,
                                           "service": "cpa", "url": None})
        self.assertNotIn("never-display-this", json.dumps(reply))
        status, _, reply = await self.request("GET", "/api/compliance", headers=headers)
        self.assertEqual(status, 200)
        checks = {item["id"]: item for item in reply["data"]["items"]}
        self.assertEqual(set(checks), {"kernel", "rescue", "units", "sockets", "two_factor", "audit_chain", "storage"})
        self.assertEqual(checks["two_factor"]["state"], "pass")
        self.assertEqual(checks["audit_chain"]["state"], "pass")
        self.assertEqual(checks["storage"]["quota_bytes"], 10 * GIB)
        self.store.ingest([], unparsed_npm_lines=2)
        self.http.collector = SimpleNamespace(last_errors={}, collector_gaps={"unparsed_npm_lines": 2})
        for route in ("compliance", "status"):
            status, _, reply = await self.request("GET", f"/api/{route}", headers=headers)
            self.assertEqual(status, 200)
            self.assertEqual(reply["data"]["collector_gaps"], {"unparsed_npm_lines": 2})
        self.ledger.record_operation("ban", PEER, "private-actor", "pending", details={"secret": "private-note"})
        status, _, reply = await self.request("GET", "/api/audit-log", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(reply["data"], [
            {"id": 1, "operation": 1, "ts": self.clock(), "action": "ban", "result": "pending"}
        ])
        self.assertEqual((await self.request("GET", "/api/geo", headers=headers))[2]["data"]["mode"], "global")
        self.assertEqual((await self.request("GET", "/api/sites", headers=headers))[2]["data"]["items"][0],
                         {"role": "api", "host": "api.example.com", "stack": None,
                          "service": None, "url": "https://api.example.com", "exists_in_npm": None})

    async def test_stage_two_overview_ranges_and_mitigation_families(self):
        now = self.clock()
        self.store.ingest([
            Event(now, PEER, "npm", "cpa-api", status=444, reason="guard", blocked=True),
            Event(now, "45.141.233.19", "npm", "cpa-api", status=401, reason="auth", blocked=True),
            Event(now, "45.141.232.19", "npm", "cpa-api", status=451, reason="geo", blocked=True),
            Event(now, PEER, "npm", "cpa-api", status=200),
            Event(now - 2 * DAY, PEER, "s-ui", "s-ui", reason="reality_probe", blocked=True),
            Event(now - 9 * DAY, PEER, "sshd", "ssh", reason="ssh_probe", blocked=True),
            Event(now - 40 * DAY, "45.141.233.50", "ufw", "firewall", reason="port_scan", blocked=True),
        ])
        headers = await self.session()
        for window, total, blocked, points in (("24h", 4, 3, 24), ("7d", 5, 4, 7), ("30d", 6, 5, 30), ("90d", 7, 6, 90)):
            status, _, reply = await self.request("GET", "/api/overview?window=" + window, headers=headers)
            self.assertEqual(status, 200)
            result = reply["data"]
            self.assertEqual((result["total_requests"], result["blocked_total"], result["allowed_total"]),
                             (total, blocked, 1))
            self.assertEqual((result["window"], result["quota_bytes"], len(result["trend"])), (window, 10 * GIB, points))
            self.assertAlmostEqual(sum(item["share"] for item in result["mitigation_share"]), 1)
            self.assertEqual([r["cidr"] for r in result["top_subnets"]], ["45.141.233.0/24"])
            self.assertEqual(result["top_subnets"][0]["hits"], blocked - 1)
        for window in ("2h", "7d&window=24h", ""):
            self.assertEqual((await self.request("GET", "/api/overview?window=" + window, headers=headers))[0], 400)

    async def test_stage_two_writes_require_grant_and_audit(self):
        headers = await self.session(recovery=True)
        operations = {
            "unban.whitelist": {"ip": PEER, "note": "confirmed"},
            "blacklist.add": {"source": PEER, "note": "shield-diagnose-permanent"},
            "site.add": {"host": "health.example.com", "role": "status", "stack": "04-komari"},
            "site.del": {"host": "health.example.com", "role": "status"},
            "blacklist.auto": {"source": "45.141.233.0/24"},
            "blacklist.clear_auto": {},
            "geo.set-deny": {"countries": ["JP"]},
        }
        for method, payload in operations.items():
            status, _, _ = await self.request("POST", "/api/operations/" + method, payload, headers)
            self.assertEqual(status, 401, method)
        self.assertEqual(self.ledger.audit_list(), [])
        self.edge.unban_whitelist.assert_not_called()
        self.edge.sites.assert_not_called()
        self.clock.now += 30
        _, _, data = await self.request("POST", "/api/step-up/unlock", {"code": totp(SEED, self.clock())}, headers)
        headers["X-Shield-Step-Up"] = data["data"]["token"]
        self.edge.shield_policy_change.side_effect = lambda _, action: action()
        self.edge.shield_block_check.return_value = lambda target: str(target) == "45.141.233.0/24"
        no_csrf = {key: value for key, value in headers.items() if key != "X-CSRF-Token"}
        self.assertEqual((await self.request("POST", "/api/operations/site.del", operations["site.del"], no_csrf))[0], 401)
        for method, payload in operations.items():
            status, _, reply = await self.request("POST", "/api/operations/" + method, payload, headers)
            self.assertEqual(status, 200, method)
            self.assertEqual(reply["data"]["result"], "applied")
        self.edge.unban_whitelist.assert_called_once_with(PEER, days=7, note="confirmed", exempt=False)
        self.edge.bl.assert_called_once_with("add", f"{PEER}/32", days=None, note="shield-diagnose-permanent")
        self.edge.shield_block_guard.assert_called_once_with(ipaddress.ip_network(PEER), "127.0.0.1")
        self.edge.sites.assert_any_call("add", "health.example.com", "status", stack="04-komari")
        self.edge.sites.assert_any_call("del", "health.example.com", "status", stack=None)
        self.edge.geo.assert_called_once_with("set-deny", ["JP"])
        self.edge.bl_clear_auto.assert_called_once()
        args = self.edge.bl_auto.call_args.kwargs
        self.assertEqual((args["source"], args["days"], args["max_add"], args["include_ips"]),
                         ("45.141.233.0/24", 30, 20, False))
        self.assertTrue(args["candidate_check"](ipaddress.ip_network("45.141.233.0/24")))
        self.assertFalse(args["candidate_check"](ipaddress.ip_network("45.141.232.0/24")))
        self.assertFalse(args["candidate_check"](ipaddress.ip_network("2001:db8::/64")))
        self.assertTrue(self.ledger.verify_audit_chain())
        result = self.ledger.audit_list()
        self.assertEqual(len(result), 2 * len(operations))
        self.assertEqual({row["action"] for row in result}, set(operations))
        self.assertNotIn("confirmed", json.dumps(result))
        for method, payload in (("site.add", {"host": "https://example.com", "role": "admin"}),
                                ("unban.whitelist", {"ip": PEER, "days": 0}),
                                ("blacklist.auto", {"source": "45.141.233.0/25"}),
                                ("blacklist.auto", {"max_add": 21})):
            self.assertEqual((await self.request("POST", "/api/operations/" + method, payload, headers))[0], 400)
        (self.edge.state / "rollback.json").write_text("{}")
        self.assertEqual((await self.request("POST", "/api/operations/blacklist.clear_auto", {}, headers))[0], 409)
        self.clock.now += 300
        self.assertEqual((await self.request("POST", "/api/operations/blacklist.clear_auto", {}, headers))[0], 401)

    async def test_clear_unparsed_requires_step_up_and_audit_then_updates_collector(self):
        status_path = self.root / lifecycle.COLLECTOR_STATUS.name
        log = self.root / "access.log"
        log.write_text("old unparseable line\n")
        self.http.collector = collector = Collector(
            self.store, [], self.broadcast,
            refresh_sources=lambda: ([FileSource("npm", log)], {"uncovered_npm_error_files": 2}),
            publish_gaps=lambda gaps: edge_policy.atomic(status_path, gaps),
        )
        await collector.poll()
        before = {"unparsed_npm_lines": 1, "uncovered_npm_error_files": 2}
        self.assertEqual(collector.collector_gaps, before)
        self.assertEqual(json.loads(status_path.read_text()), before)
        path = "/api/operations/collector.clear_unparsed"
        headers = await self.session(recovery=True)
        self.assertEqual((await self.request("POST", path, {}, headers))[0], 401)
        self.assertEqual(self.ledger.audit_list(), [])
        self.clock.now += 30
        _, _, reply = await self.request("POST", "/api/step-up/unlock", {"code": totp(SEED, self.clock())}, headers)
        headers["X-Shield-Step-Up"] = reply["data"]["token"]
        self.assertEqual((await self.request("POST", path, {"count": 0}, headers))[0], 400)
        with patch.object(self.ledger, "record_operation", side_effect=OSError("fixture audit failure")):
            self.assertEqual((await self.request("POST", path, {}, headers))[0], 503)
        self.assertEqual(self.store.unparsed_npm_lines(), 1)
        self.assertEqual(collector.collector_gaps, before)
        # Counter maintenance remains available without the Edge publication lock.
        shutil.rmtree(self.edge.state)
        clear = self.store.clear_unparsed_npm_lines
        def clear_after_audit():
            self.assertTrue(self.ledger.verify_audit_chain())
            self.assertEqual([(row["action"], row["result"]) for row in self.ledger.audit_list()],
                             [("collector.clear_unparsed", "applied"), ("collector.clear_unparsed", "pending")])
            clear()

        with patch.object(self.store, "clear_unparsed_npm_lines", side_effect=clear_after_audit):
            status, _, reply = await self.request("POST", path, {}, headers)
        self.assertEqual((status, reply["data"]), (200, {"cleared": True}))
        self.assertEqual(self.store.unparsed_npm_lines(), 0)
        self.assertEqual(collector.collector_gaps, {"uncovered_npm_error_files": 2})
        self.assertEqual(json.loads(status_path.read_text()), collector.collector_gaps)
        status, _, reader, writer = await self.request("GET", "/api/events", headers=headers, stream=True)
        try:
            self.assertEqual(status, 200)
            await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)
            with log.open("a") as stream:
                stream.write("new unparseable line\n")
            await collector.poll()
            event = await asyncio.wait_for(reader.readuntil(b"\n\n"), 2)
            self.assertEqual(event, f"event: collector-gaps\ndata: {canonical(before)}\n\n".encode())
        finally:
            writer.close()
            await writer.wait_closed()
        self.assertEqual(self.store.unparsed_npm_lines(), 1)
        self.assertEqual(json.loads(status_path.read_text()), before)

    async def test_whitelist_edit_http_publishes_changes_and_records_audit(self):
        edge = self.broker.edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.state / "enabled").touch()
        headers = await self.session()
        with patch.object(edge, "policy") as publish:
            status, _, reply = await self.request("POST", "/api/operations/whitelist.add",
                                                  {"source": PEER, "note": "before"}, headers)
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            rows = (await self.request("GET", "/api/whitelist", headers=headers))[2]["data"]
            self.assertEqual([(row["expiry"], row["note"]) for row in rows], [(None, "before")])
            path = "/api/operations/whitelist.edit"
            edit = {"old_source": PEER, "source": "HOME.example.net", "exempt": True, "note": "after", "days": 365}
            self.assertEqual((await self.request("POST", path, edit | {"days": 366}, headers))[0], 400)
            status, _, reply = await self.request("POST", path, edit, headers)
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            rows = (await self.request("GET", "/api/whitelist", headers=headers))[2]["data"]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["source"], rows[0]["scope"], rows[0]["note"]),
                             ("home.example.net", "source-exempt", "after"))
            self.assertIsNotNone(rows[0]["expiry"])
            status, _, reply = await self.request("POST", path, {
                "old_source": "home.example.net", "source": "home.example.net",
            }, headers)
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            self.assertEqual(edge_policy.whitelist(edge.whitelist_text()), [
                {"source": "home.example.net", "scope": "geo", "expiry": None, "note": "", "target": "public-web"},
            ])
        self.assertEqual(publish.call_count, 3)
        self.assertEqual([row["action"] for row in self.ledger.audit_list() if row["result"] == "applied"],
                         ["whitelist.edit", "whitelist.edit", "whitelist.add"])
        self.assertTrue(self.ledger.verify_audit_chain())

    async def test_whitelist_http_edits_and_removes_only_web_entry_for_shared_source(self):
        host_manifest.write_manifest(self.root, host_manifest.expand_profile("full", guard_layout="standalone"))
        edge = self.broker.edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.state / "enabled").touch()
        rescue = f"{PEER}/32 scope=source-exempt target=ssh # SSH rescue\n"
        edge._write_whitelist(rescue)
        headers = await self.session()
        prefix = "/api/operations/whitelist."

        with patch.object(edge, "policy") as publish, patch.object(edge, "_reconcile_whitelisted_bans"):
            self.clock.now += 30
            status, _, reply = await self.request("POST", prefix + "add", {
                "source": PEER, "note": "Web", "totp_code": totp(SEED, self.clock()),
            }, headers)
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            self.assertEqual(len(edge_policy.whitelist(edge.whitelist_text())), 2)
            self.clock.now += 30
            edit = {"old_source": PEER, "source": PEER, "note": "Web edited",
                    "totp_code": totp(SEED, self.clock())}
            status, _, reply = await self.request("POST", prefix + "edit", edit, headers)
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            status, _, reply = await self.request("GET", "/api/whitelist", headers=headers)
            self.assertEqual(status, 200)
            self.assertEqual([(row["source"], row["note"]) for row in reply["data"]], [(f"{PEER}/32", "Web edited")])
            self.assertTrue(edge.whitelist_text().startswith(rescue))

            status, _, _ = await self.request("POST", prefix + "del", {"source": PEER, "target": "ssh"}, headers)
            self.assertEqual(status, 400)
            self.clock.now += 30
            status, _, reply = await self.request("POST", prefix + "del", {
                "source": PEER, "totp_code": totp(SEED, self.clock()),
            }, headers)
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            self.assertEqual(edge.whitelist_text(), rescue)
        self.assertEqual(publish.call_count, 3)

    async def test_whitelist_delete_scopes_requires_fresh_2fa_and_removes_requested_rows(self):
        host_manifest.write_manifest(self.root, host_manifest.expand_profile("full", guard_layout="standalone"))
        edge = self.broker.edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.state / "enabled").touch()
        firewall_only = "198.51.100.20/32"
        combined = f"{PEER}/32"
        edge._write_whitelist(
            f"{firewall_only} scope=source-exempt target=ssh\n"
            f"{combined} scope=geo target=public-web\n"
            f"{combined} scope=source-exempt target=ssh\n"
        )
        headers = await self.session()
        path = "/api/operations/whitelist.del"
        with patch.object(edge, "policy"):
            status, _, _ = await self.request("POST", path, {"source": firewall_only, "scopes": ["firewall"]}, headers)
            self.assertEqual(status, 401)
            self.assertIn(firewall_only, edge.whitelist_text())

            self.clock.now += 30
            status, _, reply = await self.request(
                "POST", path,
                {"source": firewall_only, "scopes": ["firewall"], "totp_code": totp(SEED, self.clock())}, headers,
            )
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            self.assertNotIn(firewall_only, edge.whitelist_text())
            self.assertIn(combined, edge.whitelist_text())

            status, _, _ = await self.request(
                "POST", path, {"source": combined, "scopes": ["web", "firewall"]}, headers,
            )
            self.assertEqual(status, 401)
            self.assertIn(combined, edge.whitelist_text())

            self.clock.now += 30
            status, _, reply = await self.request(
                "POST", path,
                {"source": combined, "scopes": ["web", "firewall"], "totp_code": totp(SEED, self.clock())}, headers,
            )
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            self.assertNotIn(combined, edge.whitelist_text())

        self.assertNotIn("totp_code", json.dumps(self.ledger.audit_list()))
        self.assertIn("scopes: row.scopes || [row.scope]", (ROOT / "templates/shield/web/app.js").read_text())

    async def test_whitelist_fresh_totp_works_without_step_header_and_replay_keeps_session(self):
        """Firewall whitelist mutations authenticate with the fresh code alone."""
        edge = self.broker.edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.state / "enabled").touch()
        headers = await self.session()
        no_step = {key: value for key, value in headers.items() if key != "X-Shield-Step-Up"}
        source = "198.51.100.44"
        with patch.object(edge, "policy"):
            self.clock.now += 30
            code = totp(SEED, self.clock())
            status, _, reply = await self.request(
                "POST", "/api/operations/whitelist.add",
                {"source": source, "scopes": ["firewall"], "totp_code": code}, no_step,
            )
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
            # A replayed code is rejected while the authenticated session remains valid.
            status, _, reply = await self.request(
                "POST", "/api/operations/whitelist.del",
                {"source": source, "scopes": ["firewall"], "totp_code": code}, no_step,
            )
            self.assertEqual(status, 401)
            self.assertEqual(reply["error"]["message"], "invalid step-up code")
            self.assertEqual((await self.request("GET", "/api/auth/session", headers=no_step))[0], 200)
            self.clock.now += 30
            status, _, reply = await self.request(
                "POST", "/api/operations/whitelist.del",
                {"source": source, "scopes": ["firewall"], "totp_code": totp(SEED, self.clock())}, no_step,
            )
            self.assertEqual((status, reply["data"]["result"]), (200, "applied"))

    async def test_sites_only_show_registered_npm_hosts_and_eligible_stacks(self):
        edge = self.broker.edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        edge.sites("add", "health.example.net", "status", stack="04-komari")
        lifecycle.write_proxy_config(self.root, "https://panel.example.net:8443", 20010)
        stack = self.root / "srv/stacks/01-npmplus"
        stack.mkdir(parents=True)
        (stack / "compose.yaml").touch()
        folder = self.root / "srv/data/npmplus/nginx/proxy_host"
        folder.mkdir(parents=True)
        (folder / "1.conf").write_text("server {\n server_name health.example.net panel.example.net unregistered.example.net;\n}\n")
        headers = await self.session()
        status, _, reply = await self.request("GET", "/api/sites", headers=headers)
        self.assertEqual(status, 200)
        result = reply["data"]
        self.assertEqual({row["host"] for row in result["items"]}, {"health.example.net", "panel.example.net"})
        self.assertTrue(all(row["exists_in_npm"] for row in result["items"]))
        self.assertEqual(result["stacks"], {"01-npmplus": "npmplus", "04-komari": "komari",
                                           "vpskit-shield": "vpskit-shield"})
        self.assertNotIn("ops-kit.example.com", result["summary"])

    async def test_country_lists_diagnosis_and_merged_priors(self):
        subnet = "45.141.233.0/24"
        lookup = Mock(side_effect={PEER: "SG", "45.141.233.0": "JP"}.get)
        self.http.collector = SimpleNamespace(country_lookup=lookup)
        self.edge.ops = self.root / "ops"
        self.edge.ops.mkdir()
        (self.edge.ops / "source-whitelist.conf").write_text(f"{PEER}\n100.64.1.0/24\nddns.example.org\n")
        self.edge.whitelist_text.side_effect = (self.edge.ops / "source-whitelist.conf").read_text
        (self.edge.ops / "source-blacklist.conf").write_text(f"{subnet}\n")
        self.edge.bl_suggest.return_value = [{"cidr": subnet}]
        self.edge.diagnose.return_value = [{"state": "clear"}] * 5
        self.edge.shield_protected_sources.return_value = [ipaddress.ip_network(PEER)]
        self.ledger.record_operation("blacklist.add", f"{PEER}/32", "operator", "applied")
        self.store.ingest([Event(self.clock(), PEER, "fail2ban", "fail2ban", reason="ban", blocked=True)] * 3)
        headers = await self.session()
        for route, expected in {
            "bans": ["SG"], "whitelist": ["SG", "", ""], "blacklist": ["JP"],
            "suggestions": ["JP"], "history": ["SG"],
        }.items():
            status, _, result = await self.request("GET", f"/api/{route}", headers=headers)
            self.assertEqual(status, 200, route)
            self.assertEqual([item["country"] for item in result["data"]], expected)
        status, _, result = await self.request("GET", f"/api/diagnose?ip={PEER}", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual((result["data"]["country"], result["data"]["block_disabled"]), ("SG", "protected"))
        self.edge.diagnose.return_value[2] = {"state": "exempt"}
        status, _, result = await self.request("GET", f"/api/diagnose?ip={PEER}", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(result["data"]["block_disabled"], "allowlisted")
        status, _, result = await self.request("GET", f"/api/priors?target={PEER}", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(result["data"], {"blacklist.add": 1, "fail2ban": 3})

    async def test_package3_broker_bans_pool_filter_and_fresh_2fa(self):
        self.edge.bans.return_value = [
            {"ip": str(ipaddress.ip_address("45.141.0.0") + index), "kind": "proxy", "expiry": -1}
            for index in range(1, 351)
        ]
        headers = await self.session()
        target = str(ipaddress.ip_address("45.141.0.0") + 350)
        status, _, reply = await self.request("GET", "/api/bans?pool=proxy&ip=" + target, headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(len(reply["data"]), 1)
        self.assertEqual(reply["data"][0]["ip"], target)
        self.edge.whitelist_text.return_value = f"{PEER}/32 scope=source-exempt target=ssh\n"
        status, _, _ = await self.request(
            "POST", "/api/operations/unban.whitelist", {"ip": PEER}, headers,
        )
        self.assertEqual(status, 401)
        self.clock.now += 30
        status, _, reply = await self.request(
            "POST", "/api/operations/unban.whitelist",
            {"ip": PEER, "totp_code": totp(SEED, self.clock())}, headers,
        )
        self.assertEqual((status, reply["data"]["result"]), (200, "applied"))
        self.edge.unban_whitelist.assert_called_once_with(PEER, days=7, note="", exempt=False)

    async def test_package3_diagnose_passes_wan_and_all_ssh_ports(self):
        self.edge.diagnose.return_value = [{"state": "clear"}] * 5
        self.edge.conf.return_value = {"ssh_tcp": [22, 2222], "wan": ["ens7", "ens8"]}
        self.edge.plan = SimpleNamespace(firewall_backend="ufw")
        self.edge.shield_protected_sources.return_value = []
        with patch("shield_broker.host_fw_whitelist.inspect_host_ssh_access",
                   return_value={"allowed": {22: True, 2222: False}, "ports": [22, 2222]}) as inspect:
            headers = await self.session()
            status, _, reply = await self.request("GET", f"/api/diagnose?ip={PEER}", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(reply["data"]["host_firewall"]["ports"], [22, 2222])
        self.assertEqual(inspect.call_args.args[:3], ("ufw", [22, 2222], PEER))
        self.assertEqual(inspect.call_args.kwargs["wan_ifaces"], ["ens7", "ens8"])

    async def test_inherited_socket_remains_owned_by_systemd_and_broker_idles(self):
        path = self.root / "inherited.sock"
        original = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(original.close)
        broker = Broker(self.edge, self.auth, self.ledger, allowed_uids=[os.geteuid()], path=path, idle=.05)
        if self.memory:
            duplicate = original.dup()
            self.addCleanup(duplicate.close)
            server = Mock()
            async def start(_handler, **options):
                self.assertIs(options["sock"], duplicate)
                return server
            async def closed():
                pass
            server.wait_closed = closed
            with patch("asyncio.start_unix_server", start):
                await asyncio.wait_for(broker.run(duplicate), 1)
            server.close.assert_called_once()
            self.assertIsNone(broker.socket_identity)
        else:
            original.bind(str(path))
            original.listen()
            await asyncio.wait_for(broker.run(original.dup()), 1)
            self.assertTrue(path.is_socket())
            self.assertGreater(original.fileno(), -1)


class IntegrationTests(Workspace, unittest.TestCase):
    def test_web_dialogs_require_explicit_close_controls(self):
        app = (ROOT / "templates/shield/web/app.js").read_text()
        self.assertIn("dialog.addEventListener('cancel', (event) => event.preventDefault())", app)
        self.assertNotIn("if (event.target === dialog) dialog.close()", app)
        create = app[app.index("function createDialog"):app.index("function confirmAction")]
        self.assertNotIn("pointerdown", create)
        self.assertNotIn("pointerup", create)

    def setUp(self):
        self.setup_workspace()

    def test_collector_input_permissions_repair_pins_owned_files_and_refuses_links(self):
        parent = self.root / "srv/logs"
        npm = parent / "npmplus"
        npm.mkdir(parents=True, mode=0o700)
        parent.chmod(0o700)
        geo = self.root / "srv/data/vpskit-geoip"
        geo.mkdir(parents=True, mode=0o700)
        mmdb = geo / ("a" * 64 + ".mmdb")
        access, fallback = npm / "access.log", npm / "fallback_access.log"
        rotations = [npm / name for name in ("error.log", "access.log.1", "fallback_error.log.7.gz")]
        foreign, outside = npm / "foreign.log", self.root / "outside"
        for path in (mmdb, access, fallback, foreign, outside, *rotations):
            path.touch(mode=0o600)
        current = geo / "current.mmdb"
        current.symlink_to(mmdb.name)
        (npm / "proxy_access.log").symlink_to(outside)
        (npm / "error.log.2.gz").symlink_to(outside)
        os.link(outside, npm / "hard_access.log")
        (npm / "pipe.log").mkdir()
        read_stat = os.fstat
        stat_path = os.stat

        def identity(info):
            return info.st_dev, info.st_ino

        owners = {identity(path.lstat()): (uid, 0) for path, uid in
                  ((parent, 0), (npm, 20010), (access, 20010), (fallback, 20010), (geo, 0), (mmdb, 0),
                   *((path, 0) for path in rotations))}

        def fstat(fd):
            info = read_stat(fd)
            uid, gid = owners.get(identity(info), (info.st_uid, info.st_gid))
            return SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=info.st_mode, st_nlink=info.st_nlink)

        def lstat(path, *args, **kwargs):
            info = stat_path(path, *args, **kwargs)
            if path == "current.mmdb" and kwargs.get("dir_fd") is not None:
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode)
            return info

        with (patch.object(os, "fstat", side_effect=fstat), patch.object(os, "stat", side_effect=lstat),
              patch.object(os, "geteuid", return_value=0),
              patch.object(os, "fchown", side_effect=lambda fd, uid, gid: owners.update({identity(read_stat(fd)): (uid, gid)}))):
            self.assertIn(str(access), lifecycle.collector_input_permissions(self.root))
            self.assertTrue(set(map(str, rotations)) <= set(lifecycle.collector_input_permissions(self.root)))
            drift = lifecycle.collector_input_permissions(self.root, repair=True)
            self.assertEqual(set(drift), {str(npm / name) for name in
                                         ("proxy_access.log", "error.log.2.gz", "hard_access.log", "pipe.log", "foreign.log")})
            for path, mode, owner in ((parent, 0o750, (0, lifecycle.grp.getgrnam("adm").gr_gid)),
                                      (npm, 0o750, (20010, 20010)), (access, 0o640, (20010, 20010)),
                                      (fallback, 0o640, (20010, 20010)), (geo, 0o755, (0, 0)),
                                      (mmdb, 0o644, (0, 0)),
                                      *((path, 0o640, (20010, 20010)) for path in rotations)):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                self.assertEqual(owners[identity(path.stat())], owner)
            self.assertEqual(stat.S_IMODE(foreign.stat().st_mode), 0o600)
            self.assertTrue(current.is_symlink())
            current.unlink()
            current.symlink_to(outside)
            self.assertIn(str(current), lifecycle.collector_input_permissions(self.root, repair=True))
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o600)
            moved = parent / "moved"
            npm.rename(moved)
            npm.symlink_to(moved, target_is_directory=True)
            parent.chmod(0o700)
            moved.chmod(0o700)
            self.assertIn(str(npm), lifecycle.collector_input_permissions(self.root, repair=True))
            self.assertEqual((stat.S_IMODE(parent.stat().st_mode), stat.S_IMODE(moved.stat().st_mode)), (0o700, 0o700))

    def test_render_release_and_rollback_preserve_data(self):
        with patch.object(lifecycle, "collector_input_permissions", wraps=lifecycle.collector_input_permissions) as repair:
            self.assertTrue(install(self.root))
            repair.assert_called_once_with(self.root, repair=True)
        self.assertFalse(install(self.root))
        for unit in UNITS:
            self.assertTrue((self.root / "etc/systemd/system" / unit).is_file())
        self.assertTrue((self.root / "usr/local/lib/vpskit-shield/current/lib/shield_cli.py").is_file())
        published = self.root / "usr/local/lib/vpskit-shield/current" / WEB_ROOT
        for name in ("index.html", "styles.css", "i18n.js", "charts.js", "api.js", "app.js", "shield.svg",
                     "icons.svg", "flags.svg"):
            self.assertEqual((published / name).read_bytes(), (ROOT / WEB_ROOT / name).read_bytes())
            self.assertEqual((published / name).stat().st_mode & 0o777, 0o644)
        runtime = self.root / lifecycle.RUNTIME.relative_to("/")
        lifecycle.audit_web(runtime, uid=os.geteuid())
        (published / "flags.svg").write_text("<svg/>")
        with self.assertRaisesRegex(ValueError, "static asset drift: flags.svg"):
            lifecycle.audit_web(runtime, uid=os.geteuid())
        self.assertIn("--static /usr/local/lib/vpskit-shield/current/templates/shield/web",
                      (self.root / "etc/systemd/system" / UNITS[2]).read_text())
        state = self.root / "var/lib/vpskit-shield"
        state.mkdir(parents=True)
        stop(Mock(), remove=True, root=self.root)
        self.assertTrue(state.is_dir())
        self.assertFalse((self.root / "etc/systemd/system" / UNITS[0]).exists())
        self.assertFalse(published.exists())
        result = subprocess.run(["bash", str(ROOT / "vpskit.sh"), "--shield", "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("broker", result.stdout)
        self.assertIn("audit-log", result.stdout)

    def test_web_dom_login_inbound_stream_and_diagnosis(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node.js is required for the offline DOM smoke test")
        script = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.attrs = {};
    this.handlers = {};
    this.classList = { toggle: (name, on) => { this[name] = on; } };
    this.isConnected = true;
    if (tag === 'input') { this.value = ''; this.checked = false; this.disabled = false; }
  }
  setAttribute(key, value) {
    this.attrs[key] = String(value);
    if (key === 'disabled') this.disabled = true;
    if (key === 'hidden') this.hidden = true;
    if (key === 'checked') this.checked = true;
    if (key === 'id') this.id = value;
    if (key === 'value') this.value = String(value);
  }
  getAttribute(key) { return this.attrs[key]; }
  removeAttribute(key) { delete this.attrs[key]; }
  append(...items) {
    items.filter(x => x instanceof Element).forEach(x => { x.parent = this; });
    this.children.push(...items);
  }
  prepend(item) { item.parent = this; this.children.unshift(item); }
  replaceChildren(...items) { this.children = []; this.append(...items); }
  addEventListener(event, handler) { (this.handlers[event] ??= []).push(handler); }
  removeEventListener(event, handler) { this.handlers[event] = this.handlers[event].filter(fn => fn !== handler); }
  fire(event) {
    return Promise.all((this.handlers[event] || []).map(fn => fn({currentTarget: this, preventDefault() {}})));
  }
  focus() {}
  showModal() { this.open = true; }
  close() { this.open = false; void this.fire('close'); }
  remove() { this.isConnected = false; this.parent.children = this.parent.children.filter(x => x !== this); }
  get childElementCount() { return this.children.length; }
  get firstElementChild() { return this.children[0]; }
  get lastElementChild() { return this.children.at(-1); }
  find(test) {
    return [...(test(this) ? [this] : []), ...this.children.filter(x => x instanceof Element).flatMap(x => x.find(test))];
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0]; }
  querySelectorAll(selector) { return this.find(x => classes(x, selector.slice(1))); }
  set textContent(text) { this.children = [text]; }
  get textContent() { return this.children.map(x => x instanceof Element ? x.textContent : x).filter(Boolean).join(' '); }
}

const streams = [];
class Source {
  constructor(url) { this.url = new URL(url, location.origin); this.handlers = {}; streams.push(this); }
  addEventListener(name, handler) { this.handlers[name] = handler; }
  emit(name, value) { this.handlers[name]({data: JSON.stringify(value)}); }
  close() { this.closed = true; }
}

const body = new Element('body');
const appRoot = new Element('div');
const nodes = {'#app': appRoot, '#alerts': new Element('div'), '#skip': new Element('a')};
const document = Object.assign(new Element('document'), {body, documentElement: new Element('html'), cookie: '',
  createElement: tag => new Element(tag), createElementNS: (_, tag) => new Element(tag),
  querySelector: tag => nodes[tag], querySelectorAll: () => body.find(x => x.tag === 'dialog' && x.open)});
const location = {origin: 'https://shield.example.test', protocol: 'https:', pathname: '/traffic'};
const peer = '18.143.235.216';
const accessEvents = [
  ['npm', 'komari', 'Komari', true],
  ['npm-fallback', 'fallback', '默认站点', true],
  ['npm-error', 'unknown', '未知服务', true],
  ['fail2ban', 'fail2ban', 'Fail2ban', false],
  ['ufw', 'firewall', '防火墙', false],
  ['sshd', 'ssh', 'SSH', false],
  ['s-ui', 's-ui', 's-ui', false],
];
let blockDisabled = '';
let loggedUnparsed = 1;
let stackRows = [
  {id: '01-npmplus', service: 'npmplus', installed: true, running: true},
  {id: '04-komari', service: 'komari', installed: true, running: false},
  {id: '06-filebrowser', service: 'filebrowser', installed: false, running: null},
];
const whitelistRows = [
  {source: peer + '/32', expiry: null, scope: 'source-exempt', note: 'Previous note <b>'},
  {source: 'home.example.net', expiry: Math.floor(Date.now() / 1000) + 2 * 86400 - 60,
    scope: 'geo', note: ''},
];
const writes = [];
let fetchMode = 'ok';
let milliseconds = 0;
const calls = [];
const prefs = new Map();
const localStorage = {getItem: key => prefs.get(key), setItem: (key, value) => prefs.set(key, value)};
const ctx = vm.createContext({document, localStorage, Node: Element, location,
  window: Object.assign(new Element('window'), {scrollTo() {}}),
  history: {pushState(_state, _title, path) { location.pathname = path; }},
  URL, URLSearchParams, EventSource: Source, performance: {now: () => milliseconds},
  setInterval() {}, setTimeout() {}, clearTimeout() {},
  fetch: async (url, options) => {
    const route = url.pathname.slice(5);
    calls.push(url);
    if (fetchMode !== 'ok') {
      return {ok: false, status: 401, json: async () => ({ok: false, error: {code: 'auth', message: fetchMode}})};
    }
    if (route.startsWith('operations/')) {
      const payload = JSON.parse(options.body);
      if (typeof payload.totp_code !== 'string' || !payload.totp_code) {
        assert.equal(options.headers['X-Shield-Step-Up'], 'initial-grant');
      } else {
        assert.equal(options.headers['X-Shield-Step-Up'], undefined);
      }
      writes.push({method: route.slice(11), payload});
      if (route === 'operations/collector.clear_unparsed') loggedUnparsed = 0;
    }
    const data = {
      'auth/2fa': {csrf: 'csrf', ...(route === 'auth/2fa' && !JSON.parse(options.body).recovery
        ? {step_up: 'initial-grant', step_up_expires: 1780646700, step_up_ttl_seconds: 300} : {})},
      diagnose: {country: 'SG', block_disabled: blockDisabled, layers: []},
      status: {enabled: true, phase: 'active', collector_gaps: {}, sui_net_ip: '172.22.0.20'},
      stacks: stackRows,
      whitelist: whitelistRows,
      compliance: {items: [], collector_gaps: loggedUnparsed ? {unparsed_npm_lines: loggedUnparsed} : {}},
      audit: {valid: true},
      'audit-log': [],
      search: {items: url.searchParams.get('whitelist_only') === 'true' ? [
        {ip: peer, whitelisted: true, service: 'cpa-api', status: 200, last_seen: 1780646400},
        {ip: '1.1.1.1', whitelisted: false, service: 'cpa-api', status: 200, last_seen: 1780646400}
      ] : accessEvents.map(([source, service]) => ({ip: peer, source, service, last_seen: 1780646400}))},
      analytics: [{hits: 20, blocked: 3}],
      overview: {db_bytes: 0, quota_bytes: 1024, sui_net_ip: '172.22.0.20',
        window: '24h', start: 1780646400, end: 1780650050, total_requests: 35, blocked_total: 6,
        trend: [{bucket: 1780646400, hits: 30, blocked: 6}, {bucket: 1780650000, hits: 5, blocked: 0}],
        top_subnets: [],
        mitigation_share: [{category:'444', share:1, hits:6}]}, priors: {ban: 1, fail2ban: 3},
    }[route];
    return {ok: true, json: async () => ({ok: true, data})};
  },
});
const i18n = fs.readFileSync('i18n.js', 'utf8').replace(/^export /gm, '');
const api = fs.readFileSync('api.js', 'utf8').replace(/^export /gm, '');
const app = fs.readFileSync('app.js', 'utf8').replace(/^import .*;\n/gm, '').replace(/void start\(\);\s*$/, '');
ctx.trendChart = () => () => {};
vm.runInContext(i18n + '\n' + api + '\n' + app, ctx);
const run = code => vm.runInContext(code, ctx);
const classes = (node, name) => (node.attrs.class || '').split(' ').includes(name);
const settle = () => new Promise(resolve => setImmediate(resolve));
const control = label => appRoot.find(x => x.tag === 'button' && x.textContent === label)[0];
const inbound = () => streams.filter(s => s.url.pathname === '/api/live-inbound').at(-1);
const assertNpmChip = (label, service, english = false) => {
  assert.equal(label.find(node => node.tag === 'strong')[0].textContent, service);
  const chip = label.querySelector('.via-npm');
  assert.equal(chip.textContent, 'NPM');
  assert.equal(chip.attrs.title, english ? 'Proxied via NPMplus' : '经 NPMplus 反向代理中转');
  assert.equal(chip.attrs.style, undefined);
};
const assertAccessServices = container => {
  for (const selector of ['.access-table', '.card-stream']) {
    const labels = container.querySelector(selector).querySelectorAll('.service-label');
    assert.equal(labels.length, accessEvents.length);
    accessEvents.forEach(([, , name, viaNpm], i) => {
      if (viaNpm) assertNpmChip(labels[i], name);
      else {
        assert.equal(labels[i].textContent, name);
        assert.equal(labels[i].querySelector('.via-npm'), undefined);
      }
    });
  }
};

(async () => {
  const modal = run("createDialog('modal test')");
  let modalClosed = false;
  modal.dialog.close = () => { modalClosed = true; };
  let cancelled = false;
  modal.dialog.handlers.cancel[0]({preventDefault() { cancelled = true; }});
  assert.equal(cancelled, true);
  await modal.dialog.fire('click');
  assert.equal(modalClosed, false);
  await modal.dialog.find(x => x.tag === 'button')[0].fire('click');
  assert.equal(modalClosed, true);
  run('state.enrolled = true; render()');
  let password = appRoot.find(x => x.tag === 'input' && x.attrs.type === 'password')[0];
  assert.equal(document.documentElement.attrs['data-theme'], 'dark');
  await appRoot.querySelector('.theme-toggle').fire('click');
  assert.equal(document.documentElement.attrs['data-theme'], 'light');
  assert.equal(prefs.get('shield-theme'), 'light');
  assert.equal(appRoot.find(x => x.attrs.type === 'password')[0], password);
  assert.ok(appRoot.textContent.includes('管理员密码'));
  assert.equal(password.attrs.placeholder, '请输入密码');
  assert.equal(password.attrs.minlength, undefined);
  assert.doesNotMatch(appRoot.textContent, /至少\s*8|8\s*位/);
  run('toggleLanguage(); render()');
  password = appRoot.find(x => x.tag === 'input' && x.attrs.type === 'password')[0];
  assert.ok(appRoot.textContent.includes('Admin password'));
  assert.equal(password.attrs.placeholder, 'Enter password');
  assert.doesNotMatch(appRoot.textContent, /at least 8/i);
  run('toggleLanguage()');
  await run("signIn('challenge', '123456', false)");
  run('startSession()');
  const timer = appRoot.querySelector('.window-button');
  assert.equal(timer.textContent, '2FA 安全窗 05:00');
  assert.ok(timer['is-unlocked']);
  assert.equal(inbound().url.searchParams.get('sources'), 'npm,ssh,sui,f2b,fw,cpa,derp');
  assert.ok(control('核心入站实时流（不落库）'));
  assert.ok(control('30 天访问记录（入库）'));
  assert.ok(appRoot.querySelector('.page-title').find(x => classes(x, 'traffic-modes')).length);
  const extra = appRoot.querySelector('.inbound-extras');
  assert.equal(extra.hidden, true);
  await control('+ 扩展容器 (6)').fire('click');
  assert.equal(extra.hidden, false);
  assert.equal(extra.find(x => x.tag === 'button').length, 6);
  await control('− 扩展容器 (6)').fire('click');
  assert.equal(extra.hidden, true);
  inbound().emit('open');
  inbound().emit('sources', ['ssh', 'npm']);
  assert.match(appRoot.querySelector('.inbound-online').textContent, /正在监听：SSH · NPMplus/);
  const record = {ts: 1780646400, peer, country: 'SG', source: 'ssh', severity: 'deny',
    badge: 'DENY', is_deny: true, summary: 'Failed password [REDACTED]'};
  inbound().emit('inbound', record);
  const events = () => appRoot.querySelector('.inbound-list').querySelectorAll('.inbound-row');
  const beforeTheme = inbound();
  const callCount = calls.length;
  await appRoot.querySelector('.theme-toggle').fire('click');
  assert.equal(prefs.get('shield-theme'), 'dark');
  assert.equal(calls.length, callCount);
  assert.equal(inbound(), beforeTheme);
  assert.equal(inbound().closed, undefined);
  assert.equal(appRoot.querySelector('.window-button'), timer);
  assert.equal(run('secondsLeft()'), 300);
  const eventStream = streams.find(s => s.url.pathname === '/api/events');
  eventStream.emit('collector-gaps', {unparsed_npm_lines: 1, unreadable_npm_files: ['<private>']});
  assert.ok(appRoot.querySelector('.notice-panel').textContent.includes('日志采集有缺口'));
  assert.ok(!appRoot.textContent.includes('private'));
  await appRoot.querySelector('.notice-toggle').fire('click');
  eventStream.emit('collector-gaps', {unparsed_npm_lines: 2});
  assert.equal(appRoot.querySelector('.notice-panel'), undefined);
  await appRoot.querySelector('.notice-toggle').fire('click');
  assert.equal(appRoot.querySelectorAll('.notice-item').length, 1);
  eventStream.emit('collector-gaps', {});
  assert.equal(appRoot.querySelector('.notice-panel'), undefined);
  assert.equal(writes.length, 0);
  const row = events()[0];
  assert.equal(row.querySelector('.country-badge').textContent, 'SG');
  assert.equal(row.querySelector('.flag-svg').children[0].attrs.href, '/flags.svg#flag-SG');
  assert.ok(row.textContent.includes(record.summary));
  assert.equal(row.querySelector('.red').textContent, 'DENY');
  assert.equal(row.querySelector('.via-npm'), undefined);
  await row.querySelector('.ip-button').fire('click');
  await settle();
  const inboundDrawer = document.querySelectorAll()[0];
  assert.equal(inboundDrawer.querySelectorAll('.layer').length, 5);
  assertAccessServices(inboundDrawer.querySelector('.diagnosis-trail'));
  inboundDrawer.close();
  const head = events()[0];
  assert.equal(control('削峰合并').attrs['aria-pressed'], 'true');
  inbound().emit('inbound', {...record, ts: record.ts + 5});
  assert.equal(events().length, 1);
  assert.ok(events()[0] === head);
  assert.equal(head.querySelector('.inbound-count').textContent, '×2');
  assert.equal(head.querySelector('.inbound-time').textContent, run(`clock(${record.ts + 5})`));
  assert.equal(run(`inboundSummaryTemplate('[GIN] 2026/12/11 - 10:31:59 | 200 | 2ms | heartbeat')`),
    run(`inboundSummaryTemplate('[GIN] 2026/12/11 - 10:32:04 | 200 | 47µs | heartbeat')`));
  inbound().emit('inbound', {...record, ts: record.ts + 11});
  assert.equal(events().length, 2);
  await control('削峰合并').fire('click');
  assert.equal(events().length, 3);
  await control('削峰合并').fire('click');
  assert.equal(events().length, 2);
  await control('清空屏幕').fire('click');

  const npm = {...record, source: 'npm', service: 'komari', severity: 'ok', is_deny: false,
    badge: '200', summary: 'site=other service=fallback method=GET reason=none'};
  inbound().emit('inbound', npm);
  assertNpmChip(events()[0].querySelector('.inbound-source'), 'Komari');
  inbound().emit('inbound', {...npm, service: 'vaultwarden', ts: npm.ts + 1});
  assert.equal(events().length, 2);
  assertNpmChip(events()[0].querySelector('.inbound-source'), 'Vaultwarden');
  inbound().emit('inbound', {...npm, service: undefined});
  assertNpmChip(events()[0].querySelector('.inbound-source'), '默认站点');
  run('toggleLanguage()');
  inbound().emit('inbound', {...npm, ts: npm.ts + 2});
  assertNpmChip(events()[0].querySelector('.inbound-source'), 'Komari', true);
  run('toggleLanguage()');
  for (const [source, badge, summary, label] of [
    ['fw', 'DROP', 'Firewall drop', run("inboundName('fw')")],
    ['npm', 'TLS', 'TLS 握手失败', 'NPMplus'],
    ['npm', 'ERR', 'Nginx 错误', 'NPMplus'],
  ]) {
    inbound().emit('inbound', {...record, source, badge, summary});
    assert.equal(events()[0].querySelector('.inbound-source').textContent, label);
    assert.equal(events()[0].querySelector('.via-npm'), undefined);
  }
  await control('清空屏幕').fire('click');

  assert.equal(control('隐藏高频正常/本机流').attrs['aria-pressed'], 'true');
  const health = {...record, source: 'npm', country: '', severity: 'ok', is_deny: false,
    badge: '200', summary: 'site=admin service=vpskit-shield method=GET reason=none'};
  for (const local of ['127.0.0.1', '::1', '172.22.0.20', peer]) {
    inbound().emit('inbound', {...health, peer: local});
  }
  inbound().emit('inbound', {...health, service: 'vpskit-shield', summary: 'site=admin method=GET reason=none'});
  assert.equal(events().length, 0);
  for (const status of ['409', '429', '444', '451', '499', '503']) {
    inbound().emit('inbound', {...health, peer: '172.22.0.20', badge: status});
  }
  inbound().emit('inbound', {...health, badge: 'LOG', peer: '::1', summary: 'health status=418'});
  inbound().emit('inbound', {...health, severity: 'warn', peer: '::1', summary: 'local alert'});
  assert.equal(events().length, 8);
  const peerChips = events().flatMap(event => event.querySelectorAll('.peer-chip'));
  assert.ok(peerChips.some(chip => chip.textContent === 'sui' && chip.attrs.title === 's-ui 管理员通道'));
  assert.ok(peerChips.some(chip => chip.textContent === '本机' && chip.attrs.title === '本机回环'));
  run('toggleLanguage()');
  for (const [ip, label, title] of [['172.22.0.20', 'sui', 's-ui admin channel'], ['::1', 'local', 'Loopback']]) {
    const chip = run(`sourceWithCountry(code('${ip}'), '', '${ip}').querySelector('.peer-chip')`);
    assert.equal(chip.textContent, label);
    assert.equal(chip.attrs.title, title);
  }
  run('toggleLanguage()');
  await control('隐藏高频正常/本机流').fire('click');
  assert.equal(events().length, 13);
  await control('隐藏高频正常/本机流').fire('click');
  assert.equal(events().length, 8);
  await control('清空屏幕').fire('click');

  const withoutTrust = inbound();
  await control('只看白名单').fire('click');
  assert.ok(withoutTrust.closed);
  assert.equal(inbound().url.searchParams.get('whitelist_only'), 'true');
  inbound().emit('inbound', {...record, whitelisted: false});
  assert.equal(events().length, 0);
  inbound().emit('inbound', {...record, whitelisted: true});
  assert.equal(events()[0].querySelector('.trusted-peer').textContent, '白名单');
  await control('只看白名单').fire('click');
  for (let i = 0; i < 306; i++) inbound().emit('inbound', {...record, summary: 'Event ' + i});
  assert.equal(events().length, 300);
  assert.equal(events().at(-1).querySelector('.inbound-summary').textContent, 'Event 6');
  await control('清空屏幕').fire('click');
  assert.equal(events().length, 0);
  let previous = inbound();
  await control('暂停').fire('click');
  assert.ok(previous.closed);
  await control('继续').fire('click');
  assert.equal(inbound().closed, undefined);
  previous = inbound();
  await control('仅看拦截').fire('click');
  assert.ok(previous.closed);
  assert.equal(inbound().url.searchParams.get('deny_only'), 'true');
  const ipField = appRoot.find(x => x.attrs.placeholder === '筛选来源 IP')[0];
  ipField.value = '2001:db8::1';
  await ipField.parent.fire('submit');
  assert.equal(inbound().url.searchParams.get('ip'), ipField.value);
  previous = inbound();
  await control('NPMplus').fire('click');
  assert.ok(previous.closed);
  assert.equal(inbound().url.searchParams.get('sources'), 'ssh,sui,f2b,fw,cpa,derp');
  previous = inbound();
  document.hidden = true;
  await document.fire('visibilitychange');
  assert.ok(previous.closed);
  document.hidden = false;
  await document.fire('visibilitychange');
  assert.equal(inbound().closed, undefined);
  previous = inbound();
  await control('30 天访问记录（入库）').fire('click');
  assert.ok(previous.closed);
  assert.ok(calls.some(url => url.pathname === '/api/search' && url.searchParams.has('start')));
  await settle();
  assertAccessServices(appRoot.querySelector('.traffic-results'));
  await control('只看白名单').fire('click');
  await control('隐藏高频正常/本机流').fire('click');
  await settle();
  assert.ok(calls.some(url => url.pathname === '/api/search' && url.searchParams.get('whitelist_only') === 'true'
    && url.searchParams.get('hide_local') === 'true'));
  assert.ok(appRoot.querySelector('.trusted-peer'));
  assert.ok(!appRoot.textContent.includes('1.1.1.1'));
  await control('核心入站实时流（不落库）').fire('click');
  previous = inbound();
  location.pathname = '/overview';
  run('render()');
  assert.ok(previous.closed);
  await settle();
  assertAccessServices(appRoot.querySelector('.overview-live'));
  assert.equal(appRoot.querySelectorAll('.sparkline').length, 4);
  assert.ok(appRoot.querySelector('.metric-list').textContent.includes('50%'));
  assert.equal(appRoot.querySelectorAll('.ring').length, 1);
  assert.ok(appRoot.querySelector('.notice-panel').textContent.includes('已停止的服务'));
  const countBeforeFilter = calls.length;
  await appRoot.querySelector('.overview-live').querySelectorAll('.segment')[1].fire('click');
  await settle();
  assert.equal(calls.length, countBeforeFilter + 1);
  assert.equal(calls.at(-1).pathname, '/api/search');
  assert.equal(calls.at(-1).searchParams.get('blocked'), 'true');
  const core = appRoot.querySelector('.stack-mini-grid');
  assert.equal(core.querySelectorAll('.stack-mini').length, 1);
  assert.ok(core.textContent.includes('NPMplus'));
  const feed = run(`accessList(['unban', 'found'].map(reason => ({ip: '${peer}', service: 'fail2ban',
                           country: 'SG', reason, blocked: false, last_seen: 1780646400})))`);
  assert.equal(feed.find(x => classes(x, 'country-badge')).length, 4);
  assert.ok(feed.find(x => x.attrs.title === '新加坡').every(x => x.textContent === 'SG'));
  assert.equal(feed.find(x => classes(x, 'blue') && x.textContent === '已解封').length, 2);
  assert.equal(feed.find(x => classes(x, 'amber') && x.textContent === '违规探测').length, 2);
  assert.ok(!feed.textContent.includes('正常放行'));
  assert.equal(run(`countryBadge('--')`), null);
  for (const cc of ['US', 'PK']) {
    const flag = run(`countryBadge('${cc}')`);
    assert.equal(flag.textContent, cc);
    assert.equal(flag.querySelector('.flag-svg').children[0].attrs.href, '/flags.svg#flag-' + cc);
  }
  const fallback = run(`countryBadge('BQ')`);
  assert.match(fallback.textContent, /^BQ · /);
  assert.equal(fallback.querySelector('.flag-svg'), undefined);
  assert.equal(run(`toggleLanguage(); countryBadge('SG').attrs.title`), 'Singapore');
  run(`toggleLanguage(); diagnose('${peer}')`);
  await settle();
  const drawer = document.querySelectorAll()[0];
  assert.match(drawer.textContent, /SG · 新加坡/);
  assert.match(drawer.textContent, /4 次处置/);
  const permanent = drawer.find(x => x.tag === 'button' && x.textContent === '永久拉黑')[0];
  assert.equal(permanent.disabled, false);
  const clicking = permanent.fire('click');
  const confirm = document.querySelectorAll().at(-1);
  await confirm.find(x => x.tag === 'button' && classes(x, 'danger'))[0].fire('click');
  await clicking;
  assert.deepEqual(writes, [{method: 'blacklist.add', payload: {source: peer, note: 'shield-diagnose-permanent'}}]);
  for (const [reason, hint] of [['allowlisted', '有效白名单'], ['protected', '此来源受保护']]) {
    blockDisabled = reason;
    run(`diagnose('${peer}')`);
    await settle();
    const protectedDrawer = document.querySelectorAll().at(-1);
    assert.ok(protectedDrawer.find(x => x.tag === 'button' && x.textContent === '永久拉黑')[0].disabled);
    assert.ok(protectedDrawer.textContent.includes(hint));
  }
  document.querySelectorAll().forEach(dialog => dialog.close());
  location.pathname = '/radar';
  run("state.radar.mode = 'trusted'; render()");
  await settle();
  const note = appRoot.querySelector('.record-note');
  assert.equal(note.textContent, 'Previous note <b>');
  assert.equal(note.children.length, 1);
  const editButtons = () => appRoot.find(x => x.tag === 'button' && x.textContent === '修改');
  assert.equal(editButtons().length, 2);
  await editButtons()[0].fire('click');
  let edit = document.querySelectorAll().at(-1);
  assert.equal(edit.attrs['aria-label'], '修改白名单条目');
  let [source, permanentField, duration, noteField, webBox, webDropBox, firewallBox] = edit.find(x => x.tag === 'input');
  assert.equal(source.value, peer + '/32');
  assert.equal(permanentField.checked, true);
  assert.equal(duration.disabled, true);
  assert.equal(duration.value, '7');
  assert.equal(duration.attrs.max, '365');
  assert.equal(webBox.checked, true);
  assert.equal(webDropBox.checked, true);
  assert.equal(firewallBox.checked, false);
  assert.equal(noteField.value, 'Previous note <b>');
  permanentField.checked = false;
  await permanentField.fire('change');
  assert.equal(duration.disabled, false);
  source.value = 'updated.example.net';
  duration.value = '365';
  await edit.find(x => x.tag === 'form')[0].fire('submit');
  assert.deepEqual(writes.at(-1), {method: 'whitelist.edit', payload: {
    old_source: peer + '/32', source: 'updated.example.net', days: 365,
    scopes: ['web', 'web_drop'], note: 'Previous note <b>',
  }});
  await settle();
  await editButtons()[1].fire('click');
  edit = document.querySelectorAll().at(-1);
  [source, permanentField, duration, noteField, webBox, webDropBox, firewallBox] = edit.find(x => x.tag === 'input');
  assert.equal(source.value, 'home.example.net');
  assert.equal(duration.value, '2');
  assert.equal(webBox.checked, true);
  assert.equal(webDropBox.checked, false);
  assert.equal(firewallBox.checked, false);
  permanentField.checked = true;
  await permanentField.fire('change');
  assert.equal(duration.disabled, true);
  await edit.find(x => x.tag === 'form')[0].fire('submit');
  assert.deepEqual(writes.at(-1), {method: 'whitelist.edit', payload: {
    old_source: 'home.example.net', source: 'home.example.net', scopes: ['web'], note: '',
  }});
  await settle();
  await control('添加白名单').fire('click');
  const add = document.querySelectorAll().at(-1);
  [source, permanentField, duration, noteField, webBox, webDropBox, firewallBox] = add.find(x => x.tag === 'input');
  assert.equal(add.find(x => x.attrs.class === 'fresh-2fa').length, 0);
  assert.equal(webBox.checked, false);
  assert.equal(webDropBox.checked, false);
  assert.equal(firewallBox.checked, false);
  source.value = '203.0.113.8';
  permanentField.checked = true;
  await permanentField.fire('change');
  const addForm = add.find(x => x.tag === 'form')[0];
  const writesBeforeAdd = writes.length;
  await addForm.fire('submit');
  assert.equal(add.find(x => x.attrs.role === 'alert')[0].textContent, '至少选择一项放行能力。');
  assert.equal(writes.length, writesBeforeAdd);
  webBox.checked = true;
  await addForm.fire('submit');
  assert.deepEqual(writes.at(-1), {method: 'whitelist.add', payload: {
    source: '203.0.113.8', scopes: ['web'], note: '',
  }});
  await control('添加白名单').fire('click');
  const firewallAdd = document.querySelectorAll().at(-1);
  let firewallInputs = firewallAdd.find(x => x.tag === 'input');
  firewallInputs.find(x => x.attrs.placeholder === '203.0.113.8').value = '203.0.113.9';
  const firewallScope = firewallInputs.at(-1);
  firewallScope.checked = true;
  const submitFirewall = firewallAdd.find(x => x.tag === 'form')[0].fire('submit');
  await settle();
  const fresh = document.querySelectorAll().at(-1);
  assert.ok(fresh.textContent.includes('请输入新的 6 位 2FA 验证码。')
    || fresh.textContent.includes('Enter a fresh six-digit 2FA code.'));
  assert.ok(fresh.textContent.includes('用于登录的动态码已使用')
    || fresh.textContent.includes('The sign-in code has already been used'));
  const freshInputs = fresh.find(x => x.tag === 'input');
  assert.equal(freshInputs.length, 6);
  freshInputs.forEach((field, index) => { field.value = String(index + 1); });
  fetchMode = 'invalid step-up code';
  await fresh.find(x => x.tag === 'form')[0].fire('submit');
  assert.equal(fresh.open, true);
  assert.equal(firewallAdd.open, true);
  assert.ok(fresh.find(x => x.attrs.role === 'alert')[0].textContent);
  assert.ok(freshInputs.every(field => field.value === ''));
  assert.equal(run('state.authenticated'), true);
  fetchMode = 'ok';
  freshInputs.forEach((field, index) => { field.value = String(index + 1); });
  await fresh.find(x => x.tag === 'form')[0].fire('submit');
  await submitFirewall;
  assert.equal(fresh.open, false);
  assert.equal(firewallAdd.open, false);
  assert.deepEqual(writes.at(-1), {method: 'whitelist.add', payload: {
    source: '203.0.113.9', days: 7, scopes: ['firewall'], note: '', totp_code: '123456',
  }});
  ctx.unlockCalls = 0;
  ctx.expiredCalls = 0;
  run("configureAPI({askForUnlock: () => { globalThis.unlockCalls += 1; }, onExpired: () => { globalThis.expiredCalls += 1; }})");
  run('grant = null');
  fetchMode = 'invalid step-up code';
  await run("write('whitelist.add', {source: '203.0.113.10', scopes: ['firewall'], totp_code: '123456'})").catch(() => {});
  assert.equal(ctx.unlockCalls, 0);
  assert.equal(ctx.expiredCalls, 0);
  fetchMode = 'fresh 2FA required';
  await run("write('whitelist.add', {source: '203.0.113.10', scopes: ['firewall'], totp_code: '123456'})").catch(() => {});
  assert.equal(ctx.expiredCalls, 0);
  fetchMode = 'expired session';
  await run("write('whitelist.add', {source: '203.0.113.10', scopes: ['firewall'], totp_code: '123456'})").catch(() => {});
  assert.equal(ctx.expiredCalls, 1);
  fetchMode = 'ok';
  run('configureAPI({askForUnlock: stepDialog, onExpired: expireSession, onWindow: renderWindow})');
  run("grant = {token: 'initial-grant', deadline: performance.now() + 300000}");
  run('renderWindow()');
  location.pathname = '/audit';
  run('render()');
  await settle();
  const cards = () => appRoot.querySelectorAll('.stack-card');
  assert.equal(cards().length, 1);
  assert.match(cards()[0].textContent, /01-npmplus/);
  assert.equal(control('显示未运行服务 (2)').attrs['aria-expanded'], 'false');
  await control('显示未运行服务 (2)').fire('click');
  assert.equal(cards().length, 3);
  assert.ok(cards().some(card => card.textContent.includes('已停止')));
  assert.ok(cards().some(card => card.textContent.includes('未安装')));
  await control('隐藏未运行服务').fire('click');
  assert.equal(cards().length, 1);
  assert.ok(appRoot.textContent.includes('NPMplus 日志覆盖'));
  assert.ok(appRoot.textContent.includes('累计未解析的访问日志 1 条'));
  await control('清零计数').fire('click');
  await settle();
  assert.deepEqual(writes.at(-1), {method: 'collector.clear_unparsed', payload: {}});
  assert.equal(control('清零计数'), undefined);
  streams.find(stream => stream.url.pathname === '/api/events')
    .emit('collector-gaps', {unparsed_npm_lines: 1});
  assert.ok(control('清零计数'));
  assert.ok(appRoot.textContent.includes('累计未解析的访问日志 1 条'));
  stackRows = stackRows.map(stack => ({...stack, running: null}));
  run('render()');
  await settle();
  assert.equal(cards().length, 2);
  stackRows = stackRows.map(stack => ({...stack, running: false}));
  run('render()');
  await settle();
  assert.ok(appRoot.textContent.includes('暂无运行中的服务'));
  assert.equal(cards().length, 0);
  location.pathname = '/overview';
  run('render()');
  await settle();
  assert.ok(appRoot.querySelector('.stack-mini-grid').textContent.includes('暂无运行中的服务'));
  const beforeArchive = calls.length;
  run('inspectBucket({bucket: now() - 31 * 86400}, 86400)');
  assert.equal(location.pathname, '/overview');
  assert.equal(calls.length, beforeArchive);
  const bucket = run('now() - 7200');
  run('inspectBucket({bucket: ' + bucket + '}, 3600)');
  await settle();
  assert.equal(location.pathname, '/traffic');
  const latestSearch = () => calls.filter(url => url.pathname === '/api/search').at(-1).searchParams;
  assert.equal(latestSearch().get('start'), String(bucket));
  assert.equal(latestSearch().get('end'), String(bucket + 3600));
  await appRoot.querySelector('.time-filter').fire('click');
  await settle();
  assert.equal(latestSearch().has('end'), false);
  const picker = appRoot.querySelector('.service-picker');
  await picker.fire('click');
  assert.equal(picker.attrs['aria-expanded'], 'true');
  const statusSelect = appRoot.find(node => node.tag === 'select')[0];
  statusSelect.value = '444';
  await statusSelect.fire('change');
  await settle();
  assert.equal(latestSearch().get('status'), '444');
  milliseconds = 300000;
  assert.equal(run('secondsLeft()'), 0);
  await run("signIn('challenge', 'recovery', true)");
  assert.equal(run('secondsLeft()'), 0);
  assert.ok(run('issues.size') > 0);
  run('expireSession(false)');
  assert.equal(run('issues.size'), 0);
  assert.equal(appRoot.querySelector('.notice-panel'), undefined);
  assert.equal(eventStream.closed, true);
  localStorage.setItem = () => { throw new Error('storage unavailable'); };
  await appRoot.querySelector('.theme-toggle').fire('click');
  assert.equal(document.documentElement.attrs['data-theme'], 'light');
  const css = fs.readFileSync('styles.css', 'utf8');
  assert.match(css, /html,\s*body\s*\{[^}]*width:\s*100%[^}]*max-width:\s*100%[^}]*overflow-x:\s*clip/);
  assert.match(css, /#app,\s*\.screen,\s*\.topbar,\s*\.panel\s*\{[^}]*min-width:\s*0/);
  assert.doesNotMatch(css, /\.chips\s*\{[^}]*margin-right:\s*-/);
  assert.match(css, /grid-template-areas: "time source status peer summary count"/);
  assert.match(css, /grid-template-areas: "time source source status count" "peer peer summary summary summary"/);
  console.log('SHIELD_DOM_TEST_DONE');
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        result = subprocess.run([node, "-"], input=script, cwd=ROOT / WEB_ROOT, capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SHIELD_DOM_TEST_DONE", result.stdout)

    def test_install_restores_public_directory_modes_under_restrictive_umask(self):
        runtime = self.root / lifecycle.RUNTIME.relative_to("/")
        proxy_dir = self.root / lifecycle.PROXY_ENV.parent.relative_to("/")
        dropin_dir = self.root / "etc/systemd/system" / lifecycle.PROXY_GROUP.parent
        for mask in (0o027, 0o077):
            with self.subTest(umask=oct(mask)):
                previous = os.umask(mask)
                try:
                    lifecycle.write_proxy_config(self.root, "https://ops-kit.example.org", 20550, 20551)
                    self.assertEqual(install(self.root), mask == 0o027)
                    self.assertEqual(os.umask(mask), mask)
                    for directory in (runtime, proxy_dir, dropin_dir):
                        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
                    lifecycle.audit_web(runtime, uid=os.geteuid())
                    # Simulate directories left by the old installer before upgrading.
                    for directory in (runtime, proxy_dir, dropin_dir):
                        directory.chmod(0o750)
                finally:
                    os.umask(previous)

    def test_reenrollment_preserves_by_default_and_audits_each_explicit_reset(self):
        cases = (
            (False, [], None),
            (True, [""], None),
            (True, ["1"], None),
            (True, ["4", ""], None),
            (True, ["2", "YES"], "reset-password"),
            (True, ["3", "YES"], "reset-2fa"),
            (True, ["4", "YES"], "reset-credentials"),
        )
        for index, (tty, answers, action) in enumerate(cases):
            with self.subTest(tty=tty, answers=answers, action=action):
                root = self.root / f"case-{index}"
                root.mkdir(mode=0o700)
                auth_path, ledger_path = root / "auth.sqlite3", root / "ledger.sqlite3"
                with closing(Auth(auth_path)) as auth:
                    auth.enroll(PASSWORD, SEED)
                    original_hash = auth._get("password")

                def check_lock(auth):
                    with (root / "ssh.lock").open() as handle:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return original_status(auth)

                original_status = Auth.ssh_status
                with (patch.object(shield_cli, "ROOT_DATA", root),
                      patch.object(shield_cli, "private_root"),
                      patch.object(shield_cli, "signing_key", return_value=KEY) as signing,
                      patch.object(shield_cli.sys.stdin, "isatty", return_value=tty),
                      patch.object(Auth, "ssh_status", check_lock),
                      patch.object(shield_cli, "_password", return_value="updated-password") as password,
                      patch.object(shield_cli, "enrollment_seed", return_value=(b"x" * 20, 123)) as seed,
                      patch("builtins.input", side_effect=answers) as choose,
                      patch("builtins.print") as output):
                    shield_cli.ssh_action("enroll", SimpleNamespace())
                output.assert_any_call("检测到本地已有 Shield 凭据，默认沿用现有密码与 2FA（日常升级无需重新初始化）")
                self.assertEqual(choose.call_count, len(answers))
                change_password = action in ("reset-password", "reset-credentials")
                change_seed = action in ("reset-2fa", "reset-credentials")
                self.assertEqual(password.call_count, int(change_password))
                self.assertEqual(seed.call_count, int(change_seed))
                with closing(Auth(auth_path)) as auth:
                    self.assertEqual(auth._get("password") != original_hash, change_password)
                    self.assertEqual(auth._get("seed"), (b"x" * 20 if change_seed else SEED).hex())
                    self.assertEqual(auth._get("last_totp"), "123" if change_seed else "-1")
                if action:
                    signing.assert_called_once_with(create=False)
                    with closing(Store(ledger_path, audit_key=KEY)) as ledger:
                        self.assertTrue(ledger.verify_audit_chain())
                        self.assertEqual([(row["action"], row["result"]) for row in ledger.audit_list()],
                                         [("ssh." + action, "applied"), ("ssh." + action, "pending")])
                else:
                    signing.assert_not_called()
                    self.assertFalse(ledger_path.exists())

    def test_ssh_enroll_keeps_root_data_private_under_shell_umask(self):
        root_data = self.root / "broker"
        uid = os.geteuid()
        check_mode = lifecycle.check_mode
        enroll = Auth.enroll
        sidecars = {name + suffix for name in ("auth.sqlite3", "ledger.sqlite3")
                    for suffix in ("-wal", "-shm")}

        def assert_private_files():
            for path in root_data.iterdir():
                check_mode(path, uid, 0o600, kind=stat.S_ISREG)

        def check_enrollment(auth, *args, **kwargs):
            codes = enroll(auth, *args, **kwargs)
            names = {path.name for path in root_data.iterdir()}
            self.assertTrue(sidecars | {"ssh.lock"} <= names)
            self.assertEqual(os.umask(0o077), 0o077)
            assert_private_files()
            return codes

        previous = os.umask(0o022)
        try:
            with (patch.object(shield_cli, "ROOT_DATA", root_data),
                  patch.object(shield_cli, "os", wraps=os) as cli_os,
                  patch.object(shield_cli, "check_mode", side_effect=
                               lambda path, _uid, mode, **kwargs: check_mode(path, uid, mode, **kwargs)),
                  patch.object(shield_cli.sys.stdin, "isatty", return_value=True),
                  patch.object(shield_cli, "_password", return_value=PASSWORD),
                  patch.object(shield_cli, "enrollment_seed", return_value=(SEED, -1)),
                  patch.object(Auth, "enroll", autospec=True, side_effect=check_enrollment) as enroll_call,
                  patch("builtins.print")):
                cli_os.geteuid.return_value = 0
                shield_cli.ssh_action("enroll", SimpleNamespace())
                enroll_call.assert_called_once()
            self.assertEqual(os.umask(0o022), 0o022)
            self.assertTrue((root_data / "ssh.lock").is_file())
            assert_private_files()
        finally:
            os.umask(previous)

    def test_database_open_repairs_existing_wal_and_shm_modes(self):
        previous = os.umask(0o022)
        try:
            for database in (Auth, Store):
                with self.subTest(database=database.__name__):
                    path = self.root / (database.__name__ + ".sqlite3")
                    with closing(database(path)):
                        sidecars = [path.with_name(path.name + suffix) for suffix in ("-wal", "-shm")]
                        for sidecar in sidecars:
                            sidecar.chmod(0o644)
                        with closing(database(path)):
                            for sidecar in sidecars:
                                lifecycle.check_mode(sidecar, os.geteuid(), 0o600, kind=stat.S_ISREG)
        finally:
            os.umask(previous)

    def test_gateway_template_routing_and_guard_logging(self):
        self.assertIn("live_inbound.py", lifecycle.PYTHON_FILES)
        templates = ROOT / "templates/srv"
        guard = (templates / "nginx-snippets/admin-shield-guard.conf").read_text()
        self.assertIn('if ($vpskit_peer = "__SUI_NET_IP__")', guard)
        self.assertIn(r'if ($vpskit_peer ~ "^100\.', guard)
        self.assertIn('if ($vpskit_peer = "127.0.0.1")', guard)
        self.assertIn('if ($vpskit_peer = "::1")', guard)
        self.assertIn("return 444;", guard)
        self.assertNotIn("$http_x_forwarded_for", guard)
        self.assertNotIn("$remote_addr", guard)
        locations = dict(re.findall(r"^location ([^\n]+) \{\n(.*?)\n\}", guard, re.M | re.S))
        self.assertEqual(list(locations), ["~ ^/", "= /api/events", "= /api/stream", "= /api/live-inbound"])
        self.assertIn("proxy_ignore_client_abort off;", locations["= /api/live-inbound"])
        self.assertNotIn("location / {", guard)
        for scope, block in locations.items():
            for directive in ("proxy_pass http://unix:/run/vpskit-shield-http/http.sock;",
                              "proxy_http_version 1.1;", "proxy_set_header Host $http_host;",
                              "proxy_set_header X-Real-IP $vpskit_peer;", "proxy_set_header X-Forwarded-Proto https;",
                              'proxy_set_header Connection "";'):
                self.assertIn(directive, block)
            if scope != "~ ^/":
                for directive in ("proxy_buffering off;", "proxy_cache off;", "proxy_read_timeout 3600s;",
                                  "chunked_transfer_encoding on;"):
                    self.assertIn(directive, block)
        routes = json.loads((templates / "s-ui-snippets/routing-and-warp.json").read_text())["rules"]
        admin = [rule for rule in routes if "ops-kit.__SRV_DOMAIN__" in rule.get("domain", [])]
        self.assertEqual([rule["action"] for rule in admin], ["route-options", "route", "reject"])
        self.assertTrue(all(rule["auth_user"] == ["__SUI_ADMIN_USER__"] for rule in admin[:2]))
        self.assertNotIn("auth_user", admin[2])
        maps = edge_runtime.base_http("example.org", ["ops-kit"], ["_", "localhost"])
        self.assertIn('"ops-kit.example.org" admin;', maps)
        self.assertIn('"ops-kit.example.org" vpskit-shield;', maps)
        self.assertIn("):444$ guard;", maps)

    def test_rescue_compliance_requires_active_shield_acl_and_socket_proxy(self):
        edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.ops / "ports.env").write_text("SUI_NET_IP=172.22.0.20\n")
        snippets = edge.ops / "nginx-snippets"
        snippets.mkdir(exist_ok=True)
        templates = ROOT / "templates/srv/nginx-snippets"
        for name in ("admin-rescue-guard.conf", "admin-cpa-guard.conf", "admin-sui-guard.conf"):
            (snippets / name).write_text((templates / name).read_text().replace("__SUI_NET_IP__", "172.22.0.20"))
        guard = snippets / "admin-shield-guard.conf"
        good = (templates / guard.name).read_text().replace("__SUI_NET_IP__", "172.22.0.20").replace(
            "__SRV_DOMAIN__", "example.org")

        def rescue():
            items = compliance(edge, enrolled=True, verify=lambda: True)
            return next(item["state"] for item in items if item["id"] == "rescue")

        guard.unlink(missing_ok=True)
        self.assertEqual(rescue(), "warn")
        guard.write_text(good)
        self.assertEqual(rescue(), "pass")
        for broken in (
            good.replace('$vpskit_peer = "172.22.0.20"', '$http_x_forwarded_for = "172.22.0.20"'),
            good.replace('"172.22.0.20"', '"172.22.0.21"'),
            good.replace('$vpskit_peer ~', '$http_x_forwarded_for ~'),
            good.replace('    return 444;', '    # return 444;'),
            good.replace('    proxy_pass ', '    # proxy_pass '),
            good.replace('/run/vpskit-shield-http/http.sock;', '/run/other.sock;'),
            good.replace('location = /api/live-inbound', 'location = /api/old-live'),
        ):
            with self.subTest(broken=broken):
                guard.write_text(broken)
                self.assertEqual(rescue(), "warn")

    def test_cli_audit_exposes_allowlisted_collector_status(self):
        path = self.root / "collector-status.json"
        path.write_text('{"missing_npm_access_log": 1, "unparsed_npm_lines": 2}')
        path.chmod(0o600)
        read = shield_cli.collector_status
        with (patch.object(shield_cli, "service_user", return_value=SimpleNamespace(pw_uid=os.geteuid())),
              patch.object(shield_cli, "collector_status", side_effect=lambda: read(path)),
              patch.object(shield_cli, "audit", return_value={"http": "active"})):
            self.assertEqual(shield_cli.service_status(chain=True)["collector_gaps"],
                             {"missing_npm_access_log": 1, "unparsed_npm_lines": 2})
            path.write_text(json.dumps({"unreadable_npm_streams": 2, "unreadable_npm_files": [
                "error.log", "fallback_error.log.1.gz", "/srv/logs/access.log", "../access.log",
                "proxy-host-3_access.log", "error.log\nprivate content", 2, "error.log",
            ]}))
            self.assertEqual(shield_cli.service_status(chain=True)["collector_gaps"], {
                "unreadable_npm_streams": 2, "unreadable_npm_files": ["error.log", "fallback_error.log.1.gz"],
            })
            path.write_text('{"unparsed_npm_lines": "private value"}')
            self.assertEqual(shield_cli.service_status()["collector_gaps"], {"collector_status_unavailable": 1})

    def test_gateway_render_proxy_config_and_rollback(self):
        ops = self.root / "srv/ops"
        ops.mkdir(parents=True)
        (ops / "ports.env").write_text('SRV_DOMAIN="example.org"\nSUI_NET_IP=172.22.0.20\n'
                                       'NPM_NET_IP=172.22.0.10\nWARP_NET_IP=172.22.0.80\nSUI_ADMIN_USER="owner#1"\n')
        self.assertEqual(lifecycle.srv_domain(self.root), "example.org")
        self.assertTrue(lifecycle.render_gateway(self.root, "example.org"))
        proxy = self.root / lifecycle.PROXY_ENV.relative_to("/")
        self.assertEqual(proxy.read_text(), "SHIELD_ORIGIN=https://ops-kit.example.org\n"
                                           "SHIELD_PROXY_UID=20010\nSHIELD_PROXY_GID=20010\n"
                                           "SHIELD_PROXY_MANAGED=auto\n")
        self.assertEqual(stat.S_IMODE(proxy.stat().st_mode), 0o644)
        self.assertEqual((proxy.stat().st_uid, proxy.stat().st_gid), (os.geteuid(), os.getegid()))
        guard = ops / "nginx-snippets/admin-shield-guard.conf"
        self.assertIn('if ($vpskit_peer = "172.22.0.20")', guard.read_text())
        self.assertNotIn("__SRV_DOMAIN__", guard.read_text())
        routes = json.loads((ops / "s-ui-snippets/routing-and-warp.json").read_text())["rules"]
        self.assertEqual(routes[2]["auth_user"], ["owner#1"])
        self.assertIn("ops-kit.example.org", routes[2]["domain"])
        self.assertTrue(lifecycle.write_proxy_config(self.root, "https://explicit.example.org", 20010))
        self.assertFalse(lifecycle.render_gateway(self.root, "example.org"))
        self.assertIn("https://explicit.example.org", proxy.read_text())
        self.assertIn("SHIELD_PROXY_MANAGED=manual", proxy.read_text())
        with self.assertRaises(ValueError):
            lifecycle.write_proxy_config(self.root, "http://example.org", 20010)
        with patch.object(lifecycle, "check_mode", return_value=SimpleNamespace(st_gid=0)) as check:
            self.assertEqual(lifecycle.audit_proxy_env(proxy)["SHIELD_PROXY_UID"], "20010")
            check.assert_called_once_with(proxy, 0, 0o644, kind=stat.S_ISREG)
        stop(Mock(), remove=True, root=self.root)
        self.assertFalse(proxy.exists())

    def test_edge_render_refreshes_only_managed_auto_origins(self):
        args = ["--edge-render", "--root", str(self.root)]
        path = self.root / lifecycle.PROXY_ENV.relative_to("/")
        with patch("builtins.print"):
            edge_cli.main(args)
            self.assertIn("https://ops-kit.example.com", path.read_text())
            self.assertIn("SHIELD_PROXY_MANAGED=auto", path.read_text())
            edge_cli.main([*args, "--domain", "new.example.org"])
            self.assertIn("https://ops-kit.new.example.org", path.read_text())
            lifecycle.write_proxy_config(self.root, "https://custom.example.org", 20012)
            manual = path.read_text()
            edge_cli.main([*args, "--domain", "replacement.example.org"])
            self.assertEqual(path.read_text(), manual)
            legacy = manual.replace("SHIELD_PROXY_MANAGED=manual\n", "")
            path.write_text(legacy)
            edge_cli.main([*args, "--domain", "replacement.example.net"])
            self.assertEqual(path.read_text(), legacy)

    def test_shield_menu_applies_custom_proxy_settings_after_confirmation(self):
        script = '''
source modules/08-edge.sh
require_root() { :; }
ui_screen_header() { :; }
prompt_input() {
    case "$3" in
        choice) saved_count=$((saved_count + 1))
            if [[ "$saved_count" -eq 1 ]]; then printf -v "$3" p; else printf -v "$3" 0; fi ;;
        proxy_origin) printf -v "$3" https://ops-kit.example.org ;;
        proxy_uid) printf -v "$3" 20550 ;;
        proxy_gid) printf -v "$3" 20551 ;;
    esac
    return 0
}
prompt_confirm_yes() { [[ "$1" == *Shield* && "$ALLOW_TEST_CONFIRM" == yes ]]; }
shield_cli() { printf 'CALL %s\\n' "$*"; }
saved_count=0
_edge_menu_shield
'''
        for answer in ("yes", "no"):
            result = subprocess.run(["bash", "-c", script], cwd=ROOT, check=True, capture_output=True, text=True,
                                    env=os.environ | {"ALLOW_TEST_CONFIRM": answer}, timeout=5)
            call = "CALL proxy-config --proxy-uid 20550 --proxy-gid 20551 --origin https://ops-kit.example.org"
            self.assertEqual(call in result.stdout, answer == "yes")

    def test_proxy_config_command_and_cli_environment_priority(self):
        configured = Mock(return_value=True)
        systemctl = Mock(return_value="ActiveState=inactive\nUnitFileState=enabled\n")
        with (patch("shield_cli.os.geteuid", return_value=0),
              patch("shield_cli.write_proxy_config", configured), patch("shield_cli.run", systemctl),
              patch("shield_cli.Path") as filesystem):
            filesystem.return_value.__truediv__.return_value.is_file.return_value = True
            shield_cli.main(["proxy-config", "--origin", "https://ops-kit.example.org", "--proxy-uid", "20010"])
        self.assertEqual(configured.call_args.args[1:], ("https://ops-kit.example.org", 20010, None))
        self.assertEqual(systemctl.call_args_list[0].args, ("systemctl", "daemon-reload"))
        systemctl.assert_called_with("systemctl", "restart", UNITS[2])
        env = {"SHIELD_ORIGIN": "https://from-env.example.org", "SHIELD_PROXY_UID": "20010", "SHIELD_PROXY_GID": "20011"}
        for flags, expected in (
            ([], ("https://from-env.example.org", [20010], 20011)),
            (["--origin", "https://cli.example.org", "--proxy-uid", "20012", "--proxy-gid", "20013"],
             ("https://cli.example.org", [20012], 20013)),
        ):
            args = shield_cli.parser().parse_args(["serve", *flags])
            self.assertEqual(lifecycle.proxy_settings(args.origin, args.proxy_uid, args.proxy_gid, env=env), expected)
        self.assertEqual(lifecycle.audit_proxy_gid(Mock(return_value="serve"), env), 20011)
        self.assertEqual(lifecycle.audit_proxy_gid(Mock(return_value="serve --proxy-gid=20013"), env), 20013)

    def test_custom_proxy_group_is_installed_audited_and_removed(self):
        unit_dir = self.root / "etc/systemd/system"
        dropin = unit_dir / lifecycle.PROXY_GROUP
        proxy = self.root / lifecycle.PROXY_ENV.relative_to("/")
        lifecycle.write_proxy_config(self.root, "https://ops-kit.example.org", 20550, 20551)
        self.assertEqual(dropin.read_text(), "[Service]\nSupplementaryGroups=20551\nRuntimeDirectoryMode=0750\n")
        self.assertEqual(stat.S_IMODE(dropin.stat().st_mode), 0o644)
        self.assertTrue(install(self.root))
        dropin.unlink()
        self.assertTrue(install(self.root))
        self.assertFalse(install(self.root))
        with patch.object(lifecycle, "check_mode", return_value=SimpleNamespace(st_gid=0)):
            systemctl = Mock(return_value="adm systemd-journal 20010 20551\n")
            lifecycle.audit_proxy_group(systemctl, unit_dir, 20551)
            systemctl.return_value = "adm systemd-journal 20010\n"
            with self.assertRaisesRegex(ValueError, "loaded systemd unit"):
                lifecycle.audit_proxy_group(systemctl, unit_dir, 20551)
            dropin.write_text("[Service]\nSupplementaryGroups=20552\n")
            with self.assertRaisesRegex(ValueError, "configuration drift"):
                lifecycle.audit_proxy_group(systemctl, unit_dir, 20551)
        original = proxy.read_text()
        lifecycle.write_proxy_config(self.root, "https://ops-kit.example.org", 20010)
        with patch.object(lifecycle, "check_mode", return_value=SimpleNamespace(st_gid=0)):
            lifecycle.audit_proxy_group(Mock(return_value="20010"), unit_dir, 20010)
        proxy.write_text(original)
        self.assertTrue(install(self.root))
        other = dropin.with_name("90-local.conf")
        other.write_text("[Service]\n")
        stop(Mock(), remove=True, root=self.root)
        self.assertFalse(dropin.exists())
        self.assertTrue(other.is_file())

    def test_http_socket_custom_group_must_be_available_before_binding(self):
        uid, gid, custom = 503, 504, 20551
        path = self.root / "http" / "http.sock"
        app = HTTPServer(None, None, None, path=path, origin="https://ops-kit.example.org",
                         proxy_uids=[20550], proxy_gid=custom)
        with (patch("shield_http.os.geteuid", return_value=uid), patch("shield_http.os.getegid", return_value=gid),
              patch("shield_http.os.getgroups", return_value=[20010]) as groups):
            with self.assertRaisesRegex(PermissionError, str(custom)):
                app._bind(Mock())
            self.assertFalse(path.parent.exists())
            groups.return_value.append(custom)
            sock = Mock()
            sock.bind.side_effect = lambda filename: os.mknod(filename, stat.S_IFSOCK | 0o600)
            with (patch("shield_http.os.fstat", return_value=SimpleNamespace(st_uid=uid)),
                  patch("shield_http.os.fchown") as chown_dir, patch("shield_http.os.chown") as chown_socket):
                app._bind(sock)
            self.assertEqual(chown_dir.call_args.args[1:], (-1, custom))
            chown_socket.assert_called_once_with(path, -1, custom, follow_symlinks=False)
            asyncio.run(app.close())

    def test_npmplus_timezone_reads_private_stack_env_and_publishes_only_tz(self):
        stack_env = self.root / lifecycle.NPM_STACK_ENV
        stack_env.parent.mkdir(parents=True)
        stack_env.write_text("SECRET=private-fixture\nTZ='Asia/Tokyo' # container zone\n")
        stack_env.chmod(0o600)
        env = self.root / lifecycle.NPM_TIMEZONE_ENV.relative_to("/")
        self.assertTrue(install(self.root))
        self.assertEqual(env.read_text(), "SHIELD_NPM_TIMEZONE=Asia/Tokyo\n")
        self.assertEqual(stat.S_IMODE(stack_env.stat().st_mode), 0o600)
        host = ZoneInfo("Asia/Shanghai")
        for name in ("access.log", "fallback_access.log", "error.log", "fallback_error.log"):
            (self.root / name).touch()
        for direct, inherited, expected in (
            ("Asia/Tokyo", "UTC", "Asia/Tokyo"),
            (None, "Asia/Tokyo", "Asia/Tokyo"),
            (None, "Invalid/Zone", "Asia/Shanghai"),
        ):
            with (patch("shield_cli.npm_timezone_name", return_value=direct),
                  patch.dict(os.environ, {"SHIELD_NPM_TIMEZONE": inherited})):
                sources, gaps = shield_cli.http_sources(self.root, host)
                self.assertEqual(gaps, {})
                self.assertEqual({source.zone.key for source in sources if source.source.startswith("npm")}, {expected})
                self.assertIs(next(source.zone for source in sources if source.source == "fail2ban"), host)
        stack_env.write_text("TZ=UTC\n")
        self.assertTrue(install(self.root))
        self.assertEqual(env.read_text(), "SHIELD_NPM_TIMEZONE=UTC\n")
        stack_env.write_text("TZ=Invalid/Zone\n")
        self.assertTrue(install(self.root))
        self.assertFalse(env.exists())
        stack_env.write_text("TZ=Asia/Tokyo\n")
        install(self.root)
        stop(Mock(), remove=True, root=self.root)
        self.assertFalse(env.exists())

    def test_http_readiness_checks_socket_before_start_audit(self):
        path = Mock()
        path.lstat.side_effect = [FileNotFoundError(), SimpleNamespace(st_mode=stat.S_IFSOCK)]
        systemctl = Mock(return_value="active\n")
        with (patch("shield_cli.run", systemctl), patch("shield_cli.time.sleep") as sleep,
              patch("shield_cli.socket.socket") as client):
            shield_cli.wait_for_http(path)
            self.assertEqual(systemctl.call_count, 2)
            self.assertGreater(systemctl.call_args.kwargs["timeout"], 0)
            client.return_value.__enter__.return_value.connect.assert_called_once_with(str(path))
            sleep.assert_called_once()
            sleep.reset_mock()
            systemctl.return_value = "failed\n"
            with self.assertRaisesRegex(ValueError, "failed before"):
                shield_cli.wait_for_http(path)
            sleep.assert_not_called()
        with (patch("shield_cli.run", return_value="activating\n"),
              patch("shield_cli.time.monotonic", side_effect=[0, .05, .1, .2]),
              patch("shield_cli.time.sleep"), self.assertRaisesRegex(RuntimeError, "timed out")):
            shield_cli.wait_for_http(path, timeout=.15)

        (self.root / "auth.sqlite3").touch()
        flow = Mock()
        with (patch("shield_cli.ROOT_DATA", self.root), patch("shield_cli.os.geteuid", return_value=0),
              patch("shield_cli.Auth"), patch("shield_cli.signing_key"), patch("shield_cli.install"),
              patch("shield_cli.refresh"), patch("shield_cli.run", flow.run),
              patch("shield_cli.wait_for_http", flow.ready), patch("shield_cli.audit", flow.audit),
              patch("builtins.print")):
            flow.audit.return_value = {}
            shield_cli.main(["start"])
        self.assertEqual([call[0] for call in flow.mock_calls], ["run", "run", "ready", "audit"])
        self.assertEqual(flow.run.call_args.args, ("systemctl", "enable", "--now", *lifecycle.ENABLED_UNITS))

    def test_shield_socket_modes_and_preserved_directory(self):
        uid, gid = os.geteuid(), os.getegid()
        user = SimpleNamespace(pw_uid=uid, pw_gid=gid)
        path = self.root / "http" / "http.sock"
        inode = None
        for proxy in (False, True, False):
            with self.subTest(proxy=proxy):
                proxy_gid = (gid or 20010) if proxy else None
                app = HTTPServer(None, None, None, path=path, origin="https://ops-kit.example.org",
                                 proxy_uids=[20010] if proxy else [], proxy_gid=proxy_gid)
                sock = Mock()
                sock.bind.side_effect = lambda filename: os.mknod(filename, stat.S_IFSOCK | 0o600)
                app._bind(sock)
                inode = inode or path.parent.stat().st_ino
                lifecycle.audit_socket(path, user, panel=True, proxy_gid=proxy_gid)
                asyncio.run(app.close())
                self.assertFalse(path.exists())
                self.assertEqual(path.parent.stat().st_ino, inode)

    def test_edge_upgrade_stages_npmplus_mount_without_overwriting_custom_compose(self):
        relative = Path("srv/stacks/01-npmplus/compose.yaml")
        template = (ROOT / "templates" / relative).read_text()
        path = self.root / relative
        path.parent.mkdir(parents=True)
        old = template.replace(lifecycle.NPMPLUS_SOCKET_VOLUME, "")
        self.assertNotEqual(template, old)
        path.write_text(old)
        lifecycle.stage_npmplus_mount(self.root)
        self.assertEqual(path.read_text(), template)
        path.write_text(old + "# custom\n")
        lifecycle.stage_npmplus_mount(self.root)
        self.assertEqual(path.read_text(), old + "# custom\n")

    def test_panel_aliases_and_systemd_unit_verification(self):
        expected = {"init": "ssh enroll", "reset-pw": "ssh reset-password", "reset-2fa": "ssh reset-2fa",
                    "unlock": "ssh unlock"}
        for name in ("status", "start", "stop", "audit", "proxy-config", "rollback", "clear-unparsed"):
            expected[name] = name
        for alias, target in expected.items():
            with self.subTest(alias=alias):
                result = subprocess.run(["bash", str(ROOT / "vpskit.sh"), "--panel", alias, "--help"],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"usage: vpskit --shield {target}", result.stdout)
        unit_dir = ROOT / "templates/edge/systemd"
        unit = (unit_dir / UNITS[2]).read_text()
        self.assertIn("EnvironmentFile=-/etc/vpskit-shield/proxy.env", unit)
        self.assertIn("RuntimeDirectoryPreserve=yes", unit)
        self.assertRegex(unit, r"SupplementaryGroups=.*\b20010\b")
        verify = subprocess.run(["systemd-analyze", "verify", *[str(unit_dir / name) for name in UNITS]],
                                capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)

    def test_shield_cli_clears_counter_as_service_user_and_refreshes_signed_audit(self):
        db_path = self.root / "events.sqlite3"
        status_path = self.root / lifecycle.COLLECTOR_STATUS.name
        ledger = Store(self.root / "ledger.sqlite3", audit_key=KEY)
        self.addCleanup(ledger.close)
        current_uid = os.geteuid()
        service = SimpleNamespace(pw_uid=10002, pw_gid=10002)
        edge_policy.atomic(status_path, {"unparsed_npm_lines": 5, "unreadable_npm_directory": 1})
        with closing(Store(db_path)) as store:
            store.ingest([], unparsed_npm_lines=5)

            def service_process(argv, *, cwd, user, group, extra_groups, check):
                self.assertEqual(argv[-2:], [str(lifecycle.RUNTIME / "current/lib/shield_cli.py"), "clear-unparsed"])
                self.assertEqual(cwd, "/")
                self.assertEqual((user, group, extra_groups, check), (10002, 10002, (), True))
                self.assertEqual(ledger.audit_list()[0]["result"], "pending")
                with (patch("shield_cli.os", os),
                      patch("shield_cli.Store", Store)):
                    shield_cli.clear_unparsed_as_service(db_path, status_path)

            with (
                patch("shield_cli.os", SimpleNamespace(geteuid=lambda: 0, umask=os.umask)),
                patch("shield_cli.service_user", return_value=service),
                patch("shield_cli.signing_key", return_value=KEY),
                patch("shield_cli.ROOT_DATA", self.root),
                patch("shield_cli.Store", return_value=ledger) as open_ledger,
                patch("shield_cli.subprocess.run", side_effect=service_process) as child,
                patch.object(ledger, "close") as deferred_close,
                patch("builtins.print") as output,
            ):
                shield_cli.main(["clear-unparsed"])
            deferred_close.assert_called_once()
            child.assert_called_once()
            open_ledger.assert_called_once_with(self.root / "ledger.sqlite3", audit_key=KEY)
            output.assert_called_once_with('{"cleared":true}')
            self.assertEqual(store.unparsed_npm_lines(), 0)
        self.assertEqual(shield_cli.read_collector_status(status_path, current_uid), {"unreadable_npm_directory": 1})
        self.assertEqual([(row["action"], row["result"]) for row in ledger.audit_list()],
                         [("collector.clear_unparsed", "applied"), ("collector.clear_unparsed", "pending")])
        self.assertTrue(ledger.verify_audit_chain())
        link = self.root / "linked.sqlite3"
        link.symlink_to(db_path)
        with self.assertRaises(OSError):
            shield_cli.clear_unparsed_as_service(link, status_path)

    def test_static_assets_are_same_origin_and_csp_compatible(self):
        web = ROOT / WEB_ROOT
        parser = ShieldHTML()
        parser.feed((web / "index.html").read_text())
        self.assertEqual(parser.inline, [])
        self.assertEqual([attrs["lang"] for tag, attrs in parser.tags if tag == "html"], ["zh-CN"])
        for _, attrs in parser.tags:
            for key in ("src", "href"):
                if key in attrs:
                    value = attrs[key]
                    self.assertTrue(value.startswith(("/", "#")) and not value.startswith("//"), value)
                    if value.startswith("/"):
                        self.assertTrue((web / value[1:]).is_file(), value)
        for asset in [*web.glob("*.css"), *web.glob("*.js"), *web.glob("*.svg")]:
            data = asset.read_text()
            self.assertNotRegex(data, r"(?i)@import|<style\b|<script\b|\bonclick\s*=|\.style\.")
            self.assertNotRegex(data, r"""(?i)(?:from\s+|url\(\s*|src\s*=\s*)["']?(?:https?:)?//""")
        svg = ElementTree.parse(web / "flags.svg").getroot()
        symbols = svg.findall("{http://www.w3.org/2000/svg}symbol")
        codes = re.search(r"flagCodes = new Set\(`([A-Z\s]+)`", (web / "app.js").read_text())[1].split()
        self.assertEqual([symbol.attrib for symbol in symbols],
                         [{"id": "flag-" + cc, "viewBox": "0 0 24 16"} for cc in codes])
        self.assertGreaterEqual(len(set(codes)), 100)
        self.assertLessEqual((web / "flags.svg").stat().st_size, 80_000)
        self.assertTrue({"US", "PK", "CN", "HK", "TW", "MO", "SG", "GB", "SC", "NP"} <= set(codes))
        self.assertFalse(any(node.tag.endswith(("image", "script", "foreignObject")) for node in svg.iter()))
        self.assertNotRegex((web / "app.js").read_text(), "[\U0001F1E6-\U0001F1FF]|0x1F1E6")

    def test_stack_links_require_registered_hosts_and_running_services(self):
        edge = edge_runtime.Edge(self.root)
        config = json.loads((ROOT / "templates/edge/edge.example.json").read_text())
        config["admin_sites"].remove("ops-dg")
        config["admin_sites"].append("ops-dg.internal.example.net")
        supplied = self.root / "edge-config.json"
        supplied.write_text(json.dumps(config))
        edge.render(supplied)
        edge.sites("add", "kom.example.net", "status", stack="04-komari")
        edge.sites("add", "vw.example.net", "status", stack="05-vaultwarden")
        lifecycle.write_proxy_config(self.root, "https://panel.example.net:8443", 20010)
        for stack in ("00-dockge", "03-cpa", "04-komari", "05-vaultwarden", "06-filebrowser"):
            folder = self.root / "srv/stacks" / stack
            folder.mkdir(parents=True)
            (folder / "compose.yaml").touch()
        install(self.root)
        with (patch("shield_broker.running_containers", return_value={"dockge", "cpa", "komari", "filebrowser"}),
              patch("shield_broker.shield_running", return_value=True)):
            rows = {row["id"]: row for row in stack_inventory(edge)}
        self.assertEqual(rows["04-komari"]["url"], "https://kom.example.net")
        self.assertEqual(rows["00-dockge"]["url"], "https://ops-dg.internal.example.net")
        self.assertEqual(rows["03-cpa"]["url"], "https://ops-cpa.example.com")
        self.assertEqual(rows["vpskit-shield"]["url"], "https://panel.example.net:8443")
        self.assertIsNone(rows["05-vaultwarden"]["url"])
        self.assertFalse(rows["05-vaultwarden"]["running"])
        self.assertIsNone(rows["06-filebrowser"]["url"])
        self.assertTrue(rows["06-filebrowser"]["running"])
        self.assertIsNone(rows["07-derper"]["url"])
        sites = {row["host"]: row for row in edge.site_inventory(edge.conf())}
        self.assertEqual(sites["kom.example.net"]["service"], "komari")
        self.assertEqual(sites["panel.example.net"]["role"], "admin")

    def test_unban_whitelist_publishes_before_unban_and_preserves_grants(self):
        edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.state / "enabled").touch()
        path = edge.ops / "source-whitelist.conf"
        calls = []
        def publish():
            calls.append("policy")
            exempt = [f"{PEER}/32"] if "scope=source-exempt" in path.read_text() else []
            edge_runtime.switch_link(edge.ng / "current", "published")
            (edge.state / "policy.json").write_text(json.dumps(
                {"geo": [f"{PEER}/32"], "exempt": exempt, "version": "published"}
            ))

        with (
            patch.object(edge, "policy", side_effect=publish) as policy,
            patch.object(edge, "unban", side_effect=lambda ip, *, strict, publish_locked: calls.append((ip, strict))) as unban,
        ):
            edge.unban_whitelist(PEER, note="confirmation")
            self.assertEqual(calls, ["policy", (PEER, True)])
            self.assertIn("# confirmation", path.read_text())
            path.write_text(f"{PEER} scope=source-exempt\n")
            calls.clear()
            edge.unban_whitelist(PEER)
            self.assertEqual(calls, ["policy", (PEER, True)])
            calls.clear()
            edge.unban_whitelist(PEER)
            self.assertEqual(calls, [(PEER, True)])
            self.assertEqual(path.read_text(), f"{PEER} scope=source-exempt\n")
            edge_runtime.switch_link(edge.ng / "current", edge_runtime.BOOT)
            calls.clear()
            edge.unban_whitelist(PEER)
            self.assertEqual(calls, ["policy", (PEER, True)])
            (edge.state / "policy.json").unlink()
            policy.side_effect = None
            unban.reset_mock()
            with self.assertRaisesRegex(ValueError, "missing from the published"):
                edge.unban_whitelist(PEER)
            unban.assert_not_called()

    def test_web_subscription_filter_matches_the_access_log_service(self):
        web = ROOT / WEB_ROOT
        identifier = edge_runtime.service_map("example.org", {"sub.example.org": "sub"})["sub.example.org"]
        event = parse_event("npm", access_line(self.clock(), service=identifier))
        services = re.search(r"const services = \[(.*?)\];", (web / "app.js").read_text(), re.S)[1]
        self.assertEqual(event.service, "s-ui-sub")
        self.assertIn(f"'{event.service}'", services)
        self.assertIn(f"'service.{event.service}':", (web / "i18n.js").read_text())

    def test_safely_whitelisted_service_map_and_in_place_upgrade(self):
        config = edge_runtime.base_http("example.com", ["ops-npm"], ["_", "localhost"],
                                        {"api": ["api"], "status": ["custom.elsewhere.org", "weird_label"]})
        self.assertIn('"api.example.com" cpa-api;', config)
        self.assertIn('"custom.elsewhere.org" custom;', config)
        self.assertIn('"weird_label.example.com" unknown;', config)
        self.assertIn('"localhost" fallback;', config)
        self.assertNotIn("$host", config)
        initial = f"http {{\n  log_format alog '{LEGACY_FORMAT}';\n}}\n"
        with patch.object(edge_runtime, "run", return_value=initial) as run, patch.object(edge_runtime, "npm_nginx") as nginx:
            self.assertTrue(edge_runtime.switch_access_log(True))
        rewritten = next(call.kwargs["data"] for call in run.call_args_list if "data" in call.kwargs)
        self.assertIn(SERVICE_FORMAT, rewritten)
        self.assertEqual(nginx.call_args_list[0].args[:2], ("-t", "-c"))
        self.assertEqual(nginx.call_args_list[-1].args, ("-s", "reload"))
        self.assertIsNone(NPM_ACCESS_LOG.fullmatch(access_line(self.clock(), service="evil.example").rstrip()))

    def test_fail2ban_filters_preserve_safe_statuses_during_cutover(self):
        directory = ROOT / "templates/srv/fail2ban"
        for name, site, reason, hit in (("guard", "admin", "guard", 444), ("slow-scan", "admin", "guard", 444),
                                         ("transition", "admin", "guard", 444), ("scan", "admin", "guard", 444),
                                         ("auth-scan", "api", "auth", 401)):
            cfg = configparser.RawConfigParser()
            cfg.read(directory / f"filter-npmplus-{name}.conf")
            regexes = [re.compile(line.replace("<ADDR>", r"[\da-fA-F:.]+").replace("<HOST>", r"\S+"))
                       for line in cfg["Definition"]["failregex"].splitlines() if line.strip()]
            for extra in ("", " service=cpa-admin"):
                log = f" peer={PEER} site={site}{extra} method=GET reason={reason} status="
                self.assertTrue(any(regex.search(log + str(hit)) for regex in regexes))
                for status in (200, 302, 429, 451, 499):
                    self.assertFalse(any(regex.search(log + str(status)) for regex in regexes))

    def test_shield_block_reuses_protected_lists_success_and_probes(self):
        edge = edge_runtime.Edge(self.root)
        edge.render(ROOT / "templates/edge/edge.example.json")
        (edge.state / "policy.json").write_text(json.dumps({"version": "test", "probes": ["allow", "deny", "unknown"]}))
        (edge.ops / "source-whitelist.conf").write_text("45.141.233.88\n")
        safe = {"hard_safe_nets": set(), "active_safe_ips": {ipaddress.ip_address("5.5.5.5")}}
        with patch.object(edge, "protected", return_value=[ipaddress.ip_network("6.6.6.6")]), \
             patch.object(edge_runtime, "run", return_value='0 0 1.1.1.1:22 7.7.7.7:12345 users:(("sshd",pid=9,fd=3))'), \
             patch.object(edge, "_collect_security_intel", return_value=safe), \
             patch.object(edge, "probe") as probe:
            for source in ("127.0.0.1", "100.64.0.1", "172.22.0.1", "45.141.233.0/24",
                           "5.5.5.5", "6.6.6.6", "7.7.7.7", "8.8.8.8"):
                with self.subTest(source=source), self.assertRaises(ValueError):
                    edge.shield_block_guard(ipaddress.ip_network(source), "8.8.8.8")
            probe.assert_not_called()
            edge.shield_block_guard(ipaddress.ip_network("9.9.9.9"), "8.8.8.8")
            probe.assert_called_once_with("test", ["allow", "deny", "unknown"], "active")


if __name__ == "__main__":
    unittest.main()
