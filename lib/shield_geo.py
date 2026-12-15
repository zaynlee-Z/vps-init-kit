"""Local MaxMind DB v2 country lookup using the already managed edge database."""

from functools import lru_cache
import ipaddress
import mmap
from pathlib import Path
import re
import time

from edge_policy import MMDB_METADATA_MARKER as MARKER, MMDB_METADATA_MAX_SIZE
from shield_store import address


class CountryDB:
    def __init__(self, path):
        with Path(path).open("rb") as stream:
            self.data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            end = len(self.data)
            marker = self.data.rfind(MARKER, max(0, end - MMDB_METADATA_MAX_SIZE))
            if marker < 0:
                raise ValueError("missing MaxMind metadata")
            meta, _ = self._decode(marker + len(MARKER), 0)
            self.nodes = meta["node_count"]
            self.record = meta["record_size"]
            self.version = meta["ip_version"]
            if not (meta["binary_format_major_version"] == 2 and self.record in (24, 28, 32)
                    and self.version in (4, 6) and self.nodes > 0):
                raise ValueError("unsupported MaxMind database")
            self.data_start = self.nodes * (self.record // 4) + 16
            if self.data_start > marker or self.data[self.data_start - 16:self.data_start] != b"\0" * 16:
                raise ValueError("invalid MaxMind search tree")
            self.v4_start = 0
            if self.version == 6:
                for _ in range(96):
                    if self.v4_start >= self.nodes:
                        break
                    self.v4_start = self._child(self.v4_start, 0)
        except Exception:
            self.close()
            raise

    def close(self):
        self.data.close()

    def _child(self, node, bit):
        size = self.record // 4
        start = node * size
        if self.record != 28:
            width = size // 2
            offset = start + bit * width
            return int.from_bytes(self.data[offset:offset + width])
        if bit:
            return (self.data[start + 3] & 15) << 24 | int.from_bytes(self.data[start + 4:start + 7])
        return (self.data[start + 3] & 240) << 20 | int.from_bytes(self.data[start:start + 3])

    def _decode(self, pos, depth):
        if depth > 24 or not 0 <= pos < len(self.data):
            raise ValueError("invalid MaxMind value")
        control = self.data[pos]
        kind, size = control >> 5, control & 31
        pos += 1
        if kind == 1:
            width = ((control >> 3) & 3) + 1
            high = (control & 7) if width < 4 else 0
            offset = high << (8 * width) | int.from_bytes(self.data[pos:pos + width])
            offset += (0, 2048, 526336, 0)[width - 1]
            value, _ = self._decode(self.data_start + offset, depth + 1)
            return value, pos + width
        if kind == 0:
            kind = self.data[pos] + 7
            pos += 1
        if size >= 29:
            width = size - 28
            size = (29, 285, 65821)[width - 1] + int.from_bytes(self.data[pos:pos + width])
            pos += width
        if size > 128 * 1024:
            raise ValueError("MaxMind value exceeds decoder limit")
        if kind == 7:
            record = {}
            for _ in range(size):
                key, pos = self._decode(pos, depth + 1)
                value, pos = self._decode(pos, depth + 1)
                record[key] = value
            return record, pos
        if kind == 11:
            values = []
            for _ in range(size):
                value, pos = self._decode(pos, depth + 1)
                values.append(value)
            return values, pos
        if kind == 14:
            return bool(size), pos
        stop = pos + size
        if stop > len(self.data):
            raise ValueError("truncated MaxMind value")
        raw = self.data[pos:stop]
        if kind == 2:
            return raw.decode("utf-8"), stop
        if kind in (5, 6, 8, 9, 10):
            return int.from_bytes(raw, signed=kind == 8), stop
        return raw, stop

    def lookup(self, value):
        addr = address(value)
        if addr.version == 6 and self.version == 4:
            return None
        node = self.v4_start if addr.version == 4 else 0
        for octet in addr.packed:
            for shift in range(7, -1, -1):
                if node < self.nodes:
                    node = self._child(node, (octet >> shift) & 1)
        if node <= self.nodes:
            return None
        record, _ = self._decode(self.data_start + node - self.nodes - 16, 0)
        for key in ("country", "registered_country"):
            if code := record.get(key, {}).get("iso_code"):
                if isinstance(code, str) and re.fullmatch("[A-Z]{2}", code):
                    return code
        return None

    def probe_address(self, codes, excluded):
        """Find a public IPv4 witness with a country value in the active DB."""
        @lru_cache(maxsize=4096)
        def country(node):
            record, _ = self._decode(self.data_start + node - self.nodes - 16, 0)
            return record.get("country", {}).get("iso_code")

        pending = [(self.v4_start, 0, 0)]
        while pending:
            node, value, prefix = pending.pop()
            if node == self.nodes:
                continue
            if node > self.nodes:
                code = country(node)
                if code in codes:
                    subnet = ipaddress.IPv4Network((value, prefix))
                    addr = subnet.network_address
                    for other in excluded:
                        if other.version == 4 and addr in other:
                            next_value = int(other.broadcast_address) + 1
                            if next_value > int(subnet.broadcast_address):
                                break
                            addr = ipaddress.IPv4Address(next_value)
                    else:
                        if addr.is_global and not addr.is_multicast:
                            return [str(addr), code]
                continue
            if prefix < 32:
                pending.append((self._child(node, 1), value | 1 << (31 - prefix), prefix + 1))
                pending.append((self._child(node, 0), value, prefix + 1))
        return None


class CountryLookup:
    def __init__(self, path):
        self.path = Path(path)
        self.database = None
        self.identity = None
        self.check_after = 0
        self.cached = lru_cache(maxsize=4096)(self._lookup)

    def _lookup(self, ip):
        try:
            return self.database.lookup(ip) if self.database is not None else None
        except (ValueError, KeyError, IndexError, AttributeError, TypeError):
            return None

    def __call__(self, ip):
        now = time.monotonic()
        if now >= self.check_after:
            self.check_after = now + 10
            try:
                info = self.path.stat()
                identity = (info.st_dev, info.st_ino, info.st_mtime_ns)
                if identity != self.identity:
                    candidate = CountryDB(self.path)
                    self.close()
                    self.database, self.identity = candidate, identity
            except (OSError, ValueError, KeyError, IndexError, TypeError):
                self.close()
        return self.cached(ip)

    def close(self):
        if self.database is not None:
            self.database.close()
        self.database, self.identity = None, None
        self.cached.cache_clear()
