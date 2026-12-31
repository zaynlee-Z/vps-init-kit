"""Small, fail-closed China address policy engine.

The parser deliberately does all collapsing in Python.  nft receives one
transaction after both families have been fetched and verified.
"""
from datetime import datetime, timezone
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import time
import urllib.request

V4_FLOOR = 3000
V6_FLOOR = 500
V4_CAP = 20000
V6_CAP = 10000
MAX_SHRINK = 0.20
PRIMARY = {
    4: "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/cn/ipv4-aggregated.txt",
    6: "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/cn/ipv6-aggregated.txt",
}
SECONDARY = {
    4: "https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone",
    6: "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/cn-aggregated.zone",
}
_SPECIAL = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4", "::/96", "fc00::/7", "fe80::/10", "ff00::/8",
))


def _public(net, version):
    if net.version != version or net.prefixlen == 0:
        return False
    first = net.network_address
    return (first.is_global and not first.is_private and not first.is_loopback
            and not first.is_link_local and not first.is_multicast
            and not first.is_unspecified and not first.is_reserved
            and not any(net.overlaps(special) for special in _SPECIAL if special.version == version))


def parse_networks(source, version):
    """Parse and collapse a text, bytes, path, or gzip path source."""
    if isinstance(source, Path):
        data = source.read_bytes()
    elif isinstance(source, bytes):
        data = source
    else:
        data = str(source).encode()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    result = []
    for line in data.decode("utf-8", "replace").splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if _public(net, version):
            result.append(net)
    return list(ipaddress.collapse_addresses(result))


def coverage(nets):
    return sum(net.num_addresses for net in nets)


def overlap_ratio(first, second):
    """Return normalized address coverage overlap in O(N + M) time."""
    a, b = list(first), list(second)
    common = 0
    for version in (4, 6):
        left = sorted(
            (int(n.network_address), int(n.broadcast_address))
            for n in ipaddress.collapse_addresses(n for n in a if n.version == version)
        )
        right = sorted(
            (int(n.network_address), int(n.broadcast_address))
            for n in ipaddress.collapse_addresses(n for n in b if n.version == version)
        )
        i = j = 0
        while i < len(left) and j < len(right):
            lo = max(left[i][0], right[j][0])
            hi = min(left[i][1], right[j][1])
            if lo <= hi:
                common += hi - lo + 1
            if left[i][1] < right[j][1]:
                i += 1
            else:
                j += 1
    return common / max(coverage(a), coverage(b), 1)


def validate(nets, version, *, last_good=(), floor=None, cap=None):
    collapsed = list(ipaddress.collapse_addresses(nets))
    if floor is None:
        floor = V4_FLOOR if version == 4 else V6_FLOOR
    if cap is None:
        cap = V4_CAP if version == 4 else V6_CAP
    if len(collapsed) < floor or len(collapsed) > cap:
        raise ValueError(f"CN IPv{version} count outside sanity bounds")
    if last_good and coverage(collapsed) < coverage(last_good) * (1 - MAX_SHRINK):
        raise ValueError(f"CN IPv{version} coverage shrank by more than 20%")
    if any(not _public(net, version) for net in collapsed):
        raise ValueError(f"invalid CN IPv{version} network")
    return collapsed


def build_cn_batch(v4_nets, v6_nets, chunk_size=512):
    """Build one stdin transaction containing both set replacements."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    lines = []
    for name, nets in (("cn_allow_v4", v4_nets), ("cn_allow_v6", v6_nets)):
        values = [str(n) for n in nets]
        lines.append(f"flush set inet vpskit_edge {name}")
        for offset in range(0, len(values), chunk_size):
            lines.append(f"add element inet vpskit_edge {name} {{ {', '.join(values[offset:offset + chunk_size])} }}")
    return "\n".join(lines) + "\n"


def _read_url(url, timeout=45):
    request = urllib.request.Request(url, headers={"User-Agent": "vps-init-kit"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if getattr(response, "status", 200) != 200:
            raise ValueError("CN source HTTP error")
        return response.read(16 * 1024 * 1024 + 1)


def fetch_verified(url, expected_sha256, timeout=45):
    raw = _read_url(url, timeout)
    if hashlib.sha256(raw).hexdigest().lower() != expected_sha256.lower():
        raise ValueError("CN mirror SHA256 mismatch")
    return raw


def fetch_pair(*, v4_file=None, v6_file=None, primary=None, secondary=None, last_good=None,
               mirror=None, sha256=None):
    primary = primary or PRIMARY
    secondary = secondary or SECONDARY
    sources = {}
    values = {}
    for version, supplied in ((4, v4_file), (6, v6_file)):
        if supplied:
            raw = Path(supplied).read_bytes()
        elif mirror and sha256 and version in mirror and version in sha256:
            raw = fetch_verified(mirror[version], sha256[version])
        else:
            raw = _read_url(primary[version])
        first = parse_networks(raw, version)
        if not supplied:
            other = parse_networks(_read_url(secondary[version]), version)
            needed = 0.75 if version == 4 else 0.60
            if overlap_ratio(first, other) < needed:
                raise ValueError(f"CN IPv{version} source overlap too low")
            sources[str(version)] = [primary[version], secondary[version]]
        else:
            sources[str(version)] = [str(supplied)]
        values[version] = validate(first, version, last_good=(last_good or {}).get(version, ()))
    return values[4], values[6], sources


def persist(state, v4_nets, v6_nets, sources):
    directory = Path(state) / "cn"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    for path, nets in ((directory / "last-good-v4.txt", v4_nets), (directory / "last-good-v6.txt", v6_nets)):
        temp = path.with_name(path.name + ".tmp")
        temp.write_text("".join(f"{net}\n" for net in nets))
        temp.chmod(0o600)
        os.replace(temp, path)
    status = {"updated_at": datetime.now(timezone.utc).isoformat(), "v4_count": len(v4_nets),
              "v6_count": len(v6_nets), "sources": sources}
    path = directory / "cn-status.json"
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(status, sort_keys=True) + "\n")
    temp.chmod(0o600)
    os.replace(temp, path)


def load_last_good(state):
    directory = Path(state) / "cn"
    return (parse_networks(directory / "last-good-v4.txt", 4) if (directory / "last-good-v4.txt").exists() else [],
            parse_networks(directory / "last-good-v6.txt", 6) if (directory / "last-good-v6.txt").exists() else [])


# Descriptive aliases used by callers and offline policy tests.
parse_cn_file = parse_networks
validate_family = validate
source_overlap_ratio = overlap_ratio

