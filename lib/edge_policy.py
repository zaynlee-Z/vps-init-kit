"""Offline validation and rendering for the VPSKit edge policy (Python 3.10+)."""

from bisect import bisect_right
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from stack_registry import INTEGRATIONS, SRV_STACKS, default_site_roles, selection
from py_compat import parse_iso_utc

BASE = Path(__file__).resolve().parents[1]
TPL = BASE / "templates/edge"
ISO = set((TPL / "iso3166.txt").read_text().split())
FAMILIES = (4, 6)
MMDB_METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
MMDB_METADATA_MAX_SIZE = 128 * 1024
MIN_RECORDS = {4: 1382, 6: 72}
DNS_NAME = re.compile(
    r"(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE | re.ASCII,
)
PROTECTED = tuple(
    map(
        ip.ip_network,
        (
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/96",
            "::ffff:0:0/96",
            "100::/64",
            "2001:db8::/32",
            "fc00::/7",
            "fe80::/10",
            "fec0::/10",
            "ff00::/8",
        ),
    )
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def atomic(path, data, mode=0o600, *, owner=None, replace=True):
    if isinstance(data, (list, dict)):
        data = json.dumps(data, sort_keys=True, indent=2) + "\n"
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data.encode() if isinstance(data, str) else data)
            if owner is not None:
                os.fchown(f.fileno(), *owner)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
            if replace:
                os.replace(f.name, path)
            else:
                os.link(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def read_json(path, default=None):
    return json.loads(path.read_text()) if path.exists() else default


def sha(data):
    return hashlib.sha256(data).hexdigest()


def address(value):
    if "%" in value:
        raise ValueError("scoped addresses are unsupported")
    addr = ip.ip_address(value)
    return getattr(addr, "ipv4_mapped", None) or addr


def network(value, *, strict=True):
    if "/" not in value:
        return ip.ip_network(address(value))
    if "%" in value:
        raise ValueError("scoped networks are unsupported")
    net = ip.ip_network(value, strict=strict)
    if net.version == 6 and net.subnet_of(ip.ip_network("::ffff:0:0/96")):
        return ip.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96))
    return net


def whitelist_matcher(values):
    families = {4: [], 6: []}
    for value in values:
        net = network(value)
        families[net.version].append(net)
    ranges = {
        version: sorted((net.network_address.packed, net.broadcast_address.packed)
                        for net in ip.collapse_addresses(nets))
        for version, nets in families.items()
    }
    by_size = {size: (tuple(start for start, _ in ranges[version]), tuple(end for _, end in ranges[version]))
               for size, version in ((4, 4), (16, 6))}

    def matches(packed):
        starts, ends = by_size[len(packed)]
        index = bisect_right(starts, packed) - 1
        return index >= 0 and packed <= ends[index]

    return matches


def port_list(values):
    require(
        isinstance(values, list) and all(type(p) is int and 0 < p <= 65535 for p in values),
        "invalid port list",
    )
    return sorted(set(values))


def config(data):
    require(DNS_NAME.fullmatch(data["domain"]), "invalid domain")
    if "managed_stacks" in data:
        require(isinstance(data["managed_stacks"], list), "invalid managed_stacks")
        selection(data["managed_stacks"])
    version = data.get("site_defaults_version", 1)
    require(type(version) is int and version in (1, 2), "unsupported site defaults version")
    for key in ["admin_sites", "fallback_names", "api_sites", "sub_sites", "status_sites"]:
        if key not in data and key in ("api_sites", "sub_sites", "status_sites"):
            continue
        require(
            isinstance(data[key], list) and all(re.fullmatch(r"[a-zA-Z0-9_.-]+", s) for s in data[key]),
            key,
        )
    if "site_stacks" in data:
        bindings = data["site_stacks"]
        require(isinstance(bindings, dict), "invalid site_stacks")
        normalized = {}
        for host, stack in bindings.items():
            require(isinstance(host, str) and DNS_NAME.fullmatch(host) and host.lower() not in normalized
                    and host.lower() not in {name.lower() for name in data["fallback_names"]}
                    and isinstance(stack, str) and stack in STACK_SERVICES,
                    "invalid site_stacks binding")
            normalized[host.lower()] = stack
        data["site_stacks"] = normalized
    require(
        data["wan"] and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", w) for w in data["wan"]), "invalid WAN"
    )
    require(data["web"] and data["ssh_tcp"], "web and SSH entries required")
    backend = set(port_list(data["admin_tcp"]))
    ssh = set(port_list(data["ssh_tcp"]))
    for row in data["web"]:
        require(row["wan"] in data["wan"], "web WAN")
        row["address"] = str(ip.ip_address(row["address"]))
        require(not (set(port_list(row["tcp"]) + [80]) & (backend | ssh)), "TCP port role overlap")
        port_list(row["udp"])
    require(not backend & ssh, "SSH blocked by admin_tcp")
    ip.ip_address(data["bridge_gateway"])
    for addr in data["protected"]:
        ip.ip_network(addr)
    return data


def nft_set(name, kind, values=(), flags=""):
    elems = ", ".join(map(str, values))
    return (
        f"    set {name} {{ type {kind}; {flags}"
        + (f"elements = {{ {elems} }}; " if elems else "")
        + "}"
    )


def proxy_drop_rules(v):
    addr = "ip" if v == 4 else "ip6"
    source = f"{addr} saddr @f2b_proxy_v{v} counter drop"
    return (
        f"fib daddr type local tcp dport != @ssh_ports {source}",
        f"fib daddr type local meta l4proto udp {source}",
    )


def portscan_drop_rules(v):
    addr = "ip" if v == 4 else "ip6"
    source = f"{addr} saddr @f2b_portscan_v{v} counter drop"
    return (
        f"fib daddr type local tcp dport != @ssh_ports {source}",
        f"fib daddr type local meta l4proto udp {source}",
    )


def recidive_drop_rules(v):
    addr = "ip" if v == 4 else "ip6"
    return (f"{addr} saddr @f2b_recidive_v{v} counter drop",)


def manual_block_drop_rules(v):
    addr = "ip" if v == 4 else "ip6"
    return (f"{addr} saddr @manual_block_v{v} counter drop",)


def firewall(c, *, include_proxy=None, include_manual_block=True, include_extended_bans=True, plan=None):
    web = plan is None or plan.web
    ssh_rescue = plan is not None and plan.layout == "standalone"
    proxy_mode = bool(plan and (plan.proxy_host or plan.cn_allow))
    if plan and include_proxy is None:
        include_proxy = plan.sui
    if include_proxy is None:
        include_proxy = "02-s-ui" in selection(c.get("managed_stacks"))
    sets = [
        *([nft_set("policy_revision", "mark")] if web else []),
        nft_set("wan_ifaces", "ifname", map(json.dumps, c["wan"])),
        nft_set("ssh_ports", "inet_service", port_list(c["ssh_tcp"])),
        *([nft_set("admin_tcp", "inet_service", port_list(c["admin_tcp"]))] if web else []),
    ]
    if proxy_mode:
        sets.append(nft_set("panel_tcp", "inet_service", port_list(c.get("panel_tcp", []))))
    exemptions, bans = [], []
    for proto in ("tcp", "udp") if web else ():
        ports = {p for row in c["web"] for p in row[proto]}
        if proto == "tcp":
            ports.add(80)
        sets.append(nft_set("ban_web_" + proto, "inet_service", sorted(ports)))
    for v in FAMILIES:
        typ, addr = f"ipv{v}_addr", "ip" if v == 4 else "ip6"
        prefixes = ["drop"]
        if web:
            prefixes.append("source_exempt_web")
        if ssh_rescue:
            prefixes.append("source_exempt_ssh")
            exemptions.append(f"        ct state new fib daddr type local tcp dport @ssh_ports "
                              f"{addr} saddr @source_exempt_ssh_v{v} return")
        if proxy_mode:
            for name in ("wl_global", "panel_allow", "f2b_proxy_perm"):
                if name == "panel_allow":
                    key = f"panel_allow_v{v}"
                    if key in c:
                        values = c[key]
                    else:
                        values = []
                        for value in c.get("sui_admin_allowlist", []):
                            try:
                                network = ip.ip_network(value, strict=False)
                            except (TypeError, ValueError):
                                continue
                            if network.version == v:
                                values.append(str(network))
                elif name == "source_exempt_ssh":
                    values = c.get(f"source_exempt_ssh_v{v}", [])
                else:
                    values = c.get(f"{name}_v{v}", [])
                sets.append(nft_set(f"{name}_v{v}", typ, values, flags="flags interval; auto-merge; "))
            if plan.cn_allow:
                sets.append(nft_set(f"cn_allow_v{v}", typ, c.get(f"cn_allow_v{v}", []), flags="flags interval; auto-merge; "))
            for name in ("f2b_proxy", "f2b_recidive", "f2b_ssh", "f2b_portscan"):
                sets.append(nft_set(f"{name}_v{v}", typ, flags="flags timeout; "))
        if include_manual_block:
            prefixes.append("manual_block")
        for prefix in prefixes:
            sets.append(nft_set(f"{prefix}_v{v}", typ, flags="flags interval; auto-merge; "))
        if include_manual_block:
            if proxy_mode:
                bans.append(f'        {addr} saddr @manual_block_v{v} limit rate 5/second log prefix "VPSKIT DROP BL " level info')
            bans.extend("        " + rule for rule in manual_block_drop_rules(v))
        jails = ["guard", "scan", "proxy", "portscan", "recidive", "ssh"]
        if proxy_mode:
            jails = []
        for jail in jails if (web or proxy_mode) else plan.ban_kinds:
            if jail == "proxy" and not include_proxy:
                continue
            if jail in ("portscan", "recidive") and not include_extended_bans:
                continue
            name = f"f2b_{jail}_v{v}"
            sets.append(nft_set(name, typ, flags="flags timeout; "))
            if jail == "proxy":
                bans.extend("        " + rule for rule in proxy_drop_rules(v))
                continue
            if jail == "portscan":
                bans.extend("        " + rule for rule in portscan_drop_rules(v))
                continue
            if jail == "recidive":
                bans.extend("        " + rule for rule in recidive_drop_rules(v))
                continue
            for proto in ["tcp"] if jail == "ssh" else ["tcp", "udp"]:
                ports = "ssh_ports" if jail == "ssh" else f"ban_web_{proto}"
                bans.append(
                    f"        fib daddr type local {proto} dport @{ports} {addr} saddr @{name} counter drop"
                )
        if proxy_mode:
            bans.extend((
                f'        {addr} saddr @f2b_proxy_perm_v{v} limit rate 5/second log prefix "VPSKIT DROP BAN " level info',
                f"        {addr} saddr @f2b_proxy_perm_v{v} counter drop",
                f'        {addr} saddr @f2b_recidive_v{v} limit rate 5/second log prefix "VPSKIT DROP BAN " level info',
                f"        {addr} saddr @f2b_recidive_v{v} counter drop",
                f'        fib daddr type local tcp dport != @ssh_ports {addr} saddr @f2b_proxy_v{v} limit rate 5/second log prefix "VPSKIT DROP BAN " level info',
                f"        fib daddr type local tcp dport != @ssh_ports {addr} saddr @f2b_proxy_v{v} counter drop",
                f'        fib daddr type local meta l4proto udp {addr} saddr @f2b_proxy_v{v} limit rate 5/second log prefix "VPSKIT DROP BAN " level info',
                f"        fib daddr type local meta l4proto udp {addr} saddr @f2b_proxy_v{v} counter drop",
                f'        fib daddr type local tcp dport @ssh_ports {addr} saddr @f2b_ssh_v{v} limit rate 5/second log prefix "VPSKIT DROP BAN " level info',
                f"        fib daddr type local tcp dport @ssh_ports {addr} saddr @f2b_ssh_v{v} counter drop",
                f'        fib daddr type local tcp dport @ssh_ports {addr} saddr @f2b_portscan_v{v} limit rate 5/second log prefix "VPSKIT DROP BAN " level info',
                f"        fib daddr type local tcp dport @ssh_ports {addr} saddr @f2b_portscan_v{v} counter drop",
            ))
            if plan.cn_allow:
                bans.extend((
                    f'        ct state != {{ established, related }} fib daddr type local {addr} saddr != @cn_allow_v{v} limit rate 5/second log prefix "VPSKIT DROP CN " level info',
                    f"        ct state != {{ established, related }} fib daddr type local {addr} saddr != @cn_allow_v{v} counter drop",
                ))
        for proto in ("tcp", "udp") if web else ():
            endpoints = sorted(
                {
                    f'"{r["wan"]}" . {r["address"]} . {port}'
                    for r in c["web"]
                    if ip.ip_address(r["address"]).version == v
                    for port in r[proto]
                }
            )
            name = f"intel_exempt_web_{proto}_v{v}"
            sets.append(nft_set(name, "ifname . " + typ + " . inet_service", endpoints))
            exemptions.append(
                f"        ct state new fib daddr type local iifname . {addr} daddr . {proto} dport @{name} {addr} saddr @source_exempt_web_v{v} return"
            )
    template = (TPL / "nft/vpskit-edge.nft").read_text()
    if not web:
        template = "".join(line for line in template.splitlines(True) if "@admin_tcp" not in line)
    proxy_prelude = "        icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } return"
    if proxy_mode:
        prelude_rules = [
            "        icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, packet-too-big } return",
        ]
        if plan.cn_allow:
            prelude_rules.extend((
                "        udp sport 67 udp dport 68 return",
                "        ip6 saddr fe80::/10 udp sport 547 udp dport 546 return",
            ))
        prelude_rules.extend(
            "        " + rule for rule in (
                "fib daddr type local tcp dport @panel_tcp ip saddr @panel_allow_v4 return",
                "fib daddr type local tcp dport @panel_tcp ip6 saddr @panel_allow_v6 return",
                'fib daddr type local tcp dport @panel_tcp limit rate 5/second log prefix "VPSKIT DROP PANEL " level info',
                "fib daddr type local tcp dport @panel_tcp counter drop",
                "ip saddr @wl_global_v4 return",
                "ip6 saddr @wl_global_v6 return",
                "fib daddr type local tcp dport @ssh_ports ip saddr @source_exempt_ssh_v4 return",
                "fib daddr type local tcp dport @ssh_ports ip6 saddr @source_exempt_ssh_v6 return",
            )
        )
        proxy_prelude = "\n".join(prelude_rules)
    require(all(template.count(marker) == 1 for marker in ("__SETS__", "__EXEMPT__", "__BANS__", "__PROXY_PRELUDE__")),
            "incomplete nftables template")
    return (
        template
        .replace("__SETS__", "\n".join(sets))
        .replace("__EXEMPT__", "\n".join(exemptions))
        .replace("__BANS__", "\n".join(bans))
        .replace("__PROXY_PRELUDE__", proxy_prelude)
    )


def lines(raw):
    for number, line in enumerate(raw.split("\n"), 1):
        require(
            not any(ord(ch) < 32 and ch != "\t" or ord(ch) == 127 for ch in line),
            f"control character on line {number}",
        )
        value = line.partition("#")[0].strip()
        if value:
            yield number, value


def countries(raw):
    items = [value for _, value in lines(raw)]
    if any(v.startswith("!") for v in items):
        require(all(v.startswith("!") and len(v) == 3 for v in items), "invalid allow-only country")
        allowed = {v[1:] for v in items}
        require(allowed <= ISO, "invalid ISO country")
        return sorted(ISO - allowed)
    codes = set(items)
    require(codes <= ISO, "invalid ISO country")
    return sorted(codes)


def whitelist(raw):
    result = []
    raw_lines = raw.split("\n")
    for n, line in lines(raw):
        source, *fields = line.split()
        opts = {}
        for field in fields:
            key, sep, value = field.partition("=")
            require(
                sep and key in ("scope", "target", "expires") and key not in opts,
                f"bad field on line {n}",
            )
            opts[key] = value
        target = opts.get("target", "public-web")
        scope = opts.get("scope", "host-global" if target == "host-global" else "geo")
        scopes = {"public-web": ("geo", "source-exempt"), "ssh": ("ssh", "source-exempt"),
                  "host-global": ("host-global", "source-exempt")}
        require(
            scope in scopes.get(target, ()),
            f"scope/target line {n}",
        )
        expiry = None
        if "expires" in opts:
            require(
                re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", opts["expires"]), f"expires line {n}"
            )
            expiry = parse_iso_utc(opts["expires"]).timestamp()
        try:
            net = ip.ip_network(source)
        except ValueError:
            require(
                DNS_NAME.fullmatch(source),
                f"bad source line {n}",
            )
            source = source.lower()
        else:
            require(
                net.prefixlen
                and "%" not in source
                and ("/" not in source or source.rsplit("/", 1)[1] == str(net.prefixlen)),
                f"invalid network line {n}",
            )
            source = str(net)
        comment = raw_lines[n - 1].partition("#")[2].replace("\t", " ")
        note = "".join(char for char in comment if char.isprintable()).strip()
        record = dict(source=source, scope=scope, expiry=expiry, note=note)
        if "target" in opts:
            record["target"] = opts["target"]
        result.append(record)
    return result


def blacklist(raw):
    result = []
    for n, line in lines(raw):
        source, *fields = line.split()
        opts = {}
        for field in fields:
            key, sep, value = field.partition("=")
            require(
                sep and key == "expires" and key not in opts,
                f"bad field on line {n}",
            )
            opts[key] = value
        expiry = None
        if "expires" in opts:
            require(
                re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", opts["expires"]),
                f"expires line {n}",
            )
            expiry = parse_iso_utc(opts["expires"]).timestamp()
        try:
            net = ip.ip_network(source, strict=False)
        except ValueError:
            raise ValueError(f"bad blacklist IP/CIDR on line {n}: {source}") from None
        require(
            net.prefixlen > 0 and "%" not in source,
            f"invalid blacklist network line {n}",
        )
        result.append(dict(source=str(net), expiry=expiry))
    return result


def carve_blacklist_text(raw, unban_nets, now):
    """Remove active blocks for the requested networks while retaining manual siblings."""
    allowed = [ip.ip_network(net) for net in unban_nets]
    rows = dict(zip((n for n, _ in lines(raw)), blacklist(raw)))
    kept, removed, carved = [], set(), {}
    for n, line in enumerate(raw.splitlines(keepends=True), 1):
        record = rows.get(n)
        if record is None or (record["expiry"] is not None and record["expiry"] <= now):
            kept.append(line)
            continue
        net = ip.ip_network(record["source"])
        overlaps = [other for other in allowed if other.version == net.version and other.overlaps(net)]
        if not overlaps:
            kept.append(line)
            continue
        _, _, comment = line.partition("#")
        if net.num_addresses == 1 or comment.lstrip().startswith("auto-"):
            removed.add(str(net))
            continue
        siblings = [net]
        for other in overlaps:
            siblings = [part for sibling in siblings for part in (
                () if sibling.subnet_of(other) else sibling.address_exclude(other)
                if other.subnet_of(sibling) else (sibling,)
            )]
        if siblings:
            leading, suffix = re.fullmatch(r"(\s*)[^\s#]+(.*)", line.rstrip("\n")).groups()
            siblings = sorted(siblings)
            ending = "\n" if line.endswith("\n") else ""
            kept.append("\n".join(f"{leading}{sibling}{suffix}" for sibling in siblings) + ending)
            carved[str(net)] = [str(sibling) for sibling in siblings]
        else:
            removed.add(str(net))
    return "".join(kept), removed, carved


def active_blacklist(records, now, protected_nets=(), whitelist_nets=()):
    nets_by_fam = {4: [], 6: []}
    whitelist_by_fam = {4: [], 6: []}
    protected = [ip.ip_network(p) for p in protected_nets]
    for source in whitelist_nets:
        try:
            net = ip.ip_network(source, strict=False)
        except ValueError:
            continue
        whitelist_by_fam[net.version].append(net)
    for r in records:
        if r["expiry"] is not None and r["expiry"] <= now:
            continue
        net = ip.ip_network(r["source"])
        for p in protected:
            require(
                net.version != p.version or not net.overlaps(p),
                f"blacklist {net} overlaps protected network {p}",
            )
        nets_by_fam[net.version].append(net)
    out = []
    for v in FAMILIES:
        blocks = list(ip.collapse_addresses(nets_by_fam[v]))
        for allowed in ip.collapse_addresses(whitelist_by_fam[v]):
            remaining = []
            for block in blocks:
                if not block.overlaps(allowed):
                    remaining.append(block)
                elif not block.subnet_of(allowed):
                    remaining.extend(block.address_exclude(allowed))
            blocks = remaining
        out.extend(map(str, ip.collapse_addresses(blocks)))
    return out


def is_global_unicast(addr):
    return addr.is_global and not (
        addr.is_multicast or addr.is_reserved or (addr.version == 6 and addr.is_site_local)
    )


def suggest_blacklist_subnets(
    events,
    *,
    safe_ips=(),
    protected_nets=(),
    existing_blacklist=(),
    min_ips=5,
    min_burst_ips=None,
    min_burst_hits=10,
):
    """Aggregate malicious sources into IPv4 /24 and IPv6 /64 candidates."""
    def by_family(sources):
        grouped = {4: [], 6: []}
        for source in sources:
            try:
                net = ip.ip_network(source, strict=False)
            except ValueError:
                continue
            grouped[net.version].append(net)
        return grouped

    protected = by_family([*protected_nets, *safe_ips])
    existing = by_family(existing_blacklist)

    buckets = {}
    for addr_str, tag in events:
        try:
            addr = ip.ip_address(addr_str)
        except ValueError:
            continue
        if not is_global_unicast(addr):
            continue
        subnet = ip.ip_network((addr, 24 if addr.version == 4 else 64), strict=False)
        entry = buckets.setdefault(subnet, {"ips": set(), "hits": 0, "sources": {}})
        entry["ips"].add(addr)
        entry["hits"] += 1
        entry["sources"][tag] = entry["sources"].get(tag, 0) + 1

    ranked = []
    for subnet, info in buckets.items():
        distinct = len(info["ips"])
        burst = min_burst_ips is not None and distinct >= min_burst_ips and info["hits"] >= min_burst_hits
        if distinct >= min_ips or burst:
            if any(subnet.overlaps(net) for net in protected[subnet.version]):
                continue
            if any(subnet.subnet_of(net) for net in existing[subnet.version]):
                continue
            ranked.append(
                dict(
                    cidr=str(subnet),
                    distinct_ips=distinct,
                    hits=info["hits"],
                    sources=dict(sorted(info["sources"].items(), key=lambda kv: (-kv[1], kv[0]))),
                )
            )
    ranked.sort(key=lambda r: (-r["distinct_ips"], -r["hits"], r["cidr"]))
    return ranked


def resolve(name):
    answers = []
    for rr in ["A", "AAAA"]:
        try:
            out = subprocess.run(
                ["dig", "+time=3", "+tries=1", "+noall", "+comments", "+answer", name + ".", rr],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return "temporary", []
        if "status: NXDOMAIN," in out.stdout:
            return "absent", []
        if out.returncode or "status: NOERROR," not in out.stdout:
            return "temporary", []
        for line in out.stdout.splitlines():
            fields = line.split()
            if len(fields) == 5 and fields[2:4] == ["IN", rr]:
                answers.append(str(ip.ip_network(fields[-1])))
    return "ok", answers


def memberships(records, cache, now, gateway=None, lookup=resolve, *, split=None, all_sources=False):
    """Legacy Web callers passing a gateway keep their three-value result."""
    geo, exempt, ssh, fresh = set(), set(), set(), {}
    if split is None:
        split = gateway is None
    for r in records:
        if r["expiry"] is not None and r["expiry"] <= now:
            continue
        source = r["source"]
        if "/" in source:
            answers = [source]
        else:
            if source not in fresh:
                status, answers = lookup(source)
                if status == "temporary":
                    cached = cache.get(source, {})
                    if now - cached.get("time", 0) < 86400:
                        fresh[source] = cached
                elif status == "ok":
                    fresh[source] = dict(time=now, answers=answers)
                fresh.setdefault(source, {})
            answers = fresh[source].get("answers", [])
        for answer in answers:
            net = ip.ip_network(answer)
            require(
                gateway is None or ip.ip_address(gateway) not in net, "白名单包含 Docker 桥网关；暂停接入并核验 IPv6 对端"
            )
            is_ssh = r.get("target", "public-web") == "ssh"
            if r.get("target") == "host-global":
                if all_sources:
                    geo.add(str(net))
                continue
            if not is_ssh or all_sources:
                geo.add(str(net))
            if r["scope"] == "source-exempt":
                (ssh if is_ssh else exempt).add(str(net))
    if split:
        return sorted(geo), sorted(exempt), sorted(ssh), fresh
    return sorted(geo), sorted(exempt), fresh


def host_global_memberships(records, cache, now, lookup=resolve):
    nets, _, fresh = memberships(
        (r for r in records if r.get("target") == "host-global"),
        cache, now, lookup=lookup, split=False, all_sources=True,
    )
    return nets, fresh


def validate_feed(raw, v, protected, previous=None, floor=None):
    rows = [json.loads(line) for line in raw.decode().splitlines()]
    require(len(rows) >= 2 and all(isinstance(r, dict) for r in rows), "empty or invalid DROP")
    meta = rows.pop()
    require(
        meta.get("type") == "metadata" and all(meta.get(k) for k in ("timestamp", "copyright", "terms")),
        "missing terminal metadata",
    )
    require(type(meta["timestamp"]) is int and meta["timestamp"] > 0, "bad timestamp")
    require(
        type(meta.get("records")) is int and meta["records"] == len(rows), "metadata.records mismatch"
    )
    require(len(rows) >= (MIN_RECORDS[v] if floor is None else floor), "below minimum records")
    digest = sha(raw)
    if previous:
        require(5 * len(rows) >= 4 * previous["source_records"], "shrink exceeds 20%")
        require(
            meta["timestamp"] > previous["timestamp"]
            or (meta["timestamp"] == previous["timestamp"] and digest == previous["sha256"]),
            "older or conflicting DROP",
        )
    networks, warnings = set(), set()
    limits = (8, 24, 12) if v == 4 else (19, 48, 29)
    forbidden = (*PROTECTED, *protected)
    for row in rows:
        require("type" not in row and {"sblid", "rir", "cidr"} <= row.keys(), "bad DROP record")
        net = ip.ip_network(row["cidr"])
        require(
            net.version == v and limits[0] <= net.prefixlen <= limits[1], "DROP family/prefix boundary"
        )
        require(
            not any(x.version == v and x.overlaps(net) for x in forbidden), "protected address in DROP"
        )
        require(
            net.network_address.is_global and net.broadcast_address.is_global and not net.is_multicast,
            "non-public DROP",
        )
        if net.prefixlen < limits[2]:
            warnings.add(str(net))
        networks.add(net)
    for net in sorted(warnings):
        print(f"WARN broad DROP prefix {net}", file=sys.stderr)
    return dict(
        timestamp=meta["timestamp"],
        copyright=meta["copyright"],
        terms=meta["terms"],
        source_records=len(rows),
        distinct_cidrs=len(networks),
        sha256=digest,
        networks=list(map(str, ip.collapse_addresses(networks))),
    )


def parse_bans(raw, jail, *, allow_permanent=False):
    records = []
    stamp = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d"
    for line in raw.splitlines():
        if not line.strip():
            continue
        duration = r"(?:\d+|-1)" if allow_permanent else r"\d+"
        end = rf"(?:{stamp}|-1|never)" if allow_permanent else stamp
        m = re.fullmatch(rf"\s*(\S+)\s+({stamp})\s+\+\s+({duration})\s+=\s+({end})\s*", line)
        require(m, f"{jail}: unrecognized/permanent ticket; keep old action")
        addr, start, duration, end = m.groups()
        addr = str(ip.ip_address(addr))
        if duration == "-1":
            records.append(dict(jail=jail, ip=addr, start=start, end=end, expiry=-1))
            continue
        require(re.fullmatch(stamp, end), f"{jail}: missing ticket expiry")
        # Fail2ban formats in the daemon's local timezone. Resolve DST folds
        # against the reported duration; reject an ambiguous wall clock.
        a, b = map(parse_iso_utc, (start, end))
        ends = {
            b.replace(fold=j).timestamp()
            for i in (0, 1)
            for j in (0, 1)
            if b.replace(fold=j).timestamp() - a.replace(fold=i).timestamp() == int(duration)
        }
        require(len(ends) == 1, "ambiguous ban expiry; check fail2ban TZ")
        records.append(
            dict(jail=jail, ip=addr, start=start, end=end, expiry=int(ends.pop()))
        )
    return records


def parse_ports_env(raw):
    """Parse KEY=VALUE / KEY="VALUE" pairs from /srv/ops/ports.env without shell execution."""
    env = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and ((v[0] == v[-1] == '"') or (v[0] == v[-1] == "'")):
            v = v[1:-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            env[k] = v
    return env


def srv_ports(root):
    path = root / "srv/ops/ports.env"
    return parse_ports_env(path.read_text()) if path.is_file() else {}


def srv_domain(root=Path("/")):
    return (read_json(root / "srv/ops/edge.json", {}).get("domain") or
            srv_ports(root).get("SRV_DOMAIN"))


def render_guard(raw, domain, sui_ip):
    raw = raw.replace("__SRV_DOMAIN__", domain.lower())
    if "__SUI_NET_IP__" not in raw:
        return raw
    if sui_ip:
        return raw.replace("__SUI_NET_IP__", str(ip.IPv4Address(sui_ip)))
    # Replace the entire peer predicate. Never leave a comparison against "".
    raw = re.sub(r'(?m)^#.*(?:s-ui|SUI_NET_IP|Tailscale IPv6).*?\n', '', raw)
    raw = raw.replace('if ($vpskit_peer = "__SUI_NET_IP__") {',
                      'if ($vpskit_peer ~* "^fd7a:115c:a1e0:") {')
    require("__SUI_NET_IP__" not in raw, "unhandled s-ui peer directive")
    return "# 仅允许 Tailscale 100.64.0.0/10、fd7a:115c:a1e0::/48 和回环救援\n" + raw


def render_sui_routes(ops, ports, domain, *, include_shield=True, stacks=None):
    if stacks is not None and not INTEGRATIONS["sui_warp"].issubset(stacks):
        (ops / "s-ui-snippets/routing-and-warp.json").unlink(missing_ok=True)
        return
    if all(ports.get(key) for key in ("SUI_ADMIN_USER", "NPM_NET_IP", "WARP_NET_IP")):
        routes = Path("s-ui-snippets/routing-and-warp.json")
        raw = (BASE / "templates/srv" / routes).read_text().replace("__SRV_DOMAIN__", domain.lower())
        for key in ("NPM_NET_IP", "WARP_NET_IP"):
            raw = raw.replace(f"__{key}__", str(ip.IPv4Address(ports[key])))
        raw = raw.replace('"__SUI_ADMIN_USER__"', json.dumps(ports["SUI_ADMIN_USER"], ensure_ascii=False))
        if stacks is not None or not include_shield:
            allowed = default_site_roles(stacks, include_shield)
            excluded = {n for k, hosts in default_site_roles(None, True).items() for n in hosts if n not in allowed[k]}
            data = json.loads(raw)
            for rule in data["rules"]:
                if "domain" in rule:
                    rule["domain"] = [host for host in rule["domain"] if host.split(".", 1)[0] not in excluded]
            raw = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        target = ops / routes
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(target, raw)


_IGNORED_IFACE_PREFIXES = ("lo", "tailscale", "docker", "br-", "veth", "tun", "tap", "wg", "virbr")


def parse_ip_addr_json(route4_raw, route6_raw, addr_raw, want_wans=None):
    """Extract WAN interfaces and global unicast IPv4/IPv6 addresses from `ip -j` outputs."""
    default_devs = []
    for raw in (route4_raw, route6_raw):
        if not raw or not raw.strip():
            continue
        for row in json.loads(raw):
            dev = row.get("dev")
            if dev and dev not in default_devs and not dev.startswith(_IGNORED_IFACE_PREFIXES):
                default_devs.append(dev)

    addrs = json.loads(addr_raw) if addr_raw and addr_raw.strip() else []
    by_iface = {}
    for row in addrs:
        ifname = row.get("ifname", "")
        if not ifname or ifname.startswith(_IGNORED_IFACE_PREFIXES):
            continue
        found = []
        for info in row.get("addr_info", []):
            if info.get("scope") != "global":
                continue
            if info.get("deprecated") or info.get("temporary") or info.get("mngtmpaddr"):
                continue
            local = info.get("local")
            if not local:
                continue
            addr_obj = ip.ip_address(local)
            if addr_obj.is_link_local or addr_obj.is_loopback or addr_obj.is_multicast:
                continue
            found.append(str(addr_obj))
        if found:
            by_iface[ifname] = found

    if want_wans:
        wans = [w for w in want_wans if w in by_iface]
        require(wans, f"no global addresses found on specified WAN(s): {', '.join(want_wans)}")
    else:
        wans = [d for d in default_devs if d in by_iface]
        if not wans:
            wans = sorted(by_iface.keys())
        require(wans, "could not detect any WAN interface with global IPv4/IPv6 address")

    entries = []
    for wan in wans:
        for addr in by_iface[wan]:
            entries.append((wan, addr))
    return wans, entries


PUBLIC_ROLES = ("api", "sub", "status")
STACK_SERVICES = {stack: service for stack, service, _, _ in SRV_STACKS}
STACK_SERVICES["vpskit-shield"] = "vpskit-shield"


def stack_service(stack, role):
    if stack == "03-cpa":
        return {"api": "cpa-api", "admin": "cpa-admin"}.get(role, "cpa")
    return STACK_SERVICES[stack]


def site_host(name, domain):
    return name if "." in name else f"{name}.{domain}"


def role_sites(c, role):
    if role == "sub" and c.get("site_defaults_version", 1) >= 2:
        return c.get("sub_sites", ["sub", "boost"])
    return c.get(f"{role}_sites", [role])


def selected_sites(c, stacks, include_shield):
    """Refresh stock hosts only when stacks change, retaining explicit operator registrations."""
    if stacks is None:
        return with_site_defaults(c, include_shield=include_shield)
    ids = list(selection(stacks))
    desired = default_site_roles(ids, include_shield)
    previous = default_site_roles(c.get("managed_stacks", []))
    updated = dict(c, managed_stacks=ids, site_defaults_version=2)
    for key, stock in default_site_roles(None, True).items():
        disabled = {site_host(n, c["domain"]).lower() for n in stock if n not in desired[key]}
        names = [n for n in c.get(key, []) if site_host(n, c["domain"]).lower() not in disabled]
        names.extend(n for n in desired[key] if n not in names and n not in previous[key] and n != "ops-kit")
        updated[key] = names
    if not include_shield and "site_stacks" in updated:
        updated["site_stacks"] = {h: k for h, k in updated["site_stacks"].items() if k != "vpskit-shield"}
    return with_site_defaults(updated, include_shield=include_shield)


def with_site_defaults(c, *, include_shield=True):
    """Reserve the Shield admin host and upgrade the original subscription defaults."""
    admin = role_sites(c, "admin")
    shield = f"ops-kit.{c['domain']}".lower()
    if not include_shield:
        # The stock example and older generated configurations include this reserved admin.
        if "ops-kit" in admin:
            c = dict(c, admin_sites=[n for n in admin if n != "ops-kit"])
    elif not any(site_host(n, c["domain"]).lower() == shield for n in admin):
        require(not any(site_host(n, c["domain"]).lower() == shield
                        for role in PUBLIC_ROLES for n in role_sites(c, role)) and
                shield not in {n.lower() for n in c["fallback_names"]},
                "ops-kit is reserved for the Shield admin gateway")
        c = dict(c, admin_sites=[*admin, "ops-kit"])
    if c.get("site_defaults_version", 1) >= 2:
        return c
    updated = dict(c, site_defaults_version=2)
    subs = role_sites(c, "sub")
    updated["sub_sites"] = subs
    if [site_host(n, c["domain"]).lower() for n in subs] == [f"sub.{c['domain']}".lower()]:
        claimed = {
            site_host(n, c["domain"]).lower()
            for role in ("api", "status", "admin")
            for n in role_sites(c, role)
        }
        claimed.update(n.lower() for n in c["fallback_names"])
        if f"boost.{c['domain']}".lower() not in claimed:
            updated["sub_sites"] = [*subs, "boost"]
    return updated


def build_edge_config(
    domain,
    wan_entries,
    ssh_tcp,
    admin_tcp,
    bridge_gateway="172.22.0.1",
    inherited=None,
    *,
    include_shield=True,
    stacks=None,
):
    """Build and validate an edge.json dict from discovered /srv and host topology."""
    base = inherited if isinstance(inherited, dict) else {}
    wans = []
    web = []
    seen = set()
    for wan, addr in wan_entries:
        if wan not in wans:
            wans.append(wan)
        norm_addr = str(ip.ip_address(addr))
        key = (wan, norm_addr)
        if key in seen:
            continue
        seen.add(key)
        web.append({"wan": wan, "address": norm_addr, "tcp": [443], "udp": [443]})

    ssh_ports = port_list(list(ssh_tcp))
    excluded = set(ssh_ports) | {80, 443}
    admin_ports = sorted({int(p) for p in admin_tcp if 0 < int(p) <= 65535 and int(p) not in excluded})

    data = {
        "domain": domain,
        "admin_sites": list(base.get("admin_sites") or ["ops-cpa", "ops-dg", "ops-npm", "ops-sui"]),
        "api_sites": list(base.get("api_sites", ["api"])),
        "sub_sites": list(role_sites(base, "sub")),
        "site_defaults_version": base.get("site_defaults_version", 1),
        "status_sites": list(base.get("status_sites", ["status"])),
        "fallback_names": list(base.get("fallback_names") or ["_", "localhost"]),
        "wan": wans,
        "web": web,
        "ssh_tcp": ssh_ports,
        "admin_tcp": admin_ports,
        "bridge_gateway": str(ip.ip_address(bridge_gateway)),
        "protected": list(base.get("protected") or []),
        "allow_probe": list(base.get("allow_probe") or ["223.5.5.5", "CN"]),
        "deny_probe": list(base.get("deny_probe") or ["8.8.8.8", "US"]),
        "unknown_probe": base.get("unknown_probe") or "192.0.2.1",
    }
    if "site_stacks" in base:
        data["site_stacks"] = base["site_stacks"]
    if "managed_stacks" in base and stacks is not None:
        data["managed_stacks"] = base["managed_stacks"]
    return config(selected_sites(data, stacks, include_shield))
