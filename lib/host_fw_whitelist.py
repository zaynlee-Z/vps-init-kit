"""Host firewall reconciliation for SSH source whitelist entries.

The module is deliberately small and side effect free unless ``sync_host_firewall``
is called.  All command execution is injectable so policy rendering and tests can
run against an offline root without touching the host firewall.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Callable, Iterable


TAG = "VPSKit WL-SSH"
STATE_NAME = "host-fw-whitelist.json"
Tailscale4 = ipaddress.ip_network("100.64.0.0/10")
Tailscale6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def _invoke(run_fn: Callable, *args: str) -> str:
    """Call either the project's ``run`` style function or a subprocess stub."""
    try:
        result = run_fn(*args)
    except TypeError:
        result = run_fn(list(args))
    if hasattr(result, "stdout"):
        if getattr(result, "returncode", 0) and not getattr(result, "check", False):
            raise RuntimeError(f"{args[0]} failed")
        return result.stdout or ""
    return "" if result is None else str(result)


def _default_run(*args: str) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, check=False)
    if proc.returncode:
        raise RuntimeError(f"{args[0]} failed ({proc.returncode})")
    return proc.stdout


def _usable_network(value: str) -> ipaddress._BaseNetwork | None:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0 or net.is_multicast or net.is_unspecified or net.is_reserved:
        return None
    if not (net.network_address.is_global or net.network_address.is_private or net.network_address.is_loopback):
        return None
    return net


def _fresh_ddns(cache: dict, source: str, now: float) -> list[str]:
    row = cache.get(source, {}) if isinstance(cache, dict) else {}
    if now - float(row.get("time", 0)) >= 86400:
        return []
    answers = row.get("answers", [])
    return [str(net) for item in answers if (net := _usable_network(str(item))) is not None]


def ssh_networks(records: Iterable[dict], *, cache: dict | None = None, now: float | None = None) -> list[str]:
    """Return active, valid SSH-targeted networks from parsed whitelist records."""
    import time

    cache = cache or {}
    now = time.time() if now is None else now
    result: set[str] = set()
    for record in records:
        if record.get("target", "public-web") != "ssh":
            continue
        expiry = record.get("expiry")
        if expiry is not None and expiry <= now:
            continue
        source = str(record.get("source", ""))
        if "/" in source:
            try:
                parsed = ipaddress.ip_network(source, strict=False)
            except ValueError as error:
                raise ValueError(f"invalid SSH firewall whitelist network: {source}") from error
            net = _usable_network(source)
            if net is None:
                raise ValueError(f"SSH firewall whitelist rejects non-unicast or /0 network: {source}")
            result.add(str(net))
        else:
            try:
                literal = ipaddress.ip_address(source)
            except ValueError:
                result.update(_fresh_ddns(cache, source, now))
            else:
                net = _usable_network(str(ipaddress.ip_network(literal.exploded + ("/32" if literal.version == 4 else "/128"))))
                if net is not None:
                    result.add(str(net))
    return sorted(result, key=lambda value: (ipaddress.ip_network(value).version, ipaddress.ip_network(value).network_address, ipaddress.ip_network(value).prefixlen))


def _state_path(root: Path, state_path: Path | None) -> Path:
    if state_path is not None:
        return state_path
    for directory in (root / "var/lib/vpskit/guard/state", root / "srv/ops/edge-runtime/state"):
        if directory.is_dir():
            return directory / STATE_NAME
    return root / "etc/vpskit-edge/state" / STATE_NAME


def _load_state(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def _state_rules(value: dict) -> set[tuple[str, int]]:
    result = set()
    for item in value.get("rules", ()) if isinstance(value, dict) else ():
        if not isinstance(item, list) or len(item) != 2:
            continue
        try:
            result.add((str(ipaddress.ip_network(str(item[0]), strict=False)), int(item[1])))
        except (ValueError, TypeError):
            continue
    return result


def _parse_ufw_status(text: str) -> list[tuple[int, str, str, str, bool, bool]]:
    """Read destination, action and source columns from numbered UFW output."""
    pattern = re.compile(
        r"^\s*\[\s*\d+\]\s+(\d+|SSH)(?:/(tcp|udp))?(\s+\(v6\))?\s+"
        r"(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+?)\s*$", re.I,
    )
    result = []
    for raw in text.splitlines():
        line, _, comment = raw.partition("#")
        match = pattern.fullmatch(line)
        if match:
            service, proto, dest_v6, action, direction, source = match.groups()
            source, source_v6 = re.subn(r"\s+\(v6\)$", "", source, flags=re.I)
            result.append((22 if service.upper() == "SSH" else int(service),
                           (proto or ("tcp" if service.upper() == "SSH" else "")).lower(),
                           f"{action.upper()} {(direction or 'IN').upper()}", source,
                           bool(dest_v6 or source_v6 or ":" in source), comment.strip() == TAG))
    return result


def _ufw_allows(text: str):
    for port, proto, action, source, v6, managed in _parse_ufw_status(text):
        if action != "ALLOW IN" or proto not in ("", "tcp"):
            continue
        if source.lower() == "anywhere":
            source = "::/0" if v6 else "0.0.0.0/0"
        try:
            yield ipaddress.ip_network(source, strict=False), port, managed
        except ValueError:
            continue


def _ufw_managed(text: str) -> set[tuple[str, int]]:
    return {(str(net), port) for net, port, managed in _ufw_allows(text) if managed and net.prefixlen}


def _rich_allows(text: str):
    for line in text.splitlines():
        match = re.fullmatch(
            r'rule family="(ipv[46])"(?: source address="([^"]+)")? port port="(\d+)" protocol="tcp" accept',
            line.strip(),
        )
        if match:
            family, source, port = match.groups()
            try:
                yield ipaddress.ip_network(source or ("::/0" if family == "ipv6" else "0.0.0.0/0"),
                                           strict=False), int(port)
            except ValueError:
                continue


def _rich_managed(text: str) -> set[tuple[str, int]]:
    return {(str(net), port) for net, port in _rich_allows(text) if net.prefixlen}


def _valid_zone(value: str) -> str | None:
    value = str(value).strip()
    return value if re.fullmatch(r"[A-Za-z0-9_-]+", value) else None


def _zone_from_active_zones(output: str, wan_ifaces: tuple[str, ...]) -> list[str]:
    """Extract active firewalld zones, preferring zones owning WAN interfaces."""
    zones = []
    current = None
    matched = set()
    for raw in output.splitlines():
        indented = raw[:1].isspace()
        line = raw.strip()
        if not line:
            continue
        if indented and line.startswith("interfaces:"):
            if current and any(iface in line.split()[1:] for iface in wan_ifaces):
                matched.add(current)
            continue
        if indented:
            continue
        zone = _valid_zone(line.split()[0])
        if zone:
            current = zone
            zones.append(zone)
    if wan_ifaces:
        return sorted(matched)
    return sorted(set(zones))


def _resolve_firewalld_zones(run_fn: Callable, wan_ifaces: Iterable[str], explicit: Iterable[str] | None) -> list[str]:
    """Resolve active WAN zones without assuming firewalld's ``public`` zone."""
    if explicit is not None:
        zones = sorted({zone for value in explicit if (zone := _valid_zone(value))})
        if zones:
            return zones
    interfaces = tuple(dict.fromkeys(str(value).strip() for value in wan_ifaces if str(value).strip()))
    zones = set()
    for iface in interfaces:
        for command in (
            ("firewall-cmd", f"--get-zone-of-interface={iface}"),
            ("nmcli", "-g", "connection.zone", "device", "show", iface),
        ):
            try:
                output = _invoke(run_fn, *command).strip()
                value = output.splitlines()[0] if output else ""
            except (OSError, RuntimeError, IndexError):
                continue
            zone = _valid_zone(value)
            if zone and zone != "no":
                zones.add(zone)
                break
    try:
        active = _invoke(run_fn, "firewall-cmd", "--get-active-zones")
        zones.update(_zone_from_active_zones(active, interfaces))
    except (OSError, RuntimeError):
        pass
    if zones:
        return sorted(zones)
    try:
        default = _valid_zone(_invoke(run_fn, "firewall-cmd", "--get-default-zone").strip().splitlines()[0])
    except (OSError, RuntimeError, IndexError):
        default = None
    return [default or "public"]


def _command_source(source: str) -> str:
    net = ipaddress.ip_network(source)
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else source


def _ssh_allows(backend, live, ports, removed=()):
    if backend == "ufw":
        return [(net, port) for net, port, managed in _ufw_allows(live)
                if port in ports and (not managed or (str(net), port) not in removed)]
    return [(net, port) for net, port in _rich_allows(live)
            if port in ports and (str(net), port) not in removed]


def _peer_addresses() -> list[ipaddress._BaseAddress]:
    peers = []
    for key in ("SSH_CONNECTION", "SSH_CLIENT"):
        value = os.environ.get(key, "").split()
        if value:
            try:
                peers.append(ipaddress.ip_address(value[0].removeprefix("::ffff:")))
            except ValueError:
                pass
    return peers


def _anti_lockout(backend: str, live: str, current: set[tuple[str, int]], desired: set[tuple[str, int]], ports: list[int], force: bool) -> None:
    removed = current - desired
    if force or not removed:
        return
    remaining = _ssh_allows(backend, live, ports, removed)
    for peer in _peer_addresses():
        if (peer not in Tailscale4 and peer not in Tailscale6
                and not any(peer in net for net, _ in remaining)):
            raise ValueError("anti-lockout: removing SSH whitelist rules would lock out the active SSH caller")
    if not remaining:
        raise ValueError("anti-lockout: restricted SSH host would have no reachable SSH allow rule")


def sync_host_firewall(
    root: str | Path = Path("/"),
    records: Iterable[dict] | None = None,
    ssh_ports: Iterable[int] = (),
    *,
    cache: dict | None = None,
    backend: str | None = None,
    wan_zone: str | None = None,
    wan_ifaces: Iterable[str] = (),
    wan_zones: Iterable[str] | None = None,
    run_fn: Callable | None = None,
    offline: bool = False,
    force: bool = False,
    state_path: Path | None = None,
    source_file: Path | None = None,
) -> dict:
    """Reconcile managed UFW or firewalld SSH rules add-before-delete."""
    root = Path(root)
    if records is None:
        source_file = source_file or root / "etc/vpskit-edge/source-whitelist.conf"
        if not Path(source_file).is_file():
            for candidate in (root / "etc/vpskit/source-whitelist.conf",
                              root / "srv/ops/edge-runtime/source-whitelist.conf"):
                if candidate.is_file():
                    source_file = candidate
                    break
        try:
            from edge_policy import whitelist
            records = whitelist(Path(source_file).read_text())
        except (OSError, ValueError):
            records = ()
    ports = sorted({int(port) for port in ssh_ports if 0 < int(port) <= 65535})
    desired = {(net, port) for net in ssh_networks(records, cache=cache) for port in ports}
    state_file = _state_path(root, state_path)
    previous = _load_state(state_file)
    managed_previous = _state_rules(previous)
    if offline or (root != Path("/") and run_fn is None):
        _save_state(state_file, {"backend": backend or "offline", "rules": [list(item) for item in sorted(desired)]})
        return {"backend": backend or "offline", "desired": sorted(desired), "removed": []}
    run_fn = run_fn or _default_run
    backend = backend or ("ufw" if shutil.which("ufw") else "firewalld" if shutil.which("firewall-cmd") else "none")
    if backend == "ufw":
        try:
            live = _invoke(run_fn, "ufw", "status", "numbered")
        except (OSError, RuntimeError):
            _save_state(state_file, {"backend": backend, "rules": [list(item) for item in sorted(desired)]})
            return {"backend": backend, "desired": sorted(desired), "removed": []}
        if re.search(r"^Status:\s+inactive\b", live, re.I | re.M):
            _save_state(state_file, {"backend": backend, "active": False,
                                     "rules": [list(item) for item in sorted(desired)]})
            return {"backend": backend, "active": False, "desired": sorted(desired), "removed": []}
        # Only tagged rules are owned by VPSKit.  State is used for drift
        # reporting, never as permission to delete an absent/manual rule.
        current = _ufw_managed(live)
        for source, port in sorted(desired - current):
            command_source = _command_source(source)
            _invoke(run_fn, "ufw", "allow", "from", command_source, "to", "any", "port", str(port), "proto", "tcp", "comment", TAG)
        verify = _invoke(run_fn, "ufw", "status", "numbered")
        require = desired - _ufw_managed(verify)
        if require:
            raise ValueError("host firewall whitelist verification failed for UFW")
        _anti_lockout(backend, verify, current, desired, ports, force)
        for source, port in sorted(current - desired):
            command_source = _command_source(source)
            _invoke(run_fn, "ufw", "delete", "allow", "from", command_source, "to", "any", "port", str(port), "proto", "tcp")
    elif backend == "firewalld":
        explicit_zones = wan_zones if wan_zones is not None else ((wan_zone,) if wan_zone else None)
        resolved_zones = _resolve_firewalld_zones(run_fn, wan_ifaces, explicit_zones)
        previous_zones = previous.get("zones", ()) if isinstance(previous, dict) else ()
        if not previous_zones and previous.get("zone"):
            previous_zones = (previous["zone"],)
        all_zones = sorted(set(resolved_zones) | {zone for zone in previous_zones if _valid_zone(zone)})
        lives = {}
        try:
            for zone in all_zones:
                lives[zone] = _invoke(run_fn, "firewall-cmd", f"--zone={zone}", "--list-rich-rules")
        except (OSError, RuntimeError):
            _save_state(state_file, {"backend": backend, "zones": resolved_zones,
                                     "rules": [list(item) for item in sorted(desired)]})
            return {"backend": backend, "zones": resolved_zones, "desired": sorted(desired), "removed": []}
        current_by_zone = {zone: _rich_managed(live) & managed_previous for zone, live in lives.items()}
        current = set().union(*current_by_zone.values()) if current_by_zone else set()
        def rule(source: str, port: int) -> str:
            family = "ipv6" if ipaddress.ip_network(source).version == 6 else "ipv4"
            net = ipaddress.ip_network(source)
            address = str(net.network_address) if net.prefixlen == net.max_prefixlen else source
            return f'rule family="{family}" source address="{address}" port port="{port}" protocol="tcp" accept'
        for zone in resolved_zones:
            for source, port in sorted(desired - _rich_managed(lives[zone])):
                rich = rule(source, port)
                _invoke(run_fn, "firewall-cmd", f"--zone={zone}", f"--add-rich-rule={rich}")
                _invoke(run_fn, "firewall-cmd", f"--zone={zone}", "--permanent", f"--add-rich-rule={rich}")
        verified = {}
        for zone in all_zones:
            verified[zone] = _invoke(run_fn, "firewall-cmd", f"--zone={zone}", "--list-rich-rules")
        if any(desired - _rich_managed(verified[zone]) for zone in resolved_zones):
            raise ValueError("host firewall whitelist verification failed for firewalld")
        _anti_lockout(backend, "\n".join(verified.values()), current, desired, ports, force)
        for zone in all_zones:
            for source, port in sorted(current_by_zone[zone] - desired):
                rich = rule(source, port)
                _invoke(run_fn, "firewall-cmd", f"--zone={zone}", f"--remove-rich-rule={rich}")
                _invoke(run_fn, "firewall-cmd", f"--zone={zone}", "--permanent", f"--remove-rich-rule={rich}")
        removed = sorted(current - desired)
        _save_state(state_file, {"backend": backend, "active": True, "zones": resolved_zones,
                                 "rules": [list(item) for item in sorted(desired)]})
        return {"backend": backend, "active": True, "zones": resolved_zones,
                "desired": sorted(desired), "removed": removed}
    else:
        return {"backend": backend, "desired": sorted(desired), "removed": []}
    removed = sorted(current - desired)
    owned = desired if backend == "ufw" else desired - (_rich_managed(live) - current)
    _save_state(state_file, {"backend": backend, "active": True, "zones": list(wan_zones or ((wan_zone,) if wan_zone else ())),
                             "rules": [list(item) for item in sorted(owned)]})
    return {"backend": backend, "active": True, "desired": sorted(desired), "removed": removed}


# Short aliases are useful to integrations that treat firewall backends as a
# provider interface.
sync = sync_host_firewall
reconcile = sync_host_firewall
synchronize = sync_host_firewall


def inspect_host_ssh_access(backend: str, ssh_ports: Iterable[int], target_ip: str | None = None, *, run_fn: Callable | None = None, root: str | Path = Path("/"), state_path: Path | None = None, wan_ifaces: Iterable[str] = (), wan_zones: Iterable[str] | None = None, wan_zone: str | None = None) -> dict:
    """Read-only report of host SSH coverage and managed-state drift."""
    run_fn = run_fn or _default_run
    ports = sorted({int(port) for port in ssh_ports})
    try:
        if backend == "ufw":
            live = _invoke(run_fn, "ufw", "status", "numbered")
            rules = _ufw_managed(live)
            active = bool(re.search(r"^Status:\s+active", live, re.M))
        elif backend == "firewalld":
            state = _load_state(_state_path(Path(root), state_path))
            explicit_zones = wan_zones if wan_zones is not None else ((wan_zone,) if wan_zone else None)
            zones = _resolve_firewalld_zones(run_fn, wan_ifaces, explicit_zones)
            live_by_zone = {
                zone: _invoke(run_fn, "firewall-cmd", f"--zone={zone}", "--list-rich-rules")
                for zone in zones
            }
            live = "\n".join(live_by_zone.values())
            rules = set().union(*(_rich_managed(value) for value in live_by_zone.values())) if live_by_zone else set()
            active = bool(live_by_zone)
        else:
            live, rules, active = "", set(), False
    except (OSError, RuntimeError):
        live, rules, active = "", set(), False
    target = None
    if target_ip:
        target = ipaddress.ip_address(target_ip)
    state = _load_state(_state_path(Path(root), state_path))
    stored = _state_rules(state)
    allows = _ssh_allows(backend, live, ports)
    allowed = {port: (target is None or target in Tailscale4 or target in Tailscale6
                      or any(target in net and rule_port == port for net, rule_port in allows))
               for port in ports}
    global_allow = any(net.prefixlen == 0 for net, _ in allows)
    return {"backend": backend, "active": active, "zones": zones if backend == "firewalld" else [], "global": global_allow, "restricted": active and not global_allow,
            "ports": ports, "allowed": allowed, "managed_rules": sorted(rules), "drift": stored != rules}


def detect_external_crowdsec(*, run_fn: Callable | None = None) -> dict:
    """Detect CrowdSec services or nftables tables without modifying them."""
    run_fn = run_fn or _default_run
    services, tables = [], []
    for service in ("crowdsec", "crowdsec-firewall-bouncer"):
        try:
            _invoke(run_fn, "systemctl", "is-active", "--quiet", service)
            services.append(service)
        except (OSError, RuntimeError):
            pass
    try:
        output = _invoke(run_fn, "nft", "list", "tables")
        tables = [line.strip() for line in output.splitlines() if re.search(r"crowdsec", line, re.I)]
    except (OSError, RuntimeError):
        pass
    return {"detected": bool(services or tables), "services": services, "tables": tables,
            "warning": "检测到外部 CrowdSec 防火墙组件，可能与 VPSKit 封禁规则冲突" if services or tables else ""}
