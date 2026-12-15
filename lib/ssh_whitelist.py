"""Collect SSH rescue networks without DNS queries or host mutations."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from edge_policy import whitelist

RESCUE = ['127.0.0.0/8', '::1', '100.64.0.0/10', 'fd7a:115c:a1e0::/48', '172.16.0.0/12']
SSH_PROCESS = re.compile(r'"sshd(?:-session|-auth)?"')


def peer_address(value):
    try:
        address = ipaddress.ip_address(value.strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def ssh_peers(command, ports=(), *, strict=False):
    peers = set()
    for name in ("SSH_CONNECTION", "SSH_CLIENT"):
        fields = os.environ.get(name, "").split()
        if fields and (peer := peer_address(fields[0])) is not None:
            peers.add(peer)

    ssh_ports = {str(port) for port in ports}
    with contextlib.suppress(OSError, RuntimeError):
        for line in command("ss", "-Hltnp").splitlines():
            fields = line.split()
            if len(fields) >= 5 and fields[0] == "LISTEN" and SSH_PROCESS.search(line):
                ssh_ports.add(fields[3].rpartition(":")[2])
    try:
        for line in command("ss", "-Htnp", "state", "established").splitlines():
            fields = line.split(maxsplit=5)
            if fields and fields[0] == "ESTAB":
                fields.pop(0)
            if len(fields) < 4 or not all(field.isdigit() for field in fields[:2]):
                if strict:
                    raise ValueError("cannot parse established SSH socket inventory")
                continue
            if not SSH_PROCESS.search(line) and fields[2].rpartition(":")[2] not in ssh_ports:
                continue
            endpoint = fields[3].rpartition(":")[0]
            if (peer := peer_address(endpoint)) is not None:
                peers.add(peer)
            elif strict:
                raise ValueError("cannot parse SSH socket peer")
    except (OSError, RuntimeError):
        if strict:
            raise
    with contextlib.suppress(OSError, RuntimeError):
        for line in command("who").splitlines():
            if match := re.search(r"\(([^()]+)\)\s*$", line):
                if (peer := peer_address(match[1])) is not None:
                    peers.add(peer)
    return peers


def host_networks(command, resolver, *, include_docker=False, allow_missing_resolver=False):
    nets = set()
    for row in json.loads(command("ip", "-j", "address")):
        for entry in row["addr_info"]:
            nets.add(ipaddress.ip_network(entry["local"]))
            if row["ifname"] == "docker0" or row["ifname"].startswith("br-"):
                nets.add(ipaddress.ip_interface(f'{entry["local"]}/{entry["prefixlen"]}').network)
    for family in ("-4", "-6"):
        for row in json.loads(command("ip", "-j", family, "route", "show", "default")):
            if "gateway" in row:
                nets.add(ipaddress.ip_network(row["gateway"].split("%", 1)[0]))
    try:
        resolver_lines = resolver.read_text().splitlines()
    except FileNotFoundError:
        if not allow_missing_resolver:
            raise
        resolver_lines = []
    for line in resolver_lines:
        fields = line.split()
        if fields[:1] == ["nameserver"]:
            if len(fields) < 2 or (server := peer_address(fields[1])) is None:
                raise ValueError("invalid resolver nameserver")
            nets.add(ipaddress.ip_network(server))
    if include_docker and shutil.which("docker"):
        # Kernel interface addresses still cover active bridges if Docker is stopped.
        with contextlib.suppress(OSError, RuntimeError):
            ids = command("docker", "network", "ls", "--filter", "driver=bridge", "-q").split()
            if ids:
                for network in json.loads(command("docker", "network", "inspect", *ids)):
                    nets.update(ipaddress.ip_network(entry["Subnet"])
                                for entry in network["IPAM"]["Config"] if entry.get("Subnet"))
    return nets


def command(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=10, check=True)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{args[0]} failed") from exc
    return result.stdout


def ignore_ips(raw, cache, now):
    result = list(RESCUE)
    # Use the same grammar, expiry and 24h stale-cache bound as the edge engine.
    for record in whitelist(raw):
        if record['expiry'] is not None and record['expiry'] <= now:
            continue
        source = record['source']
        if '/' in source:
            answers = [source]
        else:
            entry = cache.get(source, {})
            if not isinstance(entry, dict):
                continue
            stamp = entry.get('time', 0)
            if not isinstance(stamp, (int, float)) or not 0 <= now - stamp < 86400:
                continue
            answers = entry.get('answers', [])
            if not isinstance(answers, list):
                continue
        for answer in answers:
            if not isinstance(answer, str):
                continue
            try:
                net = ipaddress.ip_network(answer)
            except (ValueError, TypeError):
                continue
            if net.prefixlen == 0 or '%' in str(answer):
                continue
            # Cached DDNS answers must be literal host addresses, never networks.
            if '/' not in source and net.prefixlen != net.max_prefixlen:
                continue
            value = str(net)
            if value not in result:
                result.append(value)
    return result


def main():
    source, cache_path = map(Path, sys.argv[1:3])
    raw = source.read_text() if source.exists() else ''
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    if not isinstance(cache, dict):
        raise ValueError('DDNS cache must be an object')
    result = ignore_ips(raw, cache, time.time())
    if "--host" in sys.argv[3:]:
        ports = [value for value in sys.argv[3:] if value.isdecimal()]
        dynamic = host_networks(command, Path("/etc/resolv.conf"), include_docker="--no-docker" not in sys.argv[3:])
        dynamic.update(map(ipaddress.ip_network, ssh_peers(command, ports, strict=True)))
        result = list(dict.fromkeys(result + sorted(map(str, dynamic))))
    print(' '.join(result))


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
        print(f'Cannot build SSH ignoreip whitelist: {exc}', file=sys.stderr)
        sys.exit(1)
