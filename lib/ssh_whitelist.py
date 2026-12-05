"""Read the edge whitelist for SSH without DNS queries or host mutations."""
import ipaddress
import json
from pathlib import Path
import sys
import time

from edge_policy import whitelist

RESCUE = ['127.0.0.0/8', '::1', '100.64.0.0/10', 'fd7a:115c:a1e0::/48', '172.16.0.0/12']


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
    print(' '.join(ignore_ips(raw, cache, time.time())))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f'Cannot build SSH ignoreip whitelist: {exc}', file=sys.stderr)
        sys.exit(1)
