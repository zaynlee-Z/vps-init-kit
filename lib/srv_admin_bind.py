"""Stage private bindings for the managed /srv administration ports."""
import ipaddress
import json
from pathlib import Path
import re
import stat
import sys

from edge_policy import BASE, atomic, render_guard, render_sui_routes, parse_ports_env
from host_manifest import runtime_selection
from ssh_whitelist import command
from stack_registry import STACK_PORTS, selection

BIND_PREFIX = "${ADMIN_BIND_PREFIX:-127.0.0.1:}"
TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
ADMIN_PORTS = {name: ports for stack in STACK_PORTS.values() for name, ports in stack.items()}


def stage(srv, stacks=None):
    if stacks is None and srv.name == "srv":
        stacks, _ = runtime_selection(srv.parent)
    selected = selection(stacks)
    for stack, containers in STACK_PORTS.items():
        if stack not in selected:
            continue
        path = srv / "stacks" / stack / "compose.yaml"
        if not path.is_file() or path.is_symlink():
            continue
        original = path.read_bytes()
        updated = original
        for ports in containers.values():
            for port, variable in ports.items():
                legacy = rb'^( +-[ \t]+")(?=\$\{' + variable.encode() + rb'(?::\?[^}\r\n]*)?\}:'
                legacy += re.escape(port.encode()) + rb'"[ \t]*(?:#|\r?$))'
                updated = re.sub(legacy, rb'\g<1>' + BIND_PREFIX.encode(), updated, flags=re.M)
        if updated != original:
            attrs = path.stat()
            atomic(path, updated, stat.S_IMODE(attrs.st_mode), owner=(attrs.st_uid, attrs.st_gid))
            print(f"{stack} 已收紧编排中的管理端口绑定。现有容器可在维护窗口执行 docker compose up -d 应用。")


def snippets(srv, stacks, shield, domain, sui_ip, npm_ip, sub_path):
    ids = selection(stacks)
    ops = srv / "ops"
    directory = ops / "nginx-snippets"
    if directory.is_symlink() or (ops / "s-ui-snippets").is_symlink():
        raise ValueError("unsafe snippet directory")
    if "01-npmplus" in ids:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, enabled in {
        "admin-rescue-guard.conf": True,
        "geoip-region-example.conf": True,
        "admin-shield-guard.conf": shield,
        "admin-sui-guard.conf": "02-s-ui" in ids,
        "sui-sub-guard.conf": "02-s-ui" in ids,
        "admin-cpa-guard.conf": "03-cpa" in ids,
        "cpa-v1-guard.conf": "03-cpa" in ids,
        "subboost-guard.conf": "09-subboost" in ids,
    }.items():
        target = directory / name
        if not enabled or "01-npmplus" not in ids:
            target.unlink(missing_ok=True)
            continue
        raw = (BASE / "templates/srv/nginx-snippets" / name).read_text()
        raw = render_guard(raw, domain, sui_ip if "02-s-ui" in ids else None)
        atomic(target, raw.replace("__NPM_NET_IP__", npm_ip).replace("__SUI_SUB_PATH__", sub_path))
    ports = ops / "ports.env"
    if ports.is_file():
        render_sui_routes(ops, parse_ports_env(ports.read_text()), domain, include_shield=shield, stacks=ids)
    compose = srv / "stacks/01-npmplus/compose.yaml"
    if not shield and compose.is_file() and not compose.is_symlink():
        current = compose.read_text()
        updated = "".join(line for line in current.splitlines(True)
                          if line.strip() != "- /run/vpskit-shield-http:/run/vpskit-shield-http")
        if updated != current:
            atomic(compose, updated, 0o640)
            print("已移除 Shield 挂载，请在维护窗口重建 npmplus 并移除旧 Proxy Host。")


def refresh_snippets(root, domain):
    stacks, shield = runtime_selection(root)
    if stacks is None or "01-npmplus" not in stacks:
        return
    srv = root / "srv"
    path = srv / "ops/ports.env"
    if not path.is_file():
        return
    ports = parse_ports_env(path.read_text())
    snippets(srv, stacks, shield, domain, ports.get("SUI_NET_IP"), ports.get("NPM_NET_IP", ""),
             ports.get("SUI_SUB_PATH", "/sub/"))


def check_binding(name, port, address):
    if port in ADMIN_PORTS.get(name, ()) and not (address.is_loopback or address in TAILSCALE_V4):
        raise ValueError(f"{name} {port} 绑定 {address}，请收紧为本地回环或 Tailscale IPv4 后重建容器")


def audit():
    running = set(command("docker", "ps", "--format", "{{.Names}}").splitlines()) & ADMIN_PORTS.keys()
    for name in sorted(running):
        ports = json.loads(command("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name)) or {}
        for port in ADMIN_PORTS[name].keys() & ports.keys():
            for binding in ports[port] or ():
                check_binding(name, port, ipaddress.ip_address(binding["HostIp"]))
    if running:
        print("已核验运行中的管理栈绑定：" + ", ".join(sorted(running)))


if __name__ == "__main__":
    try:
        if sys.argv[1] == "snippets":
            snippets(Path(sys.argv[2]), sys.argv[3], sys.argv[4] == "true", *sys.argv[5:])
        elif sys.argv[1] == "audit":
            audit()
        else:
            stage(Path(sys.argv[1]), *sys.argv[2:])
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        sys.exit(str(error))
