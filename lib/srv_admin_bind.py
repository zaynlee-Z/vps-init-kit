"""Stage private bindings for the managed /srv administration ports."""
import ipaddress
import json
from pathlib import Path
import re
import stat
import sys

from edge_policy import atomic
from ssh_whitelist import command

BIND_PREFIX = "${ADMIN_BIND_PREFIX:-127.0.0.1:}"
TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
STACK_PORTS = {
    "00-dockge": {"dockge": {"5001/tcp": "DOCKGE_PORT"}},
    "01-npmplus": {"npmplus": {"81/tcp": "NPM_ADMIN_PORT"}},
    "02-s-ui": {"s-ui": {"2095/tcp": "SUI_PANEL_PORT"}},
    "03-cpa": {"cpa": {"8317/tcp": "CPA_ADMIN_PORT"}, "cpa-keeper": {"8080/tcp": "CPA_KEEPER_PORT"}},
    "06-filebrowser": {"filebrowser": {"8080/tcp": "FB_PORT"}},
}
ADMIN_PORTS = {name: ports for stack in STACK_PORTS.values() for name, ports in stack.items()}


def stage(srv):
    for stack, containers in STACK_PORTS.items():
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
        if sys.argv[1] == "audit":
            audit()
        else:
            stage(Path(sys.argv[1]))
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        sys.exit(str(error))
