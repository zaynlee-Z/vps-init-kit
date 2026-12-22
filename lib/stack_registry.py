"""Authoritative /srv stack inventory and the portable, data-only archive manifest."""
import argparse
from dataclasses import dataclass
from io import BytesIO
import json
import os
from pathlib import Path
import sys

from safe_paths import absolute_parts, directory, regular, replace_file, trusted


@dataclass(frozen=True)
class Stack:
    service: str
    ports: tuple[str, ...]
    uid: int | None = None
    static_ip: tuple[str, int] | None = None
    secrets: tuple[str, ...] = ()
    bindings: tuple[tuple[str, str, str], ...] = ()
    public_tcp: tuple = ()
    public_udp: tuple = ()
    admin_hosts: tuple[str, ...] = ()
    public_hosts: tuple[tuple[str, str], ...] = ()
    is_panel: bool = False
    has_warp_timer: bool = False
    sidecars: tuple[str, ...] = ()
    databases: tuple[str, ...] = ()
    live_source: str | None = None

    @property
    def admin_ports(self):
        return tuple(key for _, _, key in self.bindings)

    @property
    def containers(self):
        return (*self.sidecars, self.service, *self.databases)


STACKS = {
    "00-dockge": Stack("dockge", ("DOCKGE_PORT",), is_panel=True, admin_hosts=("ops-dg",),
                       bindings=(("dockge", "5001/tcp", "DOCKGE_PORT"),)),
    "01-npmplus": Stack("npmplus", ("NPM_ADMIN_PORT",), 20010, ("NPM_NET_IP", 10),
                        bindings=(("npmplus", "81/tcp", "NPM_ADMIN_PORT"),),
                        public_tcp=(443,), public_udp=(443,), admin_hosts=("ops-npm",), live_source="npm"),
    "02-s-ui": Stack("s-ui", ("SUI_PANEL_PORT", "SUI_SUB_LOCAL_PORT", "SUI_REALITY_PORT",
                             "SUI_HY2_PORT", "SUI_ANYTLS_PORT"), static_ip=("SUI_NET_IP", 20),
                     bindings=(("s-ui", "2095/tcp", "SUI_PANEL_PORT"),), live_source="sui",
                     public_tcp=("SUI_REALITY_PORT", "SUI_ANYTLS_PORT"), public_udp=("SUI_HY2_PORT",),
                     admin_hosts=("ops-sui",), public_hosts=(("sub", "sub"),)),
    "03-cpa": Stack("cpa", ("CPA_ADMIN_PORT", "CPA_KEEPER_PORT", "CPA_OAUTH_LOCAL_PORT"), 20030,
                    secrets=("CPA_API_KEY", "CPA_MGMT_SECRET", "KEEPER_LOGIN_PASSWORD", "PROM_SCRAPE_TOKEN"),
                    bindings=(("cpa", "8317/tcp", "CPA_ADMIN_PORT"), ("cpa-keeper", "8080/tcp", "CPA_KEEPER_PORT")),
                    admin_hosts=("ops-cpa",), public_hosts=(("api", "api"),), live_source="cpa",
                    sidecars=("cpa-session-collector", "cpa-keeper")),
    "04-komari": Stack("komari", ("KOMARI_LOCAL_PORT",), 20040, public_hosts=(("status", "status"),), is_panel=True),
    "05-vaultwarden": Stack("vaultwarden", ("VW_LOCAL_PORT",), 20050, secrets=("VW_ADMIN_TOKEN",)),
    "06-filebrowser": Stack("filebrowser", ("FB_PORT",), 20060, bindings=(("filebrowser", "8080/tcp", "FB_PORT"),)),
    "07-derper": Stack("derper", ("DERP_PORT", "DERP_STUN_PORT"), public_tcp=("DERP_PORT",),
                       public_udp=("DERP_STUN_PORT", 3478), live_source="derp"),
    "08-warp": Stack("warp", ("WARP_LOCAL_PORT",), static_ip=("WARP_NET_IP", 80), has_warp_timer=True),
    "09-subboost": Stack("subboost", ("SUBBOOST_LOCAL_PORT",), public_hosts=(("boost", "sub"),),
                         secrets=("SUBBOOST_DB_PASSWORD", "SUBBOOST_ENCRYPTION_KEY", "SUBBOOST_JWT_SECRET",
                                  "SUBBOOST_CRON_SECRET", "SUBBOOST_SETUP_TOKEN"),
                         sidecars=("subboost-cron",), databases=("subboost-db",)),
    "10-smtp-relay": Stack("smtp-relay", ("SMTP_RELAY_LOCAL_PORT",)),
}
STACK_IDS = tuple(STACKS)
PANELS = tuple(k for k, s in STACKS.items() if s.is_panel)
SRV_STACKS = tuple((k, s.service, s.uid, next(iter(s.admin_hosts), None)) for k, s in STACKS.items())
STACK_PORTS = {k: {name: {target: key} for name, target, key in s.bindings}
               for k, s in STACKS.items() if s.bindings}
MANIFEST = "stack-manifest.json"
# These integrations are optional. Selecting a service never pulls in another stack.
INTEGRATIONS = {
    "sui_rescue": {"01-npmplus", "02-s-ui"},
    "sui_warp": {"01-npmplus", "02-s-ui", "08-warp"},
    "cpa_proxy": {"01-npmplus", "03-cpa"},
    "smtp_vaultwarden": {"05-vaultwarden", "10-smtp-relay"},
    "warp_timer": {k for k, spec in STACKS.items() if spec.has_warp_timer},
}


def selection(stacks):
    if stacks is None:
        return STACK_IDS
    if isinstance(stacks, str):
        stacks = stacks.split(",") if stacks else []
    stacks = list(stacks)
    if any(not isinstance(k, str) or k not in STACKS for k in stacks) or len(set(stacks)) != len(stacks):
        raise ValueError("invalid or duplicate stack ID")
    return tuple(k for k in STACKS if k in stacks)


def stop_order(stacks):
    """Stop dependent clients before their backends. Resume in reverse order."""
    ids = selection(stacks)
    first = ("03-cpa", "09-subboost", "01-npmplus", "02-s-ui")
    ordered = (*first, *(k for k in ids if k not in first))
    return tuple(name for k in ordered if k in ids for name in STACKS[k].containers)


def required_ports(stacks):
    return tuple(v for k in selection(stacks) for v in STACKS[k].ports)


def required_secrets(stacks):
    return tuple(v for k in selection(stacks) for v in STACKS[k].secrets)


def required_uids(stacks):
    return {STACKS[k].service: STACKS[k].uid for k in selection(stacks) if STACKS[k].uid}


def required_static_ips(stacks):
    return dict(STACKS[k].static_ip for k in selection(stacks) if STACKS[k].static_ip)


def required_admin_ports(stacks):
    return tuple(v for k in selection(stacks) for v in STACKS[k].admin_ports)


def default_site_roles(stacks, include_shield=False):
    roles = {role + "_sites": [] for role in ("admin", "api", "sub", "status")}
    for k in selection(stacks):
        roles["admin_sites"].extend(STACKS[k].admin_hosts)
        for host, role in STACKS[k].public_hosts:
            roles[role + "_sites"].append(host)
    if include_shield:
        roles["admin_sites"].append("ops-kit")
    return roles


def expected_log_roles(stacks, site_inventory):
    roles = {name.removesuffix("_sites") for name, hosts in default_site_roles(stacks).items() if hosts}
    roles.update(row["role"] for row in site_inventory if row["role"] in ("admin", "api", "sub", "status"))
    return roles | {"fallback"}


def validate_manifest(data):
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 2
            or not isinstance(data.get("stacks"), list) or not isinstance(data.get("integrations"), dict)
            or any(type(value) is not bool for value in data["integrations"].values())):
        raise ValueError("invalid stack-manifest.json")
    selection(data["stacks"])
    return data


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate stack-manifest.json key")
    return data


def read_stack_manifest(srv_root):
    try:
        with directory((*absolute_parts(str(Path(srv_root).absolute())), "ops")) as parent:
            with os.fdopen(regular(MANIFEST, parent), "rb") as source:
                raw = source.read(65537)
                if len(raw) > 65536:
                    raise ValueError("oversized stack-manifest.json")
                return validate_manifest(json.loads(raw, object_pairs_hook=_unique))
    except FileNotFoundError:
        return None


def write_stack_manifest(srv_root, stacks, integrations):
    data = validate_manifest({"schema_version": 2, "stacks": list(selection(stacks)), "integrations": integrations})
    with directory(absolute_parts(str(Path(srv_root).absolute())), create=True) as base:
        trusted(os.fstat(base))
        try:
            os.mkdir("ops", 0o700, dir_fd=base)
        except FileExistsError:
            pass
        with directory(("ops",), parent=base, check=trusted) as parent:
            payload = (json.dumps(data, indent=2) + "\n").encode()
            replace_file(parent, MANIFEST, BytesIO(payload), 0o600, (-1, -1))
            os.fsync(parent)
    return data


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("command", choices=("list", "ports", "secrets", "uids", "static-ips", "public",
                                            "inventory", "stop-order", "read-manifest", "write-manifest"))
    parser.add_argument("ids", nargs="*")
    parser.add_argument("--srv-root", default="/srv")
    parser.add_argument("--stacks")
    parser.add_argument("--legacy", action="store_true")
    parser.add_argument("--shield", action="store_true")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    if args.ids and args.stacks is not None:
        parser.error("use either stack IDs or --stacks CSV")
    ids = selection(",".join(args.ids) if args.ids else args.stacks)
    if args.command == "write-manifest":
        integrations = {name: deps.issubset(ids) for name, deps in INTEGRATIONS.items()}
        integrations.update(shield=args.shield, legacy=args.legacy)
        write_stack_manifest(args.srv_root, ids, integrations)
    elif args.command == "read-manifest":
        data = read_stack_manifest(args.srv_root)
        if args.csv:
            print(",".join(data["stacks"]) if data else "")
        else:
            print(json.dumps(data))
    elif args.command == "stop-order":
        print(*stop_order(ids), sep="\n")
    elif args.command == "inventory":
        for k in ids:
            s = STACKS[k]
            print(k, s.service, "面板" if s.is_panel else "业务", *s.containers)
    elif args.command == "public":
        for k in ids:
            for proto in ("tcp", "udp"):
                for port in getattr(STACKS[k], "public_" + proto):
                    print(port, proto)
    elif args.command in ("uids", "static-ips"):
        values = required_uids(ids) if args.command == "uids" else required_static_ips(ids)
        for key, value in values.items():
            print(key, value)
    else:
        values = {"list": ids, "ports": required_ports(ids), "secrets": required_secrets(ids)}[args.command]
        print(("," if args.csv else "\n").join(values))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(f"/srv: {exc}")
