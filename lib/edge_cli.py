"""Independent VPSKit edge commands with offline render and initialization."""

import argparse
import contextlib
import os
from pathlib import Path
import sys
import time

from edge_policy import PUBLIC_ROLES, STACK_SERVICES, require, srv_domain
from edge_runtime import Edge, lock, run
import shield_lifecycle
from srv_admin_bind import refresh_snippets, stage as stage_admin_bindings


def main(argv):
    action = argv[0].removeprefix("--")
    parser = argparse.ArgumentParser(prog="vpskit --" + action)
    if action == "edge-render":
        parser.add_argument("--root", type=Path, default=Path("/"))
        parser.add_argument("--config", type=Path)
        parser.add_argument("--domain")
    elif action == "edge-init-from-srv":
        parser.add_argument("--root", type=Path, default=Path("/"))
        parser.add_argument("--domain")
        parser.add_argument("--wan", action="append", default=[])
        parser.add_argument("--web", action="append", default=[])
        parser.add_argument("--no-units", action="store_true")
    elif action == "edge-migrate":
        parser.add_argument("--commit", action="store_true")
    elif action == "edge-rollback":
        parser.add_argument("--force", action="store_true")
        parser.add_argument("--finish", action="store_true")
    elif action == "edge-ticket":
        parser.add_argument("op", choices=["ban", "unban"])
        parser.add_argument("kind", choices=["ssh", "guard", "scan", "proxy", "portscan", "recidive"])
        parser.add_argument("address")
        parser.add_argument("seconds", type=int, nargs="?", default=0)
        parser.add_argument("start", type=float, nargs="?")
        parser.add_argument("--jail", "--claim", help="Fail2ban jail owning this ticket")
    elif action == "edge-unban":
        parser.add_argument("address", nargs="?", default="self")
        parser.add_argument("--whitelist", action="store_true", help="publish a trusted exception before unbanning")
        parser.add_argument("--days", type=int, help="trusted entry lifetime, 1–90 days (default: 7)")
        parser.add_argument("--note", default="", help="optional trusted entry note")
        parser.add_argument("--exempt", action="store_true", help="also exempt public web connections from DROP")
    elif action == "edge-diagnose":
        parser.add_argument("address", nargs="?")
    elif action == "edge-anomalies":
        parser.add_argument("--hours", type=int, default=24)
        parser.add_argument("--top", type=int, default=20)
        parser.add_argument("--json", action="store_true")
    elif action == "site":
        sub = parser.add_subparsers(dest="op", required=True)
        sub.add_parser("list")
        add = sub.add_parser("add")
        add.add_argument("host")
        add.add_argument("--role", choices=PUBLIC_ROLES, default="status")
        add.add_argument("--stack", choices=STACK_SERVICES, help="bind the hostname to a managed service stack")
        sub.add_parser("del").add_argument("host")
    elif action == "wl":
        sub = parser.add_subparsers(dest="op", required=True)
        sub.add_parser("list")
        for operation in ("add", "edit"):
            command = sub.add_parser(operation)
            if operation == "edit":
                command.add_argument("old_source")
                command.add_argument("--source", help="replacement IP, CIDR or DDNS name")
            else:
                command.add_argument("source")
                command.add_argument("--no-sync", action="store_true")
            command.add_argument("--exempt", action="store_true", help="also exempt public Web from DROP")
            duration = command.add_mutually_exclusive_group()
            duration.add_argument("--days", type=int, help="entry lifetime in days")
            duration.add_argument("--expires", help="explicit UTC expiry")
            duration.add_argument("--permanent", action="store_true", help="no expiry (default)")
            command.add_argument("--note", default="", help="optional entry note")
        del_p = sub.add_parser("del")
        del_p.add_argument("source")
        del_p.add_argument("--no-sync", action="store_true")
    elif action == "bl":
        sub = parser.add_subparsers(dest="op", required=True)
        sub.add_parser("list")
        add_p = sub.add_parser("add")
        add_p.add_argument("source")
        add_p.add_argument("--days", type=int)
        add_p.add_argument("--expires")
        add_p.add_argument("--note", default="")
        add_p.add_argument("--no-sync", action="store_true")
        del_p = sub.add_parser("del")
        del_p.add_argument("source")
        del_p.add_argument("--no-sync", action="store_true")
        sub.add_parser("sync")
        sug_p = sub.add_parser("suggest")
        sug_p.add_argument("--hours", type=int, default=24)
        sug_p.add_argument("--min-ips", type=int, default=4, help="distinct sources per IPv4 /24 or IPv6 /64 (default: 4)")
        sug_p.add_argument("--json", action="store_true")
        auto_p = sub.add_parser("auto")
        auto_p.add_argument("--hours", type=int, default=24)
        auto_p.add_argument("--min-ips", type=int, default=4, help="distinct sources per IPv4 /24 or IPv6 /64 (default: 4)")
        auto_p.add_argument("--days", type=int, default=30)
        auto_p.add_argument("--max-add", type=int, default=20, help="limit for each of subnets and single IPs (default: 20)")
        auto_p.add_argument("--repeat-bans", type=int, default=3,
                            help="7-day ban count for permanent single-IP blocks (default: 3; 0 disables)")
        auto_p.add_argument("--dry-run", action="store_true")
        auto_p.add_argument("--no-single-ip", action="store_true", help="only add subnet candidates")
        sub.add_parser("clear-auto")
    elif action == "geo":
        sub = parser.add_subparsers(dest="op", required=True)
        sub.add_parser("list")
        for gop in ("allow-only", "deny", "allow", "set-deny"):
            gp = sub.add_parser(gop)
            gp.add_argument("countries", nargs="+")
            gp.add_argument("--no-sync", action="store_true")
        rp = sub.add_parser("reset")
        rp.add_argument("--no-sync", action="store_true")
    args = parser.parse_args(argv[1:])
    edge = Edge(getattr(args, "root", Path("/")).resolve())
    root = edge.root
    require(root != Path("/") or os.geteuid() == 0, "root required")
    if action == "edge-render":
        domain = args.domain or srv_domain(root) or "example.com"
        edge.render(args.config, domain)
        if (edge.ops / "edge.json").is_file():
            domain = edge.conf()["domain"]
        refresh_snippets(root, domain)
        if edge.shield_enabled():
            proxy_changed = shield_lifecycle.render_gateway(root, domain)
            changed = shield_lifecycle.install(root)
            if root == Path("/") and (changed or proxy_changed):
                shield_lifecycle.refresh(run, True, restart=True)
        print(edge.base)
        return
    if action == "edge-init-from-srv":
        import json

        web_override = []
        for item in args.web:
            require("=" in item, "--web expects IFACE=IP")
            iface, addr = item.split("=", 1)
            web_override.append((iface, addr))
        install_shield = not args.no_units and edge.shield_enabled()
        if install_shield:
            proxy_env = root / shield_lifecycle.PROXY_ENV.relative_to("/")
            previous_proxy = proxy_env.read_bytes() if proxy_env.is_file() else None
        cfg = edge.init_from_srv(
            wan_override=args.wan or None,
            domain_override=args.domain,
            web_override=web_override or None,
            install_units=not args.no_units,
        )
        refresh_snippets(root, cfg["domain"])
        if install_shield:
            changed = shield_lifecycle.install(root)
            if root == Path("/"):
                shield_lifecycle.refresh(run, changed or proxy_env.read_bytes() != previous_proxy, restart=True)
        print(
            json.dumps(
                {
                    "edge_json": str(edge.ops / "edge.json"),
                    "wan": cfg["wan"],
                    "web_count": len(cfg["web"]),
                    "ssh_tcp": cfg["ssh_tcp"],
                    "admin_tcp": cfg["admin_tcp"],
                },
                ensure_ascii=False,
            )
        )
        return
    if action == "edge-ticket":
        scope = {"jail": args.jail} if args.jail is not None else {}
        edge.ticket(
            args.op,
            args.kind,
            args.address,
            args.seconds,
            int(args.start) if args.start is not None else None,
            **scope,
        )
        return
    emergency = action == "edge-rollback" and args.force
    if action == "edge-rollback" and (edge.shield_enabled() or any(
        (edge.etc / "systemd/system" / unit).is_file() for unit in shield_lifecycle.UNITS
    )):
        try:
            shield_lifecycle.stop(run, remove=args.finish or args.force, root=root)
        except (OSError, RuntimeError) as error:
            if not emergency:
                raise
            print(f"WARN Shield 回滚：{error}", file=sys.stderr)
    if emergency:
        try:
            edge.state.mkdir(mode=0o700, parents=True, exist_ok=True)
            with lock(edge.state / "publish.lock", emergency=True):
                edge.rollback(args.finish, True)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
            print(f"WARN 应急回滚清单或状态异常：{error}", file=sys.stderr)
            for unit in (
                "vpskit-whitelist-sync.timer",
                "vpskit-drop-sync.timer",
                "vpskit-blacklist-auto.timer",
                "vpskit-edge-nft.service",
            ):
                try:
                    run("systemctl", "disable", "--now", unit)
                except (RuntimeError, OSError) as failure:
                    print(f"WARN {failure}", file=sys.stderr)
            # Independent of damaged JSON, missing backups or publication locks.
            run("nft", "destroy", "table", "inet", "vpskit_edge")
            print(
                "已应急卸载自有表；请从 C1 备份恢复旧 jail、systemd 依赖与后台端口防护。",
                file=sys.stderr,
            )
        return
    with lock(edge.state / "publish.lock"):
        if action in ("sync-drop", "sync-whitelist", "edge-migrate", "edge-upgrade"):
            require(
                (edge.state / "enabled").exists() and not (edge.state / "rollback.json").exists(),
                "edge inactive or rolling back",
            )
        if action == "edge-restore":
            edge.restore()
        elif action == "edge-upgrade":
            shield_enabled = edge.shield_enabled()
            release = None

            def preflight(candidate):
                nonlocal release
                guard, release = shield_lifecycle.preflight_release(root, candidate["domain"], run)
                return guard

            def publish(candidate):
                stage_admin_bindings(root / "srv")
                refresh_snippets(root, candidate["domain"])
                if not shield_enabled:
                    return
                shield_lifecycle.render_gateway(root, candidate["domain"])
                shield_lifecycle.stage_npmplus_mount(root)
                shield_lifecycle.install(root, files=release)
                # A previous attempt may have published this release before its reload failed.
                shield_lifecycle.refresh(run, True, restart=True)

            if shield_enabled:
                current = root / shield_lifecycle.RUNTIME.relative_to("/") / "current"
                edge.upgrade_runtime(preflight=preflight, finish=publish,
                                     shield_generation=str(current.readlink()) if current.is_symlink() else None)
                print("边缘规则、Shield 和同步定时器已完成升级。")
            else:
                edge.upgrade_runtime(finish=publish)
                print("边缘规则和同步定时器已完成升级。")
        elif action == "edge-migrate":
            edge.migrate(args.commit)
        elif action == "edge-rollback":
            edge.rollback(args.finish, args.force)
        elif action == "sync-whitelist":
            edge.policy()
        elif action == "sync-drop":
            edge.drop()
        elif action == "edge-unban":
            if args.whitelist:
                days = 7 if args.days is None else args.days
                require(1 <= days <= 90, "--days must be between 1 and 90")
                require(len(args.note) <= 200 and all(ch.isprintable() for ch in args.note), "invalid note")
                edge.unban_whitelist(args.address, days=days, note=args.note, exempt=args.exempt)
            else:
                require(not (args.exempt or args.note or args.days is not None), "expected --whitelist")
                edge.unban(args.address, publish_locked=True)
        elif action == "edge-bans":
            import time

            for r in edge.bans():
                print(
                    r["kind"],
                    r["ip"],
                    "ttl",
                    -1 if r["expiry"] == -1 else max(0, round(r["expiry"] - time.time())),
                )
        elif action == "edge-probe":
            edge.preview_policy()
        elif action == "edge-check-ports":
            edge.check_ports()
        elif action == "edge-check-logs":
            edge.check_logs()
        elif action == "edge-audit":
            edge.audit()
            if edge.shield_enabled():
                print("Shield", shield_lifecycle.audit(run, chain=True))
        elif action == "edge-diagnose":
            edge.diagnose(args.address)
        elif action == "edge-anomalies":
            edge.anomalies(hours=args.hours, top=args.top, as_json=args.json)
        elif action == "site":
            edge.sites(args.op, getattr(args, "host", None), getattr(args, "role", None),
                       stack=getattr(args, "stack", None))
        elif action == "wl":
            if args.op == "edit":
                edge.policy_transaction("source-whitelist.conf", lambda: edge.wl(
                    "edit", args.old_source if args.source is None else args.source, exempt=args.exempt, days=args.days,
                    expires=args.expires, note=args.note, old_source=args.old_source,
                ))
            else:
                edge.wl(args.op, getattr(args, "source", None), exempt=getattr(args, "exempt", False),
                        days=getattr(args, "days", None), expires=getattr(args, "expires", None),
                        note=getattr(args, "note", ""), sync=not getattr(args, "no_sync", False))
        elif action == "bl":
            if args.op == "suggest":
                edge.bl_suggest(hours=args.hours, min_ips=args.min_ips, as_json=args.json)
            elif args.op == "auto":
                edge.bl_auto(
                    hours=args.hours,
                    min_ips=args.min_ips,
                    days=args.days,
                    max_add=args.max_add,
                    repeat_bans=args.repeat_bans,
                    dry_run=args.dry_run,
                    include_ips=not args.no_single_ip,
                )
            elif args.op == "clear-auto":
                edge.bl_clear_auto()
            else:
                edge.bl(
                    args.op,
                    getattr(args, "source", None),
                    getattr(args, "days", None),
                    getattr(args, "expires", None),
                    getattr(args, "note", ""),
                    not getattr(args, "no_sync", False),
                )
        elif action == "geo":
            edge.geo(args.op, getattr(args, "countries", ()), not getattr(args, "no_sync", False))
        else:
            parser.error("unknown operation")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, RuntimeError, TypeError) as error:
        msg = f"vpskit edge: {error}"
        if os.geteuid() == 0:
            log_path = Path(os.environ.get("VPSKIT_LOG_FILE", "/var/log/vps-init-kit.log"))
            with contextlib.suppress(OSError):
                ts = time.strftime("%Y-%m-%d %H:%M:%S")
                cmd = sys.argv[1] if len(sys.argv) > 1 else "edge"
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(f"[{ts}] [ERROR] [{cmd}] {msg}\n")
        sys.exit(msg)
