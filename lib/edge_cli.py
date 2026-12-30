"""Independent VPSKit edge commands with offline render and initialization."""

import argparse
import contextlib
import os
from pathlib import Path
import sys
import time

from edge_policy import PUBLIC_ROLES, STACK_SERVICES, read_json, require, srv_domain
from edge_runtime import Edge, listening_ssh_ports, lock, run
import guard_engine
import host_manifest
import shield_lifecycle
import vpskit_notify
from srv_admin_bind import refresh_snippets, stage as stage_admin_bindings


def _refresh_notify_units(root: Path) -> None:
    if not (root / "etc/vpskit/notify.json").is_file():
        return
    try:
        vpskit_notify.refresh_installed_units(root, Path(__file__).resolve().parents[1])
    except Exception:
        # Notification refresh must not make an otherwise successful edge upgrade fail.
        print("WARN notification units could not be refreshed", file=sys.stderr)


def main(argv):
    action = argv[0].removeprefix("--")
    parser = argparse.ArgumentParser(prog="vpskit --" + action, allow_abbrev=False)
    root_parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    root_parser.add_argument("--root", type=Path, default=Path("/"))
    target, rest = root_parser.parse_known_args(argv[1:])
    if action in ("backup-host", "restore-host"):
        parser.add_argument("archive", nargs="?" if action == "backup-host" else None)
        args = parser.parse_args(rest)
        root = target.root.resolve()
        require(root != Path("/") or os.geteuid() == 0, "root required")
        if action == "backup-host":
            return guard_engine.backup_host(root, args.archive)
        return guard_engine.restore_host(root, args.archive)
    if action == "upgrade":
        host = host_manifest.resolve_host(target.root.resolve())
        if host["mode"] == "managed" and not host["capabilities"]["host_guard"]:
            parser.parse_args(rest)
            if host["capabilities"]["srv"]:
                root = target.root.resolve()
                require(root != Path("/") or os.geteuid() == 0, "root required")
                stage_admin_bindings(root / "srv")
                refresh_snippets(root, srv_domain(root) or "example.com")
                _refresh_notify_units(root)
            print("已核对声明能力，未启用 Host-Guard。")
            return
        require(host["mode"] in ("managed", "legacy"), "没有可升级的受管安装")
        action = "edge-upgrade"
    if action == "edge-render":
        parser.add_argument("--config", type=Path)
        parser.add_argument("--wan", action="append")
        parser.add_argument("--domain")
    elif action in ("edge-init", "edge-init-from-srv"):
        parser.add_argument("--domain")
        parser.add_argument("--wan", action="append", default=[])
        parser.add_argument("--web", action="append", default=[])
        parser.add_argument("--no-units", action="store_true")
    elif action == "edge-migrate":
        parser.add_argument("--commit", action="store_true")
    elif action == "edge-sync-ssh":
        parser.add_argument("ports", nargs="*", type=int, help="SSH listener ports (default: discover active sshd listeners)")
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
                command.add_argument("--old-target", choices=("ssh", "public-web"),
                                     help="select the original entry when a source has both targets")
            else:
                command.add_argument("source")
                command.add_argument("--no-sync", action="store_true")
            command.add_argument("--exempt", action="store_true", help="目标新连接豁免 DROP")
            command.add_argument("--target", choices=("ssh", "public-web"))
            command.add_argument("--scopes", help="多选能力，逗号分隔 web,web-drop,firewall")
            duration = command.add_mutually_exclusive_group()
            duration.add_argument("--days", type=int, help="entry lifetime in days")
            duration.add_argument("--expires", help="explicit UTC expiry")
            duration.add_argument("--permanent", action="store_true", help="no expiry (default)")
            command.add_argument("--note", default="", help="optional entry note")
        del_p = sub.add_parser("del")
        del_p.add_argument("source")
        del_p.add_argument("--target", choices=("ssh", "public-web"),
                           help="remove only this target (default: remove both targets for the source)")
        del_p.add_argument("--force", action="store_true", help="override anti-lockout guard")
        del_p.add_argument("--no-sync", action="store_true")
    elif action == "bl":
        sub = parser.add_subparsers(dest="op", required=True)
        sub.add_parser("list")
        add_p = sub.add_parser("add")
        add_p.add_argument("source")
        add_p.add_argument("--days", type=int)
        add_p.add_argument("--expires")
        add_p.add_argument("--note", default="")
        add_p.add_argument("--hard", action="store_true", help="keep a hard block even when it overlaps a whitelist")
        add_p.add_argument("--force", action="store_true", help="override whitelist overlap protection")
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
    args = parser.parse_args(rest)
    edge = Edge(target.root.resolve())
    root = edge.root
    require(root != Path("/") or os.geteuid() == 0, "root required")
    preview = target.root.resolve() != Path("/")
    edge.offline = edge.standalone and preview
    require(not preview or edge.standalone or action in ("edge-init", "edge-init-from-srv", "edge-render"),
            "非独立布局的 --root 仅支持渲染和初始化")
    if not edge.plan.web:
        host = host_manifest.resolve_host(root)
        if host["mode"] == "orphaned-guard":
            require(action in ("edge-audit", "edge-bans", "edge-unban", "edge-diagnose"),
                    "orphaned-guard 仅允许诊断与救援")
        else:
            require(host.get("capabilities", {}).get("host_guard"), "当前主机未启用 Host-Guard")
        require(action not in ("geo", "site", "edge-init-from-srv", "edge-probe", "edge-check-ports", "edge-check-logs"),
                "当前主机未启用 Web-Edge / GeoIP，未修改任何文件")
        if action in ("edge-render", "edge-init"):
            require(not args.domain and not getattr(args, "web", []), "独立 Guard 不接受 Web 参数")
            if action == "edge-render" and edge.offline and not (args.config or args.wan or edge.topology.exists()):
                edge.paths.prepare()
                print("已准备独立 Guard 目录与名单。请指定 --wan 或 --config 生成启动规则。")
                return
            cfg = edge.render_guard(getattr(args, "config", None), args.wan, discover=action == "edge-init",
                                    publish=action == "edge-init" and not args.no_units)
            print(edge.topology, cfg["wan"], cfg["ssh_tcp"], "离线" if edge.offline else "")
            return
    if action == "edge-sync-ssh":
        require(not preview or args.ports, "离线同步须显式指定 SSH 端口")
        edge.sync_ssh_ports(args.ports or listening_ssh_ports())
        print("Guard SSH 端口已同步。")
        return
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
    if action in ("edge-init", "edge-init-from-srv"):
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
    if action == "edge-rollback":
        host = host_manifest.resolve_host(root)
        shield_units = any((edge.etc / "systemd/system" / unit).is_file()
                           for unit in shield_lifecycle.UNITS)
        if host["mode"] == "managed" and not host["capabilities"]["shield"]:
            if shield_units:
                print("检测到历史 Shield 单元。如需移除，请单独运行 vpskit --panel rollback --yes。",
                      file=sys.stderr)
        elif edge.plan.web and (edge.shield_enabled() or shield_units):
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
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as error:
            edge.emergency_rollback(error)
        return
    with lock(edge.state / "publish.lock"):
        if action in ("sync-drop", "sync-whitelist", "edge-migrate", "edge-upgrade") and not edge.offline and not (
                action == "edge-migrate" and edge.standalone):
            require(
                (edge.state / "enabled").exists() and not (edge.state / "rollback.json").exists(),
                "edge inactive or rolling back",
            )
        if action == "edge-restore":
            if edge.offline:
                edge.audit_guard()
            else:
                edge.restore()
        elif action == "edge-upgrade":
            if not edge.plan.web:
                edge.upgrade_runtime()
                _refresh_notify_units(root)
                print("Host-Guard 配置已升级。")
                return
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
                if root == Path("/"):
                    shield_lifecycle.refresh(run, True, restart=True)

            if shield_enabled:
                current = root / shield_lifecycle.RUNTIME.relative_to("/") / "current"
                edge.upgrade_runtime(preflight=preflight, finish=publish,
                                     shield_generation=str(current.readlink()) if current.is_symlink() else None)
                print("边缘规则、Shield 和同步定时器已完成升级。")
            else:
                edge.upgrade_runtime(finish=publish)
                print("边缘规则和同步定时器已完成升级。")
            _refresh_notify_units(root)
        elif action == "edge-migrate":
            edge.migrate(args.commit)
        elif action == "edge-rollback":
            edge.rollback(args.finish, args.force)
        elif action == "sync-whitelist":
            edge.policy()
        elif action == "sync-drop":
            if edge.offline:
                print("离线模式跳过远程 DROP 下载与内核写入")
                return
            edge.drop()
        elif action == "edge-unban":
            if args.whitelist:
                if args.address == "self":
                    peer = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT", "")).split()
                    require(peer, "无法识别当前 SSH 来源")
                    args.address = peer[0].removeprefix("::ffff:")
                days = 7 if args.days is None else args.days
                require(1 <= days <= 90, "--days must be between 1 and 90")
                require(len(args.note) <= 200 and all(ch.isprintable() for ch in args.note), "invalid note")
                edge.unban_whitelist(args.address, days=days, note=args.note, exempt=args.exempt)
            else:
                require(not (args.exempt or args.note or args.days is not None), "expected --whitelist")
                edge.unban(args.address, publish_locked=True)
        elif action == "edge-bans":
            import time

            for r in edge.bans(include_all_kernel=True):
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
            if args.op == "list":
                edge.wl("list")
                return
            scopes = [item.strip() for item in (getattr(args, "scopes", None) or "").split(",") if item.strip()]
            if getattr(args, "scopes", None) is not None:
                require(scopes, "--scopes must select at least one capability")
                require(not (args.target or args.exempt or getattr(args, "old_target", None)),
                        "--scopes cannot be combined with --target, --old-target or --exempt")
                require(args.op in ("add", "edit"), "--scopes is supported for add/edit")
                valid = {"web", "web-drop", "firewall"}
                require(set(scopes) <= valid and len(set(scopes)) == len(scopes), "invalid --scopes")
            def change():
                if scopes:
                    edge.wl_set_scopes(
                        args.source if args.op == "add" else (args.source or args.old_source),
                        {scope.replace("-", "_") for scope in scopes},
                        old_source=getattr(args, "old_source", None),
                        days=getattr(args, "days", None), expires=getattr(args, "expires", None),
                        note=getattr(args, "note", ""), sync=False,
                        force=getattr(args, "force", False),
                    )
                    if not getattr(args, "no_sync", False) and (edge.state / "enabled").exists():
                        edge.policy(force=getattr(args, "force", False))
                    return
                target_scope = getattr(args, "target", None)
                exempt = getattr(args, "exempt", False)
                if args.op == "edit":
                    edge.wl("edit", args.source if args.source is not None else args.old_source,
                            exempt=exempt, days=args.days, expires=args.expires, note=args.note,
                            old_source=args.old_source, target_scope=target_scope,
                            old_target=getattr(args, "old_target", None), sync=False)
                else:
                    edge.wl(args.op, getattr(args, "source", None), exempt=exempt,
                            target_scope=target_scope, days=getattr(args, "days", None),
                            expires=getattr(args, "expires", None), note=getattr(args, "note", ""), sync=False)
                if not getattr(args, "no_sync", False):
                    active = (edge.state / "enabled").exists()
                    if active:
                        edge.policy(force=getattr(args, "force", False))
            if args.op in ("add", "edit", "del"):
                edge.policy_transaction("source-whitelist.conf", change)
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
                    force=getattr(args, "force", False),
                    mode="hard" if getattr(args, "hard", False) else "soft",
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
