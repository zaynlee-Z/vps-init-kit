"""Shield service lifecycle, inspection, and root-only SSH recovery commands."""

import argparse
import asyncio
from contextlib import ExitStack, closing, contextmanager, suppress
from datetime import timezone
import getpass
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from edge_access_log import discover_npm_logs
from edge_policy import atomic, require
from edge_runtime import Edge, lock, run
from safe_paths import absolute_parts, directory
from shield_auth import Auth, new_seed, otpauth_uri, totp_counter
from shield_broker import Broker, BrokerClient, activation_socket, compliance, stack_inventory
from shield_collector import (Broadcast, Collector, FileSource, JournalSource, gaps_with_unparsed_count,
                              read_collector_status)
from shield_geo import CountryLookup
from shield_http import HTTPServer
from shield_lifecycle import (BROKER_SOCKET, COLLECTOR_STATUS, PANEL_SOCKET, ROOT_DATA, ENABLED_UNITS, NPMPLUS_UID, PROXY_ENV,
                              RUNTIME, UNITS, WEB_ROOT, audit, check_mode, install, npm_timezone_name, panel_origin, proxy_settings,
                              refresh, restart_configured_proxy, service_user, srv_domain, stop, write_proxy_config)
from shield_qr import terminal_qr
from shield_store import DEFAULT_DB, Store, canonical, private_file



@contextmanager
def private_umask():
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


def private_root():
    require(os.geteuid() == 0, "root required")
    ROOT_DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    check_mode(ROOT_DATA, 0, 0o700, kind=stat.S_ISDIR)


def signing_key(*, create=False):
    private_root()
    path = ROOT_DATA / "audit.key"
    ledger = ROOT_DATA / "ledger.sqlite3"
    if not path.exists() and create and not ledger.exists():
        atomic(path, secrets.token_bytes(32))
    check_mode(path, 0, 0o600, kind=stat.S_ISREG)
    key = path.read_bytes()
    require(len(key) == 32, "invalid audit signing key")
    return key


def _password():
    first = getpass.getpass("Shield 主密码（至少 8 位）: ")
    second = getpass.getpass("再次输入主密码: ")
    require(first == second, "两次密码不一致")
    require(8 <= len(first) and len(first.encode()) <= 1024, "密码至少 8 位且最多 1024 字节")
    return first


def enrollment_seed():
    seed = new_seed()
    uri = otpauth_uri(seed)
    print(terminal_qr(uri))
    print(uri)
    code = getpass.getpass("输入认证器当前的 6 位动态码: ")
    counter = totp_counter(seed, code, time.time())
    require(counter is not None, "动态码验证失败")
    return seed, counter


def ssh_action(action, args):
    interactive = sys.stdin.isatty()
    require(interactive or action in ("status", "enroll"), "SSH 恢复须在本地终端或 SSH TTY 执行")
    with private_umask(), ExitStack() as resources:
        private_root()
        path = ROOT_DATA / "auth.sqlite3"
        if action == "status" and not path.exists():
            print(canonical({"enrolled": False}))
            return
        lock_path = ROOT_DATA / "ssh.lock"
        private_file(lock_path)
        resources.enter_context(lock(lock_path))
        auth = resources.enter_context(closing(Auth(path))) if path.exists() else None
        if action == "status":
            print(canonical(auth.ssh_status() if auth else {"enrolled": False}))
            return
        if action == "enroll" and auth and auth.ssh_status()["enrolled"]:
            print("检测到本地已有 Shield 凭据，默认沿用现有密码与 2FA（日常升级无需重新初始化）")
            if not interactive:
                return
            print("[1] 保留本地凭据（默认）\n[2] 仅重置密码\n[3] 仅重置 2FA\n[4] 同时重置密码和 2FA")
            try:
                choice = input("请选择 [1] ").strip()
            except EOFError:
                return
            if choice in ("", "1"):
                return
            actions = {"2": "reset-password", "3": "reset-2fa", "4": "reset-credentials"}
            require(choice in actions, "无效选项")
            action = actions[choice]
            try:
                confirmed = input("输入大写 YES 确认重置，回车取消 ").strip() == "YES"
            except EOFError:
                confirmed = False
            if not confirmed:
                return
        require(interactive, "首次注册须在本地终端或 SSH TTY 执行")
        value = _password() if action in ("enroll", "reset-password", "reset-credentials") else None
        seed, counter = enrollment_seed() if action in ("enroll", "reset-2fa", "reset-credentials") else (None, -1)
        key = signing_key(create=action == "enroll")
        if auth is None:
            auth = resources.enter_context(closing(Auth(path)))
        ledger = resources.enter_context(closing(Store(ROOT_DATA / "ledger.sqlite3", audit_key=key)))
        target = args.ip if action == "unlock" and args.ip else ""
        require(ledger.verify_audit_chain(), "audit verification failed")
        entry = ledger.record_operation("ssh." + action, target, "local-root", "pending")
        try:
            codes = None
            if action == "enroll":
                codes = auth.enroll(value, seed, initial_counter=counter)
            elif action == "reset-password":
                auth.ssh_reset_password(value)
            elif action == "reset-2fa":
                codes = auth.ssh_reset_2fa(seed, initial_counter=counter)
            elif action == "reset-credentials":
                codes = auth.ssh_reset_credentials(value, seed, initial_counter=counter)
            elif action == "revoke-sessions":
                auth.ssh_revoke_sessions()
            else:
                auth.ssh_unlock(target or None)
        except (OSError, ValueError, sqlite3.Error):
            ledger.record_operation("ssh." + action, target, "local-root", "failed", operation=entry)
            raise
        if codes:
            print("一次性恢复码，请离线保存")
            print("\n".join(codes))
        ledger.record_operation("ssh." + action, target, "local-root", "applied", operation=entry)


async def run_broker(args):
    require(os.geteuid() == 0, "root required")
    with private_umask(), ExitStack() as resources:
        key = signing_key()
        auth = resources.enter_context(closing(Auth(ROOT_DATA / "auth.sqlite3")))
        ledger = resources.enter_context(closing(Store(ROOT_DATA / "ledger.sqlite3", audit_key=key)))
        ledger.maintain_ledger()
        uids = args.allow_uid or [service_user().pw_uid]
        broker = Broker(Edge(Path("/")), auth, ledger, allowed_uids=uids, path=args.socket, idle=args.idle)
        await broker.run(activation_socket(args.socket), termination_event())


def host_timezone():
    with suppress(OSError, ValueError):
        with Path("/etc/localtime").open("rb") as localtime:
            return ZoneInfo.from_file(localtime)
    return timezone.utc


def http_sources(source_dir, host_zone):
    npm_zone = host_zone
    name = npm_timezone_name() or os.environ.get("SHIELD_NPM_TIMEZONE")
    if name:
        with suppress(ValueError, ZoneInfoNotFoundError):
            npm_zone = ZoneInfo(name)
    logs, gaps = discover_npm_logs(source_dir)
    return [
        *(FileSource(source, path, zone=npm_zone) for path, source in logs.items()),
        FileSource("fail2ban", Path("/var/log/fail2ban.log"), zone=host_zone),
        *(JournalSource(name) for name in ("sshd", "ufw", "s-ui")),
    ], gaps


def collector_status(path=COLLECTOR_STATUS):
    try:
        return read_collector_status(path, service_user().pw_uid)
    except (OSError, ValueError, KeyError):
        return {"collector_status_unavailable": 1}


def clear_unparsed_as_service(db_path, status_path):
    def publish(count):
        with suppress(FileNotFoundError), directory(absolute_parts(str(status_path.parent))) as parent:
            path = Path(f"/proc/self/fd/{parent}") / status_path.name
            gaps = read_collector_status(path, os.geteuid())
            if "collector_status_unavailable" not in gaps:
                atomic(path, gaps_with_unparsed_count(gaps, count))

    with directory(absolute_parts(str(db_path.parent))) as parent:
        path = Path(f"/proc/self/fd/{parent}") / db_path.name
        private_file(path, create=False)
        with closing(Store(path)) as store:
            store.clear_unparsed_npm_lines()
            store.publish_collector_status(publish)


def clear_unparsed():
    user = service_user()
    if os.geteuid() != 0:
        require(os.geteuid() == user.pw_uid, "root required")
        clear_unparsed_as_service(DEFAULT_DB, COLLECTOR_STATUS)
        return
    with private_umask(), closing(Store(ROOT_DATA / "ledger.sqlite3", audit_key=signing_key())) as ledger:
        method = "collector.clear_unparsed"
        operation = ledger.record_operation(method, "", "local-root", "pending")
        try:
            command = RUNTIME / "current/lib/shield_cli.py"
            subprocess.run(["/usr/bin/python3", "-E", "-B", str(command), "clear-unparsed"],
                           cwd="/", user=user.pw_uid, group=user.pw_gid, extra_groups=(), check=True)
        except (OSError, subprocess.SubprocessError) as error:
            ledger.record_operation(method, "", "local-root", "failed", operation=operation)
            raise RuntimeError("could not reset the Shield collector count") from error
        ledger.record_operation(method, "", "local-root", "applied", operation=operation)
    print(canonical({"cleared": True}))


def service_status(*, chain=False):
    result = audit(run, chain=chain)
    if result.get("http") == "active":
        result["collector_gaps"] = collector_status()
    return result


async def run_http(args):
    require(os.geteuid() != 0, "run Shield HTTP under an unprivileged account")
    origin, uids, gid = proxy_settings(args.origin, args.proxy_uid, args.proxy_gid, env=os.environ)
    zone = ZoneInfo(args.timezone) if args.timezone else host_timezone()
    store = Store(args.db)
    broadcast = Broadcast()
    country = CountryLookup(args.country_db)
    collector = Collector(store, [], broadcast, zone=zone, country_lookup=country,
                          refresh_sources=lambda: http_sources(args.npm_logs, zone),
                          publish_gaps=lambda gaps: atomic(args.socket.with_name(COLLECTOR_STATUS.name), gaps))
    http = HTTPServer(store, BrokerClient(args.broker_socket, expected_uid=0), broadcast, path=args.socket, static=args.static,
                      origin=origin, proxy_uids=uids, proxy_gid=gid, collector=collector)
    terminate = termination_event()
    try:
        await http.start()
        task = asyncio.create_task(collector.run())
        waiter = asyncio.create_task(terminate.wait())
        try:
            await asyncio.wait((task, waiter), return_when=asyncio.FIRST_COMPLETED)
            if task.done():
                task.result()
        finally:
            task.cancel()
            waiter.cancel()
            await asyncio.gather(task, waiter, return_exceptions=True)
    finally:
        await http.close()
        # Join any outstanding SQLite reads issued by the collector before closing.
        await asyncio.to_thread(store.close)
        country.close()


def termination_event():
    terminate = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, terminate.set)
    return terminate


def parser():
    cli = argparse.ArgumentParser(prog="vpskit --shield")
    sub = cli.add_subparsers(dest="action", required=True)
    for action in ("start", "stop", "status", "audit"):
        sub.add_parser(action)
    proxy = sub.add_parser("proxy-config", help="configure the trusted HTTPS Unix socket proxy")
    proxy.add_argument("--origin", help="HTTPS origin, defaults to https://ops-kit.<SRV domain>")
    proxy.add_argument("--proxy-uid", type=int, default=NPMPLUS_UID, help="trusted peer UID (default: 20010)")
    proxy.add_argument("--proxy-gid", type=int, help="socket group (default: proxy UID)")
    sub.add_parser("stacks", help="list the ten /srv stacks and container states")
    sub.add_parser("compliance", help="check edge, Shield permissions, 2FA, audit, storage and log coverage")
    sub.add_parser("clear-unparsed", help="reset the accumulated count of unparsed NPMplus access lines")
    sub.add_parser("audit-log", help="show the latest 50 redacted Shield audit entries")
    rollback = sub.add_parser("rollback")
    rollback.add_argument("--yes", action="store_true", help="stop and remove Shield service units")
    ssh = sub.add_parser("ssh").add_subparsers(dest="recovery", required=True)
    for recovery in ("enroll", "status", "reset-password", "reset-2fa", "revoke-sessions", "unlock"):
        command = ssh.add_parser(recovery)
        if recovery == "unlock":
            command.add_argument("ip", nargs="?")
    http = sub.add_parser("serve")
    http.add_argument("--socket", type=Path, default=PANEL_SOCKET)
    http.add_argument("--broker-socket", type=Path, default=BROKER_SOCKET)
    http.add_argument("--db", type=Path, default=DEFAULT_DB)
    http.add_argument("--npm-logs", type=Path, default=Path("/srv/logs/npmplus"))
    http.add_argument("--static", type=Path, default=RUNTIME / "current" / WEB_ROOT)
    http.add_argument("--timezone", help="override the host timezone for logs without an offset")
    http.add_argument("--country-db", type=Path, default=Path("/srv/data/vpskit-geoip/current.mmdb"))
    http.add_argument("--origin")
    http.add_argument("--proxy-uid", type=int, action="append")
    http.add_argument("--proxy-gid", type=int)
    broker = sub.add_parser("broker")
    broker.add_argument("--socket", type=Path, default=BROKER_SOCKET)
    broker.add_argument("--allow-uid", type=int, action="append")
    broker.add_argument("--idle", type=float, default=120)
    return cli


def inspect(action):
    edge = Edge(Path("/"))
    if action == "stacks":
        return stack_inventory(edge)
    ledger_path = ROOT_DATA / "ledger.sqlite3"
    if action == "audit-log" and not ledger_path.is_file():
        return []
    ledger = Store(ledger_path, audit_key=signing_key()) if ledger_path.is_file() else None
    try:
        if action == "audit-log":
            return ledger.audit_list()
        auth_path = ROOT_DATA / "auth.sqlite3"
        enrolled = False
        if auth_path.is_file():
            auth = Auth(auth_path)
            try:
                enrolled = auth.ssh_status()["enrolled"]
            finally:
                auth.close()
        result = {"items": compliance(edge, enrolled=enrolled,
                                      verify=lambda: ledger is not None and ledger.verify_audit_chain())}
        if COLLECTOR_STATUS.exists():
            result["collector_gaps"] = collector_status()
        return result
    finally:
        if ledger is not None:
            ledger.close()


def wait_for_http(path=PANEL_SOCKET, *, timeout=5, interval=.1):
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        state = run("systemctl", "show", UNITS[2], "--property=ActiveState", "--value", timeout=remaining).strip()
        require(state != "failed", f"{UNITS[2]} failed before the HTTP socket became ready")
        if state == "active":
            with suppress(FileNotFoundError, ConnectionRefusedError, TimeoutError):
                if stat.S_ISSOCK(path.lstat().st_mode):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.settimeout(min(remaining, interval))
                        client.connect(str(path))
                    return
        time.sleep(max(0, min(interval, deadline - time.monotonic())))
    raise RuntimeError(f"timed out waiting for Shield HTTP socket: {path}")


def main(argv=None):
    args = parser().parse_args(argv)
    action = args.action
    if action == "serve":
        asyncio.run(run_http(args))
        return
    if action == "clear-unparsed":
        clear_unparsed()
        return
    require(os.geteuid() == 0, "root required")
    if action == "broker":
        require(0 < args.idle <= 3600, "invalid broker idle timeout")
        asyncio.run(run_broker(args))
    elif action == "ssh":
        ssh_action(args.recovery, args)
    elif action in ("stacks", "compliance", "audit-log"):
        print(canonical(inspect(action)))
    elif action == "proxy-config":
        origin = args.origin if args.origin is not None else panel_origin(srv_domain())
        changed = write_proxy_config(Path("/"), origin, args.proxy_uid, args.proxy_gid)
        if (Path("/etc/systemd/system") / UNITS[2]).is_file():
            run("systemctl", "daemon-reload")
            restart_configured_proxy(run)
        print(canonical({"origin": origin, "config": str(PROXY_ENV), "changed": changed}))
    elif action == "start":
        require((ROOT_DATA / "auth.sqlite3").is_file(), "先运行 sudo vpskit --shield ssh enroll")
        auth = Auth(ROOT_DATA / "auth.sqlite3")
        try:
            require(auth.ssh_status()["enrolled"], "Shield 未完成双因素注册")
        finally:
            auth.close()
        signing_key()
        changed = install()
        run("systemd-sysusers", "vpskit-shield.conf")
        refresh(run, changed, restart=True)
        run("systemctl", "enable", "--now", *ENABLED_UNITS)
        wait_for_http()
        print(canonical(service_status()))
    elif action in ("stop", "rollback"):
        require(action == "stop" or args.yes, "确认后使用 --shield rollback --yes")
        stop(run, remove=action == "rollback")
    else:
        print(canonical(service_status(chain=action == "audit")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError) as error:
        sys.exit(f"vpskit Shield: {error}")
