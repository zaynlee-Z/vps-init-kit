#!/usr/bin/env python3
"""Standalone s-ui Reality SNI probe, switch and rollback utility.

This module intentionally uses Python's standard library only and can be copied
and executed on a host without the rest of vps-init-kit.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as _datetime
import http.client
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

DOCKER_DB = Path("/srv/data/s-ui/db/s-ui.db")
SYSTEMD_DB = Path("/usr/local/s-ui/db/s-ui.db")
SERVICE_CONTAINER = "s-ui"
SERVICE_NAME = "s-ui"
CANDIDATE_DOMAINS = (
    "www.berkeley.edu", "www.ucla.edu", "www.caltech.edu", "www.qualcomm.com",
    "www.cisco.com", "www.nikon.com", "www.canon.com", "www.sony.com",
    "www.samsung.com", "www.nvidia.com", "www.amd.com", "www.logitech.com",
    "www.dell.com", "www.adobe.com", "www.autodesk.com", "www.python.org",
    "www.kernel.org", "www.debian.org", "www.oracle.com", "www.intel.com",
)
SUBBOOST_ENV_PATH = Path("/srv/stacks/09-subboost/.env")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class SuiSniError(RuntimeError):
    pass


def validate_domain(value: str) -> str:
    """Return a normalized hostname or raise ValueError for an unsafe value."""
    if not isinstance(value, str):
        raise ValueError("domain must be a string")
    domain = value.strip().lower().rstrip(".")
    if not domain or len(domain) > 253 or ".." in domain or not _DOMAIN_RE.fullmatch(domain):
        raise ValueError("invalid hostname: %s" % value)
    if any(label.startswith("-") or label.endswith("-") for label in domain.split(".")):
        raise ValueError("invalid hostname: %s" % value)
    # Numeric-only labels can form an IP literal and are not useful as an SNI.
    if all(label.isdigit() for label in domain.split(".")):
        raise ValueError("IP literals are not accepted")
    try:
        socket.inet_pton(socket.AF_INET, domain)
        raise ValueError("IP literals are not accepted")
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, domain)
        raise ValueError("IP literals are not accepted")
    except OSError:
        pass
    labels = domain.split(".")
    private_labels = {"localhost", "local", "internal", "private", "lan", "home", "intranet", "corp"}
    if (domain == "localhost" or any(label in private_labels for label in labels) or
            domain.endswith((".home.arpa", ".test", ".invalid", ".example"))):
        raise ValueError("localhost/private names are not accepted")
    return domain


def detect_mode_db(mode: Optional[str] = None, db: Optional[str] = None) -> Tuple[str, Path]:
    if db:
        return (mode or "none"), Path(db).expanduser()
    if mode == "docker":
        return "docker", DOCKER_DB
    if mode == "systemd":
        return "systemd", SYSTEMD_DB
    if mode == "none":
        return "none", Path("")
    if DOCKER_DB.is_file():
        return "docker", DOCKER_DB
    if SYSTEMD_DB.is_file():
        return "systemd", SYSTEMD_DB
    return "none", Path("")


def _json_dict(value: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(value, str):
        return value if isinstance(value, dict) else None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _reality_info(row: sqlite3.Row) -> Optional[Dict[str, Any]]:
    server = _json_dict(row["server"])
    if not server:
        return None
    reality = server.get("reality")
    if not isinstance(reality, dict) or reality.get("enabled") is not True:
        return None
    handshake = reality.get("handshake")
    if not isinstance(handshake, dict) or not isinstance(handshake.get("server"), str):
        raise SuiSniError("Reality TLS row has an invalid reality.handshake schema")
    return {"server": server, "reality": reality, "handshake": handshake,
            "client": _json_dict(row["client"]) if "client" in row.keys() else None}


def reality_rows(db_path: Path) -> List[Dict[str, Any]]:
    if not db_path or not db_path.is_file():
        return []
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "tls" not in tables:
            raise SuiSniError("s-ui database has no tls table")
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(tls)")}
        if not {"id", "name", "server", "client"}.issubset(cols):
            raise SuiSniError("tls table schema is missing required columns")
        output: List[Dict[str, Any]] = []
        for row in conn.execute("SELECT id,name,server,client FROM tls ORDER BY id"):
            info = _reality_info(row)
            if info is None:
                continue
            output.append({"id": row["id"], "name": row["name"],
                           "server_name": info["server"].get("server_name", ""),
                           "handshake_server": info["handshake"].get("server", ""),
                           "handshake_port": info["handshake"].get("server_port", 443),
                           "_info": info})
        return output
    finally:
        conn.close()


def _run(command: Sequence[str], timeout: float = 10, input_text: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(command), input=input_text, text=True, capture_output=True, timeout=timeout, check=False)


def probe_domain(domain: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Probe TLS 1.3/X25519/HTTP 200 and return a machine-readable result."""
    domain = validate_domain(domain)
    started = time.monotonic()
    tls_cmd = ["openssl", "s_client", "-connect", "%s:443" % domain, "-servername", domain,
               "-tls1_3", "-groups", "X25519", "-alpn", "h2"]
    try:
        tls = _run(tls_cmd, timeout=timeout, input_text="")
        tls_text = (tls.stdout or "") + (tls.stderr or "")
        tls_ok = tls.returncode == 0 and "TLSv1.3" in tls_text and ("X25519" in tls_text or "X25519" in tls_text.upper()) and ("ALPN protocol: h2" in tls_text or "ALPN: h2" in tls_text)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"domain": domain, "ok": False, "reason": "openssl: %s" % exc, "rtt": None}
    curl_cmd = ["curl", "-4", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{time_connect}", "--max-time", str(max(1, int(timeout))), "--connect-timeout", str(max(1, int(timeout))), "--noproxy", "*", "https://%s/" % domain]
    try:
        curl = _run(curl_cmd, timeout=timeout + 2)
        fields = (curl.stdout or "").strip().split()
        code = fields[0] if fields else ""
        rtt = float(fields[1]) if len(fields) > 1 else (time.monotonic() - started)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"domain": domain, "ok": False, "reason": "curl: %s" % exc, "rtt": None}
    ok = tls_ok and curl.returncode == 0 and code == "200"
    if ok:
        return {"domain": domain, "ok": True, "reason": "", "rtt": rtt}
    reason = []
    if not tls_ok:
        reason.append("TLS1.3/X25519/h2")
    if curl.returncode != 0:
        reason.append("curl")
    elif code != "200":
        reason.append("HTTP %s" % (code or "failure"))
    return {"domain": domain, "ok": False, "reason": ", ".join(reason), "rtt": rtt}


def probe_domains(domains: Iterable[str], top: Optional[int] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    clean = []
    for item in domains:
        try:
            value = validate_domain(item)
        except ValueError:
            continue
        if value not in clean:
            clean.append(value)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(probe_domain, clean))
    passing = sorted((r for r in results if r.get("ok")), key=lambda r: (r.get("rtt") is None, r.get("rtt") or 0, r["domain"]))
    if top is not None:
        passing = passing[:max(0, top)]
    return passing, [r for r in results if not r.get("ok")]


def _service_action(mode: str, action: str) -> bool:
    try:
        if mode == "docker":
            result = _run(["docker", action, SERVICE_CONTAINER], timeout=30)
        elif mode == "systemd":
            result = _run(["systemctl", action, SERVICE_NAME], timeout=30)
        else:
            return True
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _service_running(mode: str) -> bool:
    if mode == "docker":
        try:
            result = _run(["docker", "inspect", "-f", "{{.State.Running}}", SERVICE_CONTAINER], timeout=10)
            return result.returncode == 0 and result.stdout.strip().lower() == "true"
        except (OSError, subprocess.SubprocessError):
            return False
    if mode == "systemd":
        try:
            result = _run(["systemctl", "is-active", "--quiet", SERVICE_NAME], timeout=10)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    return True


def _wait_running(mode: str, seconds: float = 6.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if _service_running(mode):
            return True
        time.sleep(0.2)
    return _service_running(mode)


def _backup_dir(db_path: Path) -> Path:
    return db_path.parent / ".sui-sni-backups"


def _make_backup(db_path: Path) -> Path:
    directory = _backup_dir(db_path)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    stamp = _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = directory / (db_path.name + ".%s.bak" % stamp)
    # Avoid collisions when two runs happen in the same second.
    if target.exists():
        target = directory / (db_path.name + ".%s-%d.bak" % (stamp, os.getpid()))
    shutil.copy2(db_path, target)
    os.chmod(target, 0o600)
    for sidecar in (Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")):
        if sidecar.exists():
            for suffix in ("-wal", "-shm"):
                if sidecar.name.endswith(suffix):
                    side_target = Path(str(target) + suffix)
                    shutil.copy2(sidecar, side_target)
                    os.chmod(side_target, 0o600)
                    break
    backups = sorted(directory.glob(db_path.name + ".*.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in backups[10:]:
        try:
            old.unlink()
            for suffix in ("-wal", "-shm"):
                Path(str(old) + suffix).unlink(missing_ok=True)
        except OSError:
            pass
    return target


def _restore_file(backup: Path, db_path: Path) -> None:
    if not backup.is_file():
        raise SuiSniError("backup not found: %s" % backup)
    shutil.copy2(backup, db_path)
    for suffix in ("-wal", "-shm"):
        side = Path(str(backup) + suffix)
        dst = Path(str(db_path) + suffix)
        if side.exists():
            shutil.copy2(side, dst)
        elif dst.exists():
            dst.unlink()


def _update_db(db_path: Path, row_id: Any, domain: str) -> None:
    original_stat = db_path.stat()
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT id,name,server,client FROM tls WHERE id=?", (row_id,)).fetchone()
        if row is None:
            raise SuiSniError("Reality TLS row disappeared")
        info = _reality_info(row)
        if info is None:
            raise SuiSniError("selected TLS row failed Reality schema validation")
        server = info["server"]
        reality = info["reality"]
        handshake = info["handshake"]
        server["server_name"] = domain
        handshake["server"] = domain
        handshake.setdefault("server_port", 443)
        client = info.get("client")
        if isinstance(client, dict) and "server_name" in client:
            client["server_name"] = domain
        conn.execute("UPDATE tls SET server=?, client=? WHERE id=?", (json.dumps(server, ensure_ascii=False, separators=(",", ":")), json.dumps(client, ensure_ascii=False, separators=(",", ":")) if isinstance(client, dict) else row["client"], row_id))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    os.chmod(db_path, stat.S_IMODE(original_stat.st_mode))
    try:
        os.chown(db_path, original_stat.st_uid, original_stat.st_gid)
    except (AttributeError, PermissionError, OSError):
        pass


def _subboost_refresh() -> bool:
    env_path = SUBBOOST_ENV_PATH
    if not env_path.is_file():
        return True
    values: Dict[str, str] = {}
    for line in env_path.read_text(errors="replace").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip("\"'")
    port, secret = values.get("SUBBOOST_LOCAL_PORT"), values.get("CRON_SECRET")
    if not port or not secret:
        return True
    try:
        running = _run(["docker", "inspect", "-f", "{{.State.Running}}", "subboost"], timeout=5)
        if running.returncode != 0 or running.stdout.strip().lower() != "true":
            return True
    except (OSError, subprocess.SubprocessError):
        return True
    try:
        request = urllib.request.Request("http://127.0.0.1:%s/api/cron/update-subscriptions" % port, method="POST", data=b"", headers={"Authorization": "Bearer " + secret})
        with urllib.request.urlopen(request, timeout=5) as response:
            return 200 <= response.status < 300
    except (OSError, urllib.error.URLError, ValueError):
        return False


def _select_row(db_path: Path, tls_name: Optional[str]) -> Dict[str, Any]:
    rows = reality_rows(db_path)
    if tls_name:
        rows = [row for row in rows if row["name"] == tls_name]
        if not rows:
            raise SuiSniError("no Reality TLS row named %s" % tls_name)
    if not rows:
        raise SuiSniError("no Reality TLS rows found in s-ui.db")
    if len(rows) != 1:
        raise SuiSniError("multiple Reality TLS rows found, pass --tls <name>")
    return rows[0]


def set_sni(db_path: Path, mode: str, domain: str, tls_name: Optional[str] = None, no_probe: bool = False,
            no_subboost: bool = False, yes: bool = False, input_stream=None, output=None) -> int:
    out = output or sys.stdout
    domain = validate_domain(domain)
    row = _select_row(db_path, tls_name)
    old = row["server_name"] or row["handshake_server"]
    if not no_probe:
        result = probe_domain(domain)
        if not result.get("ok"):
            raise SuiSniError("probe failed for %s: %s" % (domain, result.get("reason", "unknown failure")))
    if not yes:
        stream = input_stream or sys.stdin
        if not stream.isatty():
            raise SuiSniError("non-interactive set requires --yes")
        print("SNI: %s -> %s" % (old, domain), file=out)
        if input("确认切换? [y/N] ").strip().lower() not in ("y", "yes"):
            raise SuiSniError("cancelled")
    backup = None
    stopped = False
    try:
        if mode in ("docker", "systemd"):
            if not _service_action(mode, "stop"):
                raise SuiSniError("failed to stop s-ui")
            stopped = True
        backup = _make_backup(db_path)
        _update_db(db_path, row["id"], domain)
        if mode in ("docker", "systemd"):
            if not _service_action(mode, "start") or not _wait_running(mode):
                raise SuiSniError("s-ui failed to start or stay active")
        if not no_subboost and not _subboost_refresh():
            print("Warning: SubBoost refresh failed", file=out)
        print("已将 s-ui Reality SNI 从 %s 切换为 %s。请刷新客户端订阅，避免旧 SNI 触发 Fail2ban f2b_proxy。" % (old, domain), file=out)
        return 0
    except Exception as exc:
        if backup is not None:
            try:
                if mode in ("docker", "systemd") and _service_running(mode):
                    _service_action(mode, "stop")
                _restore_file(backup, db_path)
                if mode in ("docker", "systemd"):
                    _service_action(mode, "start")
            except Exception as restore_exc:
                raise SuiSniError("%s; automatic restore failed: %s" % (exc, restore_exc))
        raise
    finally:
        if stopped and mode in ("docker", "systemd") and not _service_running(mode):
            # Do not leave the service down after a failed start attempt.
            _service_action(mode, "start")


def rollback(db_path: Path, mode: str, backup: Optional[str] = None, yes: bool = False, no_subboost: bool = False) -> int:
    directory = _backup_dir(db_path)
    selected = Path(backup) if backup else None
    if selected is None:
        candidates = sorted(directory.glob(db_path.name + ".*.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not candidates:
            raise SuiSniError("no s-ui SNI backups found")
        selected = candidates[0]
    if not yes and sys.stdin.isatty():
        answer = input("恢复备份 %s? [y/N] " % selected.name).strip().lower()
        if answer not in ("y", "yes"):
            raise SuiSniError("cancelled")
    elif not yes:
        raise SuiSniError("non-interactive rollback requires --yes")
    if mode in ("docker", "systemd") and not _service_action(mode, "stop"):
        raise SuiSniError("failed to stop s-ui")
    try:
        _restore_file(selected, db_path)
        if mode in ("docker", "systemd") and (not _service_action(mode, "start") or not _wait_running(mode)):
            raise SuiSniError("s-ui failed to start after rollback")
    except Exception:
        raise
    if not no_subboost and not _subboost_refresh():
        print("Warning: SubBoost refresh failed")
    print("已恢复 s-ui SNI 备份 %s，请刷新客户端订阅。" % selected.name)
    return 0


def _print_status(db_path: Path, mode: str) -> int:
    print("mode: %s" % mode)
    found = bool(db_path and db_path.is_file())
    print("db: %s" % (db_path if found else "(not found)"))
    rows = reality_rows(db_path) if found else []
    if not rows:
        print("Reality TLS rows: none")
    else:
        print("id\tname\tserver_name\thandshake.server\thandshake.server_port")
        for row in rows:
            print("%s\t%s\t%s\t%s\t%s" % (row["id"], row["name"], row["server_name"], row["handshake_server"], row["handshake_port"]))
    return 0


def _interactive(mode: str, db_path: Path) -> int:
    while True:
        print("\ns-ui Reality SNI")
        try:
            rows = reality_rows(db_path) if db_path else []
            current = ", ".join("%s=%s" % (r["name"], r["server_name"]) for r in rows) or "未检测到"
        except Exception as exc:
            current = "错误: %s" % exc
        print("当前配置: %s" % current)
        print("[1] 测速并选择新伪装域名")
        print("[2] 手动指定域名替换")
        print("[3] 查看当前配置")
        print("[4] 回滚上次备份")
        print("[0] 返回")
        choice = input("请选择 [0]: ").strip() or "0"
        if choice == "0":
            return 0
        if choice == "3":
            _print_status(db_path, mode)
        elif choice == "4":
            try:
                rollback(db_path, mode, yes=False)
            except Exception as exc:
                print("错误: %s" % exc, file=sys.stderr)
        elif choice == "1":
            passing, _ = probe_domains(CANDIDATE_DOMAINS)
            if not passing:
                print("没有探测到可用的伪装域名，请稍后重试。")
                continue
            for i, result in enumerate(passing, 1):
                print("[%d] %s %.3fs" % (i, result["domain"], result["rtt"]))
            selected = input("输入序号或域名: ").strip()
            if not selected:
                continue
            if selected.isdigit() and 1 <= int(selected) <= len(passing):
                domain = passing[int(selected) - 1]["domain"]
            else:
                domain = selected
            try:
                set_sni(db_path, mode, domain, yes=False)
            except Exception as exc:
                print("错误: %s" % exc, file=sys.stderr)
        elif choice == "2":
            domain = input("新域名: ").strip()
            if not domain:
                continue
            try:
                set_sni(db_path, mode, domain, yes=False)
            except Exception as exc:
                print("错误: %s" % exc, file=sys.stderr)
        else:
            print("无效选项")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="s-ui Reality SNI probe and switch tool")
    parser.add_argument("--db", help="s-ui.db path")
    parser.add_argument("--mode", choices=("docker", "systemd", "none"))
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--status", action="store_true")
    actions.add_argument("--probe", action="store_true")
    actions.add_argument("--set", dest="set_domain")
    actions.add_argument("--rollback", action="store_true")
    actions.add_argument("--interactive", action="store_true")
    parser.add_argument("--tls", help="exact TLS row name")
    parser.add_argument("--domains", help="comma-separated probe domains")
    parser.add_argument("--top", type=int, default=10)
    parser.add_argument("--backup", help="specific backup file for rollback")
    parser.add_argument("--no-probe", action="store_true")
    parser.add_argument("--no-subboost", action="store_true")
    parser.add_argument("--yes", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mode, db_path = detect_mode_db(args.mode, args.db)
    try:
        if args.status:
            return _print_status(db_path, mode)
        if args.probe:
            print("current Reality SNI:")
            rows = reality_rows(db_path) if db_path else []
            for row in rows:
                print("  %s: %s" % (row["name"], row["server_name"]))
            domains = [d.strip() for d in args.domains.split(",")] if args.domains else list(CANDIDATE_DOMAINS)
            passing, failures = probe_domains(domains, args.top)
            print("domain\trtt(s)")
            for result in passing:
                print("%s\t%.3f" % (result["domain"], result["rtt"]))
            if not passing and failures:
                print("probe failures:", file=sys.stderr)
                for result in failures:
                    print("  %s: %s" % (result["domain"], result["reason"]), file=sys.stderr)
            return 0 if passing else 1
        if args.set_domain is not None:
            return set_sni(db_path, mode, args.set_domain, args.tls, args.no_probe, args.no_subboost, args.yes)
        if args.rollback:
            return rollback(db_path, mode, args.backup, args.yes, args.no_subboost)
        if args.interactive:
            return _interactive(mode, db_path)
        if sys.stdin.isatty():
            return _interactive(mode, db_path)
        parser.print_help()
        return 0
    except (SuiSniError, ValueError, OSError, sqlite3.Error) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
