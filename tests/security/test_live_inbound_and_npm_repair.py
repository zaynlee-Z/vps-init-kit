import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import live_inbound as li  # noqa: E402


class LiveInboundTests(unittest.TestCase):
    def test_parse_source_selection_and_aliases(self):
        self.assertEqual(li.parse_source_selection(""), list(li.CORE_SOURCES))
        self.assertEqual(li.parse_source_selection("all"), list(li.ALL_KNOWN_SOURCES))
        self.assertEqual(
            li.parse_source_selection("sshd,npmplus,s-ui,fail2ban,ufw,derper,custom-app,ssh"),
            ["ssh", "npm", "sui", "f2b", "fw", "derp", "custom-app"],
        )

    def test_discover_sources_strictly_from_entry_no_history(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            npm_logs = root / "srv/logs/npmplus"
            npm_logs.mkdir(parents=True)
            (npm_logs / "access.log").write_text("old-line\n")
            (npm_logs / "fallback_access.log").write_text("old-fb\n")
            (npm_logs / "error.log").write_text("old-err\n")
            (npm_logs / "fallback_error.log").touch()
            (npm_logs / "proxy-host-2_access.log").touch()
            (npm_logs / "proxy-host-3_access.log.1.gz").touch()
            (npm_logs / "proxy-host-4_access.log").symlink_to(npm_logs / "access.log")
            (root / "var/log").mkdir(parents=True)
            (root / "var/log/fail2ban.log").write_text("old-f2b\n")

            active, skipped = li.discover_sources(
                list(li.CORE_SOURCES) + ["filebrowser"],
                root=root,
                running_containers={"s-ui", "cpa", "derper"},
                which_fn=lambda cmd: f"/usr/bin/{cmd}",
            )
            by_name = {s.name: s for s in active}
            self.assertEqual(set(by_name), {"ssh", "npm", "sui", "f2b", "fw", "cpa", "derp"})
            self.assertIn("filebrowser(容器未运行)", skipped)

            # Verify every command starts strictly from NOW (zero historical lines)
            self.assertIn("-n", by_name["ssh"].cmd)
            self.assertIn("0", by_name["ssh"].cmd)
            self.assertEqual(by_name["npm"].cmd[:4], ("tail", "-n", "0", "-F"))
            self.assertEqual({Path(path).name for path in by_name["npm"].cmd[4:]},
                             {"access.log", "fallback_access.log", "error.log", "fallback_error.log",
                              "proxy-host-2_access.log"})
            self.assertEqual(by_name["sui"].cmd, ("docker", "logs", "--tail", "0", "-f", "s-ui"))
            self.assertEqual(by_name["f2b"].cmd[:4], ("tail", "-n", "0", "-F"))
            self.assertIn("-n", by_name["fw"].cmd)
            self.assertIn("0", by_name["fw"].cmd)
            self.assertEqual(by_name["cpa"].cmd, ("docker", "logs", "--tail", "0", "-f", "cpa"))
            self.assertEqual(by_name["derp"].cmd, ("docker", "logs", "--tail", "0", "-f", "derper"))

    def test_npm_legacy_requests_are_redacted_even_in_raw_mode(self):
        date = "08/Dec/2026:12:00:00 +0000"
        token = "path-only-subscription-fixture"
        fixtures = (
            (f'[{date}] sub.example 8.8.8.8 0.012 "GET /sub/{token} HTTP/2.0" 200 5', "GET", "200 "),
            (f'8.8.8.8 - - [{date}] "HEAD /sub/{token} HTTP/1.1" 302 0 "-" "-"', "HEAD", "302 "),
            (f'[{date}] - 502, 403 403 - POST https sub.example "/sub/{token}" [Client 8.8.8.8]', "POST", "403 "),
            (f'[{date}] sub.example 8.8.8.8 0.012 "GET /sub/{"x" * 400}/{token} HTTP/2.0" 200 5', "GET", "200 "),
        )
        for line, method, badge in fixtures:
            for raw_mode in (False, True):
                with self.subTest(method=method, raw_mode=raw_mode):
                    event = li.format_event("npm", line, raw_mode=raw_mode)
                    self.assertEqual((event.peer, event.badge), ("8.8.8.8", badge))
                    self.assertIn(f"method={method}", event.summary)
                    self.assertNotIn(token, li.render_event(event, use_color=False))
                    self.assertNotIn("/sub/", event.summary)
        svc = li.format_event("npm", "[2026-12-08T12:00:00Z] peer=8.8.8.8 site=sub "
                              "svc=s-ui-sub method=GET reason=none status=200")
        self.assertIn("service=s-ui-sub", svc.summary)
        self.assertIsNone(li.format_event("npm", f'unknown request "/sub/{token}" 401 trailing', raw_mode=True))
        error = li.format_event("npm", f'2026/12/08 12:00:00 [error] client: 8.8.8.8, request: "/sub/{token}"',
                                raw_mode=True)
        self.assertEqual(error.badge, "ERR ")
        self.assertNotIn(token, error.summary)

    def test_format_events_and_secret_redaction(self):
        # NPM structured 451 / 444 / 200
        ev451 = li.format_event(
            "npm",
            "[2026-12-08T12:00:00+00:00] peer=8.8.8.8 site=sub method=GET reason=none status=451",
        )
        self.assertIsNotNone(ev451)
        self.assertTrue(ev451.is_deny)
        self.assertEqual(ev451.peer, "8.8.8.8")
        self.assertIn("地区拒绝", ev451.summary)

        ev444 = li.format_event(
            "npm",
            "[2026-12-08T12:00:00+00:00] peer=1.2.3.4 site=fallback method=GET reason=guard status=444",
        )
        self.assertTrue(ev444.is_deny)
        self.assertEqual(ev444.severity, "deny")

        ev200 = li.format_event(
            "npm",
            "[2026-12-08T12:00:00+00:00] peer=100.64.0.2 site=api method=POST reason=none status=200",
        )
        self.assertFalse(ev200.is_deny)
        self.assertEqual(ev200.severity, "ok")

        # tail header ignored
        self.assertIsNone(li.format_event("npm", "==> /srv/logs/npmplus/access.log <=="))

        # SSH accepted vs invalid user
        ssh_ok = li.format_event(
            "ssh",
            "2026-12-08T12:00:00+00:00 vps sshd-session[123]: Accepted publickey for ops from 100.64.0.5 port 51111 ssh2",
        )
        self.assertFalse(ssh_ok.is_deny)
        self.assertEqual(ssh_ok.peer, "100.64.0.5")

        ssh_deny = li.format_event(
            "ssh",
            "2026-12-08T12:00:01+00:00 vps sshd[124]: Invalid user root from 45.33.32.156 port 40000",
        )
        self.assertTrue(ssh_deny.is_deny)
        self.assertEqual(ssh_deny.peer, "45.33.32.156")

        # s-ui Reality scan + ANSI stripping
        sui_scan = li.format_event(
            "sui",
            "\x1b[31m2026/12/08 12:00:02 ERROR - inbound/vless[reality] process connection from 198.51.100.9:51234: TLS handshake: REALITY: processed invalid connection\x1b[0m",
        )
        self.assertTrue(sui_scan.is_deny)
        self.assertEqual(sui_scan.badge, "SCAN")
        self.assertEqual(sui_scan.peer, "198.51.100.9")
        self.assertNotIn("\x1b", sui_scan.summary)

        # Fail2ban ban
        f2b_ban = li.format_event(
            "f2b",
            "2026-12-08 12:00:03,100 fail2ban.actions [456]: NOTICE [npmplus-guard] Ban 198.51.100.9",
        )
        self.assertTrue(f2b_ban.is_deny)
        self.assertEqual(f2b_ban.badge, "BAN ")
        self.assertEqual(f2b_ban.peer, "198.51.100.9")

        # UFW firewall drop
        fw_drop = li.format_event(
            "fw",
            "2026-12-08T12:00:04+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.7 DST=192.0.2.1 PROTO=TCP SPT=55555 DPT=22",
        )
        self.assertTrue(fw_drop.is_deny)
        self.assertEqual(fw_drop.peer, "203.0.113.7")
        self.assertIn("dpt=22", fw_drop.summary)

        # Secret redaction
        cpa_ev = li.format_event(
            "cpa",
            'POST /v1/chat/completions?api_key=supersecret12345 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdefg sk-proj1234567890abcdef status=401',
        )
        self.assertIsNotNone(cpa_ev)
        self.assertNotIn("supersecret12345", cpa_ev.summary)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", cpa_ev.summary)
        self.assertNotIn("sk-proj1234567890abcdef", cpa_ev.summary)
        self.assertIn("[REDACTED]", cpa_ev.summary)

        # Go source file:line like [host.go:429] must NOT trigger false 429 ERR
        cpa_info = li.format_event(
            "cpa",
            "[2026-12-08 01:52:12] [--------] [info ] [host.go:429] pluginhost: plugin loaded plugin_id=keeper path=/CLIProxyAPI/plugins/linux/amd64/keeper.so",
        )
        self.assertIsNone(cpa_info)
        cpa_gin_429 = li.format_event(
            "cpa",
            '[GIN] 2026/12/08 - 01:53:00 | 429 |   1.2ms |    203.0.113.5 | POST     "/v1/responses"',
        )
        self.assertIsNotNone(cpa_gin_429)
        self.assertTrue(cpa_gin_429.is_deny)
        self.assertEqual(cpa_gin_429.badge, "ERR ")

        # NPMplus 443 TLS reject in error.log classified as deny TLS event
        npm_tls = li.format_event(
            "npm",
            "2026/12/08 02:07:40 [info] 866#866: *288 handshake rejected while SSL handshaking, client: 3.76.72.143, server: 0.0.0.0:443",
        )
        self.assertIsNotNone(npm_tls)
        self.assertTrue(npm_tls.is_deny)
        self.assertEqual(npm_tls.badge, "TLS ")
        self.assertEqual(npm_tls.peer, "3.76.72.143")

    def test_live_tail_ignores_old_lines_and_captures_new_lines_only(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_dir = root / "srv/logs/npmplus"
            log_dir.mkdir(parents=True)
            access_log = log_dir / "access.log"
            access_log.write_text(
                "[2026-12-08T11:00:00+00:00] peer=192.0.2.1 site=api method=GET reason=none status=200\n"
            )

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        f"import sys; sys.path.insert(0, {str(ROOT / 'lib')!r}); "
                        f"from pathlib import Path; import live_inbound as li; "
                        f"raise SystemExit(li.run_monitor(sources=['npm'], use_color=False, root=Path({str(root)!r})))"
                    ),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # Wait briefly for tail -n 0 -F to attach at EOF
                time.sleep(0.6)
                with access_log.open("a") as f:
                    f.write(
                        "[2026-12-08T12:00:05+00:00] peer=203.0.113.88 site=fallback method=GET reason=guard status=444\n"
                    )
                    f.flush()
                time.sleep(0.6)
                proc.send_signal(signal.SIGINT)
                out, err = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

            self.assertEqual(proc.returncode, 0, msg=err)
            self.assertNotIn("192.0.2.1", out)
            self.assertIn("203.0.113.88", out)
            self.assertIn("444", out)
            self.assertIn("共捕获 1 条：NPM=1", out)


class CliAndNpmRepairTests(unittest.TestCase):
    def test_help_and_parse_args_for_live_and_npm_repair(self):
        help_out = subprocess.check_output(["bash", str(ROOT / "vpskit.sh"), "--help"], text=True)
        self.assertIn("--npm-repair", help_out)
        self.assertIn("--live", help_out)

        script = (ROOT / "vpskit.sh").read_text().removesuffix('main "$@"\n')
        res = subprocess.run(
            [
                "bash",
                "-c",
                script
                + """
parse_args --npm-repair --rebuild
echo "A=$ACTION_MODE|R=$CLI_NPM_REBUILD"
ACTION_MODE=""; CLI_NPM_REBUILD="false"
parse_args --live ssh,npm --deny-only --ip 1.2.3.4 --raw --no-color
echo "B=$ACTION_MODE|S=$CLI_LIVE_SOURCES|I=$CLI_LIVE_IP|D=$CLI_LIVE_DENY_ONLY|RAW=$CLI_LIVE_RAW|NC=$CLI_LIVE_NO_COLOR"
""",
            ],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertIn("A=npm-repair|R=true", res.stdout)
        self.assertIn("B=live-inbound|S=ssh,npm|I=1.2.3.4|D=true|RAW=true|NC=true", res.stdout)

        bad_rebuild = subprocess.run(
            ["bash", "-c", script + "\nparse_args --npm-reset-pw --rebuild\n"],
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(bad_rebuild.returncode, 0)

        bad_live = subprocess.run(
            ["bash", "-c", script + "\nparse_args --bans --deny-only\n"],
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(bad_live.returncode, 0)

    def test_srv_npmplus_repair_cleans_sockets_and_restarts(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_bin = td_path / "bin"
            fake_bin.mkdir()
            calls_log = td_path / "docker.calls"
            docker_stub = fake_bin / "docker"
            docker_stub.write_text(
                f"""#!/usr/bin/env bash
echo "$*" >> "{calls_log}"
case "$1" in
  ps)
    echo "npmplus"
    ;;
  exec)
    if [[ "$*" == *"grep -q"* ]]; then
      exit 0
    fi
    exit 0
    ;;
  restart|compose)
    exit 0
    ;;
esac
"""
            )
            docker_stub.chmod(0o755)
            srv_root = td_path / "srv"
            (srv_root / "stacks/01-npmplus").mkdir(parents=True)
            (srv_root / "stacks/01-npmplus/compose.yaml").write_text("services: {}\n")
            (srv_root / "ops/edge-runtime/npmplus-build").mkdir(parents=True)

            script = (ROOT / "vpskit.sh").read_text().removesuffix('main "$@"\n')
            env = dict(
                os.environ,
                PATH=f"{fake_bin}:{os.environ['PATH']}",
                VPSKIT_LOG_FILE=str(td_path / "vpskit.log"),
                VPSKIT_TEST_SRV_ROOT=str(srv_root),
            )
            subprocess.run(
                [
                    "bash",
                    "-c",
                    script
                    + """
require_root() { :; }
srv_npmplus_repair false
srv_npmplus_repair true
""",
                ],
                env=env,
                text=True,
                capture_output=True,
                check=True,
            )
            calls = calls_log.read_text()
            self.assertIn("exec npmplus rm -f /tmp/vpskit-edge-active.sock /run/vpskit-edge-active.sock /run/nginx.sock /run/npmplus.sock", calls)
            self.assertIn("restart npmplus", calls)
            self.assertIn("compose -f", calls)
            self.assertIn("build npmplus", calls)
            self.assertIn("up -d --force-recreate npmplus", calls)
            self.assertTrue((srv_root / "ops/edge-runtime/npmplus-build/patch-logging.sh").is_file())

    def test_cpa_ensure_trusted_proxies_v8_and_flat_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            srv_root = td_path / "srv"
            cpa_dir = srv_root / "data/cpa"
            cpa_dir.mkdir(parents=True)
            (srv_root / "ops").mkdir(parents=True)
            (srv_root / "ops/ports.env").write_text("NPM_NET_IP=172.22.0.10\n")

            module = td_path / "srv.sh"
            module.write_text(
                (ROOT / "modules/07-srv-stacks.sh")
                .read_text()
                .replace('readonly SRV_ROOT="/srv"', f'readonly SRV_ROOT="{srv_root}"')
            )
            env = dict(os.environ, VPSKIT_LOG_FILE=str(td_path / "vpskit.log"))

            def run_fn():
                subprocess.run(
                    [
                        "bash",
                        "-c",
                        f'source "{ROOT / "lib/common.sh"}"\nsource "{module}"\nchown() {{ :; }}\nVPSKIT_ROOT="{ROOT}"\n_srv_cpa_ensure_trusted_proxies\n',
                    ],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=True,
                )

            # 1) v8 nested server.trusted-proxies: []
            cfg = cpa_dir / "config.yaml"
            cfg.write_text("config-version: 8\nserver:\n  port: 8317\n  trusted-proxies: []\n")
            run_fn()
            content = cfg.read_text()
            self.assertIn('  trusted-proxies:\n    - "172.22.0.10/32"', content)
            baks = list(cpa_dir.glob("config.yaml.bak.*"))
            self.assertEqual(len(baks), 1)
            # 2nd run is idempotent and creates no extra backup
            run_fn()
            self.assertEqual(len(list(cpa_dir.glob("config.yaml.bak.*"))), 1)
            for b in baks:
                b.unlink()

            # 2) Legacy flat layout without trusted-proxies
            cfg.write_text('host: ""\nport: 8317\nauth-dir: "/CLIProxyAPI/auths"\n')
            run_fn()
            self.assertIn('trusted-proxies:\n  - "172.22.0.10/32"', cfg.read_text())
            self.assertEqual(len(list(cpa_dir.glob("config.yaml.bak.*"))), 1)
            run_fn()
            self.assertEqual(len(list(cpa_dir.glob("config.yaml.bak.*"))), 1)

    def test_main_menu_foolproofing_guards(self):
        text = (ROOT / "vpskit.sh").read_text()
        self.assertNotIn('prompt_input "请输入菜单编号" "1" choice', text)
        self.assertIn('[[ -z "$choice" ]] && continue', text)
        self.assertIn('[[ -z "$init_choice" ]] && continue', text)
        self.assertIn('_confirm_interactive_system_action "一键标准开荒全流程" "true"', text)
        self.assertIn("--self-update", text)
        self.assertIn("clear-auto", text)
        # Verify clean V3 menu structure and zero flag clutter on main menu
        self.assertIn("安全防护", text)
        self.assertIn("主机与业务", text)
        self.assertIn("维护与初始化", text)
        self.assertIn("1) firewall_bans_interactive_menu ;;", text)
        self.assertIn("2) edge_menu_troubleshoot ;;", text)
        self.assertIn("7) ssh_manage_users_menu ;;", text)
        self.assertIn("8) status_and_audit_menu ;;", text)
        self.assertIn("9) backup_and_migration_menu ;;", text)
        self.assertIn("s|S) _edge_menu_shield ;;", text)
        self.assertIn("i|I) new_server_init_menu ;;", text)
        self.assertIn('prompt_input "请输入选项 (回车或 0 退出)" "0" choice', text)
        self.assertIn("u|U) toolbox_update_menu ;;", text)
        # Main menu banner must never expose SSH port
        main_menu_block = text.split("run_interactive_menu()", 1)[1].split("backup_policy_menu()", 1)[0]
        self.assertNotIn("CURRENT_SSH_PORT", main_menu_block)
        self.assertNotIn("SSH 端口", main_menu_block)
        # Verify submenus default to safe 0 instead of 1
        self.assertIn('prompt_input "请选择操作" "0" choice', (ROOT / "modules/06-komari.sh").read_text())
        self.assertIn('prompt_input "请选择操作" "0" v_choice', (ROOT / "modules/99-status.sh").read_text())
        self.assertIn("prompt_confirm_yes", (ROOT / "lib/common.sh").read_text())
        # Verify already-initialized host rejects anything other than exact uppercase YES
        script = text.removesuffix('main "$@"\n')
        res = subprocess.run(
            [
                "bash",
                "-c",
                script
                + """
parse_args --self-update
echo "SELF_UPDATE=$ACTION_MODE"
_vpskit_is_initialized() { return 0; }
prompt_input() { printf -v "$3" '%s' ""; }
if _confirm_interactive_system_action "一键标准开荒全流程" "true"; then
  echo "UNEXPECTED_ALLOW"
  exit 1
else
  echo "BLOCKED_EMPTY"
fi
prompt_input() { printf -v "$3" '%s' "YES"; }
if _confirm_interactive_system_action "一键标准开荒全流程" "true"; then
  echo "ALLOWED_YES"
fi
""",
            ],
            env=dict(os.environ, VPSKIT_LOG_FILE="/tmp/vpskit-foolproof-test.log"),
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertIn("SELF_UPDATE=self-update", res.stdout)
        self.assertIn("BLOCKED_EMPTY", res.stdout)
        self.assertIn("ALLOWED_YES", res.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
