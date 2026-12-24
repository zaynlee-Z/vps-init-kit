import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import vpskit_notify as notify
import stack_registry
import srv_restore


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_test_defaults_to_webhook(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "lib/vpskit_notify.py"), "--root", str(self.root), "init-config"],
            check=True, capture_output=True, text=True,
        )
        result = subprocess.run(
            [sys.executable, str(ROOT / "lib/vpskit_notify.py"), "--root", str(self.root), "test"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["channels"], ["webhook"])

    def test_default_patrol_vpn_intervals_and_timer_jitter(self):
        self.assertEqual(notify.DEFAULT_CONFIG["patrol"]["interval_minutes"], 15)
        self.assertEqual(notify.DEFAULT_CONFIG["vpn"]["fail_threshold"], 2)
        self.assertEqual(notify.DEFAULT_CONFIG["vpn"]["recover_threshold"], 2)
        timer = (ROOT / "templates/srv/systemd/vpskit-alert-patrol.timer").read_text()
        self.assertIn("RandomizedDelaySec=120s", timer)

    def test_legacy_stacks_rejection_is_actionable_and_clean(self):
        (self.root / "srv/ops").mkdir(parents=True)
        (self.root / "srv/ops/ports.env").touch()
        release = self.root / "os-release"
        release.write_text("ID=debian\nVERSION_ID=13\n")
        result = subprocess.run(
            ["bash", str(ROOT / "vpskit.sh"), "--stacks", "add", "08-warp"],
            env={
                **os.environ,
                "VPSKIT_HOST_ROOT": str(self.root),
                "VPSKIT_LOG_FILE": str(self.root / "log"),
                "OS_RELEASE_FILE": str(release),
            },
            capture_output=True,
            text=True,
        )
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Legacy", output)
        self.assertIn("host.json", output)
        self.assertIn("sudo vpskit --init-srv", output)
        self.assertIn("--profile", output)
        self.assertNotIn("执行在行号", output)

    def test_smtp_relay_stack_removed(self):
        self.assertNotIn("10-smtp-relay", stack_registry.STACKS)
        self.assertNotIn("smtp_vaultwarden", stack_registry.INTEGRATIONS)
        self.assertFalse((ROOT / "templates/srv/stacks/10-smtp-relay").exists())

    def test_cidr_whitelist_and_hook_refresh(self):
        (self.root / "srv/ops").mkdir(parents=True)
        (self.root / "srv/ops/source-whitelist.conf").write_text("203.0.113.0/24\n")
        cfg = notify.load_config(self.root)
        cfg["ssh_login"].update(enabled=True, ignore_whitelist=True)
        notify.save_config(self.root, cfg)
        notifier = notify.Notifier(self.root, config=cfg)
        self.assertEqual(notifier.ssh_event({"PAM_TYPE": "open_session", "PAM_USER": "u", "PAM_RHOST": "203.0.113.8"}), 0)
        paths = notify.refresh_installed_units(self.root, ROOT)
        hook = self.root / "usr/local/libexec/vpskit-ssh-notify"
        self.assertIn(hook, paths)
        self.assertTrue(stat.S_IMODE(hook.stat().st_mode) & stat.S_IXUSR)

    def test_dry_run_does_not_change_state_file(self):
        cfg = notify.load_config(self.root)
        cfg["patrol"]["enabled"] = False
        state = {"active": {"old": {"title": "old"}}, "last_sent": {"old": 1}, "vpn": {}, "history": []}
        notify.save_state(self.root, state)
        before = (self.root / "var/lib/vpskit/notify/state.json").read_bytes()
        notify.Notifier(self.root, config=cfg, state=state).patrol(dry_run=True)
        self.assertEqual(before, (self.root / "var/lib/vpskit/notify/state.json").read_bytes())

    def test_config_and_state_are_private_and_refuse_symlinks(self):
        notify.main(["--root", str(self.root), "init-config"])
        config = self.root / "etc/vpskit/notify.json"
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
        config.unlink()
        config.symlink_to(self.root / "outside.json")
        with self.assertRaises(OSError):
            notify.save_config(self.root, notify.DEFAULT_CONFIG)
        state = self.root / "var/lib/vpskit/notify/state.json"
        state.parent.mkdir(parents=True, exist_ok=True)
        state.symlink_to(self.root / "outside-state.json")
        with self.assertRaises(OSError):
            notify.load_state(self.root)

    def test_redact_masks_all_notification_secrets(self):
        value = {
            "password": "smtp-secret", "bot_token": "tg-secret", "api_token": "cf-secret",
            "bark": {"server_url": "https://bark.example/very-secret/key"},
            "webhook": {"url": "https://hooks.example/path/web-secret?token=query-secret"},
            "headers": {"Authorization": "Bearer header-secret"},
        }
        rendered = json.dumps(notify.redact(value))
        for secret in ("smtp-secret", "tg-secret", "cf-secret", "very-secret", "web-secret", "query-secret", "header-secret"):
            self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_webhook_delivery_and_legacy_config_migration(self):
        path = self.root / "etc/vpskit/notify.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"enabled": True, "channels": {"smtp": {"password": "secret"}, "telegram": {"bot_token": "tg"}, "bark": {"server_url": "https://bark.example/key"}, "webhook": {"enabled": True, "url": "http://127.0.0.1:18080/v1/notify", "token": "bearer-secret"}}, "vpn": {"enabled": True}, "ssh_login": {"enabled": True}, "patrol": {"interval_minutes": 15}}))
        cfg = notify.load_config(self.root)
        self.assertEqual(set(cfg["channels"]), {"webhook"})
        self.assertTrue(cfg["vpn"]["enabled"])
        calls = []
        def http(url, **kwargs): calls.append((url, kwargs)); return 200, b"{}"
        errors = notify.Notifier(self.root, config=cfg, http_request=http).send("subject", "body", severity="critical", keys=["k"])
        self.assertEqual(errors, [])
        url, kwargs = calls[0]
        self.assertEqual(url, "http://127.0.0.1:18080/v1/notify")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer bearer-secret")
        self.assertEqual(kwargs["data"]["source"], "vpskit")
        self.assertEqual(kwargs["data"]["severity"], "critical")
        self.assertEqual(kwargs["data"]["tags"], ["k"])

    def test_patrol_assigns_critical_warning_and_recovery_info_severity(self):
        cfg = notify.load_config(self.root)
        cfg.update(enabled=True, cooldown_minutes=0, send_recovery=True)
        cfg["patrol"].update(check_systemd=False, check_docker=False, check_security=False)
        for expected, findings, state in (
            ("critical", [notify.AlertItem("critical", "critical", "test", "critical", "detail")], None),
            ("warning", [notify.AlertItem("warning", "warning", "test", "warning", "detail")], None),
            ("info", [], {"active": {"old": {"title": "old"}}, "last_sent": {}, "vpn": {}, "history": []}),
        ):
            sent = []
            notifier = notify.Notifier(self.root, config=cfg, state=state or {"active": {}, "last_sent": {}, "vpn": {}, "history": []})
            notifier.system_findings = lambda findings=findings: findings
            notifier.security_findings = lambda _pressure: []
            notifier.vpn_check = lambda no_action=False: []
            notifier.send = lambda *args, **kwargs: sent.append(kwargs["severity"])
            notifier.patrol()
            self.assertEqual(sent, [expected])

    def test_system_and_container_findings_matrix(self):
        cfg = notify.load_config(self.root)
        cfg["patrol"].update(check_systemd=True, check_docker=True)
        def run(*args, **_):
            if args[:2] == ("systemctl", "is-enabled"):
                return subprocess.CompletedProcess(args, 1, "disabled\n", "")
            if args[:2] == ("systemctl", "is-active"):
                return subprocess.CompletedProcess(args, 3, "inactive\n", "")
            if args[:3] == ("docker", "ps", "-a"):
                return subprocess.CompletedProcess(args, 0, "cpa-session-collector\tExited (1)\nold\tExited (1)\napp\tUp 5 minutes (unhealthy)\n", "")
            return subprocess.CompletedProcess(args, 1, "", "")
        mem = {"MemTotal": 100, "MemAvailable": 50, "SwapTotal": 100, "SwapFree": 10}
        notifier = notify.Notifier(self.root, config=cfg, run_cmd=run, meminfo_fn=lambda: mem,
                                   disk_usage_fn=lambda _path: 90, loadavg_fn=lambda: (0.0,))
        keys = {item.key for item in notifier.system_findings()}
        self.assertIn("disk./", keys)
        self.assertNotIn("memory.pressure", keys)
        self.assertNotIn("docker.old", keys)
        self.assertIn("docker.app", keys)
        cfg["patrol"]["mem_available_min_pct"] = 60
        self.assertIn("memory.pressure", {item.key for item in notify.Notifier(self.root, config=cfg, run_cmd=run, meminfo_fn=lambda: mem, disk_usage_fn=lambda _: 0, loadavg_fn=lambda: (0.0,)).system_findings()})

    def test_fail2ban_noise_control_and_structural_findings(self):
        cfg = notify.load_config(self.root)
        cfg["patrol"].update(check_security=True, ban_spike_threshold=50, ban_hard_spike_threshold=150)
        def run(*args, **_):
            if args[:2] == ("systemctl", "is-enabled"):
                return subprocess.CompletedProcess(args, 0, "enabled\n", "")
            if args[:2] == ("systemctl", "is-active"):
                return subprocess.CompletedProcess(args, 3, "inactive\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        notifier = notify.Notifier(self.root, config=cfg, run_cmd=run, ban_count_fn=lambda _window: 60)
        self.assertNotIn("security.ban_spike", {x.key for x in notifier.security_findings(False)})
        self.assertIn("security.ban_spike", {x.key for x in notifier.security_findings(True)})
        notifier.ban_count_fn = lambda _window: 150
        self.assertIn("security.ban_spike", {x.key for x in notifier.security_findings(False)})
        rollback = self.root / "var/lib/vpskit/guard/state/rollback.json"
        rollback.parent.mkdir(parents=True)
        rollback.write_text("{}")
        self.assertIn("security.edge_rollback_stuck", {x.key for x in notifier.security_findings(False)})

    def test_digest_cooldown_recovery_and_dry_run(self):
        cfg = notify.load_config(self.root)
        cfg.update(enabled=True, cooldown_minutes=10, send_recovery=True)
        cfg["patrol"].update(check_systemd=False, check_docker=False, check_security=False)
        sent = []
        now = [1000.0]
        def disk(_): return 90 if now[0] < 1600 else 0
        notifier = notify.Notifier(self.root, config=cfg, now_fn=lambda: now[0], disk_usage_fn=disk)
        notifier.send = lambda *a, **k: sent.append((a, k))
        first = notifier.patrol()
        self.assertEqual(len(sent), 1)
        now[0] += 1
        notifier.patrol()
        self.assertEqual(len(sent), 1)
        before = json.dumps(notify.load_state(self.root), sort_keys=True)
        notifier.patrol(dry_run=True)
        self.assertEqual(before, json.dumps(notify.load_state(self.root), sort_keys=True))
        now[0] += 601
        notifier.disk_usage_fn = lambda _: 0
        recovered = notifier.patrol()
        self.assertEqual(len(recovered["recovered"]), 1)
        self.assertEqual(len(sent), 2)

    def test_vpn_global_baseline_and_antiflap(self):
        cfg = notify.load_config(self.root)
        cfg["vpn"].update(enabled=True, fail_threshold=3, global_v4_targets=["v4:443"], global_v6_targets=["v6:443"], cn_v4_targets=["cn:443"], cn_v6_targets=["cn6:443"], check_warp=False)
        probes = {"v4": True, "v6": True, "cn": False, "cn6": True}
        calls = []
        def probe(host, _port, _timeout): return probes.get(host, False)
        def http(url, **kwargs): calls.append((kwargs.get("method", "GET"), url)); return 200, {"result": []}
        notifier = notify.Notifier(self.root, config=cfg, tcp_probe=probe, http_request=http)
        self.assertEqual(notifier.vpn_check(), [])
        self.assertEqual(notifier.vpn_check(), [])
        self.assertTrue(any(x.key == "vpn.v4_blocked" for x in notifier.vpn_check()))
        probes["v4"] = False
        findings = notifier.vpn_check()
        self.assertIn("vpn.global_v4_down", {x.key for x in findings})
        self.assertFalse(any(method == "DELETE" for method, _ in calls))

    def test_ssh_filters_and_fail_open(self):
        cfg = notify.load_config(self.root)
        cfg.update(enabled=True)
        cfg["ssh_login"].update(enabled=True, ignore_tailscale=True, ignore_whitelist=True, always_alert_root=True)
        whitelist = self.root / "srv/ops/source-whitelist.conf"
        whitelist.parent.mkdir(parents=True)
        whitelist.write_text("203.0.113.0/24\n")
        sent = []
        notifier = notify.Notifier(self.root, config=cfg)
        notifier.send = lambda *a, **k: sent.append(1)
        self.assertEqual(notifier.ssh_event({"PAM_TYPE": "close_session", "PAM_RHOST": "198.51.100.2"}), 0)
        self.assertEqual(notifier.ssh_event({"PAM_TYPE": "open_session", "PAM_USER": "u", "PAM_RHOST": "127.0.0.1"}), 0)
        self.assertEqual(notifier.ssh_event({"PAM_TYPE": "open_session", "PAM_USER": "u", "PAM_RHOST": "100.64.1.2"}), 0)
        self.assertEqual(notifier.ssh_event({"PAM_TYPE": "open_session", "PAM_USER": "u", "PAM_RHOST": "203.0.113.42"}), 0)
        self.assertEqual(notifier.ssh_event({"PAM_TYPE": "open_session", "PAM_USER": "root", "PAM_RHOST": "203.0.113.42"}), 0)
        self.assertEqual(len(sent), 1)
        broken = notify.Notifier(self.root, config=cfg, send=mock.Mock(side_effect=RuntimeError("down")))
        self.assertEqual(broken.ssh_event({"PAM_TYPE": "open_session", "PAM_USER": "u", "PAM_RHOST": "198.51.100.2"}), 0)

    def test_ssh_event_includes_user_source_service_and_separate_host(self):
        cfg = notify.load_config(self.root)
        cfg.update(enabled=True, host_label="Rak-US-4837")
        cfg["ssh_login"]["enabled"] = True
        cfg["channels"]["webhook"].update(enabled=True, url="http://127.0.0.1:18080/v1/notify")
        calls = []

        def http(url, **kwargs):
            calls.append((url, kwargs))
            return 200, b"{}"

        notifier = notify.Notifier(self.root, config=cfg, http_request=http)
        self.assertEqual(
            notifier.ssh_event({
                "PAM_TYPE": "open_session",
                "PAM_USER": "zayn",
                "PAM_RHOST": "203.0.113.8",
                "PAM_SERVICE": "sshd-custom",
            }),
            0,
        )

        self.assertEqual(len(calls), 1)
        payload = calls[0][1]["data"]
        self.assertEqual(payload["host"], "Rak-US-4837")
        self.assertEqual(payload["title"], "SSH Login (Rak-US-4837)")
        self.assertEqual(payload["body"], "User: zayn\nSource IP: 203.0.113.8\nService: sshd-custom")

    def test_shell_hook_lifecycle_and_rollback(self):
        result = subprocess.run(["bash", str(ROOT / "vpskit.sh"), "--notify", "init-config", "--root", str(self.root)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        result = subprocess.run(["bash", str(ROOT / "vpskit.sh"), "--notify", "ssh-hook-on", "--root", str(self.root)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        hook = self.root / "usr/local/libexec/vpskit-ssh-notify"
        pam = self.root / "etc/pam.d/sshd"
        self.assertEqual(stat.S_IMODE(hook.stat().st_mode), 0o755)
        self.assertIn("--root", hook.read_text())
        self.assertEqual(subprocess.run(["bash", str(ROOT / "vpskit.sh"), "--notify", "rollback", "--yes", "--root", str(self.root)], capture_output=True).returncode, 0)
        self.assertFalse(hook.exists())
        self.assertFalse("vpskit-ssh-notify" in pam.read_text() if pam.exists() else False)

    def test_refresh_units_wrapper_places_root_before_subcommand_and_audit_warns(self):
        notify.main(["--root", str(self.root), "init-config"])
        cfg = notify.load_config(self.root)
        cfg["ssh_login"]["enabled"] = True
        notify.save_config(self.root, cfg)
        paths = notify.refresh_installed_units(self.root, ROOT)
        hook = self.root / "usr/local/libexec/vpskit-ssh-notify"
        self.assertIn(hook, paths)
        self.assertIn("vpskit_notify.py" + " --root " + str(self.root) + " ssh-event", hook.read_text())
        config = self.root / "etc/vpskit/notify.json"
        config.chmod(0o644)
        state = notify.load_state(self.root)
        state["vpn"]["downgraded"] = True
        notify.save_state(self.root, state)
        audit = notify.audit(self.root)
        self.assertFalse(audit["config_mode_0600"])
        self.assertIn("Cloudflare DNS is currently downgraded", audit["warnings"])

    def test_cloudflare_records_are_saved_before_delete_failure(self):
        cfg = notify.load_config(self.root)
        cfg["vpn"].update(enabled=True, fail_threshold=3, global_v4_targets=["v4:443"], global_v6_targets=["v6:443"], cn_v4_targets=["cn:443"], cn_v6_targets=["cn6:443"], check_warp=False)
        cfg["vpn"]["cf_failover"].update(enabled=True, api_token="token", zone_id="zone", record_name="example.test")
        probes = {"v4": True, "v6": True, "cn": False, "cn6": True}
        deleted = []
        def probe(host, _port, _timeout): return probes[host]
        def request(url, **kwargs):
            method = kwargs.get("method", "GET")
            if method == "GET":
                return 200, {"result": [{"id": "one", "type": "A", "name": "example.test", "content": "192.0.2.1"}, {"id": "two", "type": "A", "name": "example.test", "content": "192.0.2.2"}]}
            if method == "DELETE":
                deleted.append(url)
                if len(deleted) == 2: raise RuntimeError("delete failed")
            return 200, {"result": True}
        notifier = notify.Notifier(self.root, config=cfg, tcp_probe=probe, http_request=request)
        notifier.vpn_check(); notifier.vpn_check(); findings = notifier.vpn_check()
        saved = notify.load_state(self.root)["vpn"]["saved_cf_a_records"]
        self.assertEqual(len(saved), 2)
        self.assertIn("vpn.cf_failover_error", {item.key for item in findings})

    def test_vpn_restore_skips_existing_records_and_clears_downgrade(self):
        cfg = notify.load_config(self.root)
        cfg["vpn"]["cf_failover"].update(enabled=True, zone_id="zone", record_name="example.test")
        state = notify.load_state(self.root)
        state["vpn"].update(downgraded=True, saved_cf_a_records=[{"id": "one", "type": "A", "name": "example.test", "content": "192.0.2.1", "ttl": 120, "proxied": False}])
        posts = []
        def request(url, **kwargs):
            if kwargs.get("method") == "POST": posts.append(url)
            return 200, {"result": [{"id": "existing"}]} if kwargs.get("method") == "GET" else {"result": True}
        notifier = notify.Notifier(self.root, config=cfg, state=state, http_request=request)
        self.assertTrue(notifier._restore_cf_records(cfg["vpn"]["cf_failover"], state["vpn"]))
        self.assertEqual(posts, [])
        self.assertFalse(state["vpn"]["downgraded"])

    def test_stage_two_warp_restart_obeys_cooldown_and_hourly_cap(self):
        cfg = notify.load_config(self.root)
        cfg["vpn"].update(enabled=True, global_v4_targets=["v4:443"], global_v6_targets=["v6:443"], cn_v4_targets=["cn:443"], cn_v6_targets=["cn6:443"], check_warp=False, warp_restart_cooldown_min=15, warp_max_restarts_per_hour=1)
        probes = {"v4": True, "v6": True, "cn": True, "cn6": False}
        commands = []
        now = [10000.0]
        def probe(host, _port, _timeout): return probes[host]
        def run(*args, **_):
            commands.append(args)
            if args[:3] == ("docker", "restart", "warp"): return subprocess.CompletedProcess(args, 0, "warp\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        notifier = notify.Notifier(self.root, config=cfg, now_fn=lambda: now[0], tcp_probe=probe, run_cmd=run)
        for _ in range(3): notifier.vpn_check()
        self.assertEqual(sum(1 for call in commands if call[:3] == ("docker", "restart", "warp")), 1)
        now[0] += 60
        for _ in range(3): notifier.vpn_check()
        self.assertEqual(sum(1 for call in commands if call[:3] == ("docker", "restart", "warp")), 1)


if __name__ == "__main__":
    unittest.main()
