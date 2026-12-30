"""Offline Host-Guard integration, policy boundaries and additive profile changes."""
import configparser
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import edge_cli
import edge_policy as policy
import edge_runtime as runtime
import guard_engine as guard
import host_manifest as host
import live_inbound
import srv_restore


class GuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(PATH=f"{self.root}:{os.environ['PATH']}", VPSKIT_HOST_ROOT=tmp.name,
                        VPSKIT_LOG_FILE=tmp.name + "/log", PYTHONDONTWRITEBYTECODE="1",
                        OS_RELEASE_FILE=tmp.name + "/release", VPSKIT_TEST_TTY="true")
        (self.root / "release").write_text("ID=debian\nVERSION_ID=13\n")
        for name in ("docker", "nginx", "npmplus", "shield"):
            self.stub(name, 'echo "$0 $*" >> "$VPSKIT_HOST_ROOT/forbidden"; exit 97')
        self.stub("ip", "echo '[]'")
        self.stub("ss", ":")
        self.stub("who", ":")
        self.stub("journalctl", ":")
        self.declare()

    def stub(self, name, script):
        p = self.root / name
        p.write_text("#!/bin/sh\n" + script + "\n")
        p.chmod(0o700)

    def declare(self, profile="guard-only", **options):
        host.write_manifest(self.root, host.expand_profile(profile, **options))
        self.edge = runtime.Edge(self.root)

    def cli(self, *args):
        with patch("builtins.print"):
            edge_cli.main([*args, "--root", str(self.root)])

    def shell(self, *args, script='main "$@"', answer="", ok=True):
        prelude = r"""
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
require_root() { :; }
detect_virt() { :; }
prompt_input() { local line; read -r line || line=0; printf -v "$3" '%s' "${line:-$2}"; }
"""
        cmd = ["bash", "-c", prelude + script, "guard-test", *args]
        if args[:1] == ("--live",):
            # The monitor only accepts the interactive quit key on a terminal.
            cmd = ["script", "-qec", shlex.join(cmd), "/dev/null"]
        proc = subprocess.run(cmd,
                              cwd=ROOT, input=answer, text=True, env=self.env, capture_output=True, timeout=15)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode == 0, ok, out)
        return out

    def init(self):
        self.cli("--edge-init", "--wan", "ens7")

    def no_web(self):
        for name in ("srv", "forbidden", "etc/vpskit-shield"):
            self.assertFalse((self.root / name).exists(), name)
        for p in self.root.rglob("*"):
            if p.parent != self.root:
                self.assertNotRegex(p.name, r"npmplus|nginx|Country.mmdb|shield")

    def logs(self):
        (self.root / "var/log").mkdir(parents=True, exist_ok=True)
        (self.root / "var/log/fail2ban.log").touch()
        (self.root / "etc/resolv.conf").write_text("nameserver 9.9.9.9\n")

    def test_cli_isolation(self):
        self.logs()
        for args in (("--edge-render", "--wan", "ens7"), ("--edge-init", "--wan", "ens7"),
                     ("--edge-upgrade",), ("--upgrade",), ("--edge-audit",), ("--edge-restore",),
                     ("--sync-whitelist",), ("--sync-drop",), ("--edge-migrate", "--commit"),
                     ("--edge-ticket", "ban", "ssh", "8.8.8.8", "600"), ("--edge-bans",),
                     ("--edge-diagnose", "8.8.8.8"), ("--edge-anomalies", "--json"),
                     ("--bl", "auto", "--dry-run"), ("--bans",), ("--unban", "8.8.8.8"),
                     ("--audit",), ("--live", "all"), ("--edge-rollback",), ("--edge-rollback", "--finish")):
            with self.subTest(args=args):
                out = self.shell(*args, answer="q\n")
                self.assertNotRegex(out, r"/srv|nginx|npmplus|Country.mmdb|Shield")
                self.no_web()
        for cmd in ("--geo", "--site"):
            self.assertIn("当前主机未启用 Web-Edge / GeoIP，未修改任何文件", self.shell(cmd, "list", ok=False))
        self.no_web()

    def test_stack_commands_require_srv_before_dispatch(self):
        script = '''
srv_stacks_command() { echo "unexpected /srv dispatch" >&2; return 97; }
main "$@"
'''
        for profile in ("guard-only", "bootstrap-only"):
            self.declare(profile)
            for args in (("list",), ("plan",), ("add", "01-npmplus")):
                with self.subTest(profile=profile, args=args):
                    out = self.shell("--stacks", *args, script=script, ok=False)
                    self.assertIn("当前模式未启用 /srv", out)
                    self.assertNotIn("unexpected /srv dispatch", out)
        self.no_web()

    def test_plan_render_and_overlay(self):
        self.init()
        e = self.edge
        self.assertIsNone(e.paths.web)
        self.assertIsNone(e.paths.geoip)
        self.assertEqual(e.plan.jails, guard.HOST_JAILS)
        self.assertEqual(e.plan.ban_kinds, ("ssh", "portscan", "recidive"))
        self.assertEqual(len(e.plan.timers), 3)
        self.assertEqual(set(e.conf()), {"schema_version", "wan", "ssh_tcp", "features", "protected"})
        with self.assertRaises(ValueError):
            guard.GuardConfig(dict(e.conf(), wan=['"']))
        nft = e.paths.nft.read_text()
        self.assertEqual(nft.count("table inet vpskit_edge"), 1)
        self.assertNotRegex(nft, r"admin_tcp|ban_web|f2b_(guard|proxy|scan)|exempt_web|policy_revision")
        self.assertEqual(set(re.findall(r"(?m)^    set (\w+)", nft)), {
            "wan_ifaces", "ssh_ports", *(f"{prefix}_v{v}" for prefix in
            ("source_exempt_ssh", "drop", "manual_block", "f2b_ssh", "f2b_portscan", "f2b_recidive") for v in (4, 6))})
        prerouting = nft.partition("chain prerouting")[2]
        for proto, v in (("ip", 4), ("ip6", 6)):
            rule = f"fib daddr type local tcp dport @ssh_ports {proto} saddr @source_exempt_ssh_v{v} return"
            self.assertIn(rule, prerouting)
            self.assertLess(prerouting.index(rule), prerouting.index("ct state !="))
        jail = e.etc / "fail2ban/jail.d/99-vpskit-edge.local"
        ini = configparser.RawConfigParser()
        ini.read(jail)
        self.assertEqual(tuple(ini.sections()), guard.HOST_JAILS)
        self.assertNotIn("/srv", jail.read_text())
        for path in e.plan.units(e.etc):
            self.assertNotIn("docker.service", path.read_text())
        self.no_web()

    def test_static_rescue_before_drop_and_no_web_grant(self):
        self.init()
        self.cli("--wl", "add", "203.0.113.8", "--exempt")
        e = self.edge
        self.assertIn("target=ssh", e.whitelist_text())
        self.assertEqual(policy.memberships(policy.whitelist(e.whitelist_text()), {}, time.time())[:3],
                         ([], [], ["203.0.113.8/32"]))
        policy.atomic(e.state / "drop-status.json", {"active": {"4": {"networks": ["8.8.0.0/16"]}}})
        with (patch.object(runtime, "table_exists", return_value=False), patch.object(runtime, "nft") as nft,
              patch.object(runtime, "run", return_value=""), patch.dict(os.environ, SSH_CONNECTION="8.8.8.8 1234 1.1.1.1 22")):
            e.restore()
        batch = nft.call_args.args[0]
        self.assertLess(batch.index("add element inet vpskit_edge source_exempt_ssh_v4"), batch.index("add element inet vpskit_edge drop_v4"))
        self.assertIn("8.8.8.8/32", batch)
        self.assertIn("203.0.113.8/32", batch)
        self.assertEqual(nft.call_args.kwargs["state"], e.state)
        self.no_web()

    def test_early_restore_and_replay_tolerate_missing_resolver(self):
        self.init()
        e = self.edge
        (e.state / "enabled").touch()
        policy.atomic(e.state / "tickets.json", {"ssh/8.8.8.8": -1})
        self.assertFalse((e.etc / "resolv.conf").exists())
        with (patch.object(runtime, "table_exists", return_value=True), patch.object(runtime, "nft") as nft,
              patch.object(runtime, "run", side_effect=lambda *args, **kwargs: "[]" if args[:2] == ("ip", "-j") else "")):
            e.restore()
            e.replay_legacy(resolve_ddns=False)
        self.assertGreaterEqual(nft.call_count, 2)
        self.no_web()

    def test_failed_topology_preflight_preserves_boot_snapshot(self):
        self.init()
        e = self.edge
        policy.atomic(e.state / "enabled", "1")
        original = (e.topology.read_bytes(), e.paths.nft.read_bytes())
        with patch.object(runtime.Edge, "_preflight_upgrade", side_effect=RuntimeError("preflight failed")):
            with self.assertRaisesRegex(RuntimeError, "preflight failed"):
                self.cli("--edge-init", "--wan", "ens8")
        self.assertEqual((e.topology.read_bytes(), e.paths.nft.read_bytes()), original)
        with self.assertRaisesRegex(ValueError, "运行中"):
            self.cli("--edge-init", "--wan", "ens8", "--no-units")
        self.cli("--edge-init", "--wan", "ens8")
        self.assertEqual(e.conf()["wan"], ["ens8"])
        self.assertEqual(e.paths.nft.read_text(), policy.firewall(e.conf(), plan=e.plan))
        self.no_web()

    def test_v2_restore_original_and_integrity(self):
        path = self.root / "etc/fail2ban/action.d/vpskit-edge.conf"
        path.parent.mkdir(parents=True)
        path.write_text("prior action")
        self.init()
        self.cli("--edge-upgrade")
        m = policy.read_json(self.edge.state / "backup-manifest.json")
        self.assertEqual(m["schema_version"], 2)
        entry = m["files"]["/etc/fail2ban/action.d/vpskit-edge.conf"]
        self.assertEqual(entry["sha256"], policy.sha(b"prior action"))
        self.assertTrue(entry["exists"])
        self.cli("--edge-rollback")
        self.assertEqual(path.read_text(), "prior action")
        self.assertFalse((self.root / "etc/fail2ban/jail.d/99-vpskit-edge.local").exists())
        self.cli("--edge-rollback", "--finish")
        self.assertFalse((self.edge.state / "rollback.json").exists())

    def test_force_rollback_with_missing_or_corrupt_manifest(self):
        for backend, damage, profile in (("ufw", None, "guard-only"), ("firewalld", "{", "guard-only"),
                                         ("ufw", '{"schema_version":2,"files":[]}', "no-panel")):
            with self.subTest(backend=backend, manifest=damage, profile=profile):
                (self.root / "etc/os-release").write_text(
                    "ID=rocky\n" if backend == "firewalld" else "ID=debian\n")
                self.declare(profile, guard_layout="standalone")
                edge = self.edge
                edge.paths.prepare()
                (edge.state / "enabled").touch()
                policy.atomic(edge.state / "tickets.json", {"ssh/8.8.8.8": -1})
                policy.atomic(edge.state / "handoff.json", [{"kind": "ssh", "ip": "8.8.8.8", "expiry": -1}])
                manifest = edge.state / "backup-manifest.json"
                if damage is not None:
                    policy.atomic(manifest, damage)
                with (patch.object(edge_cli, "Edge", return_value=edge),
                      patch.object(runtime, "table_exists", return_value=False),
                      patch.object(runtime, "run", return_value="") as command, patch("builtins.print") as out):
                    with self.assertRaises((OSError, ValueError)):
                        edge_cli.main(["--edge-rollback"])
                    command.assert_not_called()
                    edge_cli.main(["--edge-rollback", "--force"])
                for timer in edge.plan.timers:
                    command.assert_any_call("systemctl", "disable", "--now", timer)
                command.assert_any_call("systemctl", "disable", "--now", guard.SERVICE)
                command.assert_called_with("nft", "destroy", "table", "inet", "vpskit_edge")
                self.assertIn("--edge-init", str(out.call_args_list))
                for name in ("enabled", "rollback.json", "tickets.json", "handoff.json", "backup-manifest.json"):
                    self.assertFalse((edge.state / name).exists(), name)
        out = self.shell(script='vpskit_load_capabilities; edge_cli() { echo "$*"; }; guard_backup_menu',
                         answer="6\nFORCE\n")
        self.assertIn("--edge-rollback --force", out)

    def test_force_rollback_clears_both_ticket_sources_on_each_backend(self):
        for backend, os_id in (("ufw", "debian"), ("firewalld", "rocky")):
            with self.subTest(backend=backend):
                (self.root / "etc/os-release").write_text(f"ID={os_id}\n")
                self.declare()
                self.assertEqual(self.edge.plan.firewall_backend, backend)
                self.init()
                policy.atomic(self.edge.state / "tickets.json", {"ssh/8.8.8.8": -1})
                policy.atomic(self.edge.state / "handoff.json", [{"kind": "ssh", "ip": "8.8.8.8", "expiry": -1}])
                self.cli("--edge-rollback", "--force")
                for name in ("tickets.json", "handoff.json"):
                    self.assertFalse((self.edge.state / name).exists())

    def test_replay_checks_protection_and_current_ssh_for_live_and_handoff_tickets(self):
        self.init()
        self.logs()
        edge = self.edge
        self.cli("--wl", "add", "45.44.40.0/24", "--exempt")
        self.cli("--wl", "add", "2606:4700:44::8")
        rows = [{"kind": "ssh", "ip": addr, "expiry": -1}
                for addr in ("9.9.9.9", "45.44.40.8", "45.44.41.8", "45.44.42.8")]
        policy.atomic(edge.state / "handoff.json", rows)
        policy.atomic(edge.state / "tickets.json", {"ssh/2606:4700:44::8": -1, "ssh/100.64.0.1": -1})
        with (patch.object(runtime, "run", side_effect=lambda *args: "[]" if args[0] == "ip" else ""),
              patch.object(runtime, "nft") as nft,
              patch.dict(os.environ, SSH_CONNECTION="45.44.41.8 30000 1.1.1.1 22")):
            edge.replay_legacy()
            edge.write_ticket("ssh", "45.44.40.8", {}, int(time.time()))
        adds = [line for call in nft.call_args_list for line in call.args[0].splitlines()
                if line.startswith("add element")]
        self.assertEqual(adds, ["add element inet vpskit_edge f2b_ssh_v4 { 45.44.42.8 }"])

    def test_restore_replays_tickets_without_dns_on_new_and_existing_tables(self):
        self.init()
        self.logs()
        edge = self.edge
        self.cli("--wl", "add", "45.44.40.0/24", "--exempt")
        for name in ("fresh.example.net", "stale.example.net", "uncached.example.net"):
            self.cli("--wl", "add", name)
        now = time.time()
        valid_cache = {
            "fresh.example.net": {"time": now - 10, "answers": ["45.44.41.8/32", "malformed"]},
            "stale.example.net": {"time": now - 86400, "answers": ["45.44.42.8/32"]},
        }
        handoff = ["45.44.40.8", "45.44.41.8", "45.44.42.8", "9.9.9.9"]
        policy.atomic(edge.state / "handoff.json", [dict(kind="ssh", ip=addr, expiry=-1) for addr in handoff])
        policy.atomic(edge.state / "tickets.json", {"ssh/45.44.43.8": {"fail2ban": -1}, "ssh/100.64.0.1": -1})
        for exists, cache in ((False, valid_cache), (True, valid_cache), (False, "{invalid")):
            with self.subTest(existing_table=exists, valid_cache=isinstance(cache, dict)):
                policy.atomic(edge.state / "ddns.json", cache)
                marker = edge.state / "enabled"
                marker.unlink(missing_ok=True)
                if exists:
                    marker.touch()
                with (patch.object(runtime, "table_exists", return_value=exists),
                      patch.object(runtime, "run", side_effect=lambda *args: "[]" if args[0] == "ip" else ""),
                      patch.object(runtime, "nft") as nft,
                      patch.object(policy.subprocess, "run", side_effect=AssertionError("DNS query during restore")) as external):
                    edge.restore()
                external.assert_not_called()
                self.assertTrue(marker.is_file())
                self.assertFalse((edge.state / "restoring").exists())
                adds = {addr for call in nft.call_args_list
                        for addr in re.findall(r"^add element inet vpskit_edge f2b_ssh_v4 \{ (\S+) \}",
                                               call.args[0], re.MULTILINE)}
                expected = {"45.44.42.8", "45.44.43.8"}
                if cache != valid_cache:
                    expected.update(("45.44.40.8", "45.44.41.8"))
                self.assertEqual(adds, expected)

    def test_logging_and_kernel_audit(self):
        self.init()
        e = self.edge
        policy.atomic(e.state / "migration.json", {"phase": "active"})
        policy.atomic(e.state / "enabled", "1")
        with (patch.object(runtime, "table_exists", return_value=True),
              patch.object(runtime, "run", return_value="Status: active\nLogging: off") as command):
            with self.assertRaisesRegex(ValueError, "logging off"):
                e.audit()
            guard.check_logging(e.plan, command, enable=True)
            command.assert_called_with("ufw", "logging", "low")
            command.reset_mock()
            command.return_value = "Status: active\nLogging: on (high)\nvpskit-edge"
            with patch.object(e, "kernel_sets", return_value=set(re.findall(r"(?m)^    set (\w+)", e.paths.nft.read_text()))):
                e.audit()
            command.assert_any_call("journalctl", "-k", "-n", "1", "--no-pager")
            self.assertNotIn("logging', 'low", str(command.mock_calls))
            self.assertNotRegex(str(command.mock_calls), r"docker|nginx|npmplus|shield")
        self.no_web()

    def test_auto_host_evidence_and_protection(self):
        self.init()
        self.logs()
        self.cli("--wl", "add", "8.8.4.4", "--exempt")
        e = self.edge
        peers = ["8.8.4.4", "9.9.9.9", "100.64.1.1", "127.0.0.1", "172.22.1.1", "1.1.1.1",
                 "45.44.43.1", "45.44.43.2", "45.44.43.3", "45.44.43.4", "4.3.2.1", "7.7.7.7"]
        def command(*args):
            if args[0] == "ip":
                if "address" in args:
                    return '[{"ifname":"ens7","addr_info":[{"local":"7.7.7.7"}]}]'
                return '[{"gateway":"4.3.2.1"}]'
            if args[0] == "journalctl":
                if "--lines=+1" in args:
                    return "1000000000.000000 host systemd[1]: boot"
                if "-k" in args:
                    return "\n".join(f"[UFW BLOCK] IN=eth0 SRC={a} DST=1.2.3.4 PROTO=TCP DPT=23" for a in peers)
                return "Accepted publickey for owner from 45.44.43.1 port 2222 ssh2"
            return ""
        with (patch.object(runtime, "run", side_effect=command), patch("builtins.print"),
              patch.dict(os.environ, SSH_CONNECTION="1.1.1.1 1000 1.2.3.4 22"),
              patch.object(runtime, "discover_npm_logs", side_effect=AssertionError)):
            added = e.bl_auto(dry_run=True)
            self.assertEqual([row.split()[0] for row in added], ["45.44.43.2", "45.44.43.3", "45.44.43.4"])
            self.assertEqual(e.evidence["npmplus"], guard.Evidence.NOT_CONFIGURED)
            e._update_auto_unbanned(sources=["45.44.43.2/32"])
            self.assertNotIn("45.44.43.2", str(e.bl_auto(dry_run=True)))
            (self.root / "var/log/fail2ban.log").unlink()
            with self.assertRaises(ValueError):
                e.bl_auto(dry_run=True)
        self.no_web()

    def test_auto_blacklist_blocks_subnet_when_journal_retention_is_too_short(self):
        self.init()
        self.logs()
        edge = self.edge
        path = edge.sources / "source-blacklist.conf"
        original = path.read_bytes()

        def command(*args):
            if args[0] == "ip":
                return "[]"
            if "--lines=+1" in args:
                return f"{time.time() - 3600:.6f} host kernel: first retained entry"
            if "-k" in args:
                return "\n".join(f"[UFW BLOCK] IN=ens7 SRC=45.44.43.{i} DST=1.1.1.1 PROTO=TCP DPT=23"
                                 for i in range(1, 5))
            return ""

        with (patch.object(runtime, "run", side_effect=command), patch("builtins.print"),
              patch.object(runtime, "nft") as nft):
            self.assertEqual(edge.bl_auto(include_ips=False), [])
            self.assertEqual(edge.evidence["ssh"], guard.Evidence.INCOMPLETE)
            nft.assert_not_called()
        self.assertEqual(path.read_bytes(), original)

    def test_backup_policy_only_and_bad_archive(self):
        self.init()
        self.cli("--wl", "add", "203.0.113.8", "--exempt")
        path = self.root / "host.tar.gz"
        self.cli("--backup-host", str(path))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with tarfile.open(path) as archive:
            self.assertEqual(set(archive.getnames()), {"etc/vpskit/host.json", *("etc/vpskit/guard/" + n for n in guard.POLICIES)})
            self.assertTrue(all(m.mode == 0o600 for m in archive))
        with tempfile.TemporaryDirectory() as other, patch("builtins.print"):
            dest = Path(other)
            guard.restore_host(dest, path)
            self.assertEqual(runtime.Edge(dest).whitelist_text(), self.edge.whitelist_text())
            self.assertFalse((dest / "var").exists())
            self.assertFalse((dest / "srv").exists())
        for name, mode in (("../host.json", 0o600), ("etc/vpskit/host.json", 0o644)):
            with tarfile.open(path, "w:gz") as tar:
                member = tarfile.TarInfo(name)
                member.mode = mode
                tar.addfile(member, BytesIO())
            with self.assertRaises(ValueError):
                guard.restore_host(self.root, path)

    def test_menu_and_profiles(self):
        manifest = self.root / "etc/vpskit/host.json"
        manifest.unlink()
        script = 'vpskit_load_capabilities; _profile_apply() { echo "apply $1"; }; guard_only_menu'
        self.assertIn("apply guard-only", self.shell(script=script))
        legacy = self.root / "srv/ops/edge-runtime"
        legacy.mkdir(parents=True)
        self.assertIn("不接管", self.shell(script=script))
        legacy.rmdir()
        self.declare("bootstrap-only")
        apply = '''
run_module_security() { exit 92; }
run_module_clean() { exit 93; }
run_module_base() { exit 94; }
run_module_docker() { echo add-docker; }
run_module_srv_stacks() { echo add-stacks; }
backup_init_session() { :; }
backup_register_target() { :; }
edge_cli() { echo "edge $*"; }
run_module_security_audit() { echo audit; }
main "$@"
'''
        self.assertIn("edge --edge-init", self.shell("--profile", "apply", "guard-only", script=apply, answer="YES\n"))
        self.assertTrue(host.resolve_host(self.root)["capabilities"]["bootstrap"])
        out = self.shell(answer="4\n0\ns\n6\n0\n")
        self.assertIn("[1] 新增防护能力", out)
        self.assertIn("[2] 更新现有防护规则", out)
        self.assertNotRegex(out, r"\[s\]|\[6\]|/srv")
        self.init()
        self.cli("--wl", "add", "203.0.113.8", "--exempt")
        e = runtime.Edge(self.root)
        policy.atomic(e.state / "tickets.json", {"ssh/8.8.8.8": -1})
        previous = e.paths.nft.read_text()
        out = self.shell("--profile", "apply", "no-panel", "--stacks", "01-npmplus", script=apply, answer="YES\n")
        self.assertIn("add-docker", out)
        self.assertIn("add-stacks", out)
        self.assertEqual(host.resolve_host(self.root)["guard_layout"], "standalone")
        mixed = runtime.Edge(self.root)
        with patch.object(runtime, "run", return_value=""):
            self.cli("--edge-init", "--web", "ens7=192.0.2.11")
        self.assertEqual(mixed.state, e.state)
        self.assertEqual(mixed.sources, e.sources)
        self.assertIn("target=ssh", mixed.whitelist_text())
        self.assertEqual(policy.memberships(policy.whitelist(mixed.whitelist_text()), {}, 0, "172.22.0.1")[0], [])
        self.assertEqual(policy.read_json(e.state / "tickets.json"), {"ssh/8.8.8.8": -1})
        self.assertTrue((self.root / "srv/ops/edge.json").exists())
        self.assertFalse((self.root / "srv/ops/source-whitelist.conf").exists())
        delta = guard.online_delta(e.paths.nft.read_text(), set(re.findall(r"(?m)^    set (\w+)", previous)))
        self.assertIn("add set inet vpskit_edge admin_tcp", delta)
        self.assertNotRegex(delta, "delete table|flush table|flush set inet vpskit_edge (drop|f2b)")
        self.declare("full")
        self.assertEqual(self.edge.state, e.state)
        self.assertTrue(self.edge.plan.shield)

    def test_probe_failure_and_live_sources(self):
        def probe(*args, data=""):
            if "destroy element" in data:
                raise RuntimeError()
            return '{"nftables":[]}'
        self.assertEqual([key for key, value in guard.probe_nft_features(probe).items() if not value], ["destroy element"])
        with patch.object(live_inbound, "_running_docker_containers", side_effect=AssertionError):
            sources, _ = live_inbound.discover_sources(["ssh", "npm", "sui", "fw", "f2b"], root=self.root,
                                                       which_fn=lambda tool: tool != "docker")
        self.assertEqual([s.name for s in sources], ["ssh", "fw", "f2b"])
        self.no_web()

    def test_ssh_sync_updates_live_set_and_boot_files_and_recovers_from_nft_failure(self):
        self.init()
        edge = self.edge
        (edge.state / "enabled").touch()
        before = edge.paths.nft.read_text()
        with patch.object(runtime, "nft") as nft:
            edge.sync_ssh_ports([22224, 22222, 22222])
        batch = ("flush set inet vpskit_edge ssh_ports\n"
                 "add element inet vpskit_edge ssh_ports { 22222, 22224 }\n")
        self.assertEqual(len(nft.call_args_list), 2)
        self.assertEqual(nft.call_args_list[0].args, (batch,))
        self.assertTrue(nft.call_args_list[0].kwargs["check"])
        self.assertEqual(nft.call_args_list[1].args, (batch,))
        self.assertFalse(nft.call_args_list[1].kwargs["check"])
        self.assertEqual(edge.conf()["ssh_tcp"], [22222, 22224])
        self.assertEqual(edge.paths.nft.read_text(),
                         before.replace(policy.nft_set("ssh_ports", "inet_service", [22]),
                                        policy.nft_set("ssh_ports", "inet_service", [22222, 22224])))

        files = {path: path.read_bytes() for path in (edge.topology, edge.paths.nft)}
        with patch.object(runtime, "nft", side_effect=[None, RuntimeError("nft publication failed")]):
            with self.assertRaisesRegex(RuntimeError, "publication failed"):
                edge.sync_ssh_ports([22225])
        self.assertEqual({path: path.read_bytes() for path in files}, files)

        self.cli("--edge-sync-ssh", "22226")
        self.assertEqual(edge.conf()["ssh_tcp"], [22226])
        menu = self.shell(script=r'''
prompt_confirm_yes() { :; }
edge_cli() { echo "menu invoked $*"; }
_edge_menu_upgrade_and_sync
''', answer="5\n0\n")
        self.assertIn("menu invoked --edge-sync-ssh", menu)

    def test_online_publish_and_add_web_before_container_start(self):
        self.logs()
        self.init()
        e = self.edge
        rules = e.paths.nft.read_text()
        log = []
        sets = set(re.findall(r"(?m)^    set (\w+)", rules))

        def command(*args, data="", **options):
            log.append(args)
            if args[:2] == ("nft", "-j"):
                if "set" in args:
                    return '{"nftables":[{"set":{"elem":[]}}]}'
                return json.dumps({"nftables": [{"set": {"name": n}} for n in sets]})
            if args[0] == "ip":
                return "[]"
            if args[0] == "ufw":
                return "Status: active\nLogging: on (medium)"
            if args[-1] == "actions":
                return "vpskit-edge"
            return ""

        with (patch.object(runtime, "run", side_effect=command), patch.object(runtime, "nft") as nft,
              patch.object(runtime, "table_exists", side_effect=[False, False, True]), patch("builtins.print")):
            e.publish_guard()
            self.assertTrue((e.state / "enabled").is_file())
            self.assertEqual(policy.read_json(e.state / "migration.json")["phase"], "active")
            self.assertNotRegex(str(log), r"docker|nginx|npmplus|shield")
            self.assertIn(("systemctl", "enable", "--now", "vpskit-drop-sync.timer"), log)
            e.audit()
            self.assertTrue(nft.called)
            self.no_web()

        self.declare("no-panel", stacks=["01-npmplus"])
        srv_restore.bind_directories(self.root / "srv", ["01-npmplus"])
        for name in ("access.log", "error.log"):
            self.assertEqual((self.root / "srv/logs/npmplus" / name).stat().st_size, 0)
        container_status = "exited"

        def changed_ssh(*args, **options):
            if args == ("ss", "-tlnp"):
                return 'LISTEN 0 128 0.0.0.0:22222 0.0.0.0:* users:(("sshd",pid=42,fd=4))\n'
            if args == ("sshd", "-T"):
                return "port 22\n"
            if args[:3] == ("docker", "inspect", "--type"):
                return container_status
            return command(*args, **options)

        with (patch.object(runtime, "run", side_effect=changed_ssh), patch.object(runtime, "nft") as nft,
              patch.object(runtime, "table_exists", return_value=True), patch("builtins.print")):
            self.edge.init_from_srv(web_override=[("ens7", "192.0.2.4")])
            self.assertTrue(policy.read_json(e.state / "migration.json")["web_pending"])
            status = self.shell(script="vpskit_load_capabilities; edge_status_summary_line")
            self.assertIn("Web 待接入", status)
            self.assertNotIn("admin_tcp", e.paths.nft.read_text())
            self.assertEqual(policy.read_json(e.topology)["ssh_tcp"], [22222])
            self.assertEqual(policy.read_json(self.edge.topology)["ssh_tcp"], [22222])
            self.assertIn(policy.nft_set("ssh_ports", "inet_service", [22222]), e.paths.nft.read_text())
            self.assertTrue(any("add element inet vpskit_edge ssh_ports { 22222 }" in call.args[0]
                                for call in nft.call_args_list))
            self.assertNotRegex(str(nft.call_args_list), r"delete table|flush table")
            jail = e.etc / "fail2ban/jail.d/99-vpskit-edge.local"
            self.assertNotIn("npmplus", jail.read_text())
            with patch.object(edge_cli, "Edge", return_value=self.edge):
                for ip in ("203.0.113.8", "2001:db8::8"):
                    edge_cli.main(["--wl", "add", ip, "--exempt", "--target", "ssh"])
                # Early mixed-layout installations could have recorded a false ready state.
                policy.atomic(e.state / "migration.json", {"phase": "active", "web_pending": False})
                edge_cli.main(["--sync-whitelist"])
            self.assertIn("203.0.113.8/32", (e.etc / runtime.WHITELIST_DEFAULTS).read_text())
            self.assertIn("2001:db8::8/128", (e.etc / runtime.WHITELIST_DEFAULTS).read_text())
            for family, subnet in ((4, "203.0.113.8/32"), (6, "2001:db8::8/128")):
                self.assertTrue(any(f"add element inet vpskit_edge source_exempt_ssh_v{family} {{ {subnet}" in call.args[0]
                                    for call in nft.call_args_list))
            container_status = "running healthy"
            with self.assertRaisesRegex(ValueError, "Country.mmdb"):
                self.edge.migrate(True)
            (self.edge.ops / "Country.mmdb").write_bytes(policy.MMDB_METADATA_MARKER + b"fixture")
            container_status = "exited"
            with self.assertRaisesRegex(ValueError, "npmplus"):
                self.edge.migrate(True)
            container_status = "running healthy"
            self.edge.migrate(True)
            self.assertFalse(policy.read_json(e.state / "migration.json")["web_pending"])
            self.assertIn("admin_tcp", e.paths.nft.read_text())
            self.assertIn("npmplus-guard", jail.read_text())
            self.edge.upgrade_runtime()
            self.assertFalse((e.state / "legacy-overlay").exists())
            self.assertEqual(policy.read_json(e.state / "backup-manifest.json")["schema_version"], 2)

    def test_bans_unban_and_controlled_rollback_during_web_attachment(self):
        self.init()
        host_edge = self.edge
        sets = set(re.findall(r"(?m)^    set (\w+)", host_edge.paths.nft.read_text()))
        self.declare("no-panel", stacks=["01-npmplus"], guard_layout="standalone")
        edge = self.edge
        (edge.state / "enabled").touch()
        policy.atomic(edge.state / "migration.json", {"phase": "active", "web_pending": True})
        active = {"f2b_ssh_v4": "45.44.40.8", "f2b_portscan_v6": "2606:4700:44::8"}
        policy.atomic(edge.state / "tickets.json", {"ssh/45.44.40.8": -1, "portscan/2606:4700:44::8": -1})

        def command(*args):
            if args == ("nft", "-j", "-t", "list", "table", "inet", "vpskit_edge"):
                return json.dumps({"nftables": [{"set": {"name": name}} for name in sets]})
            if args[:3] == ("nft", "list", "set"):
                self.assertIn(args[-1], sets)
                return f"elements = {{ {active[args[-1]]} }}" if args[-1] in active else ""
            if args[:2] == ("fail2ban-client", "unban"):
                raise RuntimeError("Fail2ban stopped")
            return ""

        def nft(batch, **_kwargs):
            for name, addr in re.findall(r"destroy element inet vpskit_edge (\w+) \{ (\S+) \}", batch):
                self.assertEqual(active.pop(name), addr)

        with (patch.object(runtime, "run", side_effect=command), patch.object(runtime, "nft", side_effect=nft) as apply,
              patch.object(runtime, "table_exists", return_value=True), patch("builtins.print")):
            self.assertTrue(edge._web_policy_pending())
            self.assertEqual({(row["kind"], row["ip"]) for row in edge.bans()},
                             {("ssh", "45.44.40.8"), ("portscan", "2606:4700:44::8")})
            edge.unban("45.44.40.8")
            self.assertEqual(policy.read_json(edge.state / "tickets.json"), {"portscan/2606:4700:44::8": -1})
            edge.rollback(finish=False, force=False)
            transfer = edge.state / "rollback.json"
            self.assertEqual([row["ip"] for row in policy.read_json(transfer)["bans"]], ["2606:4700:44::8"])
            with self.assertRaisesRegex(ValueError, "存在活动封禁"):
                edge.rollback(finish=True, force=False)
            edge.unban("2606:4700:44::8")
            self.assertEqual(policy.read_json(transfer)["bans"], [])
            edge.rollback(finish=True, force=False)
            self.assertEqual(apply.call_args.args, ("delete table inet vpskit_edge",))
        self.assertFalse(active)
        self.assertFalse(transfer.exists())
        self.assertFalse((edge.state / "enabled").exists())

    def test_web_readiness_requires_mmdb_metadata_in_last_128_kib(self):
        self.declare("no-panel", stacks=["01-npmplus"], guard_layout="standalone")
        srv_restore.bind_directories(self.root / "srv", ["01-npmplus"])
        edge = self.edge
        edge.ops.mkdir(parents=True, exist_ok=True)
        database = edge.ops / "Country.mmdb"
        marker = b"\xab\xcd\xefMaxMind.com"
        with patch.object(runtime, "run", return_value="running healthy") as docker:
            for invalid in (b"", b"placeholder MaxMind.com", marker + b"\0" * (128 * 1024)):
                with self.subTest(size=len(invalid)):
                    database.write_bytes(invalid)
                    self.assertFalse(edge.web_ready())
            docker.assert_not_called()
            database.write_bytes(b"fixture data" + marker + b"\0" * (128 * 1024 - len(marker)))
            self.assertTrue(edge.web_ready())
            docker.assert_called_once()

    def test_mixed_whitelist_targets_share_canonical_source_and_edit_independently(self):
        self.init()
        self.cli("--wl", "add", "2001:0db8::1", "--exempt", "--note", "SSH rescue")
        self.declare("no-panel", stacks=["01-npmplus"])
        self.cli("--wl", "add", "2001:db8::1/128", "--exempt", "--target", "public-web")
        self.cli("--wl", "add", "2001:db8::1", "--target", "public-web", "--note", "Web")
        def records():
            return {row["target"]: row for row in policy.whitelist(self.edge.whitelist_text())}

        self.assertEqual(len(policy.whitelist(self.edge.whitelist_text())), 2)
        self.assertEqual(records()["ssh"]["note"], "SSH rescue")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.cli("--wl", "edit", "2001:db8::1", "--note", "ambiguous")
        self.cli("--wl", "edit", "2001:db8::1", "--old-target", "public-web", "--note", "edited")
        self.assertEqual(records()["public-web"]["note"], "edited")
        self.assertEqual(records()["ssh"]["scope"], "source-exempt")
        self.cli("--wl", "del", "2001:db8::1", "--target", "public-web")
        self.assertEqual(set(records()), {"ssh"})
        self.cli("--wl", "add", "2001:db8::1")
        self.cli("--wl", "del", "2001:db8::1")
        self.assertEqual(policy.whitelist(self.edge.whitelist_text()), [])
        script = '''
edge_cli() {
    if [[ "$*" == "--wl list" ]]; then
        printf '%s\n' "2001:db8::1/128 scope=source-exempt expires=- target=ssh" \
                      "2001:db8::1/128 scope=geo expires=- target=public-web"
    else
        echo "selected $*"
    fi
}
prompt_confirm() { :; }
_edge_menu_wl_del
'''
        self.assertIn("selected --wl del 2001:db8::1/128 --target public-web", self.shell(script=script, answer="2\n"))

    def test_new_host_confirmation_and_resume(self):
        (self.root / "etc/vpskit/host.json").unlink()
        script = '''
backup_init_session() { CURRENT_BACKUP_DIR="$VPSKIT_HOST_ROOT/snapshot"; mkdir -p "$CURRENT_BACKUP_DIR"; }
run_all_detections() { :; }
backup_register_target() { printf 'CREATED\\t%s\\t-\\n' "$1" >> "$CURRENT_BACKUP_DIR/manifest.tsv"; }
run_module_security() {
    echo "ssh-firewall ${GUARD_BUSINESS_PORTS[*]}"
    local marker="$VPSKIT_HOST_ROOT/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
    mkdir -p "${marker%/*}"
    backup_register_target "$marker"
    touch "$marker"
}
edge_cli() { echo "guard $*"; }
run_module_security_audit() { echo audit; }
main "$@"
'''
        args = ("--profile", "apply", "guard-only")
        out = self.shell(*args, script=script, answer="443/tcp 53/udp\n\n")
        self.assertNotIn("ssh-firewall", out)
        self.assertEqual(host.resolve_host(self.root)["mode"], "uninitialized")
        out = self.shell(*args, script=script, answer="443/tcp 53/udp\nYES\n")
        self.assertIn("ssh-firewall 443/tcp 53/udp", out)
        self.assertIn("guard --edge-init", out)
        self.assertEqual(host.resolve_host(self.root)["profile"], "guard-only")
        self.init()
        policy.atomic(self.edge.state / "migration.json", {"phase": "installing"})
        out = self.shell(script='vpskit_load_capabilities; guard_only_menu', answer="\n")
        self.assertIn("未完成 Guard 事务", out)
        self.assertNotIn("新增防护能力", out)
        self.no_web()
