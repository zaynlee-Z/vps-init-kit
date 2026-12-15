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
        for proto, v in (("ip", 4), ("ip6", 6)):
            self.assertIn(f"ct state new fib daddr type local tcp dport @ssh_ports {proto} saddr @source_exempt_ssh_v{v} return",
                          nft.partition("chain prerouting")[0])
        self.assertNotIn("source_exempt_ssh", nft.partition("chain prerouting")[2])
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
        def changed_ssh(*args, **options):
            if args == ("ss", "-tlnp"):
                return 'LISTEN 0 128 0.0.0.0:22222 0.0.0.0:* users:(("sshd",pid=42,fd=4))\n'
            if args == ("sshd", "-T"):
                return "port 22\n"
            return command(*args, **options)

        with (patch.object(runtime, "run", side_effect=changed_ssh), patch.object(runtime, "nft") as nft,
              patch.object(runtime, "table_exists", return_value=True), patch("builtins.print")):
            self.edge.init_from_srv(web_override=[("ens7", "192.0.2.4")])
            self.assertTrue(policy.read_json(e.state / "migration.json")["web_pending"])
            self.assertIn("admin_tcp", e.paths.nft.read_text())
            self.assertEqual(policy.read_json(e.topology)["ssh_tcp"], [22222])
            self.assertEqual(policy.read_json(self.edge.topology)["ssh_tcp"], [22222])
            self.assertIn(policy.nft_set("ssh_ports", "inet_service", [22222]), e.paths.nft.read_text())
            self.assertTrue(any("add element inet vpskit_edge ssh_ports { 22222 }" in call.args[0]
                                for call in nft.call_args_list))
            self.assertNotRegex(str(nft.call_args_list), r"delete table|flush table")
            jail = e.etc / "fail2ban/jail.d/99-vpskit-edge.local"
            self.assertNotIn("npmplus", jail.read_text())
            logs = self.root / "srv/logs/npmplus"
            logs.mkdir(parents=True, exist_ok=True)
            for name in ("access.log", "error.log"):
                (logs / name).touch()
            self.edge.migrate(True)
            self.assertFalse(policy.read_json(e.state / "migration.json")["web_pending"])
            self.assertIn("npmplus-guard", jail.read_text())
            self.edge.upgrade_runtime()
            self.assertFalse((e.state / "legacy-overlay").exists())
            self.assertEqual(policy.read_json(e.state / "backup-manifest.json")["schema_version"], 2)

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
