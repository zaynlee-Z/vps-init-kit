"""Offline coverage for the native REALITY guard and proxy ticket plumbing."""
import fcntl
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import edge_policy
import edge_reality
import edge_runtime
import guard_engine
import host_manifest
import live_inbound


class FakeEdge:
    def __init__(self, root):
        self.root = root
        self.state = root / "state"
        self.state.mkdir()
        self.tickets = []

    def _ticket_protected(self, _config):
        return []

    def conf(self):
        return {}

    def ticket(self, op, kind, address, seconds=0, **kwargs):
        self.tickets.append((op, kind, address, seconds, kwargs.get("source")))


class RealityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.edge = FakeEdge(Path(self.tmp.name))
        self.guard = edge_reality.RealityGuard(self.edge)

    def fail_line(self, address="1.2.3.4", tag="x", port=443, now=0):
        return self.guard.handle_line(
            f"ERROR - inbound/vless[{tag}] process connection from [{address}]:{port}: "
            "TLS handshake: REALITY: processed invalid connection",
            now=now,
        )

    def test_ansi_stripping(self):
        self.assertEqual(edge_reality.parse_line("\x1b[31m" + self.fail_line_text() + "\x1b[0m")[0], "invalid")

    @staticmethod
    def fail_line_text():
        return "ERROR - inbound/vless[x] process connection from 1.2.3.4:443: TLS handshake: REALITY: processed invalid connection"

    def test_strict_handshake_matching(self):
        self.assertEqual(edge_reality.parse_line(self.fail_line_text())[0], "invalid")
        self.assertEqual(edge_reality.parse_line("TLS handshake: first record does not look like a TLS handshake from 1.2.3.4:443")[0], "invalid")
        for text in ("mux connection closed: read frame header: EOF", "connection reset by peer", "i/o timeout", "broken pipe"):
            self.assertIsNone(edge_reality.parse_line(text))

    def test_authentication_correlation(self):
        self.fail_line(now=0)
        self.guard.handle_line("INFO - inbound/vless[x] inbound connection from 1.2.3.4:443", now=10)
        self.fail_line(now=11)
        self.assertEqual(self.guard.state["1.2.3.4"]["consecutive_failures"], 2)
        self.guard.handle_line("INFO - inbound/vless[x] inbound connection from 1.2.3.4:443", now=12)
        self.guard.handle_line("INFO - inbound/vless[x] [alice] inbound connection to example.com:443", now=13)
        self.assertEqual(self.guard.state["1.2.3.4"]["consecutive_failures"], 0)
        self.assertGreater(self.guard.state["1.2.3.4"]["valid_until"], 13)

    def test_burst_coalescing(self):
        for now in (0, 1, 1.5):
            self.fail_line(now=now)
        self.assertEqual(self.guard.state["1.2.3.4"]["consecutive_failures"], 1)

    def test_three_tier_escalation_and_no_downgrade(self):
        for base in (0, 700, 1400):
            for offset in (0, 3, 6):
                self.fail_line(address="2.3.4.5", now=base + offset)
        self.assertIn(("ban", "proxy", "2.3.4.5", 600, "reality"), self.edge.tickets)
        self.assertIn(("ban", "proxy", "2.3.4.5", 3600, "reality"), self.edge.tickets)
        self.assertIn(("ban", "proxy_perm", "2.3.4.5", -1, "reality"), self.edge.tickets)
        self.assertIn(("unban", "proxy", "2.3.4.5", 0, "reality"), self.edge.tickets)

    def test_valid_session_caps_third_strike(self):
        self.guard.handle_line("INFO - inbound/vless[x] inbound connection from 2.3.4.5:443", now=0)
        self.guard.handle_line("INFO - inbound/vless[x] [alice] inbound connection to x", now=1)
        for base in (2, 702, 1402):
            for offset in (0, 3, 6):
                self.fail_line(address="2.3.4.5", now=base + offset)
        self.assertNotIn(("ban", "proxy_perm", "2.3.4.5", -1, "reality"), self.edge.tickets)
        self.assertIn(("ban", "proxy", "2.3.4.5", 3600, "reality"), self.edge.tickets)

    def test_strike_decay(self):
        edge_policy.atomic(self.edge.state / "reality-strikes.json", {"2.3.4.5": {"strike": 1, "last_strike_ts": 0}})
        for now in (86401, 86404, 86407):
            self.fail_line(address="2.3.4.5", now=now)
        self.assertEqual(self.guard.state["2.3.4.5"]["strike"], 1)

    def test_reset_race_clears_state(self):
        self.fail_line(now=0)
        self.guard.reset("1.2.3.4")
        self.assertNotIn("1.2.3.4", self.guard.strikes())
        self.fail_line(now=1)
        self.assertEqual(self.guard.state["1.2.3.4"]["consecutive_failures"], 1)

    def test_failure_holds_tickets_lock_during_ticket_apply(self):
        lock_state = []

        def checked_ticket(op, kind, address, seconds=0, **kwargs):
            with (self.edge.state / "tickets.lock").open("a") as probe:
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    lock_state.append(("unlocked", kwargs.get("tickets_locked")))
                except BlockingIOError:
                    lock_state.append(("locked", kwargs.get("tickets_locked")))

        self.edge.ticket = checked_ticket
        for ts in (0, 3, 6):
            self.fail_line(address="2.3.4.5", now=ts)
        self.assertEqual(lock_state, [("locked", True)])

    def test_proxy_ticket_and_unit_registration(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge_policy.atomic(edge.topology, {"schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22],
                                               "protected": [], "features": dict.fromkeys(guard_engine.FEATURES, True)})
            edge.offline = True
            with patch.object(edge, "_replace_elements"):
                edge.ticket("ban", "proxy", "2.3.4.5", 600, source="reality")
                edge.ticket("ban", "proxy_perm", "2.3.4.5", -1, source="reality")
                edge.ticket("ban", "proxy", "2.3.4.5", 600, source="reality")
            self.assertEqual(len(edge.bans()), 2)
            unit = root / "etc/systemd/system/vpskit-reality-guard.service"
            self.assertIn(unit, edge.plan.units(root / "etc"))

    def test_phase_p5_shell_wiring(self):
        edge_menu = (ROOT / "modules/08-edge.sh").read_text()
        proxy_menu = (ROOT / "modules/09-proxy.sh").read_text()
        readme = (ROOT / "README.md").read_text()
        self.assertIn('proxy_perm) label="proxy_perm (Reality永久封禁)"', edge_menu)
        self.assertIn('edge_cli --reality-guard "$arg"', proxy_menu)
        self.assertIn('edge_cli --cn-allow "$arg"', proxy_menu)
        self.assertIn("bash -c 'bash <(curl -fsSL", readme)
        self.assertNotIn("sudo VPSKIT_BRANCH=feat/proxy-quick-deploy bash <(", readme)

    def test_journal_commands_and_native_live_source(self):
        self.assertEqual(edge_reality.journal_command("docker")[-1], "CONTAINER_NAME=s-ui")
        self.assertEqual(edge_reality.journal_command("native")[-2:], ["-u", "s-ui.service"])
        self.guard.cursor_path.write_text("s=1")
        self.assertIn("--after-cursor", self.guard.command("docker"))
        self.assertIn("-n", self.guard.journal_commands("docker")[1])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", proxy_runtime="native"))
            (root / "etc/vpskit/proxy").mkdir(parents=True, exist_ok=True)
            (root / "etc/vpskit/proxy/instance.json").write_text('{"runtime":"native"}')
            specs, _ = live_inbound.discover_sources(["sui"], root=root, running_containers=set(), which_fn=lambda name: name == "journalctl")
            self.assertEqual(specs[0].cmd, ("journalctl", "-f", "-n", "0", "-o", "cat", "-u", "s-ui.service"))

    def test_live_inbound_proxy_core_sources_and_event_formatting(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", proxy_runtime="native", with_guard=True))
            (root / "etc/vpskit/proxy").mkdir(parents=True, exist_ok=True)
            (root / "etc/vpskit/proxy/instance.json").write_text('{"runtime":"native","config":{"firewall_mode":"cloud-sg"}}')
            selected = live_inbound.core_sources(root)
            for name in ("ssh", "sui", "reality", "f2b", "fw"):
                self.assertIn(name, selected)
            specs, _ = live_inbound.discover_sources(selected, root=root, running_containers=set(), which_fn=lambda name: name == "journalctl")
            self.assertEqual({s.name for s in specs}, {"ssh", "sui", "reality", "f2b", "fw"})

        real_ev = live_inbound.format_event("reality", "BAN kind=proxy ip=203.0.113.9 duration=600s strike=1")
        self.assertIsNotNone(real_ev)
        self.assertEqual(real_ev.peer, "203.0.113.9")
        self.assertEqual(real_ev.badge, "BAN ")
        self.assertTrue(real_ev.is_deny)

        for tag, expected in (("CN", "非CN拦截"), ("PANEL", "面板拦截"), ("BAN", "封禁拦截"), ("BL", "黑名单拦截")):
            ev = live_inbound.format_event(
                "fw",
                f"2026-12-31T00:00:00Z host kernel: VPSKIT DROP {tag} IN=ens17 SRC=198.51.100.2 PROTO=TCP DPT=443",
            )
            self.assertIsNotNone(ev)
            self.assertEqual(ev.badge, "DROP")
            self.assertIn(expected, ev.summary)
            self.assertTrue(ev.is_deny)


if __name__ == "__main__":
    unittest.main()
