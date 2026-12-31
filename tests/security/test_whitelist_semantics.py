"""Offline unit tests for P1 whitelist default 7-day TTL, host-global scope, and atomic unban."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import edge_cli
from edge_policy import atomic, carve_blacklist_text, read_json, whitelist
import edge_runtime as rt
import host_manifest


class WhitelistSemanticsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="wl-sem-test-")
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _make_edge(self, profile="guard-only", **extra):
        kwargs = dict(extra)
        if profile == "no-panel":
            kwargs.setdefault("stacks", ["01-npmplus"])
        manifest = host_manifest.expand_profile(profile, **kwargs)
        host_manifest.write_manifest(self.root, manifest)
        edge = rt.Edge(self.root)
        edge.sources.mkdir(parents=True, exist_ok=True)
        edge.state.mkdir(parents=True, exist_ok=True)
        edge.offline = True
        return edge

    def test_carve_manual_cidr_preserves_siblings(self):
        raw = "203.0.113.0/24 expires=2030-01-01T00:00:00Z # note\n"
        updated, removed, carved = carve_blacklist_text(raw, ["203.0.113.8/32"], time.time())
        self.assertFalse(removed)
        self.assertIn("203.0.113.9/32", updated)
        self.assertNotIn("203.0.113.8/32", updated)
        self.assertIn("203.0.113.0/24", carved)

    def test_host_global_grammar(self):
        self.assertEqual(whitelist("203.0.113.8 target=host-global")[0]["scope"], "host-global")
        self.assertEqual(
            whitelist("203.0.113.8 scope=source-exempt target=host-global")[0]["scope"],
            "source-exempt",
        )

    def test_legacy_target_validation(self):
        with self.assertRaises(ValueError):
            whitelist("host.example target=ssh")

    def test_default_7d_expiry_permanent_and_edit_preservation(self):
        edge = self._make_edge("proxy", with_guard=True)
        before = time.time()
        with contextlib.redirect_stdout(io.StringIO()):
            edge.wl("add", "203.0.113.10")
        rec = whitelist(edge.whitelist_text())[0]
        self.assertEqual(rec["target"], "host-global")
        self.assertIsNotNone(rec["expiry"])
        self.assertTrue(6.9 * 86400 <= rec["expiry"] - before <= 7.1 * 86400)

        with contextlib.redirect_stdout(io.StringIO()):
            edge.wl("add", "203.0.113.11", permanent=True)
        recs = {r["source"]: r for r in whitelist(edge.whitelist_text())}
        self.assertIsNone(recs["203.0.113.11/32"]["expiry"])

        # Edit without duration flag preserves existing expiry
        with contextlib.redirect_stdout(io.StringIO()):
            edge.wl("edit", "203.0.113.10", old_source="203.0.113.10", note="kept")
        recs = {r["source"]: r for r in whitelist(edge.whitelist_text())}
        self.assertEqual(recs["203.0.113.10/32"]["expiry"], rec["expiry"])
        self.assertEqual(recs["203.0.113.10/32"]["note"], "kept")

        # Edit with explicit permanent=True clears expiry
        with contextlib.redirect_stdout(io.StringIO()):
            edge.wl("edit", "203.0.113.10", old_source="203.0.113.10", permanent=True)
        recs = {r["source"]: r for r in whitelist(edge.whitelist_text())}
        self.assertIsNone(recs["203.0.113.10/32"]["expiry"])

        # Forward permanent flag through CLI parser
        with patch.object(edge_cli, "Edge", return_value=edge), contextlib.redirect_stdout(io.StringIO()):
            edge_cli.main(["--wl", "add", "203.0.113.12", "--permanent", "--root", str(self.root)])
        recs = {r["source"]: r for r in whitelist(edge.whitelist_text())}
        self.assertIsNone(recs["203.0.113.12/32"]["expiry"])

    def test_default_target_per_profile(self):
        for profile, expected_target in (
            ("proxy", "host-global"),
            ("guard-only", "ssh"),
            ("no-panel", "public-web"),
        ):
            with self.subTest(profile=profile):
                sub = tempfile.TemporaryDirectory(prefix=f"wl-prof-{profile}-")
                try:
                    root = Path(sub.name)
                    kwargs = {"stacks": ["01-npmplus"]} if profile == "no-panel" else {}
                    host_manifest.write_manifest(root, host_manifest.expand_profile(profile, **kwargs))
                    edge = rt.Edge(root)
                    edge.sources.mkdir(parents=True, exist_ok=True)
                    edge.state.mkdir(parents=True, exist_ok=True)
                    edge.offline = True
                    with contextlib.redirect_stdout(io.StringIO()):
                        edge.wl("add", "203.0.113.20")
                    rec = whitelist(edge.whitelist_text())[0]
                    self.assertEqual(rec.get("target", "public-web"), expected_target)
                finally:
                    sub.cleanup()

    def test_atomic_unban_cidr_ddns_and_no_spurious_rollback(self):
        edge = self._make_edge("proxy")
        # Initially rollback.json does NOT exist; wl add must NOT create it
        self.assertFalse((edge.state / "rollback.json").exists())
        atomic(edge.state / "tickets.json", {
            "ssh/203.0.113.5": {"fail2ban": -1},
            "ssh/203.0.113.50": {"fail2ban": -1},
            "ssh/198.51.100.10": {"fail2ban": -1},
        })
        atomic(edge.state / "handoff.json", [
            {"kind": "ssh", "ip": "203.0.113.5", "expiry": -1},
            {"kind": "ssh", "ip": "198.51.100.10", "expiry": -1},
        ])
        atomic(edge.state / "reality-strikes.json", {
            "203.0.113.5": {"strikes": 3},
            "203.0.113.50": {"strikes": 2},
            "198.51.100.10": {"strikes": 1},
        })
        (edge.sources / "source-blacklist.conf").write_text(
            "203.0.113.0/24 expires=2030-01-01T00:00:00Z # manual block\n"
            "198.51.100.10/32 expires=2030-01-01T00:00:00Z # auto-scan\n"
        )
        with contextlib.redirect_stdout(io.StringIO()):
            edge.wl("add", "203.0.113.5")
        # rollback.json must still NOT exist
        self.assertFalse((edge.state / "rollback.json").exists())
        # Target IP removed from tickets, handoff, strikes; sibling & unrelated kept
        tickets = read_json(edge.state / "tickets.json")
        self.assertNotIn("ssh/203.0.113.5", tickets)
        self.assertIn("ssh/203.0.113.50", tickets)
        self.assertIn("ssh/198.51.100.10", tickets)
        handoff_ips = {r["ip"] for r in read_json(edge.state / "handoff.json")}
        self.assertEqual(handoff_ips, {"198.51.100.10"})
        strikes = read_json(edge.state / "reality-strikes.json")
        self.assertNotIn("203.0.113.5", strikes)
        self.assertIn("203.0.113.50", strikes)
        # Blacklist carved so 203.0.113.5 is NOT re-banned on whitelist expiry, while siblings remain
        bl_text = (edge.sources / "source-blacklist.conf").read_text()
        self.assertNotIn("203.0.113.5/32", bl_text)
        self.assertIn("203.0.113.4/32", bl_text)
        self.assertIn("203.0.113.0/30", bl_text)

        # Now DDNS unban clears resolved IP across state files including rollback.json when present
        atomic(edge.state / "rollback.json", {
            "bans": [{"kind": "ssh", "ip": "198.51.100.10", "expiry": -1}],
        })
        with patch.object(rt, "resolve", return_value=("ok", ["198.51.100.10"])), \
                contextlib.redirect_stdout(io.StringIO()):
            edge.wl("add", "home.example.com")
        self.assertNotIn("ssh/198.51.100.10", read_json(edge.state / "tickets.json"))
        self.assertEqual(read_json(edge.state / "rollback.json")["bans"], [])
        self.assertNotIn("198.51.100.10", read_json(edge.state / "reality-strikes.json"))
        self.assertNotIn("198.51.100.10/32", (edge.sources / "source-blacklist.conf").read_text())

        # CIDR unban clears covered sibling 203.0.113.50
        with contextlib.redirect_stdout(io.StringIO()):
            edge.wl("add", "203.0.113.48/28")
        self.assertNotIn("ssh/203.0.113.50", read_json(edge.state / "tickets.json"))
        self.assertNotIn("203.0.113.50", read_json(edge.state / "reality-strikes.json"))

    def test_no_sync_skips_unban_and_announces_it(self):
        edge = self._make_edge("proxy")
        atomic(edge.state / "tickets.json", {"ssh/203.0.113.7": {"fail2ban": -1}})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            edge.wl("add", "203.0.113.7", sync=False)
        self.assertIn("--no-sync", buf.getvalue())
        self.assertIn("ssh/203.0.113.7", read_json(edge.state / "tickets.json"))

    def test_ticket_rechecks_whitelist_inside_tickets_lock(self):
        edge = self._make_edge("proxy", with_guard=True)
        edge.offline = False
        (edge.state / "enabled").write_text("1\n")
        atomic(edge.sources / "guard.json", {
            "schema_version": 1,
            "wan": ["eth0"],
            "ssh_tcp": [22],
            "protected": [],
            "features": {name: True for name in rt.guard.FEATURES},
        })
        (edge.sources / "source-whitelist.conf").write_text("")
        calls = []

        @contextlib.contextmanager
        def fake_lock(path):
            calls.append(("enter", Path(path).name))
            # Simulate concurrent whitelist publication landing right after lock acquisition
            if Path(path).name == "tickets.lock":
                (edge.sources / "source-whitelist.conf").write_text(
                    "203.0.113.88 scope=host-global target=host-global expires=2030-01-01T00:00:00Z\n"
                )
            yield
            calls.append(("exit", Path(path).name))

        with patch.object(rt, "lock", fake_lock), \
                patch.object(edge, "protected", return_value=[]), \
                patch.object(edge, "_replace_elements") as replace_elems:
            edge.ticket("ban", "ssh", "203.0.113.88", seconds=600)
        self.assertEqual(read_json(edge.state / "tickets.json", {}), {})
        replace_elems.assert_not_called()
        self.assertIn(("enter", "tickets.lock"), calls)

    def test_tui_wl_add_defaults_7_days_and_requires_yes_for_permanent(self):
        script = r'''
set -Eeuo pipefail
VPSKIT_ROOT="$PWD"
source lib/common.sh
VPSKIT_HOST_PROFILE=proxy
cap_enabled() { [[ "$1" == host_guard ]]; }
prompt_input() {
    local response=""
    IFS= read -r response || true
    printf -v "$3" '%s' "${response:-$2}"
}
prompt_confirm_yes() {
    local response=""
    IFS= read -r response || true
    [[ "$response" == "${2:-YES}" ]]
}
firewall_detect_caller_ip() { echo "198.51.100.1"; }
source modules/08-edge.sh
_edge_run_ui() { printf 'CALL:%s\n' "$*"; }
_edge_menu_wl_add
'''
        env = {"PATH": os.environ["PATH"], "HOME": "/tmp", "NON_INTERACTIVE": "false"}
        # Empty duration -> defaults to 7 days and target host-global
        res_default = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, env=env,
            input="203.0.113.99\n1\n\nnote\n", capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res_default.returncode, 0, res_default.stderr + res_default.stdout)
        self.assertIn("CALL:--wl add 203.0.113.99 --days 7 --target host-global --note note", res_default.stdout)

        # Permanent without YES -> cancelled (no CALL emitted)
        res_cancel = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, env=env,
            input="203.0.113.99\n1\npermanent\nnote\nno\n", capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res_cancel.returncode, 0, res_cancel.stderr + res_cancel.stdout)
        self.assertNotIn("CALL:--wl add", res_cancel.stdout)

        # Permanent with YES -> passes --permanent
        res_perm = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, env=env,
            input="203.0.113.99\n1\npermanent\nnote\nYES\n", capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res_perm.returncode, 0, res_perm.stderr + res_perm.stdout)
        self.assertIn("CALL:--wl add 203.0.113.99 --permanent --target host-global --note note", res_perm.stdout)


if __name__ == "__main__":
    unittest.main()
