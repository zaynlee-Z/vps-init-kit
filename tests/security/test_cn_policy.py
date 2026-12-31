import fcntl
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import cn_policy
import edge_policy
import edge_runtime
import guard_engine
import host_manifest


class CNPolicyTests(unittest.TestCase):
    def test_parse_rejects_specials_and_allows_protected_overlap(self):
        nets = cn_policy.parse_networks(b"1.0.0.0/24\n10.0.0.0/8\n127.0.0.0/8\nfe80::/10\n", 4)
        self.assertEqual([str(n) for n in nets], ["1.0.0.0/24"])
        self.assertEqual([str(n) for n in cn_policy.parse_networks(b"1.1.1.1/32\n", 4)], ["1.1.1.1/32"])
        with self.assertRaises(ValueError):
            cn_policy.validate(nets, 4, floor=2, cap=10)
        with self.assertRaises(ValueError):
            cn_policy.validate([ipaddress.ip_network("1.0.0.0/30")], 4,
                               floor=1, cap=10, last_good=[ipaddress.ip_network("1.0.0.0/24")])

    def test_sources_and_single_transaction_batch(self):
        self.assertIn("ipverse/rir-ip", cn_policy.PRIMARY[4])
        self.assertIn("ipverse/rir-ip", cn_policy.PRIMARY[6])
        self.assertIn("ipdeny.com", cn_policy.SECONDARY[4])
        self.assertIn("ipdeny.com", cn_policy.SECONDARY[6])
        self.assertEqual(
            cn_policy.overlap_ratio(
                [ipaddress.ip_network("1.0.0.0/24")],
                [ipaddress.ip_network("1.0.0.0/24")],
            ),
            1.0,
        )
        self.assertAlmostEqual(
            cn_policy.overlap_ratio(
                [ipaddress.ip_network("1.0.0.0/23")],
                [ipaddress.ip_network("1.0.0.0/24"), ipaddress.ip_network("2.0.0.0/24")],
            ),
            0.5,
        )
        self.assertEqual(
            cn_policy.overlap_ratio(
                [ipaddress.ip_network("2400::/32")],
                [ipaddress.ip_network("2401::/32")],
            ),
            0.0,
        )
        v4 = [ipaddress.ip_network("1.0.0.0/24")]
        v6 = [ipaddress.ip_network("2400::/32")]
        batch = cn_policy.build_cn_batch(v4, v6, chunk_size=1)
        self.assertEqual(batch.count("flush set"), 2)
        self.assertEqual(batch.count("add element"), 2)
        self.assertLess(batch.index("flush set"), batch.index("add element"))

    def test_proxy_prerouting_order_and_no_dns_whitelist(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            plan = guard_engine.GuardPlan.resolve(root)
            cfg = {"schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22], "protected": [],
                   "features": {name: False for name in guard_engine.FEATURES}, "panel_tcp": [12000]}
            text = edge_policy.firewall(cfg, plan=plan)
            chain = text.partition("chain prerouting")[2]
            for earlier, later in (("iifname", "ct direction reply"), ("ct direction reply", "packet-too-big"),
                                   ("@panel_tcp counter drop", "@wl_global_v4"),
                                   ("@wl_global_v4", "@f2b_proxy_perm_v4"),
                                   ("@f2b_proxy_v4", "intel_drop_check")):
                self.assertLess(chain.index(earlier), chain.index(later))
            self.assertNotIn("@cn_allow_v4", chain)
            self.assertNotIn("8.8.8.8", text)
            # With cn_allow enabled in guard.json, prerouting enforces @cn_allow_v4 after @f2b_proxy_v4.
            guard_cfg = root / "etc/vpskit/guard/guard.json"
            guard_cfg.parent.mkdir(parents=True, exist_ok=True)
            guard_cfg.write_text(json.dumps({**cfg, "features": {**cfg["features"], "cn_allow": True}}))
            plan_on = guard_engine.GuardPlan.resolve(root)
            self.assertTrue(plan_on.cn_allow)
            chain_on = edge_policy.firewall(cfg, plan=plan_on).partition("chain prerouting")[2]
            for earlier, later in (("iifname", "ct direction reply"), ("ct direction reply", "packet-too-big"),
                                   ("@panel_tcp counter drop", "@wl_global_v4"),
                                   ("@wl_global_v4", "@f2b_proxy_perm_v4"),
                                   ("@f2b_proxy_v4", "@cn_allow_v4"),
                                   ("@cn_allow_v4", "intel_drop_check")):
                self.assertLess(chain_on.index(earlier), chain_on.index(later))

    def test_restore_fresh_proxy_and_cn_enabled_boot_batch(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge.topology.write_text(json.dumps({
                "schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22],
                "protected": [], "features": dict.fromkeys(guard_engine.FEATURES, False),
            }))
            edge_policy.atomic(edge.paths.nft, edge_policy.firewall(edge.conf(), plan=edge.plan))
            # Fresh proxy init (cn_allow=False) restores without CN files present.
            applied = []
            with patch.object(edge_runtime, "table_exists", return_value=False), \
                    patch.object(edge, "_nft", side_effect=lambda batch, check=False: applied.append((check, batch))), \
                    patch.object(edge, "replay_legacy"):
                edge.restore()
            self.assertTrue(applied)
            self.assertNotIn("@cn_allow_v4", applied[-1][1])

            # Enabling cn_allow requires verified CN sets and includes them in boot batch.
            edge.topology.write_text(json.dumps({
                "schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22],
                "protected": [], "features": {name: name == "cn_allow" for name in guard_engine.FEATURES},
            }))
            edge.plan = guard_engine.GuardPlan.resolve(root)
            edge_policy.atomic(edge.paths.nft, edge_policy.firewall(edge.conf(), plan=edge.plan))
            cn_policy.persist(edge.state, [ipaddress.ip_network("1.0.0.0/24")], [ipaddress.ip_network("2400::/32")], {})
            applied.clear()
            with patch.object(edge_runtime, "table_exists", return_value=False), \
                    patch.object(edge, "_nft", side_effect=lambda batch, check=False: applied.append((check, batch))), \
                    patch.object(edge, "replay_legacy"):
                edge.restore()
            self.assertIn("cn_allow_v4", applied[-1][1])
            self.assertIn("1.0.0.0/24", applied[-1][1])

    def test_cn_allow_toggle_and_publish_lock_rollback_guard(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge.offline = True
            edge.topology.write_text(json.dumps({
                "schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22], "protected": [],
                "features": {name: name != "cn_allow" for name in guard_engine.FEATURES},
            }))
            edge.paths.nft.write_text(edge_policy.firewall(edge.conf(), plan=edge.plan))
            v4 = root / "v4.txt"
            v6 = root / "v6.txt"
            v4.write_text("1.0.0.0/24\n")
            v6.write_text("2400::/32\n")
            with patch.object(cn_policy, "V4_FLOOR", 1), patch.object(cn_policy, "V6_FLOOR", 1):
                edge.sync_cn(v4_file=v4, v6_file=v6)
                res_on = edge.set_cn_allow(True)
                self.assertTrue(res_on["enabled"])
                self.assertTrue(edge.plan.cn_allow)
                self.assertIn("@cn_allow_v4", edge.paths.nft.read_text())
                self.assertTrue(json.loads((edge.state / "cn/cn-status.json").read_text())["enabled"])

                res_off = edge.set_cn_allow(False)
                self.assertFalse(res_off["enabled"])
                self.assertFalse(edge.plan.cn_allow)
                self.assertNotIn("@cn_allow_v4", edge.paths.nft.read_text())
                self.assertFalse(json.loads((edge.state / "cn/cn-status.json").read_text())["enabled"])

            # Online sync_cn refuses while rollback.json exists.
            edge.offline = False
            (edge.state / "enabled").write_text("1\n")
            (edge.state / "rollback.json").write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "rolling back"):
                edge.sync_cn(v4_file=v4, v6_file=v6)

    def test_ssh_preflight_requires_permanent_effective_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge.offline = True
            v4 = [ipaddress.ip_network("1.0.0.0/24")]
            v6 = [ipaddress.ip_network("2400::/32")]
            env = {"SSH_CONNECTION": "8.8.8.8 1234 1.1.1.1 22"}
            with patch.dict("os.environ", env):
                # target=ssh without source-exempt must be rejected.
                edge.sources.joinpath("source-whitelist.conf").write_text("8.8.8.8 target=ssh\n")
                with self.assertRaises(ValueError):
                    edge._cn_caller_preflight(v4, v6)
                # Expiring (7-day) host-global entry must be rejected.
                edge.sources.joinpath("source-whitelist.conf").write_text(
                    "8.8.8.8 target=host-global expires=2099-01-01T00:00:00Z\n"
                )
                with self.assertRaises(ValueError):
                    edge._cn_caller_preflight(v4, v6)
                # Permanent host-global entry passes.
                edge.sources.joinpath("source-whitelist.conf").write_text("8.8.8.8 target=host-global\n")
                edge._cn_caller_preflight(v4, v6)
                # Permanent target=ssh with source-exempt passes.
                edge.sources.joinpath("source-whitelist.conf").write_text(
                    "8.8.8.8 scope=source-exempt target=ssh\n"
                )
                edge._cn_caller_preflight(v4, v6)

    def test_guard_policy_refreshes_wl_global_and_panel_allow(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge.offline = False
            edge.topology.write_text(json.dumps({
                "schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22], "protected": [],
                "panel_tcp": [2095], "panel_allow_v4": ["198.51.100.10/32"],
                "panel_allow_v6": ["2001:db8::10/128"],
                "features": {name: name != "cn_allow" for name in guard_engine.FEATURES},
            }))
            edge.sources.joinpath("source-whitelist.conf").write_text("203.0.113.5/32 target=host-global\n")
            batches = []
            readbacks = []
            with patch.object(edge, "_nft", side_effect=lambda b, check=False: batches.append((check, b))), \
                    patch.object(edge, "kernel_sets", return_value={"wl_global_v4", "wl_global_v6", "panel_allow_v4", "panel_allow_v6"}), \
                    patch.object(edge, "ssh_rescue", return_value=""), \
                    patch.object(edge_runtime, "read_static", side_effect=lambda p, nets: readbacks.append((p, nets))), \
                    patch.object(edge, "_sync_fail2ban_whitelist"), \
                    patch.object(edge, "sync_blacklist"):
                edge.guard_policy(unban_refresh=False)
            live = batches[-1][1]
            self.assertIn("wl_global_v4", live)
            self.assertIn("203.0.113.5/32", live)
            self.assertIn("panel_allow_v4", live)
            self.assertIn("198.51.100.10/32", live)
            self.assertIn("panel_allow_v6", live)
            self.assertIn("2001:db8::10/128", live)
            self.assertEqual({name for name, _ in readbacks}, {"wl_global", "panel_allow"})

    def test_render_guard_injects_panel_tcp_and_split_allowlist(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            proxy_state = root / "etc/vpskit/proxy/instance.json"
            proxy_state.parent.mkdir(parents=True, exist_ok=True)
            proxy_state.write_text(json.dumps({
                "runtime": "native", "sui_panel_port": 2095,
                "config": {
                    "firewall_mode": "cloud-sg",
                    "sui_admin_allowlist": ["198.51.100.7/32", "2001:db8::7/128", "any", "same-as-ssh"],
                },
            }))
            edge = edge_runtime.Edge(root)
            edge.offline = True
            cfg = edge.render_guard(wan=["eth0"], discover=True, publish=False)
            self.assertEqual(cfg["panel_tcp"], [2095])
            self.assertEqual(cfg["panel_allow_v4"], ["198.51.100.7/32"])
            self.assertEqual(cfg["panel_allow_v6"], ["2001:db8::7/128"])
            nft_text = edge.paths.nft.read_text()
            self.assertIn("2095", nft_text)
            self.assertIn("198.51.100.7/32", nft_text)
            self.assertIn("2001:db8::7/128", nft_text)

    def test_emergency_lock_raises_on_contention(self):
        with tempfile.TemporaryDirectory() as folder:
            lock_path = Path(folder) / "publish.lock"
            with lock_path.open("a") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                entered = False
                with self.assertRaises(BlockingIOError):
                    with edge_runtime.lock(lock_path, emergency=True):
                        entered = True
                self.assertFalse(entered)

    def test_ssh_preflight_uses_persistent_whitelist_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge.sources.joinpath("source-whitelist.conf").write_text("")
            v4 = root / "v4.txt"; v6 = root / "v6.txt"
            v4.write_text("1.0.0.0/24\n"); v6.write_text("2400::/32\n")
            with patch.dict("os.environ", {"SSH_CONNECTION": "8.8.8.8 1234 1.1.1.1 22"}):
                with self.assertRaises(ValueError):
                    edge.sync_cn(v4_file=v4, v6_file=v6)

    def test_status_permissions_and_stale_audit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            cn_policy.persist(edge.state, [ipaddress.ip_network("1.0.0.0/24")], [ipaddress.ip_network("2400::/32")], {})
            status = edge.state / "cn/cn-status.json"
            data = status.read_text().replace("updated_at", "updated_at")
            status.write_text(data.replace("2026-", "2020-"))
            with patch("builtins.print") as output:
                edge._audit_cn()
            self.assertTrue(output.called)

    def test_online_delta_preserves_cn_sets_and_proxy_logs_are_separate(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", with_guard=True))
            guard_cfg = root / "etc/vpskit/guard/guard.json"
            guard_cfg.parent.mkdir(parents=True, exist_ok=True)
            cfg = {"schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22], "protected": [],
                   "panel_tcp": [2095], "features": {name: True for name in guard_engine.FEATURES}}
            guard_cfg.write_text(json.dumps(cfg))
            plan = guard_engine.GuardPlan.resolve(root)
            rules = edge_policy.firewall(cfg, plan=plan)
            # Every drop rule in proxy mode must be separate from rate-limited log rules.
            for prefix in ("VPSKIT DROP PANEL ", "VPSKIT DROP BL ", "VPSKIT DROP BAN ", "VPSKIT DROP CN "):
                self.assertIn(prefix, rules)
            for line in rules.splitlines():
                if "limit rate" in line:
                    self.assertNotIn("counter drop", line)
            delta = guard_engine.online_delta(rules, {"cn_allow_v4", "cn_allow_v6", "panel_tcp"})
            self.assertNotIn("flush set inet vpskit_edge cn_allow_v4", delta)
            self.assertNotIn("flush set inet vpskit_edge cn_allow_v6", delta)

    def test_publish_guard_self_heals_cn_sets_and_audit_rejects_empty_kernel_sets(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", proxy_runtime="native", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            edge.offline = False
            cfg = {"schema_version": 1, "wan": ["eth0"], "ssh_tcp": [22], "protected": [],
                   "panel_tcp": [2095], "features": {name: name == "cn_allow" for name in guard_engine.FEATURES}}
            edge_policy.atomic(edge.topology, cfg)
            edge.plan = guard_engine.GuardPlan.resolve(root)
            edge_policy.atomic(edge.paths.nft, edge_policy.firewall(cfg, plan=edge.plan))
            edge_policy.atomic(edge.state / "enabled", "1\n")
            edge_policy.atomic(edge.state / "migration.json", {"phase": "active"})
            edge_policy.atomic(edge.state / "backup-manifest.json", {"schema_version": 2})
            v4 = [ipaddress.ip_network("58.240.0.0/12")]
            v6 = [ipaddress.ip_network("2400::/32")]
            cn_policy.persist(edge.state, v4, v6, {})
            for p, raw in {**edge.plan.units(edge.etc), **edge.overlay()}.items():
                p.parent.mkdir(parents=True, exist_ok=True)
                edge_policy.atomic(p, raw, 0o644)

            rules = edge_policy.firewall(cfg, plan=edge.plan)
            all_sets = set(__import__("re").findall(r"(?m)^    set (\w+)", rules))
            # publish_guard() must reload CN sets even when empty cn_allow_v4/v6 already exist.
            applied = []

            def fake_elements(name):
                if name == "cn_allow_v4":
                    return ["58.240.0.0/12"]
                if name == "cn_allow_v6":
                    return ["2400::/32"]
                return []

            with patch.object(edge_runtime, "table_exists", return_value=True), \
                    patch.object(guard_engine, "probe_nft_features", return_value=dict.fromkeys(guard_engine.REQUIRED_NFT_FEATURES, True)), \
                    patch.object(edge, "kernel_sets", return_value=all_sets), \
                    patch.object(edge, "ssh_rescue", return_value=""), \
                    patch.object(edge, "_nft", side_effect=lambda b, check=False: applied.append((check, b))), \
                    patch.object(edge, "_preflight_upgrade"), \
                    patch.object(guard_engine, "save_originals"), \
                    patch.object(edge, "_restore_contexts"), \
                    patch.object(edge, "install_jails"), \
                    patch.object(edge, "guard_policy"), \
                    patch.object(edge_runtime, "run", return_value=""), \
                    patch.object(edge_runtime, "elements", side_effect=fake_elements):
                edge.publish_guard()
            self.assertTrue(applied)
            live_batch = applied[-1][1]
            self.assertIn("58.240.0.0/12", live_batch)
            self.assertIn("2400::/32", live_batch)

            # audit_guard() must fail when kernel cn_allow_v4 is empty.
            with patch.object(edge_runtime, "table_exists", return_value=True), \
                    patch.object(edge, "kernel_sets", return_value=all_sets), \
                    patch.object(edge_runtime, "read_static"), \
                    patch.object(edge_runtime, "run", return_value="vpskit-edge"), \
                    patch.object(edge_runtime, "elements", return_value=[]):
                with self.assertRaisesRegex(ValueError, "CN IPv4"):
                    edge.audit_guard()

            # audit_guard() passes when kernel CN elements match last-good.
            with patch.object(edge_runtime, "table_exists", return_value=True), \
                    patch.object(edge, "kernel_sets", return_value=all_sets), \
                    patch.object(edge_runtime, "read_static"), \
                    patch.object(edge_runtime, "run", return_value="vpskit-edge"), \
                    patch.object(edge_runtime, "elements", side_effect=fake_elements):
                edge.audit_guard()


if __name__ == "__main__":
    unittest.main()
