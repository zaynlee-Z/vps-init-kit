import json
from pathlib import Path
import tempfile
import unittest

from lib import host_fw_whitelist as fw


class HostFirewallWhitelistTests(unittest.TestCase):
    def test_ufw_exact_rules_ipv4_ipv6_cidr_idempotent_and_add_before_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            calls = []
            live = {"text": "Status: active\n"}

            def run(*args):
                calls.append(args)
                if args[:3] == ("ufw", "status", "numbered"):
                    return live["text"]
                if args[:2] == ("ufw", "allow"):
                    source, port = args[3], args[7]
                    suffix = " (v6)" if ":" in source else ""
                    number = live["text"].count("[") + 1
                    live["text"] += f"[{number}] {port}/tcp ALLOW IN {source}{suffix} # {fw.TAG}\n"
                    return ""
                if args[:2] == ("ufw", "delete"):
                    return ""
                raise AssertionError(args)

            records = [
                {"source": "198.51.100.10", "target": "ssh", "expiry": None},
                {"source": "2001:db8::10/128", "target": "ssh", "expiry": None},
                {"source": "198.51.100.0/24", "target": "ssh", "expiry": None},
            ]
            result = fw.sync_host_firewall(directory, records, [2222], backend="ufw", run_fn=run,
                                           state_path=state, force=True)
            allow = [call for call in calls if call[:2] == ("ufw", "allow")]
            self.assertIn(("ufw", "allow", "from", "198.51.100.10", "to", "any", "port", "2222", "proto", "tcp", "comment", fw.TAG), allow)
            self.assertIn(("ufw", "allow", "from", "2001:db8::10", "to", "any", "port", "2222", "proto", "tcp", "comment", fw.TAG), allow)
            self.assertEqual(result["removed"], [])
            before = len(calls)
            fw.sync_host_firewall(directory, records, [2222], backend="ufw", run_fn=run,
                                  state_path=state, force=True)
            self.assertEqual([call for call in calls[before:] if call[:2] == ("ufw", "allow")], [])

    def test_anti_lockout_protects_active_peer_and_last_restricted_rule(self):
        status = "Status: active\n[1] 22/tcp ALLOW IN 198.51.100.10 # VPSKit WL-SSH\n[2] 443/tcp ALLOW IN Anywhere\n"
        def run(*args):
            return status
        old = fw.os.environ.get("SSH_CONNECTION")
        fw.os.environ["SSH_CONNECTION"] = "198.51.100.10 5555 22 0"
        try:
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, "anti-lockout"):
                    fw.sync_host_firewall(directory, [], [22], backend="ufw", run_fn=run,
                                          state_path=Path(directory) / "state.json")
        finally:
            if old is None:
                fw.os.environ.pop("SSH_CONNECTION", None)
            else:
                fw.os.environ["SSH_CONNECTION"] = old

    def test_firewalld_rich_rule_add_remove_and_readback(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            rules = []
            def run(*args):
                if "--list-rich-rules" in args:
                    return "\n".join(rules)
                for arg in args:
                    if arg.startswith("--add-rich-rule="):
                        rules.append(arg.split("=", 1)[1])
                    if arg.startswith("--remove-rich-rule=") and arg.split("=", 1)[1] in rules:
                        rules.remove(arg.split("=", 1)[1])
                return ""
            records = [{"source": "198.51.100.12/32", "target": "ssh", "expiry": None}]
            fw.sync_host_firewall(directory, records, [22], backend="firewalld", run_fn=run, state_path=state, force=True)
            self.assertIn('family="ipv4"', rules[0])
            fw.sync_host_firewall(directory, [], [22], backend="firewalld", run_fn=run, state_path=state, force=True)
            self.assertEqual(rules, [])

    def test_firewalld_resolves_and_reconciles_multiple_wan_zones(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            rules = {"external": [], "dmz": []}
            calls = []

            def run(*args):
                calls.append(args)
                if args[:2] == ("firewall-cmd", "--get-zone-of-interface=wan0"):
                    return "external\n"
                if args[:2] == ("firewall-cmd", "--get-zone-of-interface=wan1"):
                    return "dmz\n"
                if args[:2] == ("firewall-cmd", "--get-zone-of-interface=unknown"):
                    raise RuntimeError("unbound")
                zone = next((arg.split("=", 1)[1] for arg in args if arg.startswith("--zone=")), None)
                if "--list-rich-rules" in args:
                    return "\n".join(rules.get(zone, []))
                for arg in args:
                    if arg.startswith("--add-rich-rule="):
                        value = arg.split("=", 1)[1]
                        if value not in rules[zone]:
                            rules[zone].append(value)
                    elif arg.startswith("--remove-rich-rule="):
                        value = arg.split("=", 1)[1]
                        if value in rules[zone]:
                            rules[zone].remove(value)
                return ""

            records = [{"source": "198.51.100.12/32", "target": "ssh", "expiry": None}]
            result = fw.sync_host_firewall(directory, records, [22], backend="firewalld", wan_ifaces=("wan0", "wan1"),
                                           run_fn=run, state_path=state, force=True)
            expected = 'rule family="ipv4" source address="198.51.100.12" port port="22" protocol="tcp" accept'
            self.assertEqual(result["zones"], ["dmz", "external"])
            self.assertEqual(rules, {"external": [expected], "dmz": [expected]})
            saved = json.loads(state.read_text())
            self.assertEqual(saved["zones"], ["dmz", "external"])
            self.assertNotIn("--zone=public", {arg for call in calls for arg in call})

            report = fw.inspect_host_ssh_access("firewalld", [22], "198.51.100.12", wan_ifaces=("wan0", "wan1"),
                                                run_fn=run, root=directory, state_path=state)
            self.assertEqual(report["zones"], ["dmz", "external"])
            self.assertTrue(report["allowed"][22])
    def test_networks_skip_expired_and_use_fresh_ddns(self):
        records = [
            {"source": "198.51.100.10/32", "target": "ssh", "expiry": None},
            {"source": "home.example", "target": "ssh", "expiry": None},
            {"source": "203.0.113.4/32", "target": "ssh", "expiry": 1},
        ]
        self.assertEqual(
            fw.ssh_networks(records, cache={"home.example": {"time": 100, "answers": ["2001:db8::4/128"]}}, now=100),
            ["198.51.100.10/32", "2001:db8::4/128"],
        )

    def test_rejects_public_anywhere_network(self):
        with self.assertRaises(ValueError):
            fw.ssh_networks([{"source": "0.0.0.0/0", "target": "ssh", "expiry": None}])

    def test_offline_state_is_private_and_reconciled(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "host-fw-whitelist.json"
            result = fw.sync_host_firewall(
                Path(directory),
                [{"source": "198.51.100.10/32", "target": "ssh", "expiry": None}],
                [2222],
                offline=True,
                state_path=state,
            )
            self.assertEqual(result["desired"], [("198.51.100.10/32", 2222)])
            self.assertEqual(state.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(state.read_text())["rules"], [["198.51.100.10/32", 2222]])

    def test_crowdsec_detection_is_read_only(self):
        def run(*args):
            if args[:2] == ("systemctl", "is-active"):
                if args[-1] == "crowdsec":
                    return "active"
                raise RuntimeError("inactive")
            return "table inet crowdsec"

        result = fw.detect_external_crowdsec(run_fn=run)
        self.assertTrue(result["detected"])
        self.assertIn("crowdsec", result["tables"][0])


if __name__ == "__main__":
    unittest.main()
