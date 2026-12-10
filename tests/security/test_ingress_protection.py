"""Offline checks of Docker publication, live UFW audit and SSH protections."""
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import docker_user_audit as audit
import srv_admin_bind as bindings
from ssh_whitelist import host_networks, ignore_ips, ssh_peers


class IngressProtectionTests(unittest.TestCase):
    def test_standalone_firewall_propagates_failed_ufw_reload(self):
        script = '''
source "$1"
ENABLE_UFW_DOCKER_PROTECTION=false
log_step() { :; }; log_info() { :; }; log_ok() { :; }
log_err() { echo "ERROR $*" >&2; }
backup_init_session() { :; }
detect_ssh_state() { CURRENT_SSH_PORT=22222; }
is_valid_port() { return 0; }
ufw() { [[ "$1" != reload ]]; }
firewall_setup_fail2ban() { echo 'unexpected Fail2ban setup'; }
if run_module_firewall; then exit 0; else exit "$?"; fi
'''
        with tempfile.TemporaryDirectory() as tmp:
            module = Path(tmp, "firewall.sh")
            module.write_text((ROOT / "modules/05-firewall.sh").read_text().replace("/etc/", f"{tmp}/"))
            result = subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", str(module)], cwd=ROOT,
                                    capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DOCKER-USER", result.stderr)
        self.assertNotIn("unexpected Fail2ban setup", result.stdout)

    def test_docker_restart_reports_failed_ufw_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "apt/keyrings/docker.asc"
            key.parent.mkdir(parents=True)
            key.write_text("fixture key")
            module = root / "docker.sh"
            module.write_text((ROOT / "modules/03-docker.sh").read_text().replace("/etc/", f"{root}/"))
            script = '''
source "$1"
log_step() { :; }; log_info() { :; }; log_ok() { echo "$*"; }
log_err() { echo "ERROR $*" >&2; }
backup_init_session() { :; }; detect_network() { :; }
apt_install_safe() { :; }; apt_update_safe() { :; }; write_file_idempotent() { cat >/dev/null; }
curl() { return 1; }
dpkg() { [[ "$1" == --print-architecture ]] && echo amd64; }
stat() { [[ "$*" == *docker.asc ]] && echo 0:0; }
docker() { :; }; systemctl() { echo "systemctl $*"; [[ "$1" != reload ]]; }
ufw() {
    if [[ "$1" == status ]]; then
        echo "Status: $UFW_STATE"
    else
        echo "ufw $*"
        echo 'reload refused' >&2
        return 1
    fi
}
changed="$2"
_configure_docker_daemon_json() { DOCKER_DAEMON_DNS_CHANGED="$changed"; }
if run_module_docker; then exit 0; else exit "$?"; fi
'''
            for changed in ("true", "false"):
                for ufw in ("active", "inactive"):
                    with self.subTest(changed=changed, ufw=ufw):
                        result = subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", str(module), changed],
                                                env=dict(os.environ, UFW_STATE=ufw), capture_output=True, text=True,
                                                timeout=10)
                        self.assertIn("systemctl restart docker", result.stdout)
                        if ufw == "active":
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn("ufw reload", result.stdout)
                            self.assertIn("reload refused", result.stderr)
                            self.assertIn("ERROR", result.stderr)
                            self.assertIn("DOCKER-USER", result.stderr)
                            self.assertNotIn("Docker 部署完成", result.stdout)
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertNotIn("ufw reload", result.stdout)

    def test_runtime_forward_and_guard_checked_for_each_family(self):
        source = (ROOT / "modules/05-firewall.sh").read_text()
        for family, prefix in (("4", "ufw"), ("6", "ufw6")):
            marker = "UFW-DOCKER" if family == "4" else "UFW6-DOCKER"
            _, configured, _ = re.split(f"# (?:BEGIN|END) VPSKIT {marker}\n", source[source.index(
                f"cat >> \"$tmp_final\" <<'EOF'\n\n# BEGIN VPSKIT {marker}") :], maxsplit=2)
            rules = ["-P FORWARD DROP", "-A FORWARD -j DOCKER-USER",
                     "-A FORWARD -j DOCKER-FORWARD", "-N DOCKER-USER", f"-N {prefix}-user-forward",
                     f"-N {prefix}-docker-logging-deny"]
            rules.extend(line for line in configured.splitlines() if line.startswith("-A "))
            for label, data, error in (
                ("intact", rules, None),
                ("missing jump", [r for r in rules if r != "-A FORWARD -j DOCKER-USER"], "FORWARD"),
                ("missing UDP", [r for r in rules if "-p udp -o br-+" not in r], "TCP/UDP"),
                ("missing DROP", [r for r in rules if not r.endswith("-j DROP")], "DROP"),
                ("early return", ["-A DOCKER-USER -j RETURN", *rules], "TCP/UDP"),
            ):
                with self.subTest(family=family, label=label):
                    exe = "iptables" if family == "4" else "ip6tables"
                    with (patch.object(audit.shutil, "which", return_value=exe),
                          patch.object(audit, "command", return_value="\n".join(data)) as command):
                        if error:
                            with self.assertRaisesRegex(ValueError, error):
                                audit.main(family)
                        else:
                            audit.main(family)
                        command.assert_called_once_with(exe, "-S", "-t", "filter")

    def test_nft_fallback_and_status_with_config_only(self):
        prefix = "ufw6"
        deny = f"{prefix}-docker-logging-deny"
        chains = ("FORWARD", "DOCKER-USER", f"{prefix}-user-forward", deny)
        data = [{"chain": {"name": name, **({"hook": "forward"} if name == "FORWARD" else {})}}
                for name in chains]
        def rule(chain, *expr):
            return {"rule": {"chain": chain, "expr": [*expr]}}

        data.extend((rule("FORWARD", {"jump": {"target": "DOCKER-USER"}}),
                     rule("DOCKER-USER", {"jump": {"target": f"{prefix}-user-forward"}})))
        for proto in ("tcp", "udp"):
            for iface in ("docker0", "br-*"):
                data.append(rule("DOCKER-USER",
                                 {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": proto}},
                                 {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": iface}},
                                 {"counter": {}}, {"jump": {"target": deny}}))
        data.append(rule(deny, {"drop": None}))
        with (patch.object(audit.shutil, "which", side_effect=lambda name: name if name == "nft" else None),
              patch.object(audit, "command", return_value=json.dumps({"nftables": data})) as command):
            audit.main("6")
            command.assert_called_once_with("nft", "-j", "list", "table", "ip6", "filter")
            command.return_value = json.dumps({"nftables": data[:-1]})
            with self.assertRaisesRegex(ValueError, "DROP"):
                audit.main("6")
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp, "after6.rules")
            rules.write_text("# BEGIN VPSKIT UFW6-DOCKER\n")
            script = '''
VPSKIT_ROOT="$PWD"
source modules/99-status.sh
_audit_pass() { echo "PASS $*"; }
_audit_fail() { echo "FAIL $*"; }
python3() { echo 'FORWARD missing'; return 1; }
_audit_docker_user 6 "$1"
'''
            out = subprocess.check_output(["bash", "-c", script, "test", str(rules)], cwd=ROOT, text=True)
            self.assertIn("PASS IPv6 Docker 防绕过配置标记", out)
            self.assertIn("FAIL IPv6 运行态 DOCKER-USER", out)
            self.assertNotIn("PASS IPv6 运行态", out)

    def test_management_templates_and_staged_legacy_stacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for stack, containers in bindings.STACK_PORTS.items():
                template = ROOT / "templates/srv/stacks" / stack / "compose.yaml"
                text = template.read_text()
                for ports in containers.values():
                    for port, variable in ports.items():
                        self.assertRegex(text, re.escape(bindings.BIND_PREFIX + "${" + variable)
                                         + r"(?:\:\?[^}]+)?\}:" + re.escape(port))
                path = root / "stacks" / stack / "compose.yaml"
                path.parent.mkdir(parents=True)
                path.write_text(text.replace(bindings.BIND_PREFIX, "") + "# local customization\n")
                path.chmod(0o640)
            with patch("builtins.print"):
                bindings.stage(root)
                bindings.stage(root)
            for stack in bindings.STACK_PORTS:
                path = root / "stacks" / stack / "compose.yaml"
                text = (ROOT / "templates/srv/stacks" / stack / "compose.yaml").read_text()
                self.assertEqual(path.read_text(), text + "# local customization\n")
                self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        for addr in ("127.0.0.1", "100.104.8.9"):
            bindings.check_binding("npmplus", "81/tcp", ipaddress.ip_address(addr))
        for addr in ("0.0.0.0", "::", "8.8.8.8"):
            with self.assertRaises(ValueError):
                bindings.check_binding("npmplus", "81/tcp", ipaddress.ip_address(addr))
            bindings.check_binding("npmplus", "443/tcp", ipaddress.ip_address(addr))

    def test_standalone_ssh_protections_join_host_and_whitelist_sources(self):
        commands = {
            ("ip", "-j", "address"): json.dumps([
                {"ifname": "eth0", "addr_info": [{"local": "192.0.2.10"}]},
                {"ifname": "br-123", "addr_info": [{"local": "fd12:22::1", "prefixlen": 64}]}]),
            ("ip", "-j", "-4", "route", "show", "default"): '[{"gateway": "192.0.2.1"}]',
            ("ip", "-j", "-6", "route", "show", "default"): '[{"gateway": "fe80::42%eth0"}]',
            ("ss", "-Hltnp"): 'LISTEN 0 128 0.0.0.0:22222 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
            ("ss", "-Htnp", "state", "established"):
                '0 0 192.0.2.1:22222 [::ffff:198.51.100.8]:54321\n'
                'ESTAB 0 0 [::1]:55222 [2001:db8::7]:54321 users:(("sshd-session",pid=3,fd=4))\n'
                '0 0 192.0.2.1:443 198.51.100.12:54321',
            ("who",): 'fixture pts/0 2026-12-08 09:32 (198.51.100.9)',
        }
        def run(*args):
            return commands[args]

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"SSH_CLIENT": "198.51.100.10 3 4"}, clear=True):
            resolver = Path(tmp, "resolv.conf")
            resolver.write_text("nameserver 192.0.2.53\nnameserver fe80::53%eth0\n")
            dynamic = set(map(str, host_networks(run, resolver)))
            peers = ssh_peers(run, strict=True)
            dynamic.update(str(ipaddress.ip_network(peer)) for peer in peers)
        dynamic.update(ignore_ips("198.51.100.11\n", {}, 100))
        self.assertTrue({"127.0.0.0/8", "::1", "100.64.0.0/10", "fd7a:115c:a1e0::/48", "172.16.0.0/12",
                         "fd12:22::/64", "192.0.2.10/32", "192.0.2.1/32", "fe80::42/128",
                         "192.0.2.53/32", "fe80::53/128", "198.51.100.8/32", "198.51.100.9/32",
                         "198.51.100.10/32", "198.51.100.11/32", "2001:db8::7/128"} <= dynamic)
        self.assertNotIn(ipaddress.ip_address("198.51.100.12"), peers)
