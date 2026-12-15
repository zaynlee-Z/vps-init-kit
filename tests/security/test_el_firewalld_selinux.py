"""Offline coverage for EL Host-Guard publication, monitoring and audit."""

import configparser
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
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
import shield_lifecycle


EL_RELEASES = (("centos", "9"), ("rocky", "9.6"), ("almalinux", "10.1"))
EL_JAILS = ("sshd", "sshd-intrusion", "firewalld-port-scan", "firewalld-udp-scan",
            "firewalld-trap-scan", "vpskit-recidive")
LEGACY_ACTIONS = ("firewallcmd-rich-rules", "firewallcmd-ipset", "nftables-multiport")


def deny(source="45.44.42.1", port=3389, protocol="TCP", prefix="FINAL_REJECT:"):
    return (f"{prefix} IN=ens7 OUT= MAC=00:11:22:33:44:55 SRC={source} DST=8.8.8.8 "
            f"LEN=60 TTL=48 PROTO={protocol} SPT=49832 DPT={port} LEN=40")


class SimulatedOnlineEdge(runtime.Edge):
    """Run the live CLI flow while retaining a temporary filesystem root."""

    @property
    def offline(self):
        return False

    @offline.setter
    def offline(self, _value):
        pass


class FirewalldHost:
    """Track the owned kernel table and Fail2ban configuration across commands."""

    def __init__(self, root, action):
        self.jail_file = root / "etc/fail2ban/jail.d/99-vpskit-edge.local"
        self.calls = []
        self.mode = "off"
        self.running = True
        self.journal_readable = True
        self.table = False
        self.sets = set()
        self.tickets = {}
        self.action = action
        self.managed = ()
        self.expiry = int(time.time()) + 3600

    def run(self, *args, **_options):
        self.calls.append(args)
        if args == ("firewall-cmd", "--state"):
            return "running\n" if self.running else "not running\n"
        if args == ("firewall-cmd", "--get-log-denied"):
            return self.mode + "\n"
        if args == ("firewall-cmd", "--set-log-denied=unicast"):
            self.mode = "unicast"
        elif args == ("sshd", "-T"):
            return "port 22222\n"
        elif args[:2] == ("ip", "-j"):
            return '[{"dev":"ens7"}]' if "default" in args else "[]"
        elif args[:2] == ("journalctl", "-k") and not self.journal_readable:
            raise RuntimeError("kernel journal unavailable")
        elif args[:2] == ("nft", "-j"):
            return json.dumps({"nftables": [{"set": {"name": name}} for name in self.sets]})
        elif args[:3] == ("nft", "list", "set"):
            entries = [f"{addr} timeout 1h expires {max(1, expiry - int(time.time()))}s"
                       for (name, addr), expiry in self.tickets.items() if name == args[-1]]
            return "elements = { " + ", ".join(entries) + " }" if entries else ""
        elif args in (("fail2ban-client", "reload"), ("systemctl", "restart", "fail2ban")):
            ini = configparser.RawConfigParser()
            ini.read(self.jail_file)
            self.managed = tuple(ini.sections())
        elif args == ("fail2ban-client", "status"):
            return "Jail list:\t" + ", ".join(self.managed or ("sshd",))
        elif args[:2] == ("fail2ban-client", "status"):
            if args[2] not in (self.managed or ("sshd",)):
                raise RuntimeError("jail inactive")
        elif args[:2] == ("fail2ban-client", "get") and args[-1] == "actions":
            action = "vpskit-edge" if args[2] in self.managed else self.action
            return f"The jail has the following actions:\n{action}\n"
        elif args == ("fail2ban-client", "get", "sshd", "banip", "--with-time"):
            start = datetime.fromtimestamp(self.expiry - 7200).strftime("%Y-%m-%d %H:%M:%S")
            end = datetime.fromtimestamp(self.expiry).strftime("%Y-%m-%d %H:%M:%S")
            return f"45.44.42.5 {start} + 7200 = {end}\n127.0.0.2 {start} + 7200 = {end}\n"
        elif args[0] in ("ufw", "docker"):
            raise AssertionError(args)
        return ""

    def nft(self, batch, check=False, **_options):
        if check:
            return
        if batch.startswith("table "):
            self.table = True
            self.sets.update(re.findall(r"(?m)^    set (\w+)", batch))
        if batch == "delete table inet vpskit_edge":
            self.table = False
            self.tickets.clear()
        for op, name, addr, timeout in re.findall(
                r"(add|destroy) element inet vpskit_edge (f2b_\w+) \{ (\S+?) (?:timeout (\d+)s )?\}", batch):
            if op == "destroy":
                self.tickets.pop((name, addr), None)
            else:
                self.tickets[name, addr] = int(time.time()) + int(timeout)


class ELFirewalldTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vpskit-test-el-")
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)

    def host(self, distro="rocky", version="9.6"):
        root = self.temp / f"{distro}-{version}"
        root.mkdir()
        host.write_manifest(root, host.expand_profile("guard-only"))
        (root / "etc/os-release").write_text(f'ID="{distro}"\nVERSION_ID="{version}"\n')
        (root / "etc/resolv.conf").write_text("nameserver 9.9.9.9\n")
        log_dir = root / "var/log"
        log_dir.mkdir(parents=True)
        (log_dir / "fail2ban.log").touch()
        return root

    def test_el_plans_release_and_unit_interpreter(self):
        for distro, version in EL_RELEASES:
            with self.subTest(distro=distro, version=version):
                root = self.host(distro, version)
                plan = guard.GuardPlan.resolve(root)
                self.assertEqual(plan.firewall_backend, "firewalld")
                self.assertEqual(plan.jails, EL_JAILS)
                self.assertEqual(plan.ban_kinds, ("ssh", "portscan", "recidive"))
                self.assertEqual(tuple(runtime.managed_jails(root)), EL_JAILS)
                with patch.dict(os.environ, VPSKIT_PYTHON="/usr/bin/python3.11"):
                    units = plan.units(root / "etc")
                for path, raw in units.items():
                    self.assertEqual(b"Environment=VPSKIT_PYTHON=/usr/bin/python3.11\n" in raw,
                                     path.suffix == ".service")
                    if path.name == guard.SERVICE:
                        self.assertIn(b" firewalld.service", raw)
                    self.assertNotIn(b" ufw.service", raw)
        release = shield_lifecycle.release_files()
        for jail in EL_JAILS[2:5]:
            self.assertIn(runtime.FB / f"filter-{jail}.conf", release)

        for distro, version in (("debian", "12"), ("debian", "13"), ("ubuntu", "22.04"),
                                ("ubuntu", "24.04"), ("ubuntu", "26.04")):
            with self.subTest(distro=distro, version=version):
                root = self.host(distro, version)
                plan = guard.GuardPlan.resolve(root)
                self.assertEqual(plan.jails, guard.HOST_JAILS)
                with patch.dict(os.environ, VPSKIT_PYTHON="/usr/bin/python3"):
                    for path, raw in plan.units(root / "etc").items():
                        self.assertEqual(raw, (guard.TPL / "systemd" / path.name).read_bytes()
                                         .replace(b" docker.service", b""))

    def test_filters_parser_and_live_events(self):
        definitions = {}
        for jail in EL_JAILS[2:5]:
            ini = configparser.RawConfigParser()
            ini.read(runtime.FB / f"filter-{jail}.conf")
            self.assertEqual(ini["Definition"]["journalmatch"], "_TRANSPORT=kernel")
            definitions[jail] = ini["Definition"]

        def matches(line):
            return {jail for jail, cfg in definitions.items()
                    if re.search(cfg["failregex"].replace("<ADDR>", r"[\da-fA-F:.]+"), line)
                    and not (cfg.get("ignoreregex") and re.search(cfg["ignoreregex"], line))}

        for prefix in ("FINAL_REJECT:", "STATE_INVALID_DROP:", "filter_IN_public_REJECT:",
                       "filter_FWDO_public_DROP:"):
            for protocol, port, jails in (
                ("TCP", 3389, EL_JAILS[2:3] + EL_JAILS[4:5]),
                ("UDP", 55348, EL_JAILS[3:4]),
                *((proto, port, ()) for proto in ("TCP", "UDP") for port in (80, 443, 123)),
                ("UDP", 41641, ()),
            ):
                with self.subTest(prefix=prefix, protocol=protocol, port=port):
                    line = deny("2001:4860:abcd::1", port, protocol, prefix)
                    self.assertEqual(matches(line), set(jails))
                    self.assertEqual(matches("node kernel: " + line), set(jails))
                    wrapped = "2026-12-15T12:00:00+08:00 node kernel: " + line
                    event = guard.parse_firewall_log(wrapped)
                    self.assertEqual((event.backend, event.prefix, event.source, event.protocol, event.port),
                                     ("firewalld", prefix, "2001:4860:abcd::1", protocol, port))
                    self.assertEqual(event.scan, bool(jails))
                    live = live_inbound.format_event("fw", wrapped)
                    self.assertTrue(live.is_deny)
                    self.assertEqual(live.peer, event.source)
                    self.assertIn(prefix.rstrip(":"), live.summary)
                    self.assertTrue(live_inbound.format_event("fw", wrapped, raw_mode=True).is_deny)
        for prefix in ("filter_IN_public_ACCEPT:", "UNKNOWN_DROP:", "not a deny: FINAL_REJECT:"):
            line = deny(prefix=prefix)
            self.assertFalse(matches(line))
            self.assertIsNone(guard.parse_firewall_log(line))
            self.assertFalse(live_inbound.format_event("fw", line).is_deny)
            self.assertFalse(live_inbound.format_event("fw", line, raw_mode=True).is_deny)
        for prefix in ("[UFW BLOCK]", "[UFW6 DOCKER BLOCK]"):
            self.assertEqual(guard.parse_firewall_log(deny(prefix=prefix)).backend, "ufw")
        self.assertIsNone(guard.parse_firewall_log(deny().replace("PROTO=TCP", "PROTO=ICMP")))
        root = self.host()
        specs, _ = live_inbound.discover_sources(["fw"], root=root, which_fn=lambda _: True)
        self.assertIn("firewalld", specs[0].detail)

    def test_auto_blacklist_and_anomalies_protect_success_and_local_sources(self):
        root = self.host()
        with patch("builtins.print"):
            edge_cli.main(["--edge-init", "--root", str(root), "--wan", "ens7"])
        edge = runtime.Edge(root)
        policy.atomic(edge.sources / "source-whitelist.conf", "8.8.4.4\n45.44.43.5\n")
        protected = ("8.8.4.4", "9.9.9.9", "100.64.1.1", "127.0.0.3", "172.22.1.1",
                     "1.1.1.1", "7.7.7.7", "4.3.2.1", "45.44.43.1", "45.44.43.5")
        lines = [deny(addr) for addr in protected]
        lines.extend(deny(f"45.44.{network}.{index}", prefix="filter_IN_public_REJECT:")
                     for network in (42, 43) for index in range(1, 5) if (network, index) != (43, 1))
        lines.extend(deny("45.45.41.1", port, "UDP") for port in (80, 123, 443, 41641) for _ in range(5))
        lines.extend([deny("45.45.41.2", prefix="filter_IN_public_ACCEPT:"),
                      deny("45.45.41.3", prefix="[UFW BLOCK]")])

        def command(*args):
            if args == ("ip", "-j", "address"):
                return '[{"ifname":"ens7","addr_info":[{"local":"7.7.7.7"}]}]'
            if args[0] == "ip":
                return '[{"gateway":"4.3.2.1"}]'
            if args[0] == "journalctl":
                if "--lines=+1" in args:
                    return "1000000000.000000 host systemd[1]: boot"
                return ("\n".join(lines) if "-k" in args else
                        "Accepted publickey for owner from 45.44.43.1 port 30123 ssh2")
            return ""

        with (patch.object(runtime, "run", side_effect=command), patch("builtins.print"),
              patch.dict(os.environ, SSH_CONNECTION="1.1.1.1 1200 7.7.7.7 22")):
            added = edge.bl_auto(dry_run=True, repeat_bans=0)
            anomalies = edge.anomalies(as_json=True)
        self.assertEqual({entry.split()[0] for entry in added},
                         {"45.44.42.0/24", "45.44.43.2", "45.44.43.3", "45.44.43.4"})
        self.assertTrue(all("expires=" in entry for entry in added))
        rows = {row["ip"]: row for row in anomalies["ip_rows"]}
        self.assertTrue(all(rows[addr]["protected"] for addr in protected))
        self.assertTrue(all(f"45.45.41.{i}" not in rows for i in range(1, 4)))
        self.assertEqual(rows["45.44.42.1"]["categories"], {"fw_trap": 1})

    def test_online_cli_handoff_upgrade_audit_and_v2_rollback(self):
        for (distro, version), action in zip(EL_RELEASES, LEGACY_ACTIONS):
            with self.subTest(distro=distro, version=version, action=action):
                root = self.host(distro, version)
                machine = FirewalldHost(root, action)
                original = root / "etc/fail2ban/filter.d/firewalld-port-scan.conf"
                original.parent.mkdir(parents=True)
                machine.jail_file.parent.mkdir()
                policy.atomic(original, b"original filter\n", 0o640)
                owner = (original.stat().st_uid, original.stat().st_gid)
                policy.atomic(machine.jail_file, b"[DEFAULT]\nignoreip = 127.0.0.1\n", 0o600)
                baseline = machine.jail_file.read_bytes()

                def cli(*args):
                    edge_cli.main([*args, "--root", str(root)])

                with (patch.object(edge_cli, "Edge", SimulatedOnlineEdge),
                      patch.object(runtime, "run", side_effect=machine.run),
                      patch.object(runtime, "nft", side_effect=machine.nft),
                      patch.object(runtime, "table_exists", side_effect=lambda: machine.table),
                      patch.object(runtime.shutil, "which", return_value="/usr/sbin/restorecon"),
                      patch.dict(os.environ, SELINUX_MODE="enforcing", VPSKIT_PYTHON="/usr/bin/python3.11"),
                      patch("builtins.print")):
                    machine.running = False
                    with self.assertRaisesRegex(ValueError, "firewalld inactive"):
                        cli("--edge-init")
                    self.assertFalse(machine.table)
                    machine.running = True
                    cli("--edge-init")
                    edge = runtime.Edge(root)
                    self.assertEqual(machine.managed, EL_JAILS)
                    self.assertEqual(machine.mode, "unicast")
                    self.assertEqual(set(machine.tickets), {("f2b_ssh_v4", "45.44.42.5")})
                    entry = policy.read_json(edge.state / "handoff.json")[0]
                    self.assertEqual((entry["action"], entry["expiry"]), (action, machine.expiry))
                    manifest = (edge.state / "backup-manifest.json").read_bytes()
                    ticket = machine.tickets.copy()
                    cli("--edge-migrate")
                    cli("--edge-upgrade")
                    cli("--edge-audit")
                    self.assertEqual(ticket, machine.tickets)
                    self.assertEqual(manifest, (edge.state / "backup-manifest.json").read_bytes())
                    self.assertEqual(json.loads(manifest)["schema_version"], 2)
                    machine.mode = "off"
                    with self.assertRaisesRegex(ValueError, "LogDenied"):
                        cli("--edge-audit")
                    machine.mode = "all"
                    cli("--edge-audit")
                    machine.journal_readable = False
                    with self.assertRaisesRegex(RuntimeError, "kernel journal unavailable"):
                        cli("--edge-upgrade")
                    machine.journal_readable = True
                    cli("--edge-rollback")
                    self.assertTrue(machine.table)
                    self.assertEqual(machine.jail_file.read_bytes(), baseline)
                    self.assertEqual(stat.S_IMODE(machine.jail_file.stat().st_mode), 0o600)
                    self.assertEqual(original.read_bytes(), b"original filter\n")
                    self.assertEqual(stat.S_IMODE(original.stat().st_mode), 0o640)
                    self.assertEqual((original.stat().st_uid, original.stat().st_gid), owner)
                    cli("--edge-rollback", "--finish")
                    self.assertFalse(machine.table)
                    self.assertFalse((edge.state / "backup-manifest.json").exists())
                    self.assertFalse((edge.state / "handoff.json").exists())
                    self.assertFalse((edge.etc / "fail2ban/filter.d/firewalld-udp-scan.conf").exists())

                self.assertIn(("firewall-cmd", "--state"), machine.calls)
                self.assertIn(("firewall-cmd", "--get-log-denied"), machine.calls)
                self.assertEqual(machine.calls.count(("firewall-cmd", "--set-log-denied=unicast")), 1)
                self.assertIn(("journalctl", "-k", "-n", "1", "--no-pager"), machine.calls)
                self.assertIn(("systemctl", "restart", "fail2ban"), machine.calls)
                labels = [call for call in machine.calls if call[:2] == ("restorecon", "-F")]
                self.assertTrue(any(str(original) in call for call in labels))
                self.assertTrue(any(str(root / f"etc/systemd/system/{guard.SERVICE}") in call
                                    and str(root / "etc/systemd/system/vpskit-drop-sync.timer") in call
                                    for call in labels))
                self.assertFalse(any(call[0] == "ufw" for call in machine.calls))

    def test_shell_audit_and_ssh_context(self):
        script = r"""
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
vpskit_load_capabilities() { :; }
require_root() { :; }
host_profile() { echo guard-only; }
cap_enabled() { [[ "$1" == firewall || "$1" == host_guard || "$1" == fail2ban ]]; }
host_manages_srv() { return 1; }
detect_virt() { IS_CONTAINER=true; }
detect_ssh_state() { CURRENT_SSH_PORT=22222 CURRENT_SSH_PORTS=(22222 22224) SSH_LISTENING_PORTS=(22222 22224); }
_audit_ssh_isolation() { :; }
_audit_directory_kernel_security() { :; }
_audit_ssh_fail2ban_whitelist() { :; }
edge_cli() { [[ "$*" == --edge-audit ]]; }
sshd() { printf 'passwordauthentication no\n'; }
ss() { :; }
pgrep() { return 1; }
ufw() { echo 'unexpected ufw'; return 99; }
docker() { return 1; }
systemctl() { [[ "$*" == *fail2ban || "$*" == *docker && "$MOCK_DOCKER" == true ]]; }
getenforce() { echo Enforcing; }
semanage() {
    [[ "$*" == 'port -l' ]] || return 1
    printf 'ssh_port_t tcp 22, 22220-22223\n'
    if [[ "$MOCK_SSH_PORT" == true ]]; then printf 'ssh_port_t tcp 22224\n'; fi
    printf 'http_port_t udp 22224\n'
}
ip() {
    case "$*" in
        '-4 route show default') echo 'default dev wan4' ;;
        '-6 route show default') echo 'default dev wan6' ;;
    esac
}
firewall-cmd() {
    case "$*" in
        --state) echo running ;;
        --get-log-denied) echo "$MOCK_LOG_DENIED" ;;
        --get-zone-of-interface=wan4) echo external ;;
        --get-zone-of-interface=wan6) echo ipv6-public ;;
        --zone=ipv6-public*--query-port=22224/tcp) [[ "$MOCK_ZONE_PORT" == true ]] ;;
        *--query-port=*) return 0 ;;
        *) return 1 ;;
    esac
}
restorecon() { printf 'label %s\n' "$*"; }
if [[ "$1" == --context ]]; then
    os_detect_platform
    SSH_TX_DIR="${VPSKIT_LOG_FILE%/*}" SSH_JUMP_USER=sshgate
    _render_sshd_hardening() { printf 'Port 22222\n'; }
    write_file_idempotent() { cat >/dev/null; }
    _check_ssh_effective_policy() { :; }
    systemctl() { :; }
    _ssh_apply_listener_config reload-or-restart 22222
else
    main "$@"
fi
"""
        for distro, version in EL_RELEASES:
            root = self.host(distro, version)
            env = dict(os.environ, VPSKIT_HOST_ROOT="/", VPSKIT_HOST_PROFILE="guard-only",
                       VPSKIT_HOST_MODE="managed", OS_RELEASE_FILE=str(root / "etc/os-release"),
                       PYTHONDONTWRITEBYTECODE="1", VPSKIT_LOG_FILE=str(root / "vpskit.log"))

            def shell(arg, *, docker="false", denied="unicast", ssh_port="true", zone_port="true"):
                return subprocess.run(["bash", "-c", script, "test-el", arg], cwd=ROOT,
                                      env=dict(env, MOCK_DOCKER=docker, MOCK_LOG_DENIED=denied,
                                               MOCK_SSH_PORT=ssh_port, MOCK_ZONE_PORT=zone_port),
                                      text=True, capture_output=True, timeout=10)

            with self.subTest(distro=distro, version=version):
                clean = shell("--audit")
                self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
                self.assertIn("[PASS] firewalld", clean.stdout)
                self.assertIn("[PASS] firewalld LogDenied=unicast", clean.stdout)
                self.assertIn("[PASS] SELinux Enforcing", clean.stdout)
                self.assertIn("[PASS] SELinux ssh_port_t 已覆盖 22222/tcp", clean.stdout)
                self.assertIn("[PASS] firewalld external (runtime) 已放行 SSH 22222/tcp", clean.stdout)
                self.assertIn("[PASS] firewalld ipv6-public (permanent) 已放行 SSH 22224/tcp", clean.stdout)
                self.assertNotIn("Docker 转发隔离", clean.stdout)
                docker = shell("--audit", docker="true")
                self.assertEqual(docker.returncode, 0, docker.stdout + docker.stderr)
                self.assertIn("[WARN] 检测到运行中的未纳管 Docker", docker.stdout)
                self.assertNotIn("DOCKER-USER", docker.stdout)
                unsafe = shell("--audit", denied="off", ssh_port="false")
                self.assertNotEqual(unsafe.returncode, 0, unsafe.stdout)
                self.assertIn("[FAIL] firewalld LogDenied=off", unsafe.stdout)
                self.assertIn("[FAIL] 无法确认 SELinux ssh_port_t 已覆盖 22224/tcp", unsafe.stdout)
                wrong_zone = shell("--audit", zone_port="false")
                self.assertNotEqual(wrong_zone.returncode, 0)
                self.assertIn("[FAIL] firewalld ipv6-public (runtime) 缺少 SSH 22224/tcp", wrong_zone.stdout)
                self.assertIn("[PASS] firewalld external (runtime) 已放行 SSH 22224/tcp", wrong_zone.stdout)
                self.assertNotIn("unexpected ufw", clean.stdout + docker.stdout + unsafe.stdout)
                context = shell("--context")
                self.assertEqual(context.returncode, 0, context.stderr)
                self.assertIn("label -RF /etc/ssh/sshd_config.d/00-vpskit-hardening.conf", context.stdout)

    def test_ssh_rules_follow_ipv4_ipv6_zones_with_default_only_for_unbound_interface(self):
        script = r"""
source lib/os_compat.sh
source modules/05-firewall.sh
FIREWALL_BACKEND=firewalld
SSH_TX_DIR="$1"
ip() {
    case "$*" in
        '-4 route show default') echo 'default via 192.0.2.1 dev wan4' ;;
        '-6 route show default') printf 'default dev wan4\ndefault dev wan6\ndefault dev unbound\n' ;;
        *) return 1 ;;
    esac
}
firewall-cmd() {
    case "$*" in
        --state) echo running ;;
        --get-zone-of-interface=wan4) echo external ;;
        --get-zone-of-interface=wan6) echo ipv6-public ;;
        --get-zone-of-interface=unbound) echo 'no zone'; return 2 ;;
        --get-default-zone) echo public ;;
        *--query-port=22222/tcp) return 1 ;;
        *--query-port=22/tcp|*--query-service=ssh) return 0 ;;
        *) echo "$*" ;;
    esac
}
os_firewalld_wan_zones
os_firewall_allow_tcp_port 22222
firewall_cleanup_old_ssh_port 22 22222
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", "-euo", "pipefail", "-c", script, "el-zones", tmp],
                                    cwd=ROOT, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            output = result.stdout.splitlines()
            self.assertEqual(output[:3], ["external", "ipv6-public", "public"])
            undo = (Path(tmp) / "firewalld-undo").read_text().splitlines()
            for zone in output[:3]:
                for scope, flags in (("runtime", ""), ("permanent", " --permanent")):
                    for command in ("add-port=22222/tcp", "remove-port=22/tcp", "remove-service=ssh"):
                        self.assertEqual(output.count(f"--zone={zone}{flags} --{command}"), 1)
                    self.assertIn(f"{scope} remove port=22222/tcp {zone}", undo)
                    self.assertIn(f"{scope} add port=22/tcp {zone}", undo)
                    self.assertIn(f"{scope} add service=ssh {zone}", undo)

    def test_offline_firewalld_resolves_networkmanager_zones_before_default(self):
        script = r"""
source lib/os_compat.sh
ip() {
    case "$*" in
        '-4 route show default') printf 'default dev bound\ndefault dev profile\n' ;;
        '-6 route show default') printf 'default dev profile\ndefault dev direct\ndefault dev unbound\n' ;;
        *) return 1 ;;
    esac
}
firewall-offline-cmd() {
    echo "firewalld $*" >&2
    case "$*" in
        --get-zone-of-interface=bound) echo external ;;
        --get-zone-of-interface=profile) echo 'no zone'; return 2 ;;
        --get-zone-of-interface=direct) return 0 ;;
        --get-zone-of-interface=unbound) return 1 ;;
        --get-default-zone) echo public ;;
        *) return 97 ;;
    esac
}
nmcli() {
    echo "nmcli $*" >&2
    case "$*" in
        '-g connection.zone dev show direct') echo dmz ;;
        '-g connection.zone dev show profile') return 2 ;;
        '-g GENERAL.CONNECTION dev show profile') echo 'WAN uplink' ;;
        '-g connection.zone connection show WAN uplink') [[ "$#" == 5 ]] || return 97; echo trusted ;;
        '-g connection.zone dev show unbound') echo -- ;;
        '-g GENERAL.CONNECTION dev show unbound') echo -- ;;
        *) return 97 ;;
    esac
}
os_firewalld_wan_zones firewall-offline-cmd
"""
        result = subprocess.run(["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", script], cwd=ROOT,
                                env=dict(os.environ, BASH_ENV=os.devnull),
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["external", "trusted", "dmz", "public"])
        self.assertEqual(result.stderr.splitlines(), [
            "firewalld --get-zone-of-interface=bound",
            "firewalld --get-zone-of-interface=profile",
            "firewalld --get-zone-of-interface=direct",
            "firewalld --get-zone-of-interface=unbound",
            "firewalld --get-default-zone",
        ])


if __name__ == "__main__":
    unittest.main()
