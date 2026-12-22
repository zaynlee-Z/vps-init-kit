"""Offline Phase 2B flows. Only the temporary root and stubbed services are used."""
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import edge_policy
import edge_runtime
import host_manifest
import live_inbound
import shield_lifecycle
import srv_admin_bind
import srv_restore
import stack_registry as registry

PAIR = "01-npmplus,03-cpa"
SHELL = r'''
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
T="$VPSKIT_HOST_ROOT"
record() { echo "$*" >> "$T/actions"; }
require_root() { :; }
detect_os() { :; }
detect_network() { :; }
detect_ssh_state() { CURRENT_SSH_PORT=22; CURRENT_SSH_PORTS=(22); }
run_all_detections() { detect_ssh_state; }
ss() { :; }
install() {
    if [[ "$1" == -d ]]; then mkdir -p "${!#}"; else command install -m 0640 "$7" "$8"; fi
}
chown() { :; }
_ensure_service_uid() { record uid "$@"; }
_ensure_docker_net_core() { NET_CORE_PREFIX=172.22.0; }
_srv_archive_lock() { :; }
edge_managed() { return 1; }
nft() { return 1; }
firewall_allow_docker_port() { record allow "$@"; }
firewall_deny_docker_port() { record deny "$@"; }
ufw() { echo "Status: active"; }
_inject_ufw_docker_rules() { :; }
_inject_ufw_docker_ipv6_rules() { :; }
tailscale() { :; }
_tailscale_corp_dns() { echo false; }
systemctl() { record systemctl "$@"; }
write_file_idempotent() { mkdir -p "$(dirname "$1")"; cat > "$1"; }
prompt_input() { record prompt "$1"; printf -v "$3" '%s' "${ANSWER:-$2}"; }
docker() {
    record docker "$@"
    case "$1 $2" in
        "ps -a") echo "npmplus running" ;;
        "ps --no-trunc") printf 'dg dockge\nko komari\nfb filebrowser\ncp cpa\nnm npmplus\nxx foreign\n' ;;
        "network inspect") echo '[{"Subnet":"172.22.0.0/24","Gateway":"172.22.0.1"}]' ;;
        "stop -t"|"ps -q") : ;;
        *) return 1 ;;
    esac
}
backup_init_session() {
    CURRENT_BACKUP_DIR="$T/snapshot"
    mkdir -p "$CURRENT_BACKUP_DIR/files"
    touch "$CURRENT_BACKUP_DIR/manifest.tsv"
}
run_module_clean() { record clean; }
run_module_base() { record base; }
run_module_docker() { record engine; }
run_module_security() {
    record security
    local marker="$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
    mkdir -p "$(dirname "$marker")"
    backup_register_target "$marker"
    touch "$marker"
}
komari_install_zig_agent() { record agent; }
run_module_status() { [[ -f "$T/etc/vpskit/host.json" ]]; record status; }
main "$@"
'''


class StackSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.srv = self.root / "srv"
        self.ops = self.srv / "ops"
        self.release = self.root / "os-release"
        self.release.write_text("ID=debian\nVERSION_ID=13\n")

    def cli(self, *args, ok=True, answer=""):
        result = subprocess.run(["bash", "-c", SHELL, "test", *args], cwd=ROOT, capture_output=True,
                                text=True, timeout=25, env={
                                    "PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1",
                                    "VPSKIT_HOST_ROOT": str(self.root), "VPSKIT_TEST_TTY": "true",
                                    "VPSKIT_LOG_FILE": str(self.root / "log"), "ANSWER": answer,
                                    "OS_RELEASE_FILE": str(self.release)})
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode == 0, ok, out)
        return out

    def manage(self, profile="no-panel", stacks=PAIR):
        host_manifest.write_manifest(self.root, host_manifest.expand_profile(profile, stacks=stacks))

    def ports(self):
        with (self.ops / "ports.env").open() as source:
            return srv_restore.load_ports(source, required=registry.required_ports(PAIR))

    def actions(self):
        return (self.root / "actions").read_text()

    def test_registry_alignment(self):
        self.assertEqual(len(registry.STACKS), 11)
        self.assertEqual(host_manifest.STACKS, tuple(registry.STACKS))
        self.assertEqual(edge_policy.SRV_STACKS, registry.SRV_STACKS)
        self.assertEqual(len(registry.required_ports(None)), 18)
        self.assertEqual(set(registry.required_ports(None)), srv_restore.PORTS)
        self.assertEqual(len(registry.required_uids(None)), 5)
        self.assertEqual(len(registry.required_static_ips(None)), 3)
        self.assertEqual(set(registry.required_static_ips(None)), set(srv_restore.NET_CORE_ADDRESSES))
        self.assertEqual(set(registry.required_admin_ports(None)), {
            v for binding in srv_admin_bind.ADMIN_PORTS.values() for v in binding.values()})
        self.assertIn("stack_registry.py", shield_lifecycle.PYTHON_FILES)
        with self.assertRaises(ValueError):
            registry.selection("01-npmplus,01-npmplus")

    def test_smtp_relay_template_and_default_vaultwarden_linkage(self):
        compose = (ROOT / "templates/srv/stacks/10-smtp-relay/compose.yaml").read_text()
        self.assertIn("image: docker.io/boky/postfix:latest", compose)
        self.assertIn('"127.0.0.1:${SMTP_RELAY_LOCAL_PORT}:25/tcp"', compose)
        self.assertNotIn('"${SMTP_RELAY_LOCAL_PORT}:25/tcp"', compose)
        self.assertIn("- net_core", compose)

        script = r'''
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
SRV_SELECTION=05-vaultwarden,10-smtp-relay
SRV_TZ=Etc/UTC SRV_DOMAIN=example.org NET_CORE_PREFIX=172.22.0
VW_LOCAL_PORT=51005 VW_ADMIN_TOKEN=test-token SMTP_RELAY_LOCAL_PORT=51010
_srv_snippets() { :; }
chown() { :; }
install() {
    if [[ "$1" == "-d" ]]; then mkdir -p "${@: -1}"; else command install -m 0640 "$7" "$8"; fi
}
mkdir -p "$SRV_ROOT/stacks/05-vaultwarden"
cat > "$SRV_ROOT/stacks/05-vaultwarden/.env" <<'ENV'
SMTP_HOST=custom-relay
SMTP_FROM=noreply@example.com
ENV
_render_stack_files
cat "$SRV_ROOT/stacks/05-vaultwarden/.env"
'''
        result = subprocess.run(["bash", "-c", script], cwd=ROOT, text=True,
                                capture_output=True, timeout=20,
                                env={**os.environ, "VPSKIT_HOST_ROOT": str(self.root),
                                     "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        env = (self.srv / "stacks/05-vaultwarden/.env").read_text()
        self.assertIn("SMTP_HOST=custom-relay", env)
        self.assertIn("SMTP_PORT=25", env)
        self.assertIn("SMTP_SECURITY=off", env)
        self.assertIn("SMTP_FROM=noreply@example.org", env)
        self.assertIn("SMTP_FROM_NAME=Vaultwarden", env)
        self.assertEqual((self.srv / "stacks/10-smtp-relay/.env").stat().st_mode & 0o777, 0o600)

    def assert_pair(self):
        ports = self.ports()
        self.assertEqual(ports.keys() & srv_restore.PORTS, {
            "NPM_ADMIN_PORT", "CPA_ADMIN_PORT", "CPA_KEEPER_PORT", "CPA_OAUTH_LOCAL_PORT"})
        self.assertEqual(ports["NPM_NET_IP"], "172.22.0.10")
        self.assertFalse(any(k.startswith(("SUI_", "WARP_", "VW_", "SUBBOOST_")) for k in ports))
        self.assertEqual({d.name for d in (self.srv / "stacks").iterdir()}, set(PAIR.split(",")))
        self.assertEqual({d.name for d in (self.srv / "data").iterdir()}, {"npmplus", "cpa", "vpskit-geoip"})
        self.assertEqual({d.name for d in (self.srv / "logs").iterdir()}, {"npmplus", "cpa"})
        self.assertIn('  - "172.22.0.10/32"', (self.srv / "data/cpa/config.yaml").read_text())
        self.assertEqual((self.srv / "data/cpa/plugins").stat().st_mode & 0o777, 0o750)
        self.assertNotIn("shield", (self.srv / "stacks/01-npmplus/compose.yaml").read_text())
        self.assertFalse(list(self.root.rglob("*shield*")))
        self.assertFalse(list(self.root.rglob("*warp*")))
        self.assertFalse(list(self.ops.rglob("*sui*")))
        for name in ("admin-cpa", "admin-rescue"):
            raw = (self.ops / f"nginx-snippets/{name}-guard.conf").read_text()
            for token in ("100.64.0.0/10", "fd7a:115c:a1e0::/48", "127.0.0.1", "::1", "return 444;"):
                self.assertIn(token, raw)
            self.assertNotRegex(raw, r'__SUI_NET_IP__|allow\s*;|172\.22\.0\.20|vpskit_peer = ""')
        self.assertNotIn("02-s-ui", (self.srv / "README.md").read_text())
        self.assertEqual(registry.read_stack_manifest(self.srv)["stacks"], PAIR.split(","))
        self.assertEqual((self.ops / registry.MANIFEST).stat().st_mode & 0o777, 0o600)
        self.assertEqual({line for line in self.actions().splitlines() if line.startswith(("uid ", "allow "))},
                         {"uid 20010 svc_npmplus", "uid 20030 svc_cpa", "allow 443/tcp", "allow 443/udp"})
        self.assertNotIn("docker start", self.actions())

    def test_no_panel_install_and_archive(self):
        self.cli("--profile", "apply", "no-panel", "--stacks", PAIR, "--srv-domain", "example.org", answer="YES")
        self.assert_pair()
        self.assertIn("clean\nbase\nengine\nsecurity\n", self.actions())
        self.assertNotIn("prompt 请输入 s-ui", self.actions())
        archive = self.root / "backup.tar.gz"
        (self.srv / "data/komari").mkdir()
        self.cli("--backup-srv", archive, "--yes")
        with tarfile.open(archive) as tar:
            self.assertNotIn("srv/data/komari", tar.getnames())
        stage = self.root / "check"
        stage.mkdir(mode=0o700)
        srv_restore.stage_archive(archive, stage)
        self.assertEqual(set(srv_restore.net_core_plan(stage / "srv", stacks=PAIR)[3]), {"NPM_NET_IP"})
        self.cli("--restore-srv", archive, "--yes")
        self.assertTrue((self.srv / "data/komari").is_dir())
        self.assertFalse(list(self.root.rglob("*shield*")))

    def test_standalone_selection_and_legacy(self):
        self.cli("--init-srv", "--stacks", PAIR, "--yes")
        self.assert_pair()
        with self.assertRaises(ValueError):
            srv_restore.load_ports(StringIO((self.ops / "ports.env").read_text()))
        self.cli("--init-srv", "--yes")
        self.assertEqual(len(list((self.srv / "stacks").iterdir())), 11)
        self.assertEqual(self.ports().keys() & srv_restore.PORTS, srv_restore.PORTS)
        (self.ops / registry.MANIFEST).unlink()
        archive = self.root / "old.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(self.srv / "ops/ports.env", "srv/ops/ports.env")
            tar.add(self.srv / "stacks/01-npmplus", "srv/stacks/01-npmplus")
        stage = self.root / "check"
        stage.mkdir(mode=0o700)
        srv_restore.stage_archive(archive, stage)
        self.root = self.root / "destination"
        self.root.mkdir()
        self.srv = self.root / "srv"
        self.ops = self.srv / "ops"
        self.manage()
        self.cli("--restore-srv", archive, "--yes")
        self.assertFalse((self.srv / "data/s-ui").exists())
        self.assertFalse(list(self.root.rglob("*shield*")))
        self.assertFalse(host_manifest.resolve_host(self.root)["capabilities"]["shield"])
        self.assertNotIn("shield", (self.srv / "stacks/01-npmplus/compose.yaml").read_text())
        self.assertFalse((self.ops / "nginx-snippets/admin-shield-guard.conf").exists())

    def test_edge_roles_overlay_logs_and_stale_trust(self):
        self.manage()
        edge = edge_runtime.Edge(self.root)
        with patch.object(edge_runtime, "run", return_value=""):
            config = edge.init_from_srv(web_override=[("eth0", "192.0.2.1")], install_units=False)
        self.assertEqual(set(config["admin_sites"]), {"ops-npm", "ops-cpa"})
        self.assertEqual(config["sub_sites"] + config["status_sites"], [])
        self.assertEqual(config["api_sites"], ["api"])
        self.assertNotIn("f2b_proxy", edge_policy.firewall(config))
        self.assertNotIn("sui-reality-scan", str(edge.overlay()))
        self.assertEqual(len(edge.jails()), 10)
        self.assertEqual(live_inbound.parse_source_selection("", root=self.root), ["ssh", "npm", "f2b", "fw", "cpa"])
        logs = self.srv / "logs/npmplus"
        logs.mkdir(parents=True)
        (logs / "access.log").touch()
        dump = f"log_format alog '{edge_runtime.LEGACY_FORMAT}';\naccess_log /data/nginx/logs/access.log alog;"
        lines = "\n".join(f"[2026-12-01T06:30:35-05:00] peer=198.51.100.1 site={role} method=GET reason=none status=200"
                          for role in ("admin", "api", "fallback"))
        with patch.object(edge_runtime, "npm_nginx", return_value=dump), patch.object(edge_runtime, "run", return_value=lines):
            edge.check_logs()
        with patch.object(edge_runtime, "npm_nginx", return_value='if ($vpskit_peer = "172.22.0.20") {'):
            with self.assertRaisesRegex(ValueError, "SUI_NET_IP.*Advanced"):
                edge.audit()

    def test_sui_retirement_and_overlay_rollback(self):
        self.manage(stacks=PAIR + ",02-s-ui")
        self.cli("--init-srv", "--yes")
        guard = self.ops / "nginx-snippets/admin-cpa-guard.conf"
        self.assertIn("172.22.0.20", guard.read_text())
        edge = edge_runtime.Edge(self.root)
        edge.render(edge_policy.TPL / "edge.example.json")
        (edge.state / "enabled").touch()
        action = edge.etc / "fail2ban/action.d/vpskit-edge.conf"
        action.parent.mkdir(parents=True)
        action.write_text("previous action")
        with patch.object(edge, "snapshot", return_value=[]), patch.object(edge_runtime, "run", return_value=""):
            edge.prepare_migration()
        self.assertEqual((edge.state / "legacy-overlay/3").read_text(), "previous action")
        migration = edge.state / "migration.json"
        migration.write_text(json.dumps(dict(json.loads(migration.read_text()), phase="active")))
        before = self.ports()
        self.cli("--stacks", "disable", "02-s-ui", answer="YES")
        self.assertEqual(before, self.ports())
        self.assertNotIn("172.22.0.20", guard.read_text())
        self.assertNotIn("172.22.0.20", (guard.parent / "admin-rescue-guard.conf").read_text())
        self.assertFalse((guard.parent / "admin-sui-guard.conf").exists())
        self.assertIn(f"deny {before['SUI_REALITY_PORT']}/tcp", self.actions())

        def run(*args, **kwargs):
            if args[0] == "nft":
                if "chain" in args:
                    return '{"nftables":[{"rule":{"handle":42,"expr":[{"match":{"right":"@f2b_proxy_v4"}}]}}]}'
                return '{"nftables":[{"set":{"name":"f2b_proxy_v4"}},{"set":{"name":"f2b_proxy_v6"}}]}'
            return "vpskit-edge" if args[-1] == "actions" else ""

        with (patch.object(edge_runtime, "run", side_effect=run), patch.object(edge_runtime, "nft") as nft,
              patch.object(edge_runtime, "npm_nginx"), patch.object(edge, "bans", return_value=[]),
              patch("builtins.print")):
            edge.upgrade_runtime()
            batch = next(call.args[0] for call in nft.call_args_list if not call.kwargs.get("check"))
            self.assertIn("delete rule inet vpskit_edge prerouting handle 42", batch)
            self.assertIn("delete set inet vpskit_edge f2b_proxy_v6", batch)
            self.assertNotIn("ops-sui", (self.ops / "edge.json").read_text())
            self.assertNotIn("f2b_proxy", (edge.nftdir / "edge.nft").read_text())
            self.assertNotIn("sui-reality-scan", (edge.etc / "fail2ban/jail.d/99-vpskit-edge.local").read_text())
            edge.rollback(False, False)
        self.assertEqual(action.read_text(), "previous action")

    def test_custom_without_edge_and_missing_selected_port(self):
        self.manage("custom", "06-filebrowser")
        self.cli("--init-srv", "--yes")
        self.assertFalse((self.ops / "edge-runtime").exists())
        self.assertFalse((self.srv / "data/cpa").exists())
        self.assertFalse((self.ops / "nginx-snippets").exists())
        self.assertEqual(live_inbound.core_sources(self.root), ["ssh", "f2b", "fw"])
        (self.ops / "ports.env").write_text("SRV_DOMAIN=example.org\n")
        archive = self.root / "incomplete.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(self.ops, "srv/ops")
        check = self.root / "stage"
        check.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "missing required"):
            srv_restore.stage_archive(archive, check)

    def test_stack_actions_incremental_and_confirmation(self):
        self.manage()
        self.cli("--init-srv", "--yes")
        self.assert_pair()
        original = self.ports()
        self.assertIn("npmplus=running", self.cli("--stacks", "list"))
        self.assertIn("custom", self.cli("--stacks", "add", "00-dockge", ok=False))
        self.cli("--stacks", "plan", "06-filebrowser")
        self.assertFalse((self.srv / "data/filebrowser").exists())
        self.cli("--stacks", "add", "06-filebrowser", "--yes")
        self.assertTrue(original.items() <= self.ports().items())
        before = self.ports()
        data = self.srv / "data/filebrowser/files/keep"
        data.write_text("retained")
        self.cli("--stacks", "disable", "06-filebrowser", "--yes", ok=False)
        self.cli("--stacks", "disable", "06-filebrowser", answer="yes", ok=False)
        self.assertNotIn("docker stop", self.actions())
        self.cli("--stacks", "disable", "06-filebrowser", answer="YES")
        self.assertIn("docker stop -t 20 fb", self.actions())
        self.assertNotIn("docker stop -t 20 cp", self.actions())
        self.assertEqual(data.read_text(), "retained")
        self.assertEqual(host_manifest.resolve_host(self.root)["stacks"], PAIR.split(","))
        self.cli("--stacks", "enable", "06-filebrowser", "--yes")
        self.assertEqual(self.ports(), before)

    def test_full_install_and_downgrade(self):
        self.cli("--profile", "apply", "full", "--stacks", "00-dockge," + PAIR + ",04-komari",
                 "--srv-domain", "example.org", answer="YES")
        self.assertIn("security\nagent\n", self.actions())
        unit = self.root / "etc/systemd/system/vpskit-shield.service"
        self.assertTrue(unit.exists())
        history = []
        for name in ("var/lib/vpskit-shield", "var/lib/vpskit-shield-broker", "srv/data/komari", "srv/data/dockge"):
            path = self.root / name / "history"
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text("retained")
            history.append(path)
        self.assertIn("/var/lib/vpskit-shield", self.cli("--profile", "plan", "no-panel"))
        self.cli("--profile", "apply", "no-panel", "--yes", ok=False)
        self.assertTrue(unit.exists())
        self.cli("--profile", "apply", "no-panel", answer="YES")
        self.assertFalse(unit.exists())
        self.assertFalse((self.root / "etc/vpskit-shield/proxy.env").exists())
        self.assertFalse((self.ops / "nginx-snippets/admin-shield-guard.conf").exists())
        self.assertNotIn("shield", (self.srv / "stacks/01-npmplus/compose.yaml").read_text())
        self.assertEqual(host_manifest.resolve_host(self.root)["stacks"], PAIR.split(","))
        self.assertTrue(all(p.read_text() == "retained" for p in history))
        self.assertEqual(self.actions().count("clean\n"), 1)

    def test_profile_boundaries(self):
        self.release.write_text("ID=rocky\nVERSION_ID=9.5\n")
        for name in ("full", "no-panel"):
            self.assertIn("EL 9/10", self.cli("--profile", "apply", name, answer="YES", ok=False))
        self.manage("bootstrap-only", None)
        self.assertIn("SRV", self.cli("--restore-srv", "missing", ok=False))
        self.assertFalse(self.srv.exists())


if __name__ == "__main__":
    unittest.main()
