"""Offline Phase 2A regressions for Edge, optional Shield and Jammy."""

import asyncio
from contextlib import ExitStack, redirect_stderr
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import edge_cli
import backup_restore
import edge_policy
import edge_runtime
import host_manifest
import live_inbound
import py_compat
import shield_lifecycle
import shield_store


class NoPanelTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.edge = edge_runtime.Edge(self.root)
        self.env = {"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1",
                    "VPSKIT_HOST_ROOT": temp.name, "VPSKIT_LOG_FILE": str(self.root / "log")}
        host_manifest.write_manifest(self.root, host_manifest.expand_profile("no-panel"))

    def run_shell(self, *args, ok=True):
        result = subprocess.run(["bash", *args], env=self.env, cwd=ROOT, text=True,
                                capture_output=True, timeout=20)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode == 0, ok, output)
        return output

    def ports(self):
        self.edge.ops.mkdir(parents=True)
        (self.edge.ops / "ports.env").write_text(
            'SRV_DOMAIN=example.com\nSUI_NET_IP=172.22.0.20\nSUI_ADMIN_USER="owner#1"\n'
            'NPM_NET_IP=172.22.0.10\nWARP_NET_IP=172.22.0.80\nNPM_ADMIN_PORT=54001\n'
        )

    def assert_no_shield(self):
        self.assertEqual(list(self.root.rglob("*shield*")), [])
        self.assertFalse((self.root / "etc/vpskit-shield/proxy.env").exists())
        self.assertNotIn("ops-kit", (self.edge.ng / "http-base.conf").read_text())
        config = self.edge.ops / "edge.json"
        if config.exists():
            self.assertNotIn("ops-kit", config.read_text())

    def test_render_with_and_without_topology(self):
        self.ports()
        self.run_shell("vpskit.sh", "--edge-render", "--root", self.root)
        self.assert_no_shield()
        self.run_shell("vpskit.sh", "--edge-render", "--config", edge_policy.TPL / "edge.example.json",
                       "--root", self.root)
        self.assertTrue((self.edge.ops / "edge.json").is_file())
        self.assert_no_shield()
        routes = (self.edge.ops / "s-ui-snippets/routing-and-warp.json").read_text()
        self.assertNotIn("ops-kit", routes)
        admin = json.loads(routes)["rules"][2]
        self.assertIn("ops-sui.example.com", admin["domain"])
        self.assertEqual(admin["auth_user"], ["owner#1"])
        with patch("builtins.print"):
            self.edge.sites("add", "test", "status")
            self.edge.sites("del", "test")
        self.assert_no_shield()

    def test_init_from_srv_uses_preview_capabilities(self):
        self.ports()
        host = self.root / "bootstrap"
        host.mkdir()
        host_manifest.write_manifest(host, host_manifest.expand_profile("bootstrap-only"))
        self.env["VPSKIT_HOST_ROOT"] = str(host)
        self.env["PATH"] = f"{self.root}:{self.env['PATH']}"
        for name, body in (("sshd", "echo 'port 22222'"), ("docker", "exit 1"), ("ip", "exit 1")):
            path = self.root / name
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o700)
        output = self.run_shell("vpskit.sh", "--edge-init-from-srv", "--web", "ens7=192.0.2.10",
                                "--root", self.root)
        self.assertEqual(json.loads(output)["ssh_tcp"], [22222])
        self.assertTrue((self.edge.etc / "systemd/system/vpskit-edge-nft.service").is_file())
        self.assertEqual(self.edge.conf()["admin_tcp"], [54001])
        self.assert_no_shield()

    def test_legacy_and_full_render_override_restricted_host(self):
        host = self.root / "host"
        host.mkdir()
        host_manifest.write_manifest(host, host_manifest.expand_profile("bootstrap-only"))
        self.env["VPSKIT_HOST_ROOT"] = str(host)
        for profile in ("legacy", "full"):
            with self.subTest(profile=profile):
                target = self.root / profile
                if profile == "full":
                    target.mkdir()
                    host_manifest.write_manifest(target, host_manifest.expand_profile(profile))
                self.run_shell("vpskit.sh", "--edge-render", "--root", target)
                for unit in shield_lifecycle.UNITS:
                    self.assertTrue((target / "etc/systemd/system" / unit).is_file())
                self.assertIn("ops-kit", (target / "etc/vpskit-shield/proxy.env").read_text())
                self.assertIn("ops-kit", (target / "srv/ops/edge-runtime/nginx/http-base.conf").read_text())

    def edge_command(self, *args):
        with patch.object(edge_cli, "Edge", return_value=self.edge), patch("builtins.print"):
            edge_cli.main(args)

    def test_upgrade_keeps_admin_bindings_without_shield(self):
        e = self.edge
        e.render(edge_policy.TPL / "edge.example.json")
        (e.state / "enabled").touch()
        (e.state / "migration.json").write_text('{"phase":"active"}')
        compose = self.root / "srv/stacks/01-npmplus/compose.yaml"
        compose.parent.mkdir(parents=True)
        compose.write_text('      - "${NPM_ADMIN_PORT}:81/tcp"\n')

        def run(*args, **kwargs):
            if args[0] == "nft":
                return '{"nftables":[]}'
            return "vpskit-edge" if args[-1] == "actions" else ""

        with ExitStack() as stack:
            for name in ("preflight_release", "render_gateway", "stage_npmplus_mount", "install", "refresh"):
                stack.enter_context(patch.object(shield_lifecycle, name, side_effect=AssertionError(name)))
            calls = stack.enter_context(patch.object(edge_runtime, "run", side_effect=run))
            stack.enter_context(patch.object(edge_runtime, "nft"))
            stack.enter_context(patch.object(edge_runtime, "npm_nginx"))
            stage = stack.enter_context(patch.object(edge_cli, "stage_admin_bindings", wraps=edge_cli.stage_admin_bindings))
            self.edge_command("--edge-upgrade")
            stage.assert_called_once_with(self.root / "srv")
            calls.assert_any_call("fail2ban-client", "reload")
        self.assertIn("ADMIN_BIND_PREFIX", compose.read_text())
        self.assertTrue((e.etc / "systemd/system/vpskit-whitelist-sync.timer").is_file())
        self.assert_no_shield()

    def test_edge_audit_and_rollback_leave_disabled_shield_residue_untouched(self):
        self.edge.render()
        proxy = self.root / "etc/vpskit-shield/proxy.env"
        proxy.parent.mkdir()
        proxy.write_text("SHIELD_ORIGIN=https://old.example.com\n")
        self.assertIsNone(self.edge.shield_host())
        unit = self.edge.etc / "systemd/system/vpskit-shield.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("historical unit\n")
        runtime = self.root / shield_lifecycle.RUNTIME.relative_to("/") / "current"
        runtime.parent.mkdir(parents=True)
        runtime.write_text("historical release")
        originals = {path: path.read_bytes() for path in (proxy, unit, runtime)}
        with (patch.object(self.edge, "audit") as audit, patch.object(self.edge, "rollback") as rollback,
              patch.object(shield_lifecycle, "audit") as shield_audit, patch.object(shield_lifecycle, "stop") as stop):
            self.edge_command("--edge-audit")
            audit.assert_called_once()
            shield_audit.assert_not_called()
            for options in ((), ("--finish",), ("--force",)):
                with self.subTest(options=options), redirect_stderr(io.StringIO()) as stderr:
                    with patch.object(edge_cli, "Edge", return_value=self.edge):
                        edge_cli.main(["--edge-rollback", *options])
                    self.assertIn("vpskit --panel rollback --yes", stderr.getvalue())
                    rollback.assert_called_with("--finish" in options, "--force" in options)
                    stop.assert_not_called()
                    self.assertEqual({path: path.read_bytes() for path in originals}, originals)

    def test_edge_rollback_still_stops_shield_when_enabled(self):
        host_manifest.write_manifest(self.root, host_manifest.expand_profile("full"))
        self.edge = edge_runtime.Edge(self.root)
        self.edge.render()
        with patch.object(self.edge, "rollback"), patch.object(shield_lifecycle, "stop") as stop:
            self.edge_command("--edge-rollback", "--finish")
        stop.assert_called_once_with(edge_cli.run, remove=True, root=self.root)

    def test_toolbox_audit_warns_only_for_residue(self):
        script = r'''
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
require_root() { :; }
detect_os() { :; }
detect_virt() { :; }
detect_ssh_state() { :; }
sshd() { echo 'passwordauthentication no'; }
ss() { :; }
ufw() { echo 'Status: active'; }
systemctl() { return 1; }
_status_srv() { return 1; }
_ssh_tx_pending() { return 1; }
_audit_ssh_isolation() { :; }
_audit_directory_kernel_security() { :; }
_audit_docker_user() { :; }
_audit_dns_hostname_warp() { :; }
edge_managed() { return 1; }
shield_cli() { exit 96; }
main --audit
'''
        self.assertNotIn("Shield", self.run_shell("-c", script))
        for rel in ("etc/vpskit-shield/proxy.env", "etc/systemd/system/vpskit-shield.service"):
            path = self.root / rel
            path.parent.mkdir(parents=True)
            path.write_text("existing")
            result = self.run_shell("-c", script)
            self.assertRegex(result, r"\[WARN\].*Shield.*残留")
            self.assertNotIn("[FAIL]", result)
            self.assertEqual(path.read_text(), "existing")
            path.unlink()

    def test_panel_cli_and_menu_blocked(self):
        for flag in ("--panel", "--shield"):
            self.assertIn("未启用 " + flag, self.run_shell("vpskit.sh", flag, "status", ok=False))
        output = self.run_shell("-ec", r'''
VPSKIT_ROOT=$PWD
source lib/common.sh
source lib/capabilities.sh
source modules/08-edge.sh
vpskit_load_capabilities
require_root() { :; }
ui_screen_header() { :; }
systemctl() { return 1; }
shield_cli() { exit 95; }
prompt_input() { read -r "$3"; }
run_module_edge_menu <<< $'7\n0'
''')
        self.assertNotIn("VPSKit Shield", output)
        self.assertIn("未启用 Shield", output)

    def test_explicit_panel_residue_rollback_remains_available(self):
        script = r'''
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
eval "$(declare -f vpskit_load_capabilities | sed '1s/vpskit_load_capabilities/load_test_capabilities/')"
vpskit_load_capabilities() {
    load_test_capabilities "$@" || return
    VPSKIT_HOST_ROOT=/
}
shield_cli() { printf '%s\n' "$*"; }
main --panel rollback --yes
'''
        self.assertIn("rollback --yes", self.run_shell("-c", script))

    def test_srv_templates_and_runbook(self):
        host_manifest.write_manifest(
            self.root, host_manifest.expand_profile("no-panel", stacks=["01-npmplus", "02-s-ui"]))
        self.ports()
        ports = self.edge.ops / "ports.env"
        ports.write_text(ports.read_text() + "SUI_PANEL_PORT=54002\nSUI_SUB_LOCAL_PORT=54003\n"
                         "SUI_REALITY_PORT=54004\nSUI_HY2_PORT=54005\nSUI_ANYTLS_PORT=54006\n"
                         "SUI_ADMIN_USER=owner\n")
        self.run_shell("-ec", r'''
VPSKIT_ROOT=$PWD
source lib/capabilities.sh
vpskit_load_capabilities
source <(sed 's|^readonly SRV_ROOT=.*|readonly SRV_ROOT="$VPSKIT_HOST_ROOT/srv"|' modules/07-srv-stacks.sh)
mkdir -p "$SRV_ROOT/ops/nginx-snippets"
SRV_DOMAIN=example.com SUI_NET_IP=172.22.0.20 NPM_NET_IP=172.22.0.10 WARP_NET_IP=172.22.0.80
NON_INTERACTIVE=true
install() {
    if [[ "$1" == -d ]]; then mkdir -p "${@: -1}"; else command install -m 0640 "$7" "$8"; fi
}
chown() { :; }
log_ok() { :; }
detect_network() { :; }
_write_env_once() { cat >/dev/null; }
_ensure_env_key() { :; }
tailscale() { return 1; }
_render_stack_files
_srv_compose compare 01-npmplus
_generate_srv_runbook
''')
        srv = self.root / "srv"
        self.assertNotIn("vpskit-shield", (srv / "stacks/01-npmplus/compose.yaml").read_text())
        self.assertFalse((srv / "ops/nginx-snippets/admin-shield-guard.conf").exists())
        self.assertTrue((srv / "ops/nginx-snippets/admin-sui-guard.conf").is_file())
        self.assertNotIn("ops-kit", (srv / "README.md").read_text())


class CompatibilityTests(unittest.TestCase):
    def test_iso_and_chunked_sha256(self):
        self.assertEqual(py_compat.parse_iso_utc("2026-12-15T00:00:00Z"),
                         datetime(2026, 12, 15, tzinfo=timezone.utc))
        data = b"vpskit" * 25000
        expected = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "payload"
            path.write_bytes(data)
            self.assertEqual(py_compat.file_sha256(path), expected)
        source = io.BytesIO(data)
        with patch.object(source, "read", wraps=source.read) as read:
            self.assertEqual(py_compat.file_sha256(source), expected)
            self.assertEqual(read.call_count, 4)
            self.assertTrue(all(call.args == (65536,) for call in read.call_args_list))
        self.assertFalse(source.closed)

    def test_python310_timeout_and_external_cancellation(self):
        async def check():
            async with py_compat.async_timeout(0):
                pass
            await asyncio.sleep(0)
            with self.assertRaises(TimeoutError):
                async with py_compat.async_timeout(.01), py_compat.async_timeout(2):
                    await asyncio.sleep(1)
            with self.assertRaises(TimeoutError):
                async with py_compat.async_timeout(0):
                    try:
                        await asyncio.sleep(1)
                    except asyncio.CancelledError:
                        raise asyncio.CancelledError() from None
            with self.assertRaises(asyncio.CancelledError):
                async with py_compat.async_timeout(2):
                    asyncio.current_task().cancel()
                    await asyncio.sleep(0)

        with patch.object(asyncio, "timeout", None, create=True):
            asyncio.run(check())

    def test_python310_directory_rollback_does_not_use_shutil_dir_fd_or_follow_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_root = root / "backups"
            snapshot = backup_root / "snapshot"
            snapshot.mkdir(parents=True)
            created = root / "created"
            (created / "nested").mkdir(parents=True)
            (created / "nested/payload").write_text("remove")
            outside = root / "outside"
            outside.mkdir()
            (outside / "keep").write_text("safe")
            (created / "nested/link").symlink_to(outside, target_is_directory=True)
            (root / "link").symlink_to(outside, target_is_directory=True)
            parent_fd = os.open(root, os.O_DIRECTORY)
            try:
                with self.assertRaises(OSError):
                    py_compat.rmtree_at(parent_fd, "link")
                with self.assertRaises(ValueError):
                    py_compat.rmtree_at(parent_fd, "link/keep")
            finally:
                os.close(parent_fd)
            (snapshot / "manifest.tsv").write_text(f"CREATED\t{created}\t-\n")
            # Python 3.10's shutil.rmtree has no dir_fd keyword.
            def rmtree_310(path):
                self.fail(f"rollback unexpectedly called shutil.rmtree({path})")

            with patch.object(shutil, "rmtree", rmtree_310):
                backup_restore.restore(str(backup_root), str(snapshot))
            self.assertFalse(created.exists())
            self.assertEqual((outside / "keep").read_text(), "safe")

    def test_live_whitelist_without_store(self):
        self.assertIs(shield_store.address, edge_policy.address)
        self.assertIs(shield_store.whitelist_matcher, edge_policy.whitelist_matcher)
        with (patch.dict(sys.modules, {"shield_store": None}),
              patch.object(edge_runtime.Edge, "source_whitelist_networks", return_value=["192.0.2.0/24"])):
            matches = live_inbound.source_whitelist(Path("/"))
            self.assertTrue(matches("::ffff:192.0.2.10"))
            self.assertFalse(matches("192.0.3.10"))

    def test_apt_sources_and_key_fallbacks(self):
        script = r'''
source lib/os_compat.sh
source "$1/docker.sh"
source modules/07-srv-stacks.sh
OS_RELEASE_FILE="$1/os-release"
os_detect_platform
CLI_DOCKER_MIRROR="$2"
log_info() { :; }
log_ok() { :; }
detect_network() { :; }
dpkg() { [[ "$1" == --print-architecture ]] && echo amd64; }
apt_update_safe() { :; }
apt_install_safe() { :; }
backup_register_target() { :; }
write_file_idempotent() { cat > "$1"; }
install() { [[ "$*" == */usr/share/keyrings ]] || command install "$@"; }
chown() { :; }
chmod() { :; }
systemctl() { :; }
command() {
    if [[ "$1" == -v && ( "$2" == tailscale || "$2" == ufw ) ]]; then return 1; fi
    builtin command "$@"
}
curl() {
    echo "$4"
    case "$4" in
        https://mirrors.tuna.tsinghua.edu.cn/*) echo key > "$6" ;;
        https://pkgs.tailscale.com/*) return 0 ;;
        *) return 1 ;;
    esac
}
_docker_install_apt
_setup_tailscale_ufw_and_fail2ban
'''
        for distro, version, suite in (
            ("debian", "12", "bookworm"), ("debian", "13", "trixie"),
            ("ubuntu", "22.04", "jammy"), ("ubuntu", "24.04", "noble"), ("ubuntu", "26.04", "resolute"),
        ):
            for mirror, base in (("official", "download.docker.com"), ("cn", "mirrors.aliyun.com/docker-ce")):
                with self.subTest(suite=suite, mirror=mirror), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    release = f"ID={distro}\nVERSION_ID={version}\n"
                    if mirror == "official":
                        release += f"VERSION_CODENAME={suite}\n"
                    (root / "os-release").write_text(release)
                    (root / "docker.sh").write_text((ROOT / "modules/03-docker.sh").read_text()
                                                   .replace("/etc/", f"{root}/etc/"))
                    sources = root / "etc/apt/sources.list.d/docker.sources"
                    sources.parent.mkdir(parents=True)
                    output = subprocess.check_output(["bash", "--norc", "-euo", "pipefail", "-c", script, "apt", tmp, mirror],
                                                     cwd=ROOT, text=True, timeout=10, env={"PATH": os.environ["PATH"]})
                    entries = sources.read_text().splitlines()
                    repo = f"https://{base}/linux/{distro}"
                    self.assertIn(f"URIs: {repo}", entries)
                    self.assertIn(f"Suites: {suite}", entries)
                    tailscale = f"https://pkgs.tailscale.com/stable/{distro}/{suite}"
                    self.assertEqual(output.splitlines(), [
                        repo + "/gpg", f"https://mirrors.tuna.tsinghua.edu.cn/docker-ce/linux/{distro}/gpg",
                        tailscale + ".noarmor.gpg", tailscale + ".tailscale-keyring.list",
                    ])


if __name__ == "__main__":
    unittest.main()
