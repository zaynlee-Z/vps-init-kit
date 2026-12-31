import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import sqlite3

import sys
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import host_manifest
import proxy_runtime
from proxy_backend import DockerBackend, NativeBackend, SUI_DEFAULT_IMAGE, SUI_PINNED_DIGEST, safe_extract_tar


class NativeProxyTests(unittest.TestCase):
    def test_manifest_runtime_parity(self):
        docker = host_manifest.expand_profile("proxy", proxy_runtime="docker")
        native = host_manifest.expand_profile("proxy", proxy_runtime="native")
        self.assertTrue(docker["capabilities"]["docker"])
        self.assertFalse(native["capabilities"]["docker"])
        mixed = dict(native)
        mixed["capabilities"] = dict(native["capabilities"], docker=True)
        with self.assertRaises(ValueError):
            host_manifest.validate_manifest(mixed)

    def test_compose_uses_journald_and_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            plan = proxy_runtime.parse_config()
            proxy_runtime.render_compose(root, plan, {"sui_panel_port": 12000, "reality_port": 18475})
            compose = (root / "srv/proxy/s-ui/compose.yaml").read_text()
            self.assertIn("driver: journald", compose)
            self.assertIn(SUI_PINNED_DIGEST, compose)
            self.assertIn(SUI_DEFAULT_IMAGE, (root / "srv/proxy/s-ui/.env").read_text())

    def test_safe_extract_keeps_binary_and_assets_and_rejects_links(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "s-ui.tgz"
            with tarfile.open(archive, "w:gz") as stream:
                for name, content in (("sui", b"binary"), ("bin/sing-box", b"box"), ("bin/geo.db", b"geo")):
                    item = tarfile.TarInfo(name)
                    item.mode, item.size = 0o755, len(content)
                    stream.addfile(item, io.BytesIO(content))
            target = safe_extract_tar(archive, root / "out")
            self.assertTrue((target / "sui").exists())
            self.assertTrue((target / "bin/sing-box").exists())
            bad = root / "bad.tgz"
            with tarfile.open(bad, "w:gz") as stream:
                item = tarfile.TarInfo("../escape")
                stream.addfile(item)
            with self.assertRaises(ValueError):
                safe_extract_tar(bad, root / "bad")

    def test_custom_native_version_requires_digest(self):
        with self.assertRaises(ValueError):
            proxy_runtime.parse_config(overrides={"runtime": "native", "sui_image": "example/s-ui:v2"})

    def test_adopt_uses_read_only_discovery_and_hot_backup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            database = root / "usr/local/s-ui/db/s-ui.db"
            database.parent.mkdir(parents=True)
            connection = sqlite3.connect(database)
            connection.execute("create table settings (key text, value text)")
            connection.execute("create table inbounds (settings text)")
            connection.execute("insert into settings values ('port', '12000')")
            connection.execute("insert into inbounds values (?)", (json.dumps({"listen_port": 18475}),))
            connection.commit()
            connection.close()
            (root / "etc/vpskit").mkdir(parents=True)
            original = proxy_runtime._native_service_discovery
            proxy_runtime._native_service_discovery = lambda _root: ({}, [])
            try:
                result = proxy_runtime.adopt_native(root)
            finally:
                proxy_runtime._native_service_discovery = original
            state = json.loads((root / "etc/vpskit/proxy/instance.json").read_text())
            self.assertTrue(result["adopted"])
            self.assertTrue(state["adopted"])
            self.assertNotIn("sui_admin_password", state)
            self.assertEqual(sqlite3.connect(result["backup"]).execute("select count(*) from inbounds").fetchone()[0], 1)

    def test_native_backup_validate_and_restore_archive_without_docker(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            database = root / "usr/local/s-ui/db/s-ui.db"
            database.parent.mkdir(parents=True)
            conn = sqlite3.connect(database)
            conn.execute("create table settings (key text, value text)")
            conn.execute("create table inbounds (settings text)")
            conn.execute("insert into settings values ('port', '12000')")
            conn.execute("insert into inbounds values (?)", (json.dumps({"listen_port": 18475}),))
            conn.commit()
            conn.close()
            unit = root / "etc/systemd/system/s-ui.service"
            unit.parent.mkdir(parents=True)
            unit.write_text("[Unit]\nDescription=s-ui\n")
            manifest = host_manifest.expand_profile("proxy", proxy_runtime="native")
            host_manifest.write_manifest(root, manifest)
            orig_discover = proxy_runtime._native_service_discovery
            proxy_runtime._native_service_discovery = lambda _root: ({}, [])
            try:
                proxy_runtime.adopt_native(root)
            finally:
                proxy_runtime._native_service_discovery = orig_discover
            state = json.loads((root / "etc/vpskit/proxy/instance.json").read_text())
            plan = proxy_runtime.parse_config(saved=state["config"])
            backup = proxy_runtime.backup_archive(root, plan)
            self.assertEqual(backup["runtime"], "native")
            archive = Path(backup["archive"])
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
            check = proxy_runtime.validate_archive(root, archive)
            self.assertTrue(check["ok"])
            self.assertEqual(check["runtime"], "native")
            # Mutate DB and restore from archive; ensure no Docker compose files appear.
            conn = sqlite3.connect(database)
            conn.execute("delete from inbounds")
            conn.commit()
            conn.close()
            restored = proxy_runtime.restore_archive(root, archive)
            self.assertEqual(restored["runtime"], "native")
            self.assertEqual(sqlite3.connect(database).execute("select count(*) from inbounds").fetchone()[0], 1)
            self.assertFalse((root / "srv/proxy/s-ui/compose.yaml").exists())

    def test_shell_native_lifecycle_and_cloud_sg_skips_unmanaged_fail2ban(self):
        proxy_sh = (ROOT / "modules/09-proxy.sh").read_text()
        self.assertIn('_proxy_runtime_type()', proxy_sh)
        self.assertIn('_proxy_upgrade_native()', proxy_sh)
        self.assertIn('_proxy_restore_native()', proxy_sh)
        self.assertIn('systemctl disable --now s-ui.service', proxy_sh)
        self.assertIn('pkg_install fail2ban python3-systemd', proxy_sh)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state = root / "etc/vpskit/proxy"
            state.mkdir(parents=True)
            (state / "instance.json").write_text(json.dumps({
                "schema_version": 1, "runtime": "native", "adopted": True,
                "sui_panel_port": 12000, "reality_port": 18475,
                "sui_dir": "/usr/local/s-ui", "config": {"firewall_mode": "cloud-sg"},
            }))
            (root / "etc/vpskit/host.json").write_text(json.dumps(
                host_manifest.expand_profile("proxy", proxy_runtime="native", with_guard=True)
            ))
            calls_file = root / "calls.log"
            # Rewrite only the live-root guard check in a temp copy so we exercise
            # the real cloud-sg branch against the sandbox without touching /.
            proxy_copy = root / "09-proxy.sh"
            proxy_copy.write_text(proxy_sh.replace('if [[ "$root" == / ]]; then', 'if true; then'))
            script = f'''
set -euo pipefail
VPSKIT_ROOT="{ROOT}"
VPSKIT_HOST_ROOT="{root}"
OS_TIER=1
CALLS="{calls_file}"
log_info() {{ :; }}; log_ok() {{ :; }}; log_warn() {{ :; }}; log_err() {{ printf 'ERR %s\\n' "$*"; }}
require_root() {{ :; }}
host_profile() {{ printf 'proxy\\n'; }}
vpskit_load_capabilities() {{ :; }}
install_global_cli() {{ :; }}
_proxy_configure_guard_ufw() {{ printf 'guard_ufw %s\\n' "$*" >> "$CALLS"; }}
pkg_install() {{ printf 'pkg_install %s\\n' "$*" >> "$CALLS"; }}
firewall_setup_fail2ban() {{ printf 'legacy_f2b %s\\n' "$*" >> "$CALLS"; }}
edge_cli() {{ printf 'edge_cli %s\\n' "$*" >> "$CALLS"; }}
systemctl() {{
    printf 'systemctl %s\\n' "$*" >> "$CALLS"
    if [[ "$1" == is-active && "$2" == s-ui.service ]]; then printf 'active\\n'; return 0; fi
    return 0
}}
docker() {{ printf 'DOCKER_CALLED %s\\n' "$*" >> "$CALLS"; return 1; }}
ss() {{ printf 'LISTEN 0 128 0.0.0.0:18475 0.0.0.0:*\\n'; }}
command() {{
    if [[ "${{1:-}}" == -v && "${{2:-}}" == fail2ban-client ]]; then return 0; fi
    if [[ "${{1:-}}" == -v && "${{2:-}}" == nft ]]; then return 0; fi
    builtin command "$@"
}}
source "{proxy_copy}"
proxy_status_summary
_proxy_enable_guard --manifest-written
'''
            proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
            self.assertIn("active", proc.stdout)
            self.assertIn("(native)", proc.stdout)
            calls = calls_file.read_text()
            self.assertNotIn("DOCKER_CALLED", calls)
            self.assertNotIn("legacy_f2b", calls)
            self.assertIn("edge_cli --edge-init", calls)
            self.assertIn("edge_cli --edge-audit", calls)
            f2b_log = root / "var/log/fail2ban.log"
            self.assertTrue(f2b_log.is_file())
            self.assertEqual(f2b_log.stat().st_mode & 0o777, 0o640)

    def test_ensure_swap_capacity_updates_fstab_atomically_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fstab = root / "etc/fstab"
            fstab.parent.mkdir(parents=True)
            old_swap = root / "swapfile"
            old_swap.write_text("old")
            original = f"{old_swap} none swap sw 0 0\n"
            fstab.write_text(original)
            new_swap = root / "swapfile-vpskit"
            meminfo = root / "meminfo"
            meminfo.write_text("SwapTotal: 524288 kB\n")
            base_sh = (ROOT / "modules/02-base.sh").read_text()
            base_sh = (base_sh
                       .replace("/etc/fstab", str(fstab))
                       .replace("/proc/meminfo", str(meminfo))
                       .replace('new_file="/swapfile-vpskit"', f'new_file="{new_swap}"'))
            test_sh = root / "base.sh"
            test_sh.write_text(base_sh)
            script = f'''
set -euo pipefail
SWAP_FILE="{old_swap}"
log_ok() {{ :; }}; log_err() {{ printf 'ERR %s\\n' "$*"; }}
backup_register_target() {{ :; }}
df() {{ printf 'Filesystem 1M-blocks Used Available Use%% Mounted on\\n/dev/vda1 30000 2000 20000 10%% /\\n'; }}
fallocate() {{ touch "$3"; }}
mkswap() {{ :; }}
swapon() {{ :; }}
swapoff() {{ return 1; }}
source "{test_sh}"
if ensure_swap_capacity 1024; then exit 1; fi
'''
            subprocess.run(["bash", "-c", script], check=True)
            # swapoff failed, so /etc/fstab was rolled back atomically and old file kept.
            self.assertEqual(fstab.read_text(), original)
            self.assertTrue(old_swap.exists())
            # Now succeed and verify old entry is removed and new entry added atomically.
            new_swap.unlink(missing_ok=True)
            script_ok = script.replace("swapoff() { return 1; }", "swapoff() { return 0; }").replace(
                "if ensure_swap_capacity 1024; then exit 1; fi", "ensure_swap_capacity 1024"
            )
            subprocess.run(["bash", "-c", script_ok], check=True)
            self.assertEqual(fstab.read_text(), f"{new_swap} none swap sw 0 0\n")
            self.assertFalse(old_swap.exists())

    def test_sync_fail2ban_overlay_starts_inactive_fail2ban_and_reraises_when_active(self):
        import edge_runtime
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            host_manifest.write_manifest(root, host_manifest.expand_profile("proxy", proxy_runtime="native", with_guard=True))
            edge = edge_runtime.Edge(root)
            edge.paths.prepare()
            target = root / "etc/fail2ban/jail.d/99-vpskit-edge.local"
            target.parent.mkdir(parents=True)
            target.write_text("[DEFAULT]\n")
            overlay = {target: b"[sshd]\nenabled = true\n"}

            # Inactive fail2ban: reload fails, is-active fails -> enable --now fail2ban.
            calls = []

            def fake_run_inactive(*args):
                calls.append(args)
                if args == ("fail2ban-client", "reload"):
                    raise RuntimeError("not running")
                if args == ("systemctl", "is-active", "fail2ban"):
                    raise RuntimeError("inactive")
                if args[:2] == ("fail2ban-client", "get"):
                    return "vpskit-edge"
                return ""

            with patch.object(edge_runtime, "run", side_effect=fake_run_inactive), \
                    patch.object(edge, "jails", return_value=("sshd",)):
                edge._sync_fail2ban_overlay(upgrade=True, overlay=overlay)
            self.assertIn(("systemctl", "daemon-reload"), calls)
            self.assertIn(("systemctl", "enable", "--now", "fail2ban"), calls)
            f2b_log = root / "var/log/fail2ban.log"
            self.assertTrue(f2b_log.is_file())
            self.assertEqual(f2b_log.stat().st_mode & 0o777, 0o640)

            # Active fail2ban: reload failure is real -> restore previous file and re-raise.
            target.write_text("[DEFAULT]\n")
            calls.clear()

            def fake_run_active(*args):
                calls.append(args)
                if args == ("fail2ban-client", "reload"):
                    raise RuntimeError("reload error")
                if args == ("systemctl", "is-active", "fail2ban"):
                    return "active"
                return ""

            with patch.object(edge_runtime, "run", side_effect=fake_run_active), \
                    patch.object(edge, "jails", return_value=("sshd",)):
                with self.assertRaisesRegex(RuntimeError, "reload error"):
                    edge._sync_fail2ban_overlay(upgrade=True, overlay=overlay)
            self.assertNotIn(("systemctl", "enable", "--now", "fail2ban"), calls)
            self.assertEqual(target.read_text(), "[DEFAULT]\n")

    def test_adopt_writes_host_manifest_ignores_sub_and_tls_ports_and_refuses_non_proxy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            database = root / "usr/local/s-ui/db/s-ui.db"
            database.parent.mkdir(parents=True)
            conn = sqlite3.connect(database)
            conn.execute("create table settings (key text, value text)")
            conn.execute("create table inbounds (settings text)")
            conn.execute("create table tls (server text)")
            conn.execute("insert into settings values ('webPort', '35672')")
            conn.execute("insert into settings values ('subPort', '37823')")
            conn.execute("insert into inbounds values (?)", (json.dumps({"listen_port": 24443}),))
            conn.execute("insert into tls values (?)", (json.dumps({"server_port": 443}),))
            conn.commit()
            conn.close()
            (root / "etc/vpskit").mkdir(parents=True)
            with patch.object(proxy_runtime, "_native_service_discovery", return_value=({}, [])):
                result = proxy_runtime.adopt_native(root, firewall_mode="cloud-sg", with_guard=True)
            self.assertEqual(result["sui_panel_port"], 35672)
            self.assertEqual(result["reality_port"], 24443)
            manifest = json.loads((root / "etc/vpskit/host.json").read_text())
            self.assertEqual(manifest["profile"], "proxy")
            self.assertEqual(manifest["guard_layout"], "standalone")
            self.assertTrue(manifest["capabilities"]["host_guard"])
            self.assertFalse(manifest["capabilities"]["docker"])

            # Existing non-proxy host manifest must be rejected without modifying state.
            host_manifest.write_manifest(root, host_manifest.expand_profile("full"))
            with patch.object(proxy_runtime, "_native_service_discovery", return_value=({}, [])):
                with self.assertRaisesRegex(ValueError, "non-proxy"):
                    proxy_runtime.adopt_native(root)

            # S-UI inbounds table storing REALITY port directly in column `port`.
            root2 = root / "inbounds_port_col"
            db2 = root2 / "usr/local/s-ui/db/s-ui.db"
            db2.parent.mkdir(parents=True)
            conn2 = sqlite3.connect(db2)
            conn2.execute("create table settings (key text, value text)")
            conn2.execute("create table inbounds (tag text, type text, port integer)")
            conn2.execute("insert into settings values ('webPort', '35672')")
            conn2.execute("insert into inbounds values ('reality-us', 'vless', 44321)")
            conn2.commit()
            conn2.close()
            (root2 / "etc/vpskit").mkdir(parents=True)
            with patch.object(proxy_runtime, "_native_service_discovery", return_value=({}, [])):
                res2 = proxy_runtime.adopt_native(root2, firewall_mode="cloud-sg", with_guard=True)
            self.assertEqual(res2["sui_panel_port"], 35672)
            self.assertEqual(res2["reality_port"], 44321)

    def test_ensure_swap_capacity_tolerates_swap_header_rounding(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            meminfo = root / "meminfo"
            # 1024 MiB swapfile reports 1048572 kB after subtracting the 4 KiB header.
            meminfo.write_text("SwapTotal: 1048572 kB\n")
            existing = root / "swapfile-vpskit"
            existing.write_text("active")
            base_sh = (ROOT / "modules/02-base.sh").read_text()
            base_sh = (base_sh
                       .replace("/proc/meminfo", str(meminfo))
                       .replace('new_file="/swapfile-vpskit"', f'new_file="{existing}"'))
            test_sh = root / "base.sh"
            test_sh.write_text(base_sh)
            script = f'''
set -euo pipefail
log_ok() {{ :; }}; log_err() {{ printf 'ERR %s\\n' "$*"; }}
source "{test_sh}"
ensure_swap_capacity 1024
'''
            subprocess.run(["bash", "-c", script], check=True)

    def test_adopted_report_preview_and_menu_order(self):
        proxy_sh = (ROOT / "modules/09-proxy.sh").read_text()
        self.assertLess(proxy_sh.index("[13] 独立安全防护"), proxy_sh.index("[15] 采用已有 Native S-UI"))
        self.assertLess(proxy_sh.index("[14] 修改 REALITY 端口"), proxy_sh.index("[15] 采用已有 Native S-UI"))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "etc").mkdir(mode=0o755, exist_ok=True)
            (root / "etc/vpskit").mkdir(mode=0o700, exist_ok=True)
            state = root / "etc/vpskit/proxy"
            state.mkdir(mode=0o700, exist_ok=True)
            instance_path = state / "instance.json"
            instance_path.write_text(json.dumps({
                "schema_version": 1, "runtime": "native", "adopted": True,
                "sui_panel_port": 35672, "reality_port": 24443,
                "sui_dir": "/usr/local/s-ui",
                "config": {
                    "runtime": "native", "firewall_mode": "cloud-sg", "swap_mb": 1024,
                    "ssh_allowlist": ["198.51.100.7/32"], "sui_admin_allowlist": [], "reality_allowlist": ["any"],
                    "sui_image": "docker.io/alireza7/s-ui:v1.6.11", "komari_endpoint": "",
                },
            }))
            instance_path.chmod(0o600)
            plan_json = json.dumps({
                "runtime": "native", "firewall_mode": "cloud-sg", "swap_mb": 1024,
                "sui_image": "docker.io/alireza7/s-ui:v1.6.11", "komari_endpoint": "",
            })
            script = f'''
set -euo pipefail
VPSKIT_ROOT="{ROOT}"
VPSKIT_HOST_ROOT="{root}"
source "{ROOT}/modules/09-proxy.sh"
printf '%s' '{plan_json}' | _proxy_preview "" deploy true
printf '%s\\n' '---REPORT---'
_proxy_report
'''
            proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
            preview, report = proc.stdout.split("---REPORT---", 1)
            self.assertIn("本机 s-ui.service (native)", preview)
            self.assertIn("独立 Host-Guard（含 Fail2ban）：启用", preview)
            self.assertNotIn("docker.io/alireza7/s-ui", preview)
            self.assertIn("运行时  native (adopted)", report)
            self.assertIn("35672/tcp", report)
            self.assertIn("24443/tcp", report)


if __name__ == "__main__":
    unittest.main()
