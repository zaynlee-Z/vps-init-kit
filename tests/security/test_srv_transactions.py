"""Offline checks for /srv archive publication, recovery and port allocation."""

import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import srv_restore
import safe_paths
import host_manifest


class SrvTransactions(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        self.live = self.base / "srv"
        self.archive = self.base / "input.tar.gz"
        self.output = self.base / "output"
        self.module = self.base / "module.sh"
        self.module.write_text((ROOT / "modules/07-srv-stacks.sh").read_text()
                               .replace('readonly SRV_ROOT="/srv"', f"readonly SRV_ROOT={shlex.quote(str(self.live))}")
                               .replace('readonly SRV_PORTS_FILE="/srv/ops/ports.env"',
                                        'readonly SRV_PORTS_FILE="$SRV_ROOT/ops/ports.env"')
                               .replace('/run/vpskit-srv-archive.lock', '"$SRV_ROOT.lock"'))
        self.port_values = {key: 32100 + i for i, key in enumerate(sorted(srv_restore.PORTS))}
        self.ports = "".join(f"{key}={port}\n" for key, port in self.port_values.items())

    def shell(self, code):
        script = r'''
VPSKIT_ROOT="$1"
source "$VPSKIT_ROOT/lib/common.sh"
source "$2"
T="$3"
NON_INTERACTIVE=true
require_root() { :; }
detect_os() { :; }
detect_network() { PUBLIC_IPV4=""; }
detect_ssh_state() { CURRENT_SSH_PORT=32000; CURRENT_SSH_PORTS=(32000 32001); }
edge_managed() { return 1; }
nft() { return 1; }
_ensure_service_uid() { :; }
chown() { :; }
ss() { :; }
record() { printf '%s\n' "$*" >> "$T/calls"; }
trap 'record inherited-ERR; exit 71' ERR
docker() {
    record "docker $*"
    case "$1 $2" in
        "ps -q") printf '%s\n' aaa bbb ;;
        "ps --no-trunc")
            printf '%s\n' 'aaa cpa' 'bbb npmplus' 'other foreign'
            if [[ -f "$T/srv/data/subboost/db/state" ]]; then echo 'db subboost-db'; fi
            ;;
        "stop -t")
            if [[ "$4" == bbb && "$FAIL" == stop ]]; then return 1; fi
            touch "$T/stopped-$4"
            if [[ "$4" == db ]]; then echo 'final database write' >> "$T/srv/data/subboost/db/state"; fi
            if [[ "$4" == bbb && "$FAIL" == stop-after-change ]]; then return 1; fi
            ;;
        "inspect -f") if [[ -e "$T/stopped-$4" ]]; then echo false; else echo true; fi ;;
        "start aaa"|"start bbb"|"start db") rm -f "$T/stopped-$2" ;;
        "network inspect")
            if [[ -f "$T/ipam" ]]; then cat "$T/ipam"; else return 1; fi
            ;;
        "network ls") : ;;
        "network create")
            printf '[{"Subnet":"%s","Gateway":"%s"}]\n' "$6" "$8" > "$T/ipam"
            echo new-net-id
            ;;
        "network rm") rm -- "$T/ipam" ;;
        *) return 1 ;;
    esac
}
'''
        return subprocess.run(["bash", "-Eeuo", "pipefail", "-c", script + code, "test", str(ROOT),
                               str(self.module), str(self.base)], text=True, capture_output=True, timeout=15,
                              env={**os.environ, "VPSKIT_LOG_FILE": str(self.base / "vpskit.log")})

    def backup(self, failure="", encrypted=False):
        self.output.mkdir(exist_ok=True)
        self.output.chmod(0o751)
        (self.live / "data").mkdir(parents=True, exist_ok=True)
        (self.live / "data/business").write_text("payload")
        return self.shell(r'''
tar() {
    record tar
    [[ -e "$T/stopped-aaa" && -e "$T/stopped-bbb" ]] || return 35
    if [[ "$FAIL" == tar ]]; then
        printf partial > "${@: -2:1}"
        return 36
    fi
    command tar "$@"
}
gpg() { record gpg; cat; [[ "$FAIL" != gpg ]]; }
CLI_BACKUP_SRV_PATH="$T/output/backup.tar.gz"
''' + f'\nCLI_BACKUP_ENCRYPT={str(encrypted).lower()}; FAIL={shlex.quote(failure)}; srv_backup_archive\n')

    def events(self):
        path = self.base / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def test_stop_failure_aborts_archive_and_restarts_only_changed_containers(self):
        for failure, restarted in (("stop", ["aaa"]), ("stop-after-change", ["bbb", "aaa"])):
            with self.subTest(failure=failure):
                (self.base / "calls").unlink(missing_ok=True)
                result = self.backup(failure)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual([call for call in self.events() if call.startswith("docker start")],
                                 [f"docker start {container}" for container in restarted])
                self.assertNotIn("tar", self.events())
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertEqual(list(self.base.glob("stopped-*")), [])

    def test_archive_failure_keeps_previous_archive_and_resumes_containers(self):
        for failure, encrypted in (("tar", False), ("gpg", True)):
            with self.subTest(failure=failure):
                self.output.mkdir(exist_ok=True)
                path = self.output / ("backup.tar.gz.gpg" if encrypted else "backup.tar.gz")
                path.write_text("previous archive")
                result = self.backup(failure, encrypted)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(path.read_text(), "previous archive")
                self.assertFalse(list(self.output.glob(".vpskit-*")))
                self.assertEqual(list(self.base.glob("stopped-*")), [])

    def test_successful_plain_and_encrypted_publish_keep_output_permissions(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                result = self.backup(encrypted=encrypted)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                path = self.output / ("backup.tar.gz.gpg" if encrypted else "backup.tar.gz")
                self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o751)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                with tarfile.open(path) as tar:
                    self.assertEqual(tar.extractfile("srv/data/business").read(), b"payload")
                self.assertFalse(list(self.output.glob(".vpskit-*")))
                self.assertEqual(list(self.base.glob("stopped-*")), [])

    def make_archive(self, prefix="172.31.44", extra=None):
        files = {
            "ops/ports.env": self.ports + f"NPM_NET_IP={prefix}.10\nSUI_NET_IP={prefix}.20\nWARP_NET_IP={prefix}.80\n",
            "stacks/01-npmplus/.env": f"NPM_NET_IP={prefix}.10\n",
            "data/business": "restored",
        }
        files.update(extra or {})
        with tarfile.open(self.archive, "w:gz") as tar:
            for name, content in files.items():
                data = content.encode()
                item = tarfile.TarInfo(f"srv/{name}")
                item.size = len(data)
                item.mode = 0o600
                item.uid, item.gid = os.geteuid(), os.getegid()
                tar.addfile(item, io.BytesIO(data))

    def restore(self, acceptance_failure=False):
        return self.shell(r'''
_setup_tailscale_ufw_and_fail2ban() { :; }
_setup_warp_maintenance_timer() { :; }
edge_cli() { :; }
_generate_srv_runbook() { printf 'new runbook' > "$SRV_ROOT/README.md"; [[ "$FAIL" == false ]]; }
''' + f'\nFAIL={str(acceptance_failure).lower()}; srv_restore_archive "$T/input.tar.gz"\n')

    def test_restore_rejects_network_and_env_conflict_before_stopping(self):
        self.make_archive()
        ipam = self.base / "ipam"
        ipam.write_text('[{"Subnet":"172.22.0.0/24","Gateway":"172.22.0.1"}]')
        result = self.restore()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("net_core IPAM conflict", result.stderr)
        self.assertFalse(self.live.exists())
        self.assertFalse(any(call.startswith("docker stop") for call in self.events()))

        ipam.unlink()
        self.make_archive(extra={"stacks/01-npmplus/.env": "NPM_NET_IP=172.22.0.10\n"})
        result = self.restore()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("disagrees between ports.env and stack .env", result.stderr)
        self.assertFalse(any(call.startswith("docker stop") for call in self.events()))

    def test_restore_creates_archived_subnet_and_bind_directories(self):
        self.make_archive()
        result = self.restore()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("docker network create --driver bridge --subnet 172.31.44.0/24 --gateway 172.31.44.1 net_core",
                      self.events())
        self.assertEqual((self.live / "data/business").read_text(), "restored")
        for folder in ("logs/cpa", "logs/npmplus", "data/npmplus/tls/certbot", "data/s-ui/db",
                       "data/cpa/plugin-data/keeper/logs", "data/cpa/plugin-data/archive", "data/dockge",
                       "data/komari", "data/vaultwarden", "data/filebrowser/config",
                       "data/derper/certs", "data/warp", "data/subboost/db", "data/vpskit-geoip"):
            self.assertTrue((self.live / folder).is_dir(), folder)
        log = self.live / "logs/cpa"
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o750)
        if os.geteuid() == 0:
            self.assertEqual((log.stat().st_uid, log.stat().st_gid), (20030, 20030))
        self.assertFalse(list(self.live.glob(".vpskit-restore.*")))

    def test_bind_directory_owner_policy_applies_to_service_logs_and_data(self):
        self.live.mkdir(mode=0o750)
        owners = {}
        apply_metadata = safe_paths.apply_metadata

        def record_owner(fd, mode, uid, gid):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            owners[str(path.relative_to(self.live))] = (uid, gid)
            apply_metadata(fd, mode, uid, gid)

        with patch.object(safe_paths, "apply_metadata", side_effect=record_owner):
            with safe_paths.directory(safe_paths.absolute_parts(str(self.live))) as live:
                srv_restore.bind_directories(live)
        self.assertEqual(owners["logs/cpa"], (20030, 20030))
        self.assertEqual(owners["logs/npmplus"], (20010, 20010))
        self.assertEqual(owners["data/cpa/plugin-data/keeper/logs"], (20030, 20030))
        self.assertEqual(owners["data/filebrowser/config"], (20060, 20060))
        self.assertEqual(owners["data/subboost/db"], (70, 70))

    def test_restore_acceptance_failure_restores_original_entries_and_containers(self):
        self.make_archive()
        old = self.live / "data/business"
        old.parent.mkdir(parents=True)
        old.write_text("original business")
        (self.live / "README.md").write_text("original runbook")
        old_inode = old.stat().st_ino
        result = self.restore(acceptance_failure=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(old.read_text(), "original business")
        self.assertEqual(old.stat().st_ino, old_inode)
        self.assertEqual((self.live / "README.md").read_text(), "original runbook")
        self.assertFalse((self.live / "ops").exists())
        self.assertFalse((self.base / "ipam").exists())
        self.assertEqual(list(self.base.glob("stopped-*")), [])
        self.assertFalse(list(self.live.glob(".vpskit-restore.*")))

    def test_partial_restore_quiesces_unselected_database_before_copy_and_resumes_on_rollback(self):
        manifest = json.dumps({"schema_version": 2, "stacks": ["01-npmplus"], "integrations": {}})
        self.make_archive(extra={"ops/stack-manifest.json": manifest})
        database = self.live / "data/subboost/db/state"
        database.parent.mkdir(parents=True)
        database.write_text("existing data\n")

        for path in ("preflight", "rollback", "success"):
            with self.subTest(path=path):
                (self.base / "calls").unlink(missing_ok=True)
                database.write_text("existing data\n")
                ipam = self.base / "ipam"
                if path == "preflight":
                    ipam.write_text('[{"Subnet":"172.22.0.0/24","Gateway":"172.22.0.1"}]')
                result = self.restore(acceptance_failure=path == "rollback")
                self.assertEqual(result.returncode == 0, path == "success", result.stderr + result.stdout)
                events = self.events()
                if path == "preflight":
                    ipam.unlink()
                    self.assertNotIn("docker stop -t 20 db", events)
                    self.assertEqual(database.read_text(), "existing data\n")
                    continue
                self.assertIn("docker stop -t 20 db", events)
                self.assertNotIn("docker stop -t 20 other", events)
                self.assertEqual(database.read_text(), "existing data\nfinal database write\n")
                if path == "rollback":
                    self.assertEqual([event for event in events if event.startswith("docker start ")],
                                     ["docker start bbb", "docker start db", "docker start aaa"])
                    self.assertFalse(list(self.base.glob("stopped-*")))
                else:
                    self.assertFalse(any(event.startswith("docker start ") for event in events))

    def test_managed_backup_rejects_partial_restore_manifest_and_includes_all_declared_stacks(self):
        declared = ["01-npmplus", "09-subboost"]
        host_manifest.write_manifest(self.base, host_manifest.expand_profile("no-panel", stacks=declared))
        srv_restore.registry.write_stack_manifest(self.live, ["01-npmplus"], {})
        ports = self.live / "ops/ports.env"
        ports.write_text(self.ports)
        ports.chmod(0o600)
        database = self.live / "data/subboost/db/state"
        database.parent.mkdir(parents=True)
        database.write_text("enabled stack data\n")
        script = r'''
VPSKIT_HOST_ROOT="$T"
source "$VPSKIT_ROOT/lib/capabilities.sh"
vpskit_load_capabilities
CLI_BACKUP_SRV_PATH="$T/output/backup.tar.gz"
FAIL=
srv_backup_archive
'''
        drift = self.shell(script)
        self.assertNotEqual(drift.returncode, 0, drift.stdout)
        self.assertIn("stack-manifest.json differs from host.json", drift.stderr)
        self.assertFalse(list(self.output.iterdir()))
        self.assertFalse(any(event.startswith("docker ") for event in self.events()))

        srv_restore.registry.write_stack_manifest(self.live, declared, {})
        result = self.shell(script)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        with tarfile.open(self.output / "backup.tar.gz") as archive:
            self.assertIn(b"enabled stack data", archive.extractfile("srv/data/subboost/db/state").read())

    def test_partial_rename_commit_restores_original_tree(self):
        self.make_archive()
        (self.live / "stacks").mkdir(parents=True)
        old = self.live / "stacks/old"
        old.write_text("untouched")
        stage = self.base / "stage"
        stage.mkdir(mode=0o700)
        srv_restore.stage_archive(self.archive, stage)
        work = self.live / ".vpskit-restore.test"
        work.mkdir(mode=0o700)
        srv_restore.prepare_commit(stage, str(self.live), str(work))
        rename = os.rename

        def fail_mid_commit(src, dst, **kwargs):
            if src == "data":
                raise PermissionError("injected rename failure")
            return rename(src, dst, **kwargs)

        with patch.object(srv_restore.os, "rename", side_effect=fail_mid_commit):
            with self.assertRaisesRegex(PermissionError, "injected"):
                srv_restore.apply_commit(str(self.live), str(work))
        srv_restore.apply_commit(str(self.live), str(work), rollback=True)
        self.assertEqual(old.read_text(), "untouched")
        self.assertFalse((self.live / "data").exists())

    def test_allocator_reserves_in_parent_shell_and_preflights_full_matrix(self):
        result = self.shell(r'''
RANDOM=80; _pick_unused_high_port first
RANDOM=80; _pick_unused_high_port second
[[ "$first" != "$second" && "${_USED_PORTS_SESSION[*]}" == "$first $second" ]]
_init_or_load_srv_ports
''')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        port_file = self.live / "ops/ports.env"
        with port_file.open() as source:
            ports = srv_restore.load_ports(source)
        values = [ports[key] for key in srv_restore.PORTS]
        self.assertEqual(len(values), len(set(values)))
        self.assertTrue(set(values).isdisjoint({"32000", "32001", "41641"}))

        legacy = {key: port for key, port in self.port_values.items()
                  if key not in {"DERP_STUN_PORT", "CPA_KEEPER_PORT"}}
        port_file.write_text("".join(f"{key}={port}\n" for key, port in legacy.items()))
        result = self.shell("_init_or_load_srv_ports")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        with port_file.open() as source:
            updated = srv_restore.load_ports(source)
        self.assertEqual(set(updated) & srv_restore.PORTS, srv_restore.PORTS)
        self.assertEqual({key: int(updated[key]) for key in legacy}, legacy)

        port_file.write_text(self.ports + f'CPA_KEEPER_PORT={self.port_values["NPM_ADMIN_PORT"]}\n')
        original = port_file.read_bytes()
        result = self.shell("_init_or_load_srv_ports")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate port", result.stderr)
        self.assertEqual(port_file.read_bytes(), original)
