"""Backup policy regression tests: non-root, temporary paths and mocked services."""
import ast
from concurrent.futures import ThreadPoolExecutor
import io
import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
spec = importlib.util.spec_from_file_location('backup_policy', ROOT / 'lib/backup_policy.py')
policy = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = policy
spec.loader.exec_module(policy)
import host_manifest


class Sandbox:
    def __init__(self, directory):
        self.base = Path(directory)
        self.fs = self.base / 'fs'
        self.env = dict(os.environ)
        self.env.pop('TMPDIR', None)
        self.env.pop('CURRENT_BACKUP_DIR', None)
        paths = {
            'VPSKIT_SCAN_ROOT': self.fs,
            'VPSKIT_ROOT_HOME': self.fs / 'root',
            'VPSKIT_VAR_BACKUPS': self.fs / 'var/backups',
            'VPSKIT_VAR_LOG': self.fs / 'var/log',
            'BACKUP_ROOT_DIR': self.fs / 'var/backups/vps-init-kit',
            'SRV_BACKUP_DIR': self.fs / 'var/backups/vps-init-kit/archives',
        }
        for key, path in paths.items():
            path.mkdir(parents=True, exist_ok=True)
            self.env[key] = str(path)
        self.env['VPSKIT_CPA_CONFIG'] = str(self.fs / 'srv/data/cpa/config.yaml')
        (self.fs / 'srv/data/cpa').mkdir(parents=True)
        for name in ('tmp', 'var/tmp'):
            (self.fs / name).mkdir(parents=True)
        self.env['VPSKIT_TMP_DIRS'] = f'{self.fs}/tmp:{self.fs}/var/tmp'
        self.env.update(NON_INTERACTIVE='true', BACKUP_KEEP_SNAPSHOTS='10',
                        BACKUP_KEEP_SRV_ARCHIVES='3', BACKUP_KEEP_FILE_BAKS='3',
                        BACKUP_KEEP_SYS_ROTATIONS='1', VPSKIT_LOG_FILE=str(self.base / 'log'),
                        MOCK_CALLS=str(self.base / 'calls'), MOCK_MOUNTS='', MOCK_DOCKER_CACHE='')
        binary = self.base / 'bin'
        binary.mkdir()
        self.env['PATH'] = str(binary) + ':' + os.environ['PATH']
        mock = '''#!{python}
import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ['MOCK_CALLS'], 'a') as f:
    f.write(name + ' ' + ' '.join(args) + '\\n')
if name == 'docker':
    if os.environ.get('MOCK_DOCKER_FAIL'):
        sys.exit(1)
    if args == ['ps', '-aq'] and os.environ.get('MOCK_MOUNTS'):
        print('container1')
    elif args[0] == 'inspect':
        print(json.dumps([dict(Source=p) for p in os.environ.get('MOCK_MOUNTS', '').splitlines() if p]))
    elif args[:2] == ['image', 'ls'] and os.environ.get('MOCK_DOCKER_CACHE'):
        print('dangling1')
    elif args[:2] == ['system', 'df'] and os.environ.get('MOCK_DOCKER_CACHE'):
        print('Build Cache\\t1GB (100%)')
elif name == 'dpkg-query':
    print('rc \\told-package\\nii \\tinstalled-package')
'''.format(python=sys.executable)
        for name in ('docker', 'apt-get', 'journalctl', 'dpkg-query', 'dpkg', 'systemctl'):
            file = binary / name
            file.write_text(mock)
            file.chmod(0o755)

    @property
    def backups(self):
        return Path(self.env['BACKUP_ROOT_DIR'])

    def file(self, relative, content='data', mtime=None):
        p = self.fs / relative
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        if mtime is not None:
            os.utime(p, (mtime, mtime))
        return p

    def snapshot(self, index, empty=False):
        p = self.backups / f'20261206-1200{index:02}-test'
        (p / 'files').mkdir(parents=True)
        (p / 'manifest.tsv').write_text('' if empty else 'CREATED\t/nonexistent-test-target\t-\n')
        os.utime(p, (1000 + index, 1000 + index))
        return p

    def shell(self, script, data='', check=True):
        prefix = '''source config/defaults.conf
source lib/backup.sh
log_info() { echo "$*"; }; log_ok() { echo "$*"; }; log_step() { echo "$*"; }
log_err() { echo "$*" >&2; }; log_warn() { echo "$*" >&2; }
'''
        result = subprocess.run(['bash', '-euo', 'pipefail', '-c', prefix + script], cwd=ROOT,
                                env=self.env, input=data, text=True, capture_output=True)
        if check and result.returncode:
            raise AssertionError(result.stdout + result.stderr)
        return result

    def candidates(self, output):
        rows = {}
        for line in output.splitlines():
            parts = line.split(' | ')
            if len(parts) == 7 and parts[0].isdigit():
                rows[int(parts[0])] = (parts[1], ast.literal_eval(parts[3]))
        return rows

    def calls(self):
        path = self.base / 'calls'
        return path.read_text() if path.exists() else ''


class BackupPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='backup-policy-test-')
        self.addCleanup(self.temp.cleanup)
        self.box = Sandbox(self.temp.name)

    def test_archives_not_snapshot_or_restore_target(self):
        b = self.box
        snap = b.snapshot(1)
        target = b.file('restore-target')
        (snap / 'manifest.tsv').write_text(f'CREATED\t{target}\t-\n')
        archives = Path(b.env['SRV_BACKUP_DIR'])
        (archives / 'manifest.tsv').write_text('CREATED\t/never-delete-this\t-\n')
        result = b.shell('backup_list_snapshots')
        snapshots = result.stdout.split('Config snapshots:')[1].split('/srv archives:')[0]
        self.assertIn(str(snap), snapshots)
        self.assertNotIn(str(archives), snapshots)
        self.assertIn('1 items', snapshots)
        for arg in (str(archives), str(archives) + '/', str(archives) + '/.'):
            self.assertNotEqual(b.shell('backup_restore_snapshot ' + shlex.quote(arg), check=False).returncode, 0)
        b.shell('backup_restore_snapshot')
        self.assertFalse(target.exists())
        self.assertTrue((archives / 'manifest.tsv').exists())
        symlink = b.backups / '20261206-999999-link'
        symlink.symlink_to(snap, target_is_directory=True)
        self.assertNotEqual(b.shell('_backup_is_snapshot_dir ' + shlex.quote(str(symlink)), check=False).returncode, 0)
        self.assertNotEqual(b.shell('_backup_is_snapshot_dir ' + shlex.quote(str(symlink) + '/.'), check=False).returncode, 0)

    def test_empty_snapshots_current_exclusion_and_orphan_payload(self):
        b = self.box
        empty, current, excluded, orphan = [b.snapshot(i, empty=True) for i in range(4)]
        (orphan / 'files/unrecorded').write_text('keep')
        b.env['CURRENT_BACKUP_DIR'] = str(current)
        result = b.shell('backup_prune_empty_snapshots ' + shlex.quote(str(excluded)))
        self.assertIn('INDEX | RISK', result.stdout)
        self.assertFalse(empty.exists())
        for p in (current, excluded, orphan):
            self.assertTrue(p.exists())

    def test_retention_combines_archives_and_preserves_latest_per_stem(self):
        b = self.box
        snapshots = [b.snapshot(i) for i in range(4)]
        archives = []
        for i in range(4):
            parent = "root" if i % 2 else "var/backups/vps-init-kit/archives"
            name = f"{parent}/vpskit-srv-backup-20261206-12000{i}.tar.gz"
            path = b.fs / name
            if i % 2:
                path = b.file(name + ".gpg")
                path.chmod(0o600)
            else:
                with tarfile.open(path, "w:gz") as archive:
                    raw = b"SRV_DOMAIN=example.org\nNPM_NET_IP=172.22.0.10\nSUI_NET_IP=172.22.0.20\n"
                    member = tarfile.TarInfo("srv/ops/ports.env")
                    member.size = len(raw)
                    archive.addfile(member, io.BytesIO(raw))
            os.utime(path, (100 + i, 100 + i))
            if i % 2:
                info = path.stat()
                os.setxattr(path, policy.ARCHIVE_ORIGIN, f"1:{info.st_size}:{info.st_mtime_ns}".encode())
            archives.append(path)
        baks = [b.file(f'srv/data/cpa/config.yaml.bak.{i}', mtime=100 + i) for i in range(4)]
        rotations = [b.file(f'var/backups/dpkg.status.{i}.gz', mtime=100 + i) for i in range(4)]
        apt = [b.file(f'var/backups/apt.extended_states.{i}.gz', mtime=100 + i) for i in range(2)]
        logs = [b.file(f'var/log/app/service.log.{i}.gz', mtime=100 + i) for i in range(2)]
        current_log = b.file('var/log/app/service.log')
        result = b.shell('backup_prune 2 2 2 false')
        for group in (snapshots, archives, baks):
            self.assertEqual([p.exists() for p in group], [False, False, True, True])
        self.assertEqual([p.exists() for p in rotations], [False, False, False, True])
        self.assertEqual([p.exists() for p in apt], [False, True])
        self.assertEqual([p.exists() for p in logs], [False, True])
        self.assertTrue(current_log.exists())
        self.assertLess(result.stdout.index('INDEX | RISK'), result.stdout.index('Deleted/executed'))

    def test_only_standard_system_rotations_and_verified_toolkit_backups_are_safe(self):
        b = self.box
        families = ("dpkg.status", "apt.extended_states", "alternatives.tar", "dpkg.arch",
                    "dpkg.diversions", "dpkg.statoverride", "group.bak", "gshadow.bak",
                    "passwd.bak", "shadow.bak", "subuid.bak", "subgid.bak")
        rotations = [(b.file(f"var/backups/{name}.1.gz", mtime=100),
                      b.file(f"var/backups/{name}", mtime=200)) for name in families]
        foreign = [b.file("var/backups/" + name, mtime=100) for name in (
            "myapp-20260101.tar.gz", "myapp-20260102.tar.gz", "custom.sql.bak",
            "custom.sql.bak.1.gz", "dpkg.status.business.gz", "apt.extended_states.1.extra",
            "vps-init-kit/archives/custom-20260101.tar.gz",
            "vps-init-kit/archives/vpskit-srv-backup-20260101-000000.tar.gz",
            "vps-init-kit/archives/vpskit-srv-backup-20260101-000000.tar.gz.gpg",
            "vps-init-kit/20260101-000000-third-party/files/data",
        )]
        overwritten = b.file("var/backups/vps-init-kit/archives/custom-backup.tar.gz")
        overwritten.chmod(0o600)
        info = overwritten.stat()
        os.setxattr(overwritten, policy.ARCHIVE_ORIGIN, f"1:{info.st_size}:{info.st_mtime_ns}".encode())
        overwritten.write_text("third-party archive replaced the original bytes")
        foreign.append(overwritten)
        preview = b.candidates(b.shell("backup_prune 0 0 0 true").stdout)
        self.assertEqual(set(preview.values()), {("safe", str(old)) for old, _ in rotations})
        b.shell("backup_prune 0 0 0 false")
        self.assertTrue(all(not old.exists() and new.exists() for old, new in rotations))
        self.assertTrue(all(path.exists() for path in foreign))

    def test_strays_noninteractive_and_explicit_confirmation(self):
        b = self.box
        paths = [b.file(name + '/payload').parent for name in
                 ('01-npmplus-stack', 'npmplus-data', 'vps-init-kit.pre-edge', 'root/manual-backup')]
        result = b.shell('backup_prune 10 3 3 false')
        rows = b.candidates(result.stdout)
        self.assertEqual(len(rows), 4)
        for risk, label in rows.values():
            self.assertEqual(risk, 'review' if '/root/' in label else 'high-risk')
        self.assertTrue(all(p.exists() for p in paths))
        self.assertIn('Skipped', result.stdout)
        b.env['NON_INTERACTIVE'] = 'false'
        b.shell('backup_prune', 'all\nno\n')
        self.assertTrue(all(p.exists() for p in paths))
        b.shell('backup_prune', '1 3-4\nyes\n')
        for n, (_, label) in rows.items():
            self.assertEqual(Path(label).exists(), n == 2)

    def test_dry_run_and_ranges_safe(self):
        b = self.box
        paths = [b.snapshot(i, empty=True) for i in range(5)]
        preview = b.shell('backup_prune 0 0 0 true').stdout
        self.assertTrue(all(p.exists() for p in paths))
        self.assertNotIn('prune -f', b.calls())
        rows = b.candidates(preview)
        b.env['NON_INTERACTIVE'] = 'false'
        b.shell('backup_prune 0 0 0 false', '1 3-4\n')
        for n, (_, path) in rows.items():
            self.assertEqual(Path(path).exists(), n not in (1, 3, 4))

    def test_mount_sources_inside_parent_and_equal_are_protected(self):
        b = self.box
        parent = b.file('01-npmplus-stack/data/keep').parents[1]
        child = b.file('root/mounted/manual-backup/payload').parent
        equal = b.file('npmplus-data/payload').parent
        b.env['VPSKIT_ROOT_HOME'] = str(b.fs / 'root/mounted')
        b.env['MOCK_MOUNTS'] = '\n'.join(map(str, (parent / 'data', b.fs / 'root/mounted', equal)))
        result = b.shell('backup_prune 0 0 0 false')
        self.assertEqual(b.candidates(result.stdout), {})
        self.assertTrue(all(p.exists() for p in (parent, child, equal)))
        b.shell('_backup_docker_mount_protected ' + shlex.quote(str(parent)))
        self.assertIn('docker ps -aq', b.calls())
        self.assertIn('docker inspect --format', b.calls())

    def test_redlines_and_active_tmpdir_are_not_candidates(self):
        b = self.box
        names = ('01-edge-backup/08-edge/state/keep',
                 '02-edge-backup/08-edge/legacy-overlay/keep',
                 '03-edge-backup/edge.json.migrated-backup',
                 '04-cpa-backup/keeper/backups/keep',
                 'root/legacy-backup/edge-runtime/state/keep',
                 'tmp/vpskit-active/keep')
        for name in names:
            b.file(name)
        b.env['TMPDIR'] = str(b.fs / 'tmp/vpskit-active')
        symlink = b.fs / 'tmp/vpskit-link'
        symlink.symlink_to(b.fs / 'tmp/vpskit-active', target_is_directory=True)
        self.assertEqual(b.candidates(b.shell('backup_prune 0 0 0 true').stdout), {})

    def test_review_docker_actions_never_volumes_or_containers(self):
        b = self.box
        b.env['MOCK_DOCKER_CACHE'] = '1'
        preview = b.shell('backup_prune 0 0 0 true')
        self.assertEqual(len(b.candidates(preview.stdout)), 2)
        b.shell('backup_prune 0 0 0 false')
        self.assertNotIn('prune -f', b.calls())
        b.env['NON_INTERACTIVE'] = 'false'
        b.shell('backup_prune 0 0 0 false', 'all\nyes\n')
        self.assertIn('docker image prune -f', b.calls())
        self.assertIn('docker builder prune -f', b.calls())
        for bad in ('volume prune', 'container prune', 'system prune'):
            self.assertNotIn(bad, b.calls())

    def test_system_cache_crash_and_host_actions(self):
        b = self.box
        paths = [b.file(p) for p in ('var/cache/apt/archives/a.deb', 'var/crash/a.crash', 'var/lib/systemd/coredump/a.core')]
        b.shell('backup_prune 10 3 3 true')
        self.assertTrue(all(p.exists() for p in paths))
        b.shell('backup_prune')
        self.assertFalse(any(p.exists() for p in paths))
        # Host actions use PATH mocks; no real journal or package database is touched.
        (b.fs / 'var/log/journal').mkdir()
        with patch.dict(os.environ, b.env, clear=True):
            engine = policy.Policy()
            engine.root = Path('/')
            original_children = policy.children
            def local_children(path):
                if path.is_relative_to(b.fs):
                    return original_children(path)
                return []
            with patch.object(policy, 'children', side_effect=local_children):
                engine.collect(10, 3, 3)
                self.assertEqual([i.label for i in engine.items], ['journald-vacuum', 'dpkg residual config: old-package'])
                engine.execute(True)
                self.assertNotIn('dpkg --purge', b.calls())
                engine.execute(False)
        self.assertIn('journalctl --vacuum-time=14d', b.calls())
        self.assertIn('dpkg --purge old-package', b.calls())
        self.assertNotIn('installed-package', b.calls())

    def test_bad_counts_selections_and_docker_failure_delete_nothing(self):
        b = self.box
        snap = b.snapshot(1, empty=True)
        for args in ('-1 0 0 false', '1 x 0 false', '1 1 1 invalid'):
            self.assertNotEqual(b.shell('backup_prune ' + args, check=False).returncode, 0)
        b.env['NON_INTERACTIVE'] = 'false'
        for data in ('2\n', '1 invalid\n', '3-1\n', '0\n', 'q\n', ''):
            b.shell('backup_prune', data, check=False)
            self.assertTrue(snap.exists())
        b.env['MOCK_DOCKER_FAIL'] = '1'
        self.assertNotEqual(b.shell('backup_prune', check=False).returncode, 0)
        self.assertTrue(snap.exists())
        # Listing inventory does not need Docker availability.
        b.shell('backup_list_snapshots')

    def test_interactive_safe_all_confirmation_and_revalidation(self):
        b = self.box
        safe = b.snapshot(1, empty=True)
        review = b.file('root/manual-backup')
        b.env['NON_INTERACTIVE'] = 'false'
        b.shell('backup_prune', 'safe\n')
        self.assertFalse(safe.exists())
        self.assertTrue(review.exists())
        safe = b.snapshot(1, empty=True)
        review.unlink()
        b.shell('backup_prune', 'all\nno\n')
        self.assertTrue(safe.exists())
        b.shell('backup_prune', 'all\nyes\n')
        self.assertFalse(safe.exists())
        safe = b.snapshot(1, empty=True)
        with patch.dict(os.environ, b.env, clear=True):
            engine = policy.Policy()
            engine.collect(0, 0, 0)
            def add_mount():
                engine.mounts = [safe.resolve()]
            with patch('builtins.input', return_value='safe'), patch.object(engine, 'refresh_mounts', side_effect=add_mount):
                engine.execute(False)
        self.assertTrue(safe.exists())

    def test_regular_snapshot_payload_private_and_restores_mode(self):
        b = self.box
        target = b.file('config', 'original')
        target.chmod(0o640)
        script = r'''install() {
    local args=()
    while (( $# )); do
        case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac
    done
    command install "${args[@]}"
}
chown() { :; }
backup_register_target "$VPSKIT_SCAN_ROOT/config"
[[ $(stat -c %a "$CURRENT_BACKUP_DIR") == 700 ]]
[[ $(stat -c %a "$CURRENT_BACKUP_DIR/manifest.tsv") == 600 ]]
[[ $(stat -c %a "$CURRENT_BACKUP_DIR/files/"*) == 600 ]]
printf modified > "$VPSKIT_SCAN_ROOT/config"
chmod 777 "$VPSKIT_SCAN_ROOT/config"
backup_restore_snapshot
'''
        b.shell(script)
        self.assertEqual(target.read_text(), 'original')
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_concurrent_same_second_snapshot_sessions_keep_each_manifest(self):
        b = self.box
        script = r'''
date() { printf '20261210-113000\n'; }
install() { command install -d -m 0700 -- "${@: -1}"; }
backup_init_session same
backup_register_target "$VPSKIT_SCAN_ROOT/$1"
backup_init_session repeated
printf 'SNAP:%s\n' "$CURRENT_BACKUP_DIR"
'''
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda i: b.shell(f'set -- target{i}\n' + script).stdout, range(8)))
        snapshots = {Path(output.split('SNAP:')[1].strip()): i for i, output in enumerate(results)}
        self.assertEqual(len(snapshots), 8)
        listing = b.shell('backup_list_snapshots').stdout
        for directory, i in snapshots.items():
            self.assertRegex(directory.name, r'^20261210-113000-same\.[A-Za-z0-9]{6}$')
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertFalse(directory.is_symlink())
            self.assertTrue(policy.snapshot(directory))
            self.assertIn(str(directory), listing)
            manifest = directory / 'manifest.tsv'
            self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)
            self.assertEqual(manifest.read_text(), f'CREATED\t{b.fs}/target{i}\t-\n')
        latest = min(snapshots)
        os.utime(latest, None)
        for directory, i in snapshots.items():
            if directory != latest:
                os.utime(directory, (1000, 1000))
            b.file(f'target{i}')
        b.shell('backup_restore_snapshot')
        self.assertFalse((b.fs / f'target{snapshots[latest]}').exists())
        self.assertEqual(len(list(b.fs.glob('target*'))), 7)
        alias = b.base / 'linked-backups'
        alias.symlink_to(b.backups, target_is_directory=True)
        result = b.shell('BACKUP_ROOT_DIR=' + shlex.quote(str(alias)) + '\n' + script, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(list(b.backups.glob('*-same.*'))), 8)

    def test_cli_parsing_and_flag_usage(self):
        b = self.box
        # Source the real entry point with only its final main invocation removed.
        text = (ROOT / 'vpskit.sh').read_text()
        text = text.removesuffix('main "$@"\n')
        text = text.replace('readonly VPSKIT_ROOT="$(_resolve_root_dir)"', 'readonly VPSKIT_ROOT=' + shlex.quote(str(ROOT)))
        script = b.base / 'cli.sh'
        script.write_text(text + '\nparse_args "$@"\nprintf "PARSED:%s:%s:%s:%s\\n" "$ACTION_MODE" "$CLI_BACKUP_KEEP_SNAPSHOTS" "$CLI_BACKUP_KEEP_SRV_ARCHIVES" "$CLI_DRY_RUN"\n')
        def cli(args):
            return subprocess.run(['bash', str(script), *args], env=b.env, text=True, capture_output=True)
        result = cli(['--prune-backups', '--keep', '5', '--keep-archives', '2', '--dry-run'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PARSED:prune-backups:5:2:true', result.stdout)
        for args in (['--keep', '1'], ['--dry-run'], ['--prune-backups', '--keep'],
                     ['--prune-backups', '--keep', '-1'], ['--prune-backups', '--keep-archives', 'x'],
                     ['--all', '--prune-backups'], ['--prune-backups', '--list-backups']):
            self.assertNotEqual(cli(args).returncode, 0, args)
        result = subprocess.run(['bash', str(ROOT / 'vpskit.sh'), '--help'], env=b.env, text=True, capture_output=True)
        for flag in ('--prune-backups', '--keep <N>', '--keep-archives <M>', '--dry-run'):
            self.assertIn(flag, result.stdout)

    def test_prune_cli_limits_explicit_host_only_profiles_to_snapshots(self):
        b = self.box
        archive = b.file('var/backups/vps-init-kit/archives/vpskit-srv-backup-20261206-120000.tar.gz.gpg')
        archive.chmod(0o600)
        info = archive.stat()
        os.setxattr(archive, policy.ARCHIVE_ORIGIN, f"1:{info.st_size}:{info.st_mtime_ns}".encode())
        cpa = b.file('srv/data/cpa/config.yaml.bak.1')
        b.env.update(VPSKIT_HOST_ROOT=str(b.fs), MOCK_DOCKER_FAIL='1')
        script = (ROOT / 'vpskit.sh').read_text().removesuffix('main "$@"\n')
        script = script.replace('readonly VPSKIT_ROOT="$(_resolve_root_dir)"',
                                'readonly VPSKIT_ROOT=' + shlex.quote(str(ROOT)))
        script += '\nrequire_root() { :; }\nmain "$@"\n'

        for profile in ('guard-only', 'bootstrap-only'):
            with self.subTest(profile=profile):
                host_manifest.write_manifest(b.fs, host_manifest.expand_profile(profile))
                snapshot = b.snapshot(1)
                for options in (['--dry-run'], ['-y']):
                    result = subprocess.run(['bash', '-c', script, 'prune', '--prune-backups',
                                             '--keep', '0', '--keep-archives', '0', *options],
                                            env=b.env, cwd=ROOT, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn(str(snapshot), result.stdout)
                    self.assertNotIn(str(archive), result.stdout)
                    self.assertNotIn(str(cpa), result.stdout)
                    self.assertEqual(snapshot.exists(), options == ['--dry-run'])
                    self.assertTrue(archive.exists())
                    self.assertTrue(cpa.exists())
                self.assertNotIn('docker', b.calls())

    def test_cpa_noop_does_not_accumulate_baks(self):
        b = self.box
        config = b.file('srv/data/cpa/config.yaml', 'request-log: false\nplugins:\n  configs:\n    request-viewer:\n      logs-dir: "/CLIProxyAPI/logs"\n      ws-listen: "off"\n')
        b.file('srv/data/cpa/plugins/linux/amd64/request-viewer.so')
        original = config.read_bytes()
        module = b.base / 'srv.sh'
        module.write_text((ROOT / 'modules/07-srv-stacks.sh').read_text().replace('readonly SRV_ROOT="/srv"', 'readonly SRV_ROOT="$VPSKIT_SCAN_ROOT/srv"'))
        script = 'VPSKIT_ROOT=$PWD\nsource ' + shlex.quote(str(module)) + '''
chown() { :; }
_srv_cpa_ensure_viewer_config
_srv_cpa_ensure_viewer_config
'''
        b.shell(script)
        self.assertEqual(config.read_bytes(), original)
        self.assertEqual(list(config.parent.glob('config.yaml.bak.*')), [])
        config.write_text('plugins:\n  configs:\n')
        b.shell(script)
        self.assertEqual(len(list(config.parent.glob('config.yaml.bak.*'))), 1)
        self.assertEqual(next(config.parent.glob('config.yaml.bak.*')).stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
