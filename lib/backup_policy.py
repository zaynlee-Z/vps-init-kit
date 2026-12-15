#!/usr/bin/env python3
"""Inventory first, select second, delete last. Used by lib/backup.sh."""
import datetime
import fnmatch
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import sys
from dataclasses import dataclass

from edge_policy import parse_ports_env


def run(*args):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def overlap(a, b):
    return a == b or a in b.parents or b in a.parents


SYSTEM_BACKUP = re.compile(
    r"(?:dpkg\.(?:status|arch|diversions|statoverride)|apt\.extended_states|alternatives\.tar"
    r"|(?:group|gshadow|passwd|shadow|subuid|subgid)\.bak)(?:\.[0-9]+)?(?:\.gz)?"
)
SRV_ARCHIVE = re.compile(r"vpskit-srv-backup-[0-9]{8}-[0-9]{6}\.tar\.gz(?:\.gpg)?")
ARCHIVE_ORIGIN = "user.vpskit.srv-archive"


def snapshot(path):
    # Older names and names with a mktemp suffix share the timestamp prefix.
    if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-.+", path.name) or path.is_symlink() or not path.is_dir():
        return False
    manifest, payload = path / "manifest.tsv", path / "files"
    if manifest.is_symlink() or not manifest.is_file() or payload.is_symlink() or not payload.is_dir():
        return False
    if set(children(path)) != {manifest, payload}:
        return False
    names = set()
    for line in manifest.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 3:
            return False
        action, target, name = fields[:3]
        if not target.startswith("/") or target == "/" or ".." in Path(target).parts:
            return False
        if action == "CREATED" and fields[2:] == ["-"]:
            continue
        if (action != "EXISTS" or len(fields) not in (3, 6)
                or name != target.lstrip("/").replace("/", "__")):
            return False
        names.add(name)
    return names == {p.name for p in children(payload)}


def srv_archive(path):
    if not path.is_file() or path.is_symlink():
        return False
    info = path.stat()
    if info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0:
        try:
            identity = f"1:{info.st_size}:{info.st_mtime_ns}".encode()
            if os.getxattr(path, ARCHIVE_ORIGIN, follow_symlinks=False) == identity:
                return True
        except OSError:
            pass
    if not SRV_ARCHIVE.fullmatch(path.name) or path.suffix == ".gpg":
        return False
    # Legacy plaintext archives have no origin marker. Match their managed
    # layout and require the toolkit's ports configuration.
    try:
        with tarfile.open(path, "r|gz") as archive:
            managed_ports = False
            for item in archive:
                parts = Path(item.name).parts
                if len(parts) < 2 or parts[:2] not in (
                    ("srv", "ops"), ("srv", "stacks"), ("srv", "data")
                ) or ".." in parts:
                    return False
                if parts == ("srv", "ops", "ports.env") and item.isreg() and item.size <= 65536:
                    ports = parse_ports_env(archive.extractfile(item).read().decode("utf-8"))
                    managed_ports = {"SRV_DOMAIN", "NPM_NET_IP", "SUI_NET_IP"} <= ports.keys()
            return managed_ports
    except (OSError, tarfile.TarError, ValueError, EOFError):
        return False


def raise_walk_error(error):
    raise error


def children(path):
    if path.is_symlink() or not path.is_dir():
        return []
    return sorted(path.iterdir())


def newest(paths):
    return sorted(paths, key=lambda p: (p.stat().st_mtime_ns, str(p)), reverse=True)


def empty_snapshot(path):
    # An absent manifest or unrecorded payload is not evidence of an empty backup.
    manifest = path / 'manifest.tsv'
    if not manifest.is_file() or manifest.is_symlink() or manifest.read_bytes().strip():
        return False
    return all(p == manifest or (p.name == 'files' and p.is_dir()
               and not p.is_symlink() and not children(p)) for p in children(path))


def redline(path):
    s = '/' + path.as_posix().strip('/') + '/'
    return ('/etc/vpskit/' in s or '/var/lib/vpskit/guard/' in s
            or '/keeper/backups/' in s or '/08-edge/state/' in s
            or '/08-edge/legacy-overlay/' in s or '/edge-runtime/state/' in s
            or '/legacy-overlay/' in s or 'edge.json.migrated-backup' in path.parts)


FHS = set('bin boot dev etc home lib lib32 lib64 libx32 lost+found media mnt opt proc root run sbin srv sys tmp usr var'.split())


@dataclass
class Item:
    risk: str
    category: str
    label: str
    reason: str
    path: Path | None = None
    command: tuple = ()
    identity: tuple = ()


class Policy:
    def __init__(self, inspect_docker=True, *, snapshots_only=False):
        env = os.environ
        self.root = Path(env.get('VPSKIT_SCAN_ROOT', '/')).resolve()
        self.backups = Path(env.get('BACKUP_ROOT_DIR', '/var/backups/vps-init-kit')).absolute()
        self.archives = Path(env.get('SRV_BACKUP_DIR', '/var/backups/vps-init-kit/archives')).absolute()
        self.home = Path(env.get('VPSKIT_ROOT_HOME', '/root')).absolute()
        self.temps = [Path(p).absolute() for p in env.get('VPSKIT_TMP_DIRS', '/tmp:/var/tmp').split(':') if p]
        self.varbackups = Path(env.get('VPSKIT_VAR_BACKUPS', '/var/backups')).absolute()
        self.logs = Path(env.get('VPSKIT_VAR_LOG', '/var/log')).absolute()
        self.cpa = Path(env.get('VPSKIT_CPA_CONFIG', '/srv/data/cpa/config.yaml')).absolute()
        self.keep_system = number(env.get('BACKUP_KEEP_SYS_ROTATIONS', '1'))
        self.protected = [self.root / "etc/vpskit", self.root / "var/lib/vpskit/guard"]
        self.protected += [Path(env[k]).resolve() for k in ('CURRENT_BACKUP_DIR', 'TMPDIR') if env.get(k)]
        if snapshots_only:
            self.protected.extend((self.root / 'srv', Path('/srv'), self.archives, self.cpa.parent))
        self.inspect_docker = inspect_docker
        self.snapshots_only = snapshots_only
        self.mounts = []
        self.items = []
        self.refresh_mounts()

    def refresh_mounts(self):
        self.mounts = []
        if not self.inspect_docker or not shutil.which('docker'):
            return
        # Fail closed: Docker installed but unavailable means mount safety is unknown.
        ids = run('docker', 'ps', '-aq').split()
        for cid in ids:
            mounts = json.loads(run('docker', 'inspect', '--format', '{{json .Mounts}}', cid))
            if not isinstance(mounts, list):
                raise ValueError('Docker returned invalid mount metadata')
            for mount in mounts:
                if not isinstance(mount, dict) or not isinstance(mount.get('Source', ''), str):
                    raise ValueError('Docker returned invalid mount source')
                source = mount.get('Source', '')
                if source:
                    if not Path(source).is_absolute():
                        raise ValueError('Docker mount source is not absolute')
                    self.mounts.append(Path(source).resolve())

    def protected_path(self, path):
        resolved = path.resolve()
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            return True
        if resolved == self.root or resolved == Path('/'):
            return True
        # The inventory containers themselves (and their ancestors) are never garbage.
        for directory in (self.backups, self.archives, self.home, self.varbackups, self.logs, *self.temps):
            container = directory.resolve()
            if resolved == container or resolved in container.parents:
                return True
        if resolved.parent in (self.root, Path('/')) and resolved.name in FHS:
            return True
        if redline(path) or any(overlap(resolved, p) for p in self.protected + self.mounts):
            return True
        # Never recursively remove a protected descendant or cross a mounted filesystem.
        if path.is_dir():
            for base, dirs, files in os.walk(path, followlinks=False, onerror=raise_walk_error):
                for name in dirs + files:
                    child = Path(base) / name
                    if redline(child) or (child.is_dir() and os.path.ismount(child)):
                        return True
        return os.path.ismount(path)

    def add(self, path, risk, category, reason):
        if not path.exists() or self.protected_path(path):
            return
        if (risk == "safe" and category not in {"system-backup", "snapshot", "srv-archive"}
                and path.resolve().is_relative_to(self.varbackups.resolve())):
            return
        if any(i.path is not None and overlap(path, i.path) for i in self.items):
            return
        st = path.lstat()
        self.items.append(Item(risk, category, str(path), reason, path,
                               identity=(st.st_dev, st.st_ino, st.st_mtime_ns)))

    def action(self, risk, label, reason, *command):
        self.items.append(Item(risk, 'action', label, reason, command=command))

    def snapshots(self):
        return newest(p for p in children(self.backups) if snapshot(p))

    def archive_files(self):
        return newest({p for directory in (self.archives, self.home) for p in children(directory)
                       if srv_archive(p)})

    def baks(self):
        return newest(p for p in children(self.cpa.parent)
                      if p.is_file() and not p.is_symlink() and p.name.startswith(self.cpa.name + '.bak'))

    def retain(self, paths, keep, category):
        for p in paths[:keep]:
            self.protected.append(p.resolve())
        for p in paths[keep:]:
            self.add(p, 'safe', category, f'exceeds keep={keep}')

    def rotations(self, directory, category, matches, recursive=False):
        groups = {}
        paths = []
        if recursive and directory.is_dir() and not directory.is_symlink():
            for base, dirs, files in os.walk(directory, followlinks=False, onerror=raise_walk_error):
                dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink())
                paths.extend(Path(base) / f for f in sorted(files))
        else:
            paths = children(directory)
        for p in paths:
            if (not p.is_file() or p.is_symlink() or not matches(p.name)
                    or overlap(p.resolve(), self.backups.resolve())):
                continue
            stem = re.sub(r'\.gz$', '', p.name)
            if category != 'system-backup':
                stem = re.split(r'\.bak', stem, maxsplit=1)[0]
            stem = re.sub(r'(?:\.(?:\d+|old))+$', '', stem)
            stem = re.sub(r'[-.]\d{8}(?:[-_.]\d{6})?$', '', stem)
            groups.setdefault((p.parent, stem), []).append(p)
        for key in sorted(groups):
            self.retain(newest(groups[key]), self.keep_system, category)

    def collect(self, keep, archives, baks, only_empty=False):
        snaps = self.snapshots()
        for p in snaps:
            if empty_snapshot(p):
                self.add(p, 'safe', 'snapshot', 'empty: 0 items and no payload')
        if only_empty:
            return
        self.retain([p for p in snaps if not empty_snapshot(p)], keep, 'snapshot')
        if self.snapshots_only:
            return
        self.retain(self.archive_files(), archives, 'srv-archive')
        self.retain(self.baks(), baks, 'managed-bak')
        self.rotations(self.varbackups, 'system-backup', SYSTEM_BACKUP.fullmatch)
        self.rotations(self.logs, 'rotated-log', lambda n: bool(re.search(r'(\.gz|\.\d+|\.old)$', n)), True)
        for directory in (self.root / 'var/crash', self.root / 'var/lib/systemd/coredump'):
            for p in children(directory):
                if p.is_file():
                    self.add(p, 'safe', 'crash', 'crash/core dump (diagnostic data)')
        for p in children(self.root / 'var/cache/apt/archives'):
            if p.is_file() and p.suffix == '.deb':
                self.add(p, 'safe', 'apt-cache', 'downloaded package; can be downloaded again')
        # Host service operations are intentionally disabled for alternate scan roots.
        if self.root == Path('/'):
            if (self.logs / 'journal').is_dir() and shutil.which('journalctl') and not self.protected_path(self.logs / 'journal'):
                self.action('safe', 'journald-vacuum', 'archived journals older than 14 days',
                            'journalctl', '--vacuum-time=14d', '--directory=' + str(self.logs / 'journal'))
            if shutil.which('dpkg-query') and shutil.which('dpkg'):
                for line in run('dpkg-query', '-W', '-f=${db:Status-Abbrev}\t${binary:Package}\n').splitlines():
                    fields = line.split()
                    if len(fields) == 2 and fields[0] == 'rc' and re.fullmatch(r'[a-z0-9][a-z0-9+.:\-]*', fields[1]):
                        # dpkg --purge names exactly the previewed package; apt autoremove is never used.
                        self.action('safe', 'dpkg residual config: ' + fields[1], 'package removed; residual configuration',
                                    'dpkg', '--purge', fields[1])
        patterns = ('*.bak*', '*.pre-*', '*.tar.gz', '*.tgz', '*.zip', '*backup*', 'vpskit-*')
        for directory in dict.fromkeys([self.home] + self.temps):
            for p in children(directory):
                if (any(fnmatch.fnmatch(p.name, pat) for pat in patterns)
                        and not overlap(p.resolve(), self.archives.resolve())
                        and not overlap(p.resolve(), self.backups.resolve())):
                    self.add(p, 'review', 'stray', 'manual backup/archive; verify ownership and purpose')
        patterns = ('0[0-9]-*', '*.pre-*', '*-data', '*-stack', '*-backup*', '*.bak*', '*.tar.gz*', '*.tgz')
        for p in children(self.root):
            if p.name not in FHS and any(fnmatch.fnmatch(p.name, pat) for pat in patterns):
                self.add(p, 'high-risk', 'root-stray', 'top-level manual leftover; may contain live data')
        if shutil.which('docker'):
            if run('docker', 'image', 'ls', '--filter', 'dangling=true', '-q').strip():
                self.action('review', 'Docker dangling images', 'unused untagged images only', 'docker', 'image', 'prune', '-f')
            usage = run('docker', 'system', 'df', '--format', '{{.Type}}\t{{.Reclaimable}}')
            if any(line.startswith('Build Cache\t') and not re.match(r'Build Cache\t0(?:B|\s|$)', line) for line in usage.splitlines()):
                self.action('review', 'Docker build cache', 'unused build cache only', 'docker', 'builder', 'prune', '-f')

    def display(self, indices=None):
        print('INDEX | RISK | CATEGORY | TARGET / LABEL | SIZE | MTIME | REASON', flush=True)
        for n in (range(len(self.items)) if indices is None else indices):
            item = self.items[n]
            size, mtime = 'action', '-'
            if item.path:
                size = run('du', '-sh', '--', str(item.path)).split()[0]
                mtime = datetime.datetime.fromtimestamp(item.path.stat().st_mtime).isoformat(timespec='seconds')
            # repr escapes control characters in untrusted filenames/labels.
            print(f'{n + 1} | {item.risk} | {item.category} | {item.label!r} | {size} | {mtime} | {item.reason}', flush=True)

    def execute(self, dry):
        self.display()
        if dry or not self.items:
            print('Dry run: no deletions.' if dry else 'No cleanup candidates.')
            return
        if os.environ.get('NON_INTERACTIVE') == 'true':
            selected = [n for n, i in enumerate(self.items) if i.risk == 'safe']
            for n, i in enumerate(self.items):
                if i.risk != 'safe':
                    print(f'Skipped [{n + 1}] {i.risk}: {i.label!r}')
        else:
            try:
                answer = input('选择 safe / indices (1 3 5-7) / all / 0 or q: ').strip()
                if answer in ('0', 'q', ''):
                    return
                selected = selection(answer, self.items)
                if answer == 'all' or any(self.items[n].risk != 'safe' for n in selected):
                    self.display(selected)
                    if input('确认删除以上所选项目？输入 yes: ').strip() != 'yes':
                        print('Cancelled.')
                        return
            except EOFError:
                print('Cancelled: no confirmation.')
                return
        # Re-inspect Docker after the user has had time to review the list.
        self.refresh_mounts()
        for n in selected:
            item = self.items[n]
            if item.path:
                p = item.path
                if not p.exists() or self.protected_path(p):
                    print(f'Skipped changed/protected [{n + 1}] {item.label!r}')
                    continue
                st = p.lstat()
                if (st.st_dev, st.st_ino, st.st_mtime_ns) != item.identity:
                    print(f'Skipped changed [{n + 1}] {item.label!r}')
                    continue
                if p.is_dir():
                    shutil.rmtree(p)
                else:
                    p.unlink()
            else:
                if item.label == 'journald-vacuum' and self.protected_path(self.logs / 'journal'):
                    continue
                run(*item.command)
            print(f'Deleted/executed [{n + 1}] {item.label!r}', flush=True)


def number(value):
    if not re.fullmatch(r'[0-9]+', value):
        raise ValueError('Retention must be a non-negative integer: ' + value)
    return int(value)


def selection(answer, items):
    if answer == 'safe':
        return [n for n, i in enumerate(items) if i.risk == 'safe']
    if answer == 'all':
        return list(range(len(items)))
    result = set()
    for token in answer.split():
        if not re.fullmatch(r'[0-9]+(?:-[0-9]+)?', token):
            raise ValueError('Invalid selection: ' + token)
        bounds = [int(v) for v in token.split('-')]
        start, end = bounds[0], bounds[-1]
        if not 1 <= start <= end <= len(items):
            raise ValueError('Selection out of range: ' + token)
        result.update(range(start - 1, end))
    return sorted(result)


def main():
    mode = sys.argv[1]
    policy = Policy(inspect_docker=mode not in ('list', 'snapshots', 'prune-snapshots'),
                    snapshots_only=mode == 'prune-snapshots')
    if mode == 'protected':
        return 0 if policy.protected_path(Path(sys.argv[2]).absolute()) else 1
    if mode == 'snapshots':
        print('Config snapshots:')
        for path in policy.snapshots():
            print(f'  {str(path)!r}')
        return 0
    if mode == 'list':
        print('Retention: snapshots={} srv-archives={} managed-baks={} system-rotations={}'.format(
            *(os.environ.get(k, default) for k, default in (
                ('BACKUP_KEEP_SNAPSHOTS', '10'), ('BACKUP_KEEP_SRV_ARCHIVES', '3'),
                ('BACKUP_KEEP_FILE_BAKS', '3'), ('BACKUP_KEEP_SYS_ROTATIONS', '1')))))
        for label, paths in (('Config snapshots', policy.snapshots()), ('/srv archives', policy.archive_files()), ('Managed .bak files', policy.baks())):
            print(label + ':')
            for path in paths:
                count = ''
                if label == 'Config snapshots':
                    manifest = path / 'manifest.tsv'
                    count = f' ({len(manifest.read_text().splitlines()) if manifest.is_file() else 0} items)'
                print(f'  {str(path)!r}{count} {run("du", "-sh", "--", str(path)).split()[0]}')
        return 0
    keep, archives, baks = map(number, sys.argv[2:5])
    if sys.argv[5] not in ('true', 'false'):
        raise ValueError('dry_run must be true or false')
    if mode == 'empty' and len(sys.argv) > 6 and sys.argv[6]:
        policy.protected.append(Path(sys.argv[6]).resolve())
    policy.collect(keep, archives, baks, only_empty=mode == 'empty')
    policy.execute(sys.argv[5] == 'true')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f'Backup policy stopped: {exc}', file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print('Cancelled.', file=sys.stderr)
        sys.exit(130)
