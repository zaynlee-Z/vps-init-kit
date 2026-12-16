"""Validate a complete CPA release batch before exchanging the live plugin directory."""

import contextlib
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import struct
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile

from py_compat import file_sha256, rmtree_at
from safe_paths import apply_metadata, directory, ensure_dir, regular, replace_file, trusted

PLUGINS = {
    "cpa-secret-manager": "ygq-future/cpa-secret-manager",
    "codex-quota-guard": "TYzzt/codex-quota-guard",
    "codex-switch-guard": "Rat0323/cpa-plugin-codex-switch-guard",
    "antigravity-proactive-refresh": "Senn-s-Team/cpa-antigravity-proactive-refresh",
    "lamplighter": "PosvdM/cpa-plugin-lamplighter",
    "keeper": "Willxup/cpa-plugin-usage-keeper",
    "cpa-session-archive": "linonetwo/cpa-session-archive",
    "request-viewer": "sfhsu/cpa_request_viewer",
}
RETIRED = ("cpa-manager-plus", "privacyfilter", "quota-auto-balance", "quota-pacer",
           "cpa-key-policy", "cpa-reductant", "client-guard", "live-routes",
           "cpa-prometheus", "team-routing", "codex-fleet-manager")
MACHINE = {"amd64": 62, "arm64": 183}
COLLECTOR = "cpa-session-collector"
COLLECTOR_DIR = ".vpskit-bin"
COLLECTOR_LINK = f"../plugins/{COLLECTOR_DIR}/{COLLECTOR}"


def curl(url, *args):
    return subprocess.run(
        ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
         "--connect-timeout", "10", "--retry", "3", "-H", "User-Agent: vps-init-kit", *args, url],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def release_assets(repo):
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    auth = ["-H", f"Authorization: Bearer {token}"] if token else []
    data = json.loads(curl(f"https://api.github.com/repos/{repo}/releases/latest", *auth))
    prefix = f"https://github.com/{repo}/releases/download/".lower()
    assets = {}
    for asset in data["assets"]:
        name, url = asset["name"], asset["browser_download_url"]
        if (not re.fullmatch(r"[a-zA-Z0-9_.+-]+", name) or name in {".", ".."}
                or name in assets or not url.lower().startswith(prefix) or url.rsplit("/", 1)[-1] != name):
            raise ValueError(f"{repo}: unexpected release asset metadata")
        assets[name] = url
    return assets


def download_verified(assets, name, checksums, path):
    matches = set()
    for line in checksums.splitlines():
        match = re.fullmatch(rb"([a-fA-F0-9]{64})[ \t]+\*?([^\r\n]+)", line.strip())
        if match and match[2].rsplit(b"/", 1)[-1] == name.encode():
            matches.add(match[1].lower().decode())
    if len(matches) != 1:
        raise ValueError(f"{name}: missing or conflicting SHA-256")
    curl(assets[name], "-o", str(path))
    with path.open("rb") as source:
        if file_sha256(source) != matches.pop():
            raise ValueError(f"{name}: SHA-256 mismatch")


def check_elf(source, arch, kind):
    header = source.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<H", header, 18)[0] != MACHINE[arch]
            or struct.unpack_from("<H", header, 16)[0] not in ((3,) if kind == "plugin" else (2, 3))
            or struct.unpack_from("<I", header, 20)[0] != 1
            or struct.unpack_from("<H", header, 52)[0] != 64):
        raise ValueError(f"{kind}: expected 64-bit Linux ELF for {arch}")
    source.seek(0)


def expected_library_pattern(names, arch):
    stems = "|".join(map(re.escape, sorted(names)))
    return re.compile(rf"(?:{stems})(?:[-_]v?[0-9][a-zA-Z0-9.+-]*)?(?:[-_]linux[-_]{re.escape(arch)})?\.so")


def unpack_plugin(path, output, expected, arch):
    with ZipFile(path) as archive:
        libraries = [member for member in archive.infolist()
                     if PurePosixPath(member.filename.rstrip("/")).suffix.lower() == ".so"]
        if len(libraries) != 1:
            raise ValueError(f"{path.name}: expected exactly one .so")
        member = libraries[0]
        name = PurePosixPath(member.filename)
        mode = stat.S_IFMT(member.external_attr >> 16)
        matched = (bool(expected.fullmatch(name.name)) if isinstance(expected, re.Pattern)
                   else name.name in expected)
        if (not matched or member.is_dir() or name.is_absolute() or ".." in name.parts
                or "\\" in member.filename or mode not in (0, stat.S_IFREG)):
            raise ValueError(f"{path.name}: unexpected .so filename or type")
        # Only the approved member is read. Archive paths never become filesystem paths.
        with archive.open(member) as source, output.open("xb") as target:
            check_elf(source, arch, "plugin")
            shutil.copyfileobj(source, target)


def stage_releases(staging, arch):
    for plugin, repo in PLUGINS.items():
        print(f"正在校验 CPA 插件 {plugin}…", flush=True)
        assets = release_assets(repo)
        names = {plugin, repo.split("/")[1]}
        if plugin == "keeper":
            names.add("cpa-usage-keeper")
        if plugin == "request-viewer":
            names.add("cpa-request-viewer")
        names.update({stem.replace("-", "_") for stem in names})
        stems = "|".join(map(re.escape, sorted(names)))
        pattern = rf"(?:{stems})(?:[-_]v?[0-9][a-zA-Z0-9.+-]*)?_linux_{arch}\.zip"
        archives = [name for name in assets if re.fullmatch(pattern, name)]
        if len(archives) != 1:
            raise ValueError(f"{plugin}: expected exactly one supported linux/{arch} ZIP")
        name = archives[0]
        checksums = b"\n".join(curl(assets[key]) for key in ("SHA256SUMS", "checksums.txt") if key in assets)
        path = staging / name
        download_verified(assets, name, checksums, path)
        expected = expected_library_pattern(names, arch)
        unpack_plugin(path, staging / f"{plugin}.so", expected, arch)
        path.unlink()
        if plugin == "cpa-session-archive":
            binary = f"{COLLECTOR}-linux-{arch}"
            if binary not in assets:
                raise ValueError(f"{plugin}: missing {binary}")
            download_verified(assets, binary, checksums, staging / COLLECTOR)
            with (staging / COLLECTOR).open("rb") as source:
                check_elf(source, arch, "collector")


def copy_plugins(source, target, skip=()):
    trusted(os.fstat(source))
    for name in os.listdir(source):
        if name in skip:
            continue
        info = os.stat(name, dir_fd=source, follow_symlinks=False)
        mode = stat.S_IMODE(info.st_mode) & 0o777
        if stat.S_ISLNK(info.st_mode):
            os.symlink(os.readlink(name, dir_fd=source), name, dir_fd=target)
        elif stat.S_ISDIR(info.st_mode):
            os.mkdir(name, 0o700, dir_fd=target)
            with directory((name,), parent=source, check=trusted) as old, directory((name,), parent=target) as new:
                copy_plugins(old, new)
                apply_metadata(new, mode, info.st_uid, info.st_gid)
        else:
            with os.fdopen(regular(name, source), "rb") as file:
                trusted(os.fstat(file.fileno()))
                owner = (info.st_uid, info.st_gid) if os.geteuid() == 0 else (-1, -1)
                replace_file(target, name, file, mode, owner, mtime_ns=info.st_mtime_ns)


def exchange_dirs(old_fd, old, new_fd, new):
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if rename(old_fd, os.fsencode(old), new_fd, os.fsencode(new), 2):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def replaced_library(name):
    stem, ext = os.path.splitext(name)
    return ext == ".so" and any(stem == p or stem.startswith((p + "-", p + "_"))
                                for p in (*PLUGINS, *RETIRED))


def commit_batch(parent, staging, arch, uid):
    from cpa_config import owner, plugin_dirs

    fcntl.flock(parent, fcntl.LOCK_EX)
    plugin_dirs(parent, arch)
    backup = ".vpskit-plugins.prev." + secrets.token_hex(8)
    os.mkdir(backup, 0o700, dir_fd=parent)
    committed = False
    try:
        with (directory((backup,), parent=parent, check=trusted) as work,
              directory(("plugins",), parent=parent, check=trusted) as old,
              directory(("bin",), parent=parent, check=trusted) as binaries):
            os.mkdir("plugins", 0o700, dir_fd=work)
            with directory(("plugins",), parent=work) as candidate:
                skip = {name for name in os.listdir(old) if replaced_library(name)}
                copy_plugins(old, candidate, skip | {COLLECTOR_DIR, "quota_auto_balance_originals.json"})
                with directory(("linux", arch), parent=candidate, check=trusted) as libs:
                    for name in os.listdir(libs):
                        if replaced_library(name):
                            os.unlink(name, dir_fd=libs)
                    for plugin in PLUGINS:
                        name = f"{plugin}.so"
                        with (staging / name).open("rb") as file:
                            replace_file(libs, name, file, 0o640, owner(0, uid))
                os.mkdir(COLLECTOR_DIR, 0o750, dir_fd=candidate)
                with directory((COLLECTOR_DIR,), parent=candidate) as bin_candidate:
                    apply_metadata(bin_candidate, 0o750, 0, uid)
                    with (staging / COLLECTOR).open("rb") as file:
                        replace_file(bin_candidate, COLLECTOR, file, 0o750, owner(0, uid))
                apply_metadata(candidate, 0o750, 0, uid)

            try:
                link = os.readlink(COLLECTOR, dir_fd=binaries)
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.EINVAL):
                    raise
                link = None
            if link is not None and link != COLLECTOR_LINK:
                raise ValueError("unexpected CPA collector link")

            legacy_exists = legacy_dir_created = link_installed = False
            try:
                if link is None:
                    # Until the exchange, the compatibility path still resolves to the previous binary.
                    with contextlib.ExitStack() as legacy:
                        source = None
                        with contextlib.suppress(FileNotFoundError):
                            source = legacy.enter_context(os.fdopen(regular(COLLECTOR, binaries), "rb"))
                        if source is not None:
                            try:
                                os.mkdir(COLLECTOR_DIR, 0o750, dir_fd=old)
                                legacy_dir_created = True
                            except FileExistsError:
                                pass
                            ensure_dir(old, COLLECTOR_DIR, 0o750, 0, uid)
                            with directory((COLLECTOR_DIR,), parent=old, check=trusted) as legacy_bin:
                                replace_file(legacy_bin, COLLECTOR, source, 0o750, owner(0, uid))
                            os.link(COLLECTOR, "collector.previous", src_dir_fd=binaries, dst_dir_fd=work,
                                    follow_symlinks=False)
                            legacy_exists = True
                    os.symlink(COLLECTOR_LINK, "collector-link", dir_fd=work)
                    os.replace("collector-link", COLLECTOR, src_dir_fd=work, dst_dir_fd=binaries)
                    link_installed = True
                exchange_dirs(work, "plugins", parent, "plugins")
                committed = True
            except OSError:
                if link_installed:
                    if legacy_exists:
                        os.replace("collector.previous", COLLECTOR, src_dir_fd=work, dst_dir_fd=binaries)
                    else:
                        os.unlink(COLLECTOR, dir_fd=binaries)
                if legacy_dir_created:
                    rmtree_at(old, COLLECTOR_DIR)
                raise

    finally:
        if not committed:
            rmtree_at(parent, backup)
    print(f"CPA 插件与 collector 已整批发布。上一代目录：data/cpa/{backup}/plugins")


def sync(parent, arch, uid):
    if arch not in MACHINE:
        raise ValueError("unsupported CPA plugin architecture")
    with tempfile.TemporaryDirectory(prefix="vpskit-cpa-") as tmp:
        staging = Path(tmp)
        try:
            stage_releases(staging, arch)
        except (BadZipFile, KeyError, OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
            # A failed curl command may contain the GitHub API credential in argv.
            if isinstance(error, subprocess.CalledProcessError):
                raise ValueError("CPA 资产下载失败，已中止整批发布") from None
            raise ValueError(f"CPA 资产校验失败: {error}") from None
        commit_batch(parent, staging, arch, uid)
