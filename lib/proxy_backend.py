"""Runtime adapters for the standalone proxy profile.

The adapters keep runtime-specific operations behind a small interface.  The
Docker adapter is deliberately thin because the established proxy lifecycle
already owns its transactional orchestration.  The native adapter contains the
download, extraction, service, and SQLite primitives needed by native hosts.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import urllib.request

SUI_DEFAULT_IMAGE = "docker.io/alireza7/s-ui:v1.6.11"
SUI_PINNED_DIGEST = "sha256:471d10ced4600a158cac86c057ef108410137219939b59838303744008e6db74"
NATIVE_RELEASES = {
    "amd64": {
        "url": "https://github.com/alireza0/s-ui/releases/download/v1.6.11/s-ui-linux-amd64.tar.gz",
        "sha256": "33f89b758bb2a5d8936a76de7fda37c7c7ab5901388da6b069a4c774d23e840f",
    },
    "arm64": {
        "url": "https://github.com/alireza0/s-ui/releases/download/v1.6.11/s-ui-linux-arm64.tar.gz",
        "sha256": "031c328c8bec55260294bdc8896a6900cb9c058a7149f4825fc88e89fdfbe866",
    },
}
OFFICIAL_NATIVE_RELEASES = NATIVE_RELEASES


def backend_for(plan=None, state=None, root=Path("/")):
    plan = plan or {}
    state = state or {}
    runtime = plan.get("runtime", state.get("runtime", "docker"))
    if runtime == "native":
        return NativeBackend(root, plan, state)
    if runtime != "docker":
        raise ValueError("invalid proxy runtime")
    return DockerBackend()


def verify_sha256(path, expected):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected a 64-hex SHA256")
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual.lower() != expected.lower():
        raise ValueError(f"native S-UI SHA256 mismatch: expected {expected}, got {actual}")
    return actual


verify_release_sha256 = verify_sha256


def _safe_member_path(target, name):
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("invalid tar member path")
    path = Path(name)
    if path.is_absolute() or any(part in ("", "..") for part in path.parts):
        raise ValueError("refusing absolute or traversal tar entry")
    destination = (Path(target) / path).resolve()
    base = Path(target).resolve()
    if destination != base and base not in destination.parents:
        raise ValueError("tar entry escapes extraction target")
    return path, destination


def safe_extract_tar(archive, target):
    """Extract regular files and directories without following archive links."""
    target = Path(target)
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as stream:
        members = stream.getmembers()
        for member in members:
            relative, destination = _safe_member_path(target, member.name)
            if member.issym() or member.islnk() or member.isdev():
                raise ValueError(f"refusing unsafe tar entry: {member.name}")
            if member.isdir():
                destination.mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise ValueError(f"unsupported tar entry: {member.name}")
            destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            source = stream.extractfile(member)
            if source is None:
                raise ValueError(f"missing tar entry data: {member.name}")
            with source, open(destination, "xb") as output:
                shutil.copyfileobj(source, output)
            os.chmod(destination, stat.S_IMODE(member.mode) or 0o644)
    binary = target / "sui"
    if binary.is_file() and not os.access(binary, os.X_OK):
        os.chmod(binary, 0o755)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("native archive must contain an executable sui binary")
    if not (target / "bin").is_dir():
        raise ValueError("native archive must contain bin/ assets")
    return target


safe_extract = safe_extract_tar


class DockerBackend:
    runtime = "docker"

    def render_compose(self, root, plan, state):
        from pathlib import Path
        root = Path(root)
        template = Path(__file__).resolve().parents[1] / "templates/proxy/s-ui/compose.yaml"
        data_dir = "/srv/data/s-ui"
        tz = plan.get("timezone") or "Etc/UTC"
        image = plan.get("sui_image", SUI_DEFAULT_IMAGE)
        if image == SUI_DEFAULT_IMAGE:
            image = f"{SUI_DEFAULT_IMAGE}@{SUI_PINNED_DIGEST}"
        compose = root / "srv/proxy/s-ui"
        data = root / data_dir.lstrip("/")
        for path in (compose, data, data / "db", data / "cert"):
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        env = (f"SUI_IMAGE={image}\nSUI_PANEL_PORT={state['sui_panel_port']}\n"
               f"SUI_REALITY_PORT={state['reality_port']}\nSUI_DATA_DIR={data_dir}\nTZ={tz}\n")
        (compose / ".env").write_text(env)
        compose_text = template.read_text()
        compose_text = compose_text.replace(
            "${SUI_IMAGE:-docker.io/alireza7/s-ui:v1.6.11}",
            "${SUI_IMAGE:-docker.io/alireza7/s-ui:v1.6.11@sha256:471d10ced4600a158cac86c057ef108410137219939b59838303744008e6db74}")
        (compose / "compose.yaml").write_text(compose_text)
        os.chmod(compose / ".env", 0o600)
        os.chmod(compose / "compose.yaml", 0o644)
        return {"compose": str(compose / "compose.yaml"), "env": str(compose / ".env")}

    def _runtime_call(self, name, *args, **kwargs):
        import proxy_runtime
        return getattr(proxy_runtime, name)(*args, **kwargs)

    def install(self, *args, **kwargs):
        return self._runtime_call("provision_sui", *args, **kwargs)
    def health_check(self, *args, **kwargs):
        return self._runtime_call("_live_checks", *args, **kwargs)
    def backup(self, *args, **kwargs):
        return self._runtime_call("backup_archive", *args, **kwargs)
    def restore(self, *args, **kwargs):
        return self._runtime_call("restore_archive", *args, **kwargs)
    def upgrade(self, *args, **kwargs):
        return self._runtime_call("provision_sui", *args, **kwargs)
    def set_reality_port(self, *args, **kwargs):
        return self._runtime_call("set_reality_port", *args, **kwargs)
    def verify(self, *args, **kwargs):
        return self._runtime_call("verify_host", *args, **kwargs)
    def uninstall(self, root):
        root = Path(root)
        return {"removed": [str(root / "srv/proxy/s-ui"), str(root / "srv/data/s-ui")]}

    health = health_check


class NativeBackend:
    runtime = "native"
    service_name = "s-ui.service"
    default_dir = Path("/usr/local/s-ui")
    default_db = Path("/usr/local/s-ui/db/s-ui.db")
    default_service = Path("/etc/systemd/system/s-ui.service")

    def __init__(self, root=Path("/"), plan=None, state=None):
        self.root = Path(root)
        self.plan = plan or {}
        self.state = state or {}

    def render_compose(self, root, plan, state):
        return {"runtime": "native", "sui_dir": str(Path(root) / "usr/local/s-ui"),
                "sui_service": str(Path(root) / "etc/systemd/system/s-ui.service")}

    @staticmethod
    def release(arch="amd64", version="v1.6.11", sha256=None):
        if version == "v1.6.11":
            if arch not in NATIVE_RELEASES:
                raise ValueError("unsupported native S-UI architecture")
            release = NATIVE_RELEASES[arch]
            if sha256 and sha256.lower() != release["sha256"]:
                raise ValueError("custom native SHA256 does not match the verified release")
            return release["url"], release["sha256"]
        if not sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            raise ValueError("custom native version requires --sui-sha256 <64-hex>")
        if not re.fullmatch(r"v?[0-9A-Za-z_.-]+", version):
            raise ValueError("invalid native S-UI version")
        version_tag = version if version.startswith("v") else "v" + version
        return (f"https://github.com/alireza0/s-ui/releases/download/{version_tag}/"
                f"s-ui-linux-{arch}.tar.gz"), sha256.lower()

    verify_sha256 = staticmethod(verify_sha256)
    safe_extract = staticmethod(safe_extract_tar)

    @staticmethod
    def verify_download(path, expected_sha256):
        return verify_sha256(path, expected_sha256)

    def download_and_extract(self, *, url=None, version="v1.6.11", arch="amd64", sha256=None,
                             target=None, opener=urllib.request.urlopen):
        official_url, expected = self.release(arch, version, sha256)
        url = url or official_url
        if not url:
            raise ValueError("custom native version requires an explicit download URL")
        target = Path(target or self.root / self.default_dir.relative_to("/"))
        with tempfile.TemporaryDirectory(prefix="vpskit-s-ui-") as folder:
            archive = Path(folder) / "s-ui.tar.gz"
            with opener(url) as response, open(archive, "xb") as output:
                shutil.copyfileobj(response, output)
            verify_sha256(archive, expected)
            stage = Path(folder) / "extract"
            safe_extract_tar(archive, stage)
            target.mkdir(mode=0o755, parents=True, exist_ok=True)
            for source in stage.iterdir():
                destination = target / source.name
                if destination.exists():
                    if destination.is_dir() and source.is_dir():
                        shutil.copytree(source, destination, dirs_exist_ok=True)
                    else:
                        shutil.copy2(source, destination)
                else:
                    shutil.move(str(source), str(destination))
        return target

    @staticmethod
    def service_unit(directory="/usr/local/s-ui"):
        return f"""[Unit]\nDescription=S-UI\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nWorkingDirectory={directory}\nExecStart={directory}/sui\nRestart=on-failure\nLimitNOFILE=1048576\nNoNewPrivileges=true\nPrivateTmp=true\nProtectHome=read-only\n\n[Install]\nWantedBy=multi-user.target\n"""

    @staticmethod
    def sqlite_backup(source, destination):
        Path(destination).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(f"file:{source}?mode=ro", uri=True)) as source_db, \
                closing(sqlite3.connect(destination)) as destination_db:
            destination_db.execute("PRAGMA journal_mode=DELETE")
            source_db.backup(destination_db)
            destination_db.commit()
        os.chmod(destination, 0o600)
        for suffix in ("-wal", "-shm"):
            Path(str(destination) + suffix).unlink(missing_ok=True)
        return Path(destination)

    def adopt(self, *, reality_port=None, panel_port=None, firewall_mode="host-ufw", with_guard=False):
        """Discover an existing native service without changing it."""
        import proxy_runtime
        return proxy_runtime.adopt_native(self.root, reality_port=reality_port, panel_port=panel_port,
                                          firewall_mode=firewall_mode, with_guard=with_guard)

    def install(self, *args, **kwargs):
        return self.download_and_extract(**kwargs)
    def health_check(self, *args, **kwargs):
        return self._systemctl("is-active", self.service_name)
    def backup(self, source=None, destination=None, **kwargs):
        source = source or self.root / self.default_db.relative_to("/")
        destination = destination or self.root / "var/backups/vps-init-kit/proxy/s-ui.db"
        return self.sqlite_backup(source, destination)
    def restore(self, *args, **kwargs):
        return self.sqlite_backup(*args, **kwargs)
    def upgrade(self, *args, **kwargs):
        return self.download_and_extract(**kwargs)
    def set_reality_port(self, *args, **kwargs):
        return self._runtime_call("set_reality_port", *args, **kwargs)
    def verify(self, *args, **kwargs):
        return self._runtime_call("verify_host", *args, **kwargs)
    def uninstall(self, root=None):
        return {"removed": [str((root or self.root) / self.default_dir.relative_to("/"))]}

    def _runtime_call(self, name, *args, **kwargs):
        import proxy_runtime
        return getattr(proxy_runtime, name)(*args, **kwargs)

    def _systemctl(self, *args):
        proc = subprocess.run(("systemctl", *args), capture_output=True, text=True, check=False)
        return proc.returncode == 0

    health = health_check

