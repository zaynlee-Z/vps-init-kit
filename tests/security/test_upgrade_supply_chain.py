"""Offline regressions for Git publication, Komari pins and CPA release batches."""

from io import BytesIO
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import cpa_config
import cpa_plugins as cpa


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "upstream"
        self.target = self.root / "install"
        self.repo.mkdir()
        self.git(self.repo, "init", "-b", "main")
        self.git(self.repo, "config", "user.email", "test@example.org")
        self.git(self.repo, "config", "user.name", "Offline test")
        (self.repo / ".gitignore").write_text("config/local.conf\n")
        self.commit_script("#!/bin/bash\nprintf old\n")

    def git(self, path, *args):
        return subprocess.check_output(["git", "-C", str(path), *args], text=True, stderr=subprocess.PIPE).strip()

    def commit_script(self, content):
        command = self.repo / "vpskit.sh"
        if content is not None:
            command.write_text(content)
            command.chmod(0o755)
        else:
            command.unlink()
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-m", "candidate")
        return self.git(self.repo, "rev-parse", "HEAD")

    def deploy(self):
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", 'source ./bootstrap.sh; bootstrap_sync_checkout "$@"',
             "bootstrap-test", str(self.target), self.repo.as_uri(), "main"],
            cwd=ROOT, capture_output=True, text=True, timeout=20,
        )

    def test_existing_non_git_and_nested_git_install_preserved(self):
        self.git(self.root, "init")
        self.target.mkdir()
        (self.target / "config").mkdir()
        sentinel = self.target / "config/local.conf"
        sentinel.write_bytes(b"private")
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("手动迁移", result.stderr)
        self.assertEqual(sentinel.read_bytes(), b"private")
        self.assertFalse(list(self.root.glob("install.prev.*")))

    def test_local_edits_and_ignored_config_abort(self):
        self.assertEqual(self.deploy().returncode, 0)
        installed = self.target / "vpskit.sh"
        original = installed.read_bytes()
        self.commit_script("#!/bin/bash\nprintf new\n")
        installed.write_bytes(b"local change")
        self.assertNotEqual(self.deploy().returncode, 0)
        self.assertEqual(installed.read_bytes(), b"local change")
        installed.write_bytes(original)
        (self.target / "config").mkdir()
        config = self.target / "config/local.conf"
        config.write_bytes(b"local secret")
        self.assertEqual(self.git(self.target, "status", "--porcelain"), "")
        self.assertNotEqual(self.deploy().returncode, 0)
        self.assertEqual(config.read_bytes(), b"local secret")
        self.assertEqual(installed.read_bytes(), original)

    def test_validate_before_switch_and_keep_previous_generation(self):
        for candidate in ("if then\n", None):
            with self.subTest(candidate=candidate):
                if not (self.repo / "vpskit.sh").exists():
                    self.commit_script("true\n")
                self.commit_script(candidate)
                self.assertNotEqual(self.deploy().returncode, 0)
                self.assertFalse(self.target.exists())
                self.assertFalse(list(self.root.glob("install.prev.*")))
        old = self.commit_script("printf old\n")
        self.assertEqual(self.deploy().returncode, 0)
        self.commit_script("if then\n")
        self.assertNotEqual(self.deploy().returncode, 0)
        self.assertEqual(self.git(self.target, "rev-parse", "HEAD"), old)
        new = self.commit_script("printf new\n")
        result = self.deploy()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git(self.target, "rev-parse", "HEAD"), new)
        previous, = self.root.glob("install.prev.*")
        self.assertEqual(self.git(previous, "rev-parse", "HEAD"), old)


class KomariTests(unittest.TestCase):
    def run_installer(self, root, data, digest, *, cdn=False, ref="a" * 40, raw_error=False, name="install.sh"):
        (root / "body").write_bytes(data)
        env = dict(os.environ, K_TEST=str(root), KOMARI_ZIG_INSTALL_SHA256=digest,
                   KOMARI_ZIG_REPLACE_SHA256=digest, KOMARI_ZIG_INSTALL_REF=ref,
                   TEST_CN=str(cdn).lower(), TEST_RAW_TRANSPORT_ERROR=str(raw_error).lower())
        script = r'''
source config/defaults.conf
source modules/06-komari.sh
detect_network() { IS_CN_NET="$TEST_CN"; }
log_err() { printf '%s\n' "$*" >&2; }
mktemp() { : > "$K_TEST/staged"; echo "$K_TEST/staged"; }
curl() {
    local url out
    while (($#)); do
        case "$1" in
            https://*) url="$1" ;;
            -o) out="$2"; shift ;;
        esac
        shift
    done
    printf '%s\n' "$url" >> "$K_TEST/urls"
    if [[ "$url" == *raw.githubusercontent.com* && "$TEST_RAW_TRANSPORT_ERROR" == true ]]; then
        return 22
    fi
    cp -- "$K_TEST/body" "$out"
}
_run_komari_script "$1"
'''
        return subprocess.run(["bash", "-euo", "pipefail", "-c", script, "komari-test", name],
                              cwd=ROOT, env=env, text=True, capture_output=True)

    def test_same_digest_on_both_pinned_sources(self):
        data = b'printf executed > "$K_TEST/executed"\n'
        digest = hashlib.sha256(data).hexdigest()
        for cdn, raw_error, name in ((False, False, "install.sh"), (True, False, "replace.sh"),
                                     (False, True, "install.sh")):
            with self.subTest(cdn=cdn, fallback=raw_error, name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                result = self.run_installer(root, data, digest, cdn=cdn, raw_error=raw_error, name=name)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / "executed").read_text(), "executed")
                urls = (root / "urls").read_text().splitlines()
                self.assertEqual(len(urls), 2 if raw_error else 1)
                self.assertTrue(all("a" * 40 in url and url.endswith("/" + name) for url in urls))
                self.assertIn("jsdelivr" if cdn or raw_error else "raw.githubusercontent", urls[-1])
                self.assertFalse((root / "staged").exists())

    def test_mismatch_is_fatal_without_retry_or_shell_execution(self):
        payload = b'touch "$K_TEST/executed"\n'
        for cdn, data, digest in ((False, payload + b"# modified", hashlib.sha256(payload).hexdigest()),
                                  (True, payload, "0" * 64)):
            with self.subTest(cdn=cdn), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                result = self.run_installer(root, data, digest, cdn=cdn)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("SHA-256", result.stderr)
                self.assertEqual(len((root / "urls").read_text().splitlines()), 1)
                self.assertFalse((root / "executed").exists())
                self.assertFalse((root / "staged").exists())

    def test_mutable_or_unconfigured_ref_never_downloads(self):
        for ref in ("main", ""):
            with self.subTest(ref=ref), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.assertNotEqual(self.run_installer(root, b"", "0" * 64, ref=ref).returncode, 0)
                self.assertFalse((root / "urls").exists())
        code = (ROOT / "modules/06-komari.sh").read_text()
        self.assertNotIn("komari-zig-agent/main", code)
        self.assertNotIn("komari-zig-agent@main", code)


def elf(machine=62, kind=3):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, kind, machine, 1)
    struct.pack_into("<H", header, 52, 64)
    return bytes(header)


def zip_libraries(*members):
    data = BytesIO()
    with ZipFile(data, "w") as archive:
        for name, body in members:
            archive.writestr(name, body)
    return data.getvalue()


class CPAPluginTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.srv = self.root / "srv"
        self.live = self.srv / "data/cpa"
        self.live.mkdir(parents=True)
        cpa_config.main(str(self.srv), "plugin-dirs", "amd64")
        self.old_lib = self.live / "plugins/linux/amd64/keeper-v0.so"
        self.old_lib.write_bytes(b"old library")
        self.old_col = self.live / "bin" / cpa.COLLECTOR
        self.old_col.write_bytes(b"old collector")
        self.old_col.chmod(0o751)
        self.custom = self.live / "plugins/linux/amd64/custom.so"
        self.custom.write_bytes(b"custom plugin")

    def test_requires_unique_expected_shared_object_of_target_architecture(self):
        archive = self.root / "plugin.zip"
        output = self.root / "unpacked"
        for members in (
            (("unrelated.so", elf()),),
            (("keeper.so", elf()), ("nested/other.so", elf())),
            (("../keeper.so", elf()),),
            (("keeper.so", elf(183)),),
            (("keeper.so", elf(kind=2)),),
        ):
            with self.subTest(members=[name for name, _ in members]):
                archive.write_bytes(zip_libraries(*members))
                with self.assertRaises(ValueError):
                    cpa.unpack_plugin(archive, output, {"keeper.so"}, "amd64")
                output.unlink(missing_ok=True)
        archive.write_bytes(zip_libraries(("out/keeper.so", elf(183))))
        cpa.unpack_plugin(archive, output, {"keeper.so"}, "arm64")
        self.assertEqual(output.read_bytes(), elf(183))
        output.unlink()

        pattern = cpa.expected_library_pattern({"lamplighter", "cpa-plugin-lamplighter"}, "amd64")
        for valid_name in ("lamplighter-v0.8.8.so", "lamplighter_0.8.8_linux_amd64.so"):
            archive.write_bytes(zip_libraries((valid_name, elf())))
            cpa.unpack_plugin(archive, output, pattern, "amd64")
            self.assertEqual(output.read_bytes(), elf())
            output.unlink()
        for invalid_name in ("lamplighter-evil.so", "other-v0.8.8.so"):
            archive.write_bytes(zip_libraries((invalid_name, elf())))
            with self.assertRaises(ValueError):
                cpa.unpack_plugin(archive, output, pattern, "amd64")
            output.unlink(missing_ok=True)

    def sync(self, *, bad_collector=False, bad_digest=False, missing_collector=False):
        responses = {}
        for plugin, repo in cpa.PLUGINS.items():
            prefix = f"https://github.com/{repo}/releases/download/v1/"
            name = f"{plugin}_linux_amd64.zip"
            members = {name: zip_libraries((f"dist/{plugin}.so", elf()))}
            if plugin == "cpa-session-archive" and not missing_collector:
                members[f"{cpa.COLLECTOR}-linux-amd64"] = elf(183 if bad_collector else 62, 2)
            checksums = "".join(
                f"{hashlib.sha256(raw).hexdigest()}  {asset}\n" for asset, raw in members.items()
            ).encode()
            if plugin == "cpa-session-archive" and bad_digest:
                members[f"{cpa.COLLECTOR}-linux-amd64"] += b"altered"
            members["SHA256SUMS"] = checksums
            assets = [{"name": asset, "browser_download_url": prefix + asset} for asset in members]
            responses.update({prefix + asset: raw for asset, raw in members.items()})
            responses[f"https://api.github.com/repos/{repo}/releases/latest"] = json.dumps({"assets": assets}).encode()

        def curl(url, *args):
            data = responses[url]
            if args and args[0] == "-o":
                Path(args[1]).write_bytes(data)
                return b""
            return data

        with patch.object(cpa, "curl", side_effect=curl):
            cpa_config.main(str(self.srv), "plugin-sync", "amd64")

    def assert_previous_release(self):
        self.assertEqual(self.old_lib.read_bytes(), b"old library")
        self.assertEqual(self.old_col.read_bytes(), b"old collector")
        self.assertFalse(self.old_col.is_symlink())
        self.assertEqual(self.old_col.stat().st_mode & 0o777, 0o751)
        self.assertEqual(self.custom.read_bytes(), b"custom plugin")
        self.assertFalse(list(self.live.glob(".vpskit-plugins.prev.*")))

    def test_invalid_or_missing_collector_leaves_entire_batch_unchanged(self):
        for fault in ("bad_collector", "bad_digest", "missing_collector"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.sync(**{fault: True})
            self.assert_previous_release()

    def test_exchange_failure_restores_legacy_collector_and_old_plugins(self):
        with patch.object(cpa, "exchange_dirs", side_effect=OSError("offline exchange failure")):
            with self.assertRaisesRegex(OSError, "exchange failure"):
                self.sync()
        self.assert_previous_release()
        self.assertFalse((self.live / "plugins" / cpa.COLLECTOR_DIR).exists())

    def test_entire_batch_and_collector_switch_together_with_previous_release_retained(self):
        exchange = cpa.exchange_dirs
        seen = []

        def observe(*args):
            seen.append((self.old_lib.read_bytes(), self.old_col.read_bytes()))
            exchange(*args)
            self.assertEqual(self.old_col.read_bytes(), elf(kind=2))
            self.assertTrue(all((self.old_lib.parent / f"{name}.so").read_bytes() == elf()
                                for name in cpa.PLUGINS))

        with patch.object(cpa, "exchange_dirs", side_effect=observe):
            self.sync()
        self.assertEqual(seen, [(b"old library", b"old collector")])
        self.assertEqual(self.custom.read_bytes(), b"custom plugin")
        self.assertEqual(self.old_lib.with_name("keeper.so").stat().st_mode & 0o777, 0o640)
        backup, = self.live.glob(".vpskit-plugins.prev.*")
        self.assertEqual((backup / "plugins/linux/amd64" / self.old_lib.name).read_bytes(), b"old library")
        self.assertEqual((backup / "plugins" / cpa.COLLECTOR_DIR / cpa.COLLECTOR).read_bytes(), b"old collector")
        self.sync()
        self.assertEqual(self.old_col.read_bytes(), elf(kind=2))

    def test_codex_quota_guard_replaces_retired_fleet_manager_and_migrates_config(self):
        self.assertEqual(cpa.PLUGINS.get("codex-quota-guard"), "TYzzt/codex-quota-guard")
        self.assertNotIn("codex-fleet-manager", cpa.PLUGINS)
        self.assertIn("codex-fleet-manager", cpa.RETIRED)

        legacy_cfm = self.live / "plugins/linux/amd64/codex-fleet-manager-v0.5.0.so"
        legacy_cfm.write_bytes(b"old cfm")
        self.sync()
        self.assertFalse(legacy_cfm.exists())
        self.assertTrue((self.live / "plugins/linux/amd64/codex-quota-guard.so").is_file())

        cfg_path = self.live / "config.yaml"
        cfg_path.write_text(
            "plugins:\n"
            "  enabled: true\n"
            "  configs:\n"
            "    codex-fleet-manager:\n"
            "      enabled: true\n"
            "      priority: 80\n",
            encoding="utf-8",
        )
        cpa_config.main(str(self.srv), "quota-guard")
        first = cfg_path.read_text(encoding="utf-8")
        self.assertIn("    codex-quota-guard:\n", first)
        self.assertIn("      enabled: true\n", first)
        self.assertIn("      five_hour_used_percent: 88\n", first)
        self.assertIn("      weekly_used_percent: 88\n", first)
        self.assertIn("      refresh_seconds: 15\n", first)
        self.assertIn("    codex-fleet-manager:\n      enabled: false\n", first)
        baks_after_first = list(self.live.glob("config.yaml.bak.*"))
        self.assertEqual(len(baks_after_first), 1)

        # Second run must be a no-op and create no extra .bak.
        cpa_config.main(str(self.srv), "quota-guard")
        self.assertEqual(cfg_path.read_text(encoding="utf-8"), first)
        self.assertEqual(len(list(self.live.glob("config.yaml.bak.*"))), 1)

        # Custom user settings must be preserved while missing keys are filled in.
        cfg_path.write_text(
            "plugins:\n"
            "  enabled: true\n"
            "  configs:\n"
            "    codex-quota-guard:\n"
            "      enabled: false\n"
            "      five_hour_used_percent: 90\n",
            encoding="utf-8",
        )
        cpa_config.main(str(self.srv), "quota-guard")
        custom = cfg_path.read_text(encoding="utf-8")
        self.assertIn("      enabled: false\n", custom)
        self.assertIn("      five_hour_used_percent: 90\n", custom)
        self.assertIn("      weekly_used_percent: 88\n", custom)
        self.assertIn("      refresh_seconds: 15\n", custom)

        # Empty inline configs: {} expands cleanly.
        cfg_path.write_text("plugins:\n  enabled: true\n  configs: {}\n", encoding="utf-8")
        cpa_config.main(str(self.srv), "quota-guard")
        expanded = cfg_path.read_text(encoding="utf-8")
        self.assertIn("  configs:\n    codex-quota-guard:\n", expanded)

    def test_cpa_plugins_pull_flag_and_recreate_flow(self):
        bad = subprocess.run(
            ["bash", str(ROOT / "vpskit.sh"), "--pull"],
            cwd=ROOT, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("--pull 仅用于 --cpa-plugins", bad.stdout + bad.stderr)

        help_res = subprocess.run(
            ["bash", str(ROOT / "vpskit.sh"), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("--cpa-plugins [--pull]", help_res.stdout)

        # Exercise version comparison and pull+recreate flow with mocked docker.
        stack_dir = self.srv / "stacks/03-cpa"
        stack_dir.mkdir(parents=True)
        (stack_dir / "compose.yaml").write_text("services:\n  cpa:\n    image: test\n", encoding="utf-8")
        (stack_dir / "compose.yaml").chmod(0o644)
        (stack_dir / ".env").write_text("CLI_PROXY_IMAGE=test\n", encoding="utf-8")
        log_file = self.root / "docker.log"
        script = r'''
source lib/common.sh
source lib/os_compat.sh
source lib/capabilities.sh
source modules/07-srv-stacks.sh
_srv_cpa_version_lt 8.1.8 8.1.18
! _srv_cpa_version_lt 8.1.18 8.1.18
! _srv_cpa_version_lt 8.1.29 8.1.18
require_root() { :; }
detect_os() { CPU_ARCH=amd64; }
_srv_ensure_service_users() { :; }
_srv_cpa() { echo "cpa:$*" >> "$TEST_LOG"; }
docker() {
    echo "docker:$*" >> "$TEST_LOG"
    case "$*" in
        "ps --format {{.Names}}") printf 'cpa\ncpa-session-collector\n' ;;
        "exec cpa ./CLIProxyAPI -h") printf 'CLIProxyAPI Version: v8.1.8\n' ;;
        *"pull cpa"*) [[ "${FAIL_PULL:-false}" == true ]] && return 1 || return 0 ;;
    esac
}
CLI_CPA_PULL=true
NON_INTERACTIVE=true
srv_cpa_sync_plugins
'''
        env = dict(os.environ, VPSKIT_ROOT=str(ROOT), VPSKIT_HOST_ROOT=str(self.root), TEST_LOG=str(log_file))
        res = subprocess.run(["bash", "-euo", "pipefail", "-c", script], cwd=ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        calls = log_file.read_text(encoding="utf-8")
        self.assertIn("cpa:plugin-sync amd64", calls)
        self.assertIn("cpa:quota-guard", calls)
        self.assertIn("pull cpa", calls)
        self.assertIn("up -d --no-deps cpa", calls)
        self.assertIn("docker:restart cpa-session-collector", calls)

        # Pull failure must abort before up -d.
        log_file.unlink()
        env["FAIL_PULL"] = "true"
        fail_res = subprocess.run(["bash", "-euo", "pipefail", "-c", script], cwd=ROOT, env=env, text=True, capture_output=True)
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertNotIn("up -d --no-deps cpa", log_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
