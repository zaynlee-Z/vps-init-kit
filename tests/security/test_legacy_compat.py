"""Phase 0 contracts for the legacy CLI, standalone Shield and OS detection."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import shield_lifecycle


class LegacyCompatTests(unittest.TestCase):
    def test_help_keeps_commands_and_aliases(self):
        help_text = subprocess.check_output(["bash", ROOT / "vpskit.sh", "--help"], text=True)
        expected = {
            "--all", "--init-srv", "--edge-render", "--edge-init-from-srv", "--edge-upgrade",
            "--edge-audit", "--edge-rollback", "--panel", "--shield", "--audit", "--backup-srv",
            "--restore-srv", "--self-update", "--bans", "--unban", "--wl", "--bl", "--geo",
            "--site", "--live",
        }
        self.assertEqual(expected.difference(help_text.split()), set())

    def test_edge_render_without_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "etc/vpskit/host.json"
            self.assertFalse(manifest.exists())
            subprocess.run(["bash", ROOT / "vpskit.sh", "--edge-render", "--root", root,
                            "--domain", "example.com"], check=True, stdout=subprocess.PIPE)
            self.assertFalse(manifest.exists())
            ops = root / "srv/ops"
            base = (ops / "edge-runtime/nginx/http-base.conf").read_text()
            self.assertIn('"ops-kit.example.com" vpskit-shield;', base)
            proxy = (root / "etc/vpskit-shield/proxy.env").read_text()
            self.assertIn("SHIELD_ORIGIN=https://ops-kit.example.com", proxy.splitlines())
            for name in ("vpskit-shield.service", "vpskit-shield-broker.service", "vpskit-shield-broker.socket"):
                unit = root / "etc/systemd/system" / name
                self.assertIn("[Unit]", unit.read_text(), name)
            for name in ("source-whitelist.conf", "source-blacklist.conf", "geo-deny-countries.conf"):
                path = ops / name
                self.assertTrue(path.is_file(), name)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, name)

    def test_standalone_shield_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shield_lifecycle.install(root)
            lib = root / "usr/local/lib/vpskit-shield/current/lib"
            # Exclude the checkout, user packages and site customizations from import resolution.
            probe = """
import importlib
from pathlib import Path
import sys

lib = Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0, str(lib))
for name in ("shield_cli", "shield_http", "shield_broker", "edge_runtime", "live_inbound"):
    module = importlib.import_module(name)
    assert Path(module.__file__).resolve().parent == lib, module.__file__
"""
            subprocess.run(["python3", "-I", "-S", "-c", probe, lib], cwd=root,
                           env={"PATH": os.environ["PATH"]}, check=True)


class OsCompatTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.release = self.root / "os-release"

    def shell(self, script, *args):
        return subprocess.check_output(
            ["bash", "-c", "set -euo pipefail\n" + script, "os-test", *args],
            cwd=self.root, text=True,
            env={"PATH": os.environ["PATH"], "OS_RELEASE_FILE": str(self.release),
                 "LIB": str(ROOT / "lib/os_compat.sh")},
        )

    def test_platform_and_profile_matrix(self):
        debian = "debian apt ufw ssh.service ssh.socket systemd-timesyncd"
        rhel = "rhel dnf firewalld sshd.service sshd.socket chrony"
        unknown = "unknown unknown unknown unknown unknown unknown"
        cases = [
            ("debian", "12", "bookworm", "1", debian),
            ("debian", "13", "trixie", "1", debian),
            ("ubuntu", "22.04", "jammy", "1", debian),
            ("ubuntu", "24.04", "noble", "1", debian),
            ("ubuntu", "26.04", "resolute", "1", debian),
            ("centos", "9", "", "2", rhel),
            ("centos", "10", "", "2", rhel),
            ("rocky", "9.6", "Blue Onyx", "2", rhel),
            ("rocky", "10.0", "", "2", rhel),
            ("almalinux", "9.5", "", "2", rhel),
            ("almalinux", "10.1", "", "2", rhel),
            ("centos", "7", "", "unsupported", rhel),
            ("rocky", "8.10", "", "unsupported", rhel),
            ("debian", "11", "bullseye", "unsupported", debian),
            ("ubuntu", "24.10", "oracular", "unsupported", debian),
            ("other", "13", "trixie", "unsupported", unknown),
        ]
        profiles = ("bootstrap-only", "guard-only", "custom", "full", "no-panel", "bogus")
        allowed = {"1": profiles[:5], "2": profiles[:3], "unsupported": ()}
        script = r"""
source "$LIB"
OS_SELINUX_OVERRIDE=Enforcing
os_detect_platform
printenv OS_ID OS_VERSION_ID OS_CODENAME OS_MAJOR_VERSION OS_TIER SELINUX_MODE
printenv OS_FAMILY PKG_MANAGER FIREWALL_BACKEND SSH_SERVICE SSH_SOCKET NTP_SERVICE
for profile in "$@"; do
    if message=$(os_profile_supported "$profile" 2>&1); then
        echo "ok $profile"
    else
        echo "blocked $profile ${message//$'\n'/ }"
    fi
done
"""
        for distro, version, codename, tier, services in cases:
            with self.subTest(distro=distro, version=version):
                self.release.write_text(f'ID={distro}\nVERSION_ID="{version}"\n'
                                        f"VERSION_CODENAME='{codename}'\nID_LIKE=debian\n")
                lines = self.shell(script, *profiles).splitlines()
                self.assertEqual(lines[:6], [distro, version, codename or "unknown",
                                             version.split(".")[0], tier, "enforcing"])
                self.assertEqual(lines[6:12], services.split())
                self.assertEqual(len(lines[12:]), len(profiles))
                for profile, line in zip(profiles, lines[12:]):
                    if profile in allowed[tier]:
                        self.assertEqual(line, f"ok {profile}")
                    else:
                        self.assertTrue(line.startswith(f"blocked {profile} "), line)
                        if tier == "2" and profile in ("full", "no-panel"):
                            self.assertIn("EL 9/10 首轮仅开放开荒与独立防护，业务容器栈暂缓", line)
                        if tier == "unsupported":
                            self.assertIn("建议升级", line)
                            if distro == "centos":
                                for detail in ("CentOS 7", "2024-06 EOL", "内核 3.10", "Python 3.6",
                                               "OpenSSH 7.4", "glibc 2.17", "不满足现代安全要求",
                                               "Debian 12/13", "Ubuntu 22/24/26", "EL 9/10"):
                                    self.assertIn(detail, line)

    def test_source_and_release_parsing_preserve_caller_state(self):
        self.release.write_text(
            "# comment\n  ID = 'debian'  \r\nVERSION_ID=\"13\"\r\n"
            "VERSION_CODENAME=$(touch executed)\nUNRELATED=changed\n"
            "VPSKIT_PYTHON=/bad/path\nID_LIKE=\"debian ubuntu\""
        )
        output = self.shell(r"""
ID=original VERSION_ID=original VERSION_CODENAME=original ID_LIKE=original UNRELATED=original
OS_ID=untouched
source "$LIB"
[[ "$OS_ID" == untouched && -z "${OS_TIER+x}" ]]
getenforce() { echo Permissive; }
os_detect_platform
echo "$ID $VERSION_ID $VERSION_CODENAME $ID_LIKE $UNRELATED"
echo "$OS_ID $OS_VERSION_ID $OS_CODENAME $OS_ID_LIKE $SELINUX_MODE"
OS_RELEASE_FILE=missing
getenforce() { return 1; }
os_detect_platform
echo "$OS_ID $OS_MAJOR_VERSION $OS_TIER $SSH_SERVICE $SELINUX_MODE"
""")
        self.assertFalse((self.root / "executed").exists())
        self.assertEqual(output.splitlines(), [
            "original original original original original",
            "debian 13 unknown debian ubuntu permissive",
            "unknown unknown unsupported unknown disabled",
        ])

    def test_python_override_and_fallback(self):
        self.release.write_text("ID=debian\nVERSION_ID=13\n")
        override = self.root / "custom python"
        override.symlink_to(sys.executable)
        old = self.root / "old-python"
        old.write_text("#!/bin/sh\necho False\n")
        old.chmod(0o700)
        output = self.shell(r"""
source "$LIB"
VPSKIT_PYTHON="$1"
os_detect_platform
printenv VPSKIT_PYTHON
VPSKIT_PYTHON="$2"
os_detect_platform
printenv VPSKIT_PYTHON
"$VPSKIT_PYTHON" -I -c 'import sys; assert sys.version_info >= (3, 10)'
""", override, old)
        selected, fallback = output.splitlines()
        self.assertEqual(selected, str(override))
        self.assertNotEqual(fallback, str(old))


if __name__ == "__main__":
    unittest.main()
