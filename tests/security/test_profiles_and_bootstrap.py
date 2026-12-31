"""Profile, menu, bootstrap and backend tests. No live system configuration."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import host_manifest as host


class ProfileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "etc/vpskit/host.json"
        self.release = self.root / "os-release"
        self.release.write_text("ID=debian\nVERSION_ID=13\n")

    def shell(self, script, *args, stdin="", ok=True, **env):
        prelude = r"""
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
require_root() { :; }
prompt_input() {
    local response
    read -r response || response=0
    printf -v "$3" '%s' "${response:-$2}"
}
detect_virt() { VIRT_TYPE=test; }
"""
        result = subprocess.run(
            ["bash", "-c", prelude + script, "profile-test", *args], cwd=ROOT,
            env={"PATH": os.environ["PATH"], "VPSKIT_HOST_ROOT": str(self.root),
                 "OS_RELEASE_FILE": str(self.release), "VPSKIT_LOG_FILE": str(self.root / "log"),
                 "VPSKIT_TEST_TTY": "true", "PYTHONDONTWRITEBYTECODE": "1", **env},
            input=stdin, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr + result.stdout)
        return result.stdout + result.stderr

    def write(self, profile="bootstrap-only", **kwargs):
        host.write_manifest(self.root, host.expand_profile(profile, **kwargs))

    def test_profiles_and_dag(self):
        profiles = {name: host.expand_profile(name) for name in host.PROFILES}
        self.assertEqual(len(profiles), 6)
        for data in profiles.values():
            self.assertEqual(set(data["capabilities"]), set(host.CAPABILITIES))
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["preset_version"], 1)
        self.assertTrue(all(profiles["full"]["capabilities"].values()))
        self.assertEqual(profiles["full"]["stacks"], list(host.STACKS))
        self.assertFalse(profiles["no-panel"]["capabilities"]["shield"])
        self.assertFalse(profiles["no-panel"]["capabilities"]["komari_server"])
        self.assertEqual(profiles["no-panel"]["stacks"], list(host.STACKS[1:4] + host.STACKS[5:]))
        self.assertEqual(profiles["guard-only"]["guard_layout"], "standalone")
        self.assertFalse(profiles["guard-only"]["capabilities"]["bootstrap"])
        self.assertEqual(profiles["bootstrap-only"]["guard_layout"], "none")
        self.assertEqual([k for k, v in profiles["bootstrap-only"]["capabilities"].items() if v],
                         ["bootstrap", "ssh", "firewall", "fail2ban"])
        for key in ("bootstrap", "ssh", "firewall", "docker", "docker_firewall", "komari_agent"):
            self.assertIs(profiles["proxy"]["capabilities"][key], True)
        for key in ("fail2ban", "host_guard", "web_edge", "geoip", "shield", "srv", "komari_server"):
            self.assertIs(profiles["proxy"]["capabilities"][key], False)
        self.assertEqual(profiles["proxy"]["guard_layout"], "none")
        self.assertEqual(profiles["proxy"]["stacks"], [])
        with self.assertRaises(ValueError):
            host.expand_profile("proxy", os_tier=2)
        with self.assertRaises(ValueError):
            host.expand_profile("proxy", stacks=["02-s-ui"])
        for key in ("docker", "host_guard", "web_edge"):
            data = host.expand_profile("full")
            data["capabilities"][key] = False
            with self.assertRaises(ValueError):
                host.validate_manifest(data)
        for bad in ({"guard_layout": "none"}, {"stacks": []}, {"preset_version": True},
                    {"stacks": ["01-npmplus", "01-npmplus"]}, {"stacks": ["$(exit)"]}):
            with self.assertRaises(ValueError):
                host.validate_manifest(profiles["full"] | bad)
        with self.assertRaises(ValueError):
            host.expand_profile("full", os_tier=2)
        output = self.shell('main "$@"', "--profile", "plan", "custom", "--stacks", "02-s-ui,03-cpa")
        self.assertEqual(json.loads(output)["stacks"], ["02-s-ui", "03-cpa"])
        self.assertFalse(self.manifest.exists())

    def test_permissions_and_corruption_fail_closed(self):
        self.write()
        self.assertEqual(stat.S_IMODE(self.manifest.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.manifest.parent.stat().st_mode), 0o700)
        self.assertEqual(json.loads(self.shell("main --capabilities"))["mode"], "managed")
        original = self.manifest.read_text()
        for bad in ("{", "null", "{}", original.replace("true", "1", 1),
                    original.replace('"profile":', '"profile":"full","profile":')):
            self.manifest.write_text(bad)
            with self.assertRaises(ValueError):
                host.resolve_host(self.root)
            self.assertIn("host.json", self.shell("main --audit", ok=False))
        self.manifest.write_text(original)
        self.manifest.chmod(0o644)
        with self.assertRaises(ValueError):
            host.resolve_host(self.root)
        self.manifest.unlink()
        self.manifest.symlink_to(self.root / "missing")
        with self.assertRaises(OSError):
            self.write()
        self.manifest.unlink()
        self.manifest.parent.rmdir()
        self.manifest.parent.symlink_to(self.root)
        with self.assertRaises(OSError):
            self.write()
        self.assertFalse((self.root / "host.json").exists())

    def test_legacy_orphan_and_uninitialized(self):
        self.assertEqual(host.resolve_host(self.root)["mode"], "uninitialized")
        for item in host.LEGACY + host.GUARD:
            with self.subTest(item=item), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                marker = root / item
                marker.parent.mkdir(parents=True)
                marker.touch()
                expected = "legacy" if item in host.LEGACY else "orphaned-guard"
                before = list(root.rglob("*"))
                self.assertEqual(host.resolve_host(root)["mode"], expected)
                with self.assertRaises(ValueError):
                    host.write_manifest(root, host.expand_profile("bootstrap-only"))
                self.assertEqual(before, list(root.rglob("*")))
        for marker in (host.SSH_MARKER, host.GUARD[0]):
            path = self.root / marker
            path.parent.mkdir(parents=True)
            path.touch()
        self.assertIn("orphaned-guard", self.shell("main --profile detect"))
        self.assertIn("orphaned-guard", self.shell("main --all", ok=False))
        self.assertIn("rescue", self.shell("firewall_unban_ip() { echo rescue; }; main --unban self"))

    def test_no_srv_or_docker_rules(self):
        self.write()
        script = r"""
source <(sed "s#/etc/#$VPSKIT_HOST_ROOT/etc/#g" modules/05-firewall.sh)
vpskit_load_capabilities
! host_manages_srv
chown() { echo "unexpected chown"; return 1; }
_harden_sensitive_directories
ufw() { echo "ufw $*"; }
_inject_ufw_docker_rules() { echo injected4; }
_inject_ufw_docker_ipv6_rules() { echo injected6; }
firewall_setup_ufw 22222
"""
        self.assertNotIn("injected", self.shell(script))
        srv = self.root / "srv"
        self.assertFalse(srv.exists())
        srv.mkdir(mode=0o755)
        mode = srv.stat().st_mode
        self.assertNotIn("injected", self.shell(script))
        self.assertEqual(mode, srv.stat().st_mode)
        self.write(with_docker=True)
        out = self.shell(script)
        self.assertIn("injected4", out)
        self.assertIn("injected6", out)

    def test_audit_and_status(self):
        self.write()
        script = r"""
detect_ssh_state() { CURRENT_SSH_PORTS=(22222); }
detect_network() { :; }
_audit_ssh_isolation() { :; }
_audit_directory_kernel_security() { :; }
_ssh_isolation_status() { :; }
_audit_docker_user() { _audit_fail unexpected; }
edge_status_summary_line() { echo unexpected; }
systemctl() { [[ "$*" == "is-active --quiet docker" && "$RUNNING" == yes ]]; }
pgrep() { return 1; }
docker() { return 1; }
sshd() { echo 'passwordauthentication no'; }
ufw() { echo 'Status: active'; }
ip() { if [[ "$1" == -4 ]]; then echo 'default dev wan0'; fi; }
firewall-cmd() {
    case "$*" in
        --state) echo running ;;
        --get-zone-of-interface=wan0) echo external ;;
        *--query-port=22222/tcp) return 0 ;;
        *) return 1 ;;
    esac
}
ss() { :; }
main --audit
run_module_status
"""
        for distro in ("debian", "rocky"):
            if distro == "rocky":
                self.release.write_text("ID=rocky\nVERSION_ID=9.5\n")
            for running in ("yes", "no"):
                out = self.shell(script, RUNNING=running)
                self.assertNotIn("unexpected", out)
                self.assertIn("FAIL=0", out)
                self.assertIn("未启用（按当前模式）", out)
                self.assertIn("firewalld" if distro == "rocky" else "UFW", out)
                self.assertIn("[WARN] 检测到运行中的未纳管 Docker" if running == "yes"
                              else "[SKIP] DOCKER-USER", out)

    def test_menu_guards(self):
        blank = self.shell("main", stdin="\n")
        self.assertIn("首次运行", blank)
        self.assertNotIn("运维与安全工具箱", blank)
        direct = self.shell("main", stdin="M\n0\n")
        self.assertIn("[s]", direct)
        self.assertFalse(self.manifest.exists())
        marker = self.root / host.SSH_MARKER
        marker.parent.mkdir(parents=True)
        marker.touch()
        legacy = self.shell("main", stdin="0\n")
        self.assertNotIn("首次运行", legacy)
        self.assertIn("Debian 13 | Legacy", legacy)
        self.assertIn("[s]", legacy)
        marker.unlink()
        self.write()
        restricted = self.shell('_edge_menu_shield() { echo unexpected; }; main', stdin="s\n2\n4\n6\n0\n")
        for item in ("[s]", "[2]", "[4]", "[6]", "/srv", "unexpected", "首次运行"):
            self.assertNotIn(item, restricted)
        self.assertIn("[1] 封禁管理", restricted)
        self.assertIn("已拒绝选项 s", restricted)
        self.assertIn("bootstrap-only", restricted)
        self.assertIn("未启用", self.shell("main --panel start", ok=False))
        self.assertIn("未启用", self.shell("main --init-srv", ok=False))
        self.write(with_komari_agent=True)
        out = self.shell("systemctl() { return 1; }; main", stdin="6\n3\n0\n0\n")
        self.assertIn("安装 / 更新 Zig 探针", out)
        self.assertNotIn("部署 Komari 主控面板", out)
        self.assertIn("未启用", out)

    def test_apply_order_and_failure(self):
        script = r"""
run_all_detections() { :; }
backup_init_session() {
    [[ "$1" != auto ]] || return 0
    CURRENT_BACKUP_DIR="$VPSKIT_HOST_ROOT/snapshot"
    mkdir -p "$CURRENT_BACKUP_DIR"
    : > "$CURRENT_BACKUP_DIR/manifest.tsv"
}
run_module_clean() { echo module-01; }
run_module_base() { echo module-02; }
run_module_docker() { echo module-03; }
run_module_security() {
    ! host_manages_srv
    [[ ! -e "$VPSKIT_HOST_ROOT/etc/vpskit/host.json" ]] || exit 10
    echo module-04-05
    [[ "$FAIL" == no ]] || return 9
    mkdir -p "$VPSKIT_HOST_ROOT/etc/ssh/sshd_config.d"
    backup_register_target "$VPSKIT_HOST_ROOT/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
    touch "$VPSKIT_HOST_ROOT/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
}
komari_install_zig_agent() { echo module-06; }
run_module_status() {
    [[ -f "$VPSKIT_HOST_ROOT/etc/vpskit/host.json" ]]
    echo module-99
}
main "$@"
"""
        args = ["--profile", "apply", "bootstrap-only"]
        self.shell(script, *args, stdin="\n", FAIL="no")
        self.assertFalse(self.manifest.exists())
        out = self.shell(script, *args, "--yes", "--skip-ssh-confirm", "--ssh-port", "2200", FAIL="no", ok=False)
        self.assertNotIn("module-01", out)
        self.assertFalse(self.manifest.exists())
        self.shell(script, *args, stdin="YES\n", FAIL="yes", ok=False)
        self.assertFalse(self.manifest.exists())
        out = self.shell(script, stdin="4\nYES\n0\n", FAIL="no")
        self.assertEqual([s for s in out.splitlines() if s.startswith("module-")],
                         ["module-01", "module-02", "module-04-05", "module-99"])
        self.manifest.unlink()
        (self.root / host.SSH_MARKER).unlink()
        out = self.shell(script, *args, "--with-docker", "--with-komari-agent", stdin="YES\n", FAIL="no")
        self.assertIn("module-03\nmodule-04-05\nmodule-06\nmodule-99", out)
        caps = host.resolve_host(self.root)["capabilities"]
        self.assertTrue(caps["docker"] and caps["docker_firewall"] and caps["komari_agent"])
        self.assertFalse(caps["srv"] or caps["shield"] or caps["web_edge"])

    def test_platforms_and_packages(self):
        for distro, version in [("ubuntu", "22.04"), ("ubuntu", "24.04"), ("ubuntu", "26.04"),
                                ("debian", "12"), ("debian", "13"), ("centos", "9"),
                                ("almalinux", "10.1"), ("rocky", "9.4")]:
            self.release.write_text(f"ID={distro}\nVERSION_ID={version}\n")
            out = self.shell(r"""
detect_os
echo "$SSH_SERVICE $SSH_SOCKET $(os_firewall_backend)"
apt_install_safe() { echo "apt $*"; }
dnf() { echo "dnf $*"; }
pkg_install bind9-dnsutils iproute2 gnupg systemd-timesyncd
""")
            if distro in ("debian", "ubuntu"):
                self.assertIn("ssh.service ssh.socket ufw", out)
                self.assertIn("apt bind9-dnsutils iproute2 gnupg systemd-timesyncd", out)
            else:
                self.assertIn("sshd.service sshd.socket firewalld", out)
                self.assertIn("dnf -y install bind-utils iproute gnupg2 chrony", out)
        self.release.write_text('ID="centos"\nVERSION_ID="7"\n')
        for cmd in ("FORCE_OS=true; detect_os", "source bootstrap.sh; bootstrap_check_platform"):
            self.assertIn("EOL", self.shell(cmd, ok=False))

    def test_bootstrap_entrypoint_and_readme_no_sudo_process_substitution(self):
        readme = (ROOT / "README.md").read_text()
        # The safe form intentionally contains an inner `bash <(...)` after `sudo bash -c`.
        readme_without_safe_wrapper = readme.replace("bash -c 'bash <(", "bash -c 'bash-safe <(")
        self.assertNotRegex(readme_without_safe_wrapper, r"sudo[^\n]*bash\s+<\(")

        self.release.write_text('ID=centos\nVERSION_ID="7"\n')
        env = os.environ.copy()
        env.update(OS_RELEASE_FILE=str(self.release), PYTHONDONTWRITEBYTECODE="1")

        sourced = subprocess.run(
            ["bash", "-c", "source bootstrap.sh; printf 'sourced\\n'"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(sourced.returncode, 0, sourced.stderr + sourced.stdout)
        self.assertEqual(sourced.stdout, "sourced\n")
        self.assertEqual(sourced.stderr, "")

        commands = [
            (["bash", "-s", "--"], (ROOT / "bootstrap.sh").read_text()),
            (["bash", "-c", "bash <(cat bootstrap.sh)"], ""),
        ]
        for command, stdin in commands:
            with self.subTest(command=command):
                result = subprocess.run(
                    command, cwd=ROOT, env=env, input=stdin,
                    capture_output=True, text=True, timeout=20,
                )
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertTrue("请以 root 身份运行此引导脚本" in output or
                                "CentOS 7 已 EOL" in output, output)

    def test_selinux_and_firewalld_rollback(self):
        self.release.write_text("ID=rocky\nVERSION_ID=9.5\n")
        out = self.shell(r"""
OS_SELINUX_OVERRIDE=enforcing
detect_os
SSH_TX_DIR="$VPSKIT_HOST_ROOT/tx"
mkdir "$SSH_TX_DIR"
semanage() {
    if [[ "$*" == 'port -l' ]]; then
        printf 'ssh_port_t tcp 22, 2200\nhttp_port_t tcp 80, 8080-8089\nunreserved_port_t tcp 1024-65535\n'
    else echo "semanage $*"; fi
}
os_selinux_register_ssh_port 2200
[[ ! -e "$SSH_TX_DIR/selinux-added" ]]
if os_selinux_register_ssh_port 8081; then exit 12; fi
os_selinux_register_ssh_port 22222
ip() { if [[ "$1" == -4 ]]; then echo 'default dev wan0'; fi; }
firewall-cmd() {
    case "$*" in
        --state) echo running ;;
        --get-zone-of-interface=wan0) echo external ;;
        *--query-port=22/tcp) return 0 ;;
        *--query-port=*) return 1 ;;
        *) echo "firewall $*" ;;
    esac
}
systemctl() { echo "systemctl $*"; }
vpskit_load_capabilities bootstrap-only
CURRENT_BACKUP_DIR="$VPSKIT_HOST_ROOT/snapshot"
backup_register_target() { echo "backup $1"; }
firewall_setup_ufw 22222 22
backup_restore_snapshot() { :; }
sshd() { :; }
ss() { echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=42,fd=4))'; }
_ssh_tx_restore_unit_enabled() { :; }
touch "$SSH_TX_DIR"/{armed,ssh-changed,directories}
printf '22\n' > "$SSH_TX_DIR/ports"
printf '%s\n' snap root false disabled true enabled active sshd.service sshd.socket enforcing > "$SSH_TX_DIR/original"
_ssh_tx_rollback_locked "$SSH_TX_DIR"
""")
        self.assertIn("http_port_t", out)
        self.assertIn("semanage port -a -t ssh_port_t -p tcp 22222", out)
        self.assertIn("semanage port -d -p tcp 22222", out)
        self.assertNotIn("-d -p tcp 2200", out)
        self.assertIn("systemctl reload-or-restart sshd.service", out)
        self.assertIn("backup /etc/firewalld/zones/external.xml", out)
        self.assertIn("--permanent --add-port=22222/tcp", out)
        self.assertIn("--remove-port=22222/tcp", out)
        self.assertNotIn("--remove-port=22/tcp", out)

    def test_ssh_rollback_failure_keeps_rescue_port_and_selinux_label(self):
        script = r"""
SSH_TX_DIR="$VPSKIT_HOST_ROOT/tx-$FAIL_AT"
mkdir "$SSH_TX_DIR"
touch "$SSH_TX_DIR"/{armed,directories,firewalld-started,firewalld-enabled}
if [[ "$FAIL_AT" != before-reload ]]; then touch "$SSH_TX_DIR/ssh-changed"; fi
printf '%s\n' snap root "${SOCKET_ACTIVE:-false}" disabled true enabled active sshd.service sshd.socket enforcing > "$SSH_TX_DIR/original"
printf '22 2200\n' > "$SSH_TX_DIR/ports"
printf '22222\n' > "$SSH_TX_DIR/selinux-added"
printf 'runtime add port=22/tcp external\nruntime remove port=22222/tcp external\n' > "$SSH_TX_DIR/firewalld-undo"
printf '22222 external\n' > "$SSH_TX_DIR/offline-added"
backup_restore_snapshot() { echo "snapshot $*"; [[ "$FAIL_AT" != snapshot ]]; }
sshd() { echo "sshd $*"; [[ "$FAIL_AT" != syntax ]]; }
_ssh_tx_restore_unit_enabled() { :; }
systemctl() { echo "systemctl $*"; [[ "$FAIL_AT:$*" != 'reload:reload-or-restart sshd.service' ]]; }
ss() {
    [[ "$*" == -Hltnp ]] || return 2
    case "$FAIL_AT" in
        no-listen|before-reload) echo 'ESTAB 0 0 192.0.2.1:22 192.0.2.2:51022'; return ;;
        wrong-port) echo 'LISTEN 0 128 0.0.0.0:22222 0.0.0.0:* users:(("sshd",pid=42,fd=4))'; return ;;
        wrong-owner) echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("other",pid=42,fd=4))'; return ;;
        ss) return 1 ;;
    esac
    if [[ "${SOCKET_ACTIVE:-false}" == true ]]; then
        echo 'LISTEN 0 128 [::]:2200 [::]:* users:(("systemd",pid=1,fd=4))'
    else
        echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=42,fd=4))'
    fi
}
firewall-cmd() { echo "runtime $*"; [[ "$FAIL_AT" != runtime-undo ]]; }
firewall-offline-cmd() { echo "offline $*"; [[ "$FAIL_AT" != offline-undo ]]; }
semanage() { echo "label $*"; }
_ssh_tx_rollback_locked "$SSH_TX_DIR"
"""
        for failure in ("snapshot", "syntax", "reload", "before-reload", "no-listen", "wrong-port", "wrong-owner", "ss"):
            with self.subTest(failure=failure):
                out = self.shell(script, FAIL_AT=failure, ok=False)
                self.assertIn("--files-only --keep-firewalld-zones", out)
                self.assertIn("已保留救援端口及 SELinux 标签", out)
                self.assertIn("runtime --zone=external --add-port=22/tcp", out)
                self.assertNotIn("--remove-port", out)
                self.assertNotIn("label port -d", out)
                self.assertNotIn("systemctl stop firewalld", out)
                self.assertEqual((self.root / f"tx-{failure}/selinux-added").read_text(), "22222\n")
        for failure in ("runtime-undo", "offline-undo"):
            with self.subTest(failure=failure):
                out = self.shell(script, FAIL_AT=failure, ok=False)
                self.assertIn("runtime --zone=external --remove-port=22222/tcp", out)
                self.assertIn("offline --zone=external --remove-port=22222/tcp", out)
                self.assertIn("SSH 事务部分恢复失败", out)
                self.assertNotIn("label port -d", out)
                self.assertEqual((self.root / f"tx-{failure}/selinux-added").read_text(), "22222\n")
        out = self.shell(script, FAIL_AT="none")
        self.assertIn("runtime --zone=external --remove-port=22222/tcp", out)
        self.assertIn("offline --zone=external --remove-port=22222/tcp", out)
        self.assertIn("label port -d -p tcp 22222", out)
        self.assertFalse((self.root / "tx-none").exists())
        out = self.shell(script, FAIL_AT="none", SOCKET_ACTIVE="true")
        self.assertIn("systemctl start sshd.socket", out)
        self.assertIn("label port -d -p tcp 22222", out)

    def test_update_fast_forward_in_local_checkout(self):
        # Reuse existing history in an isolated local remote, without creating commits.
        if subprocess.run(["git", "-C", ROOT, "rev-parse", "--verify", "HEAD^"],
                          capture_output=True).returncode:
            self.skipTest("requires a checkout with history")
        repo = self.root / "remote"
        target = self.root / "install"

        def git(*args):
            return subprocess.check_output(["git", *args], text=True, stderr=subprocess.PIPE).strip()

        git("init", "--bare", "-b", "main", repo)
        git("-C", repo, "fetch", "--no-tags", ROOT, "HEAD:refs/heads/main")
        git("-C", repo, "branch", "feat/modular-arch", "main")
        git("clone", repo.as_uri(), target)
        head = git("-C", target, "rev-parse", "HEAD")
        entry = (ROOT / "vpskit.sh").read_text()
        updater = entry[entry.index("self_update_toolbox() {"):].split("\n}", 1)[0] + "\n}"
        for branch in ("main", "feat/modular-arch"):
            git("-C", target, "switch", "-C", branch, head + "^")
            script = r"""
source lib/common.sh
require_root() { :; }
ln() { :; }
VPSKIT_ROOT="$1"
CLI_BRANCH="$2"
""" + updater + "\nself_update_toolbox"
            subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", target,
                            branch if branch != "main" else ""], cwd=ROOT,
                           env={"PATH": os.environ["PATH"], "VPSKIT_LOG_FILE": str(self.root / "log")},
                           capture_output=True, check=True)
            self.assertEqual(git("-C", target, "rev-parse", "HEAD"), head)
            self.assertEqual(git("-C", target, "branch", "--show-current"), branch)

    def test_firewalld_jail_and_cleanup(self):
        out = self.shell(r"""
FIREWALL_BACKEND=firewalld
pkg_installed() { return 0; }
pkg_install() { echo "packages $*"; }
systemctl() { return 0; }
ip() { if [[ "$1" == -4 ]]; then echo 'default dev wan0'; fi; }
firewall-cmd() {
    case "$*" in
        --state) echo running ;;
        --get-zone-of-interface=wan0) echo external ;;
        *--query-*) return 0 ;;
        *) echo "$*" ;;
    esac
}
_firewall_ssh_ignore_ips() { echo '127.0.0.0/8 ::1 100.64.0.0/10'; }
write_file_idempotent() { cat; }
firewall_cleanup_old_ssh_port 22 22222
firewall_setup_fail2ban 22222
""")
        self.assertIn("--remove-port=22/tcp", out)
        self.assertIn("--permanent --remove-service=ssh", out)
        self.assertIn("banaction = firewallcmd-rich-rules", out)
        self.assertIn("ignoreip = 127.0.0.0/8 ::1 100.64.0.0/10", out)
        self.assertIn("port = 22222", out)

    def test_self_update_rejects_tag_and_switches_branch_at_same_commit(self):
        def git(*args):
            return subprocess.check_output(["git", *args], stderr=subprocess.PIPE, text=True).strip()

        remote = self.root / "remote"
        target = self.root / "target"
        git("clone", str(ROOT), str(remote))
        git("-C", remote, "branch", "-f", "batch-a-current", "HEAD")
        git("-C", remote, "branch", "-f", "batch-a-next", "HEAD")
        git("-C", remote, "tag", "batch-a-tag", "HEAD")
        git("clone", "--branch", "batch-a-current", str(remote), str(target))
        sha = git("-C", target, "rev-parse", "HEAD")
        script = 'source bootstrap.sh; bootstrap_sync_checkout "$@"'
        out = self.shell(script, str(target), str(remote), "batch-a-tag", ok=False)
        self.assertIn("候选检出不是目标分支 batch-a-tag", out)
        self.assertEqual(git("-C", target, "branch", "--show-current"), "batch-a-current")
        self.assertFalse(list(self.root.glob("target.prev.*")))

        self.shell(script, str(target), str(remote), "batch-a-next")
        self.assertEqual(git("-C", target, "rev-parse", "HEAD"), sha)
        self.assertEqual(git("-C", target, "branch", "--show-current"), "batch-a-next")
        previous, = self.root.glob("target.prev.*")
        self.assertEqual(git("-C", previous, "branch", "--show-current"), "batch-a-current")
        self.shell(script, str(target), str(remote), "batch-a-next")
        self.assertEqual(list(self.root.glob("target.prev.*")), [previous])

    def test_update_branch_selection(self):
        script = r"""
git() {
    case "$*" in
        *symbolic-ref*) [[ -n "$CURRENT" ]] || return 1; echo "$CURRENT" ;;
        *check-ref-format*) command git "$@" ;;
        *remote*) echo offline ;;
        *log*) echo updated ;;
        *) return 1 ;;
    esac
}
ln() { :; }
source() {
    if [[ "$1" == */bootstrap.sh ]]; then
        bootstrap_check_checkout() { echo checked; }
        bootstrap_sync_checkout() { echo "sync $3"; }
    else builtin source "$@"; fi
}
main --self-update "$@"
"""
        self.assertIn("sync main", self.shell(script, CURRENT="main"))
        for name in ("feat/modular-arch", ""):
            out = self.shell(script, ok=False, CURRENT=name)
            self.assertIn("--branch feat/modular-arch", out)
            self.assertIn("--branch main", out)
            self.assertNotIn("sync main", out)
        self.assertIn("sync feat/modular-arch", self.shell(
            script, "--branch", "feat/modular-arch", CURRENT="feat/modular-arch", VPSKIT_BRANCH="main"))
        self.assertIn("sync test", self.shell(script, CURRENT="", VPSKIT_BRANCH="test"))


class SystemdStatusTests(unittest.TestCase):
    def run_bash(self, script):
        result = subprocess.run(
            ["bash", "-c", "set -Eeuo pipefail\n" + script], cwd=ROOT,
            env={"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stderr, "")
        return result.stdout

    def test_komari_module_states(self):
        cases = {
            "active": "运行中 (komari-agent.service)",
            "loaded": "已停止 (komari-agent.service)",
            "masked": "已停止 (komari-agent.service, masked)",
            "bad-setting": "已停止 (komari-agent.service, bad-setting)",
            "not-found": "未安装",
            "failed": "未安装",
        }
        for state, expected in cases.items():
            with self.subTest(state=state):
                out = self.run_bash(r'''
C_GREEN='<green>'; C_RED='<red>'; C_YELLOW='<yellow>'; C_RESET=''
source modules/06-komari.sh
require_root() { :; }
ui_screen_header() { :; }
prompt_input() { printf -v "$3" '%s' 0; }
systemctl() {
    if [[ "$SYSTEMD_STATE" == failed ]]; then echo 'Failed to connect to bus' >&2; return 1; fi
    if [[ "$1" == is-active ]]; then [[ "$SYSTEMD_STATE" == active ]]; return; fi
    [[ "$5" == komari-agent.service ]] || return 1
    printf '%s' "$SYSTEMD_STATE"
}
SYSTEMD_STATE=''' + state + r'''
run_module_komari
''')
                self.assertIn(expected, out)

    def test_status_dashboard_komari_states(self):
        cases = {
            "active": "<green>运行中",
            "loaded": "<red>已停止",
            "masked": "<red>已停止 (masked)",
            "bad-setting": "<red>已停止 (bad-setting)",
            "not-found": "<yellow>未安装",
            "failed": "<yellow>未安装",
        }
        for state, expected in cases.items():
            with self.subTest(state=state):
                out = self.run_bash(r'''
C_GREEN='<green>'; C_RED='<red>'; C_YELLOW='<yellow>'; C_CYAN='<cyan>'; C_BOLD='<bold>'; C_RESET=''
source modules/99-status.sh
_status_cap() { [[ "$1" == komari_agent ]]; }
log_step() { :; }
detect_os() { OS_ID=test; OS_VERSION_ID=1; OS_CODENAME=test; CPU_ARCH=test; }
detect_virt() { VIRT_TYPE=test; }
detect_ssh_state() { CURRENT_SSH_PORT=22; CURRENT_SSH_PORTS=(22); }
detect_network() { PUBLIC_IPV4=; PUBLIC_IPV6=; }
_ssh_isolation_status() { :; }
edge_status_summary_line() { :; }
systemctl() {
    if [[ "$SYSTEMD_STATE" == failed ]]; then echo 'Failed to connect to bus' >&2; return 1; fi
    if [[ "$1" == is-active ]]; then [[ "$SYSTEMD_STATE" == active ]]; return; fi
    case "$*" in
        'show -p MainPID --value komari-agent.service') echo 1 ;;
        'show -p LoadState --value komari-agent.service') echo "$SYSTEMD_STATE" ;;
        *) return 1 ;;
    esac
}
ps() { echo 1024; }
uname() { echo test-kernel; }
uptime() { echo 'up 1 minute'; }
timedatectl() { echo UTC; }
free() { echo 'Mem: 1 1 1'; echo 'Swap: 0 0'; }
df() { echo 'Filesystem Size Used Avail Use%'; echo '/dev/test 1G 1G 0 100%'; }
sysctl() { echo cubic; }
sshd() { echo 'passwordauthentication no'; echo 'permitrootlogin no'; }
SYSTEMD_STATE=''' + state + r'''
run_module_status
''')
                line = next(line for line in out.splitlines() if "Komari 探针" in line)
                self.assertIn(expected, line)
                if state == "active":
                    self.assertIn("RSS: 1.00 MB", line)
                elif state == "loaded":
                    self.assertNotIn("(", line)

    def test_cloud_agent_process_skips_unit_lookup(self):
        out = self.run_bash(r'''
source lib/detect.sh
pgrep() { [[ "$*" == "-f aliyun-service" ]]; }
systemctl() {
    if [[ "$3" == 'aliyun-service*' ]]; then echo "unexpected systemctl" >&3; fi
}
detect_cloud_agents 3>&1
''')
        self.assertEqual(out, "阿里云助手(aliyun-service)")

    def test_cloud_agent_detection_large_unit_output(self):
        script = r'''
source lib/detect.sh
pgrep() { return 1; }
systemctl() {
    if [[ "$MATCH_UNITS" == yes && "$3" == 'aliyun-service*' ]]; then
        python3 -c 'print("aliyun-service.service enabled"); print("other.service disabled\n" * 8000)'
    fi
}
MATCH_UNITS=yes
out="$(detect_cloud_agents)"
[[ "$out" == *'阿里云助手(aliyun-service)'* ]]
MATCH_UNITS=no
out="$(detect_cloud_agents)"
[[ -z "$out" ]]
'''
        self.run_bash(script)


if __name__ == "__main__":
    unittest.main()
