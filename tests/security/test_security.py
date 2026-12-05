"""Non-root regression checks: temporary files only, no /etc or /srv mutations."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
from ssh_whitelist import RESCUE, ignore_ips


def shell(code, data='', check=True):
    return subprocess.run(['bash', '-euo', 'pipefail', '-c',
                           'source modules/04-security.sh\ndie() { echo "$*" >&2; exit 1; }\n' + code],
                          cwd=ROOT, input=data, text=True, capture_output=True, check=check)


class SecurityTests(unittest.TestCase):
    def test_render_ssh(self):
        cfg = shell('_render_sshd_hardening 22222 sshgate').stdout
        self.assertIn('PermitRootLogin no\n', cfg)
        self.assertIn('AllowUsers sshgate root@100.64.0.0/10 root@fd7a:115c:a1e0::/48 root@127.0.0.1 root@::1\n', cfg)
        self.assertIn('Match Address 100.64.0.0/10,fd7a:115c:a1e0::/48,127.0.0.1,::1\n    PermitRootLogin prohibit-password', cfg)
        self.assertNotIn('Subsystem', cfg)
        for directive in ('AllowTcpForwarding', 'AllowAgentForwarding', 'PermitTunnel', 'X11Forwarding', 'GatewayPorts'):
            self.assertIn(f'{directive} no\n', cfg)
        cfg = shell('SSH_ALLOW_TAILSCALE_ROOT=false; _render_sshd_hardening 22222 ops').stdout
        self.assertNotIn('Match ', cfg)
        self.assertIn('AllowUsers ops\n', cfg)
        cfg = shell('CLI_PERMIT_ROOT=prohibit-password; _render_sshd_hardening 22222 ops').stdout
        self.assertIn('PermitRootLogin prohibit-password\n', cfg)
        self.assertNotEqual(shell('CLI_PERMIT_ROOT=yes; _render_sshd_hardening 22222 ops', check=False).returncode, 0)

    def test_effective_policy_accepts_multiline_allowusers(self):
        shell("""
log_err() { echo "$*" >&2; }
sshd() {
    local policy=no
    case "$*" in
        *addr=100.64.*|*addr=fd7a:*|*addr=127.0.0.1,*|*addr=::1,*) policy=without-password ;;
    esac
    printf '%s\\n' "permitrootlogin $policy" 'allowusers sshgate' \
        'allowusers root@100.64.0.0/10' 'allowusers root@fd7a:115c:a1e0::/48' \
        'allowusers root@127.0.0.1' 'allowusers root@::1' \
        'port 22222' 'pubkeyauthentication yes' 'passwordauthentication no' \
        'kbdinteractiveauthentication no' 'allowtcpforwarding no' 'allowagentforwarding no' \
        'permittunnel no' 'x11forwarding no' 'gatewayports no' 'loglevel VERBOSE' 'printlastlog yes'
}
_check_ssh_effective_policy 22222 sshgate
""")

    def test_effective_policy_rejects_conflicts(self):
        # A valid syntax alone must never accept an expanded AllowUsers list.
        result = shell('''log_err() { :; }
sshd() { printf '%s\\n' 'allowusers sshgate root' 'permitrootlogin no'; }
_check_ssh_effective_policy 22222 sshgate''', check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_pam_preserves_root_and_is_idempotent(self):
        original = '# PAM\nauth sufficient pam_rootok.so\n# auth required pam_wheel.so\nauth sufficient pam_wheel.so trust\n@include common-auth\naccount required pam_unix.so\n'
        rendered = shell('_render_su_pam sshsu', original).stdout
        self.assertIn('auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid group=sshsu\n', rendered)
        self.assertNotIn(' trust', rendered)
        self.assertIn('@include common-auth\naccount required pam_unix.so', rendered)
        self.assertEqual(shell('_render_su_pam sshsu', rendered).stdout, rendered)
        self.assertNotEqual(shell('_render_su_pam sshsu', '@include common-auth\n', check=False).returncode, 0)

    def test_root_password_gate(self):
        for state in ('L', 'NP', ''):
            result = shell(f'NON_INTERACTIVE=true; passwd() {{ echo "root {state}"; }}; _require_root_password', check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('passwd root', result.stderr)
        shell('NON_INTERACTIVE=true; passwd() { echo "root P"; }; _require_root_password')

    def test_names(self):
        for name in ('root', 'sudo', 'docker', 'adm', 'systemd-journal', 'sshd', 'svc_cpa', 'bad/name', '-bad', 'a' * 32):
            self.assertNotEqual(shell(f'_ssh_valid_account_name {name!r}', check=False).returncode, 0, name)
        for name in ('sshgate', 'ops-admin', '_ops'):
            shell(f'_ssh_valid_account_name {name!r}')

    def test_fstab_preserves_mount_options(self):
        original = '# test\nUUID=x / ext4 defaults 0 1\nproc /proc proc nosuid,nodev,noexec,hidepid=1 0 0\n'
        rendered = shell('_render_proc_fstab', original).stdout
        self.assertIn('nosuid,nodev,noexec,hidepid=2', rendered)
        self.assertIn('UUID=x / ext4 defaults 0 1', rendered)
        self.assertEqual(shell('_render_proc_fstab', rendered).stdout, rendered)
        self.assertEqual(shell('_render_proc_fstab', '# empty\n').stdout.count('proc /proc'), 1)

    def test_pubkeys_reject_mixed_invalid_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'id'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
            pub = key.with_suffix('.pub').read_text()
            shell('_validate_pubkey_content "$(cat)"', pub)
            self.assertNotEqual(shell('_validate_pubkey_content "$(cat)"', pub + 'invalid-key\n', check=False).returncode, 0)
            self.assertNotEqual(shell('_validate_pubkey_content "$(cat)"', '# comment\n', check=False).returncode, 0)

    def test_whitelist_expiry_and_ddns(self):
        now = 1800000000
        raw = '''192.0.2.4
2001:db8:1::/48 scope=source-exempt
198.51.100.1 expires=2020-01-01T00:00:00Z
active.example scope=geo expires=2099-01-01T00:00:00Z
stale.example
expired.example expires=2020-01-01T00:00:00Z
'''
        cache = {name: {'time': now - age, 'answers': answers} for name, age, answers in (
            ('active.example', 20, ['203.0.113.8/32', '2001:db8::8/128', 'garbage', '0.0.0.0/0', '203.0.113.0/24']),
            ('stale.example', 86400, ['203.0.113.9/32']),
            ('expired.example', 20, ['203.0.113.10/32']),
            ('removed.example', 20, ['203.0.113.11/32']),
        )}
        got = ignore_ips(raw, cache, now)
        self.assertEqual(got[:5], RESCUE)
        self.assertEqual(got[5:], ['192.0.2.4/32', '2001:db8:1::/48', '203.0.113.8/32', '2001:db8::8/128'])
        for invalid in ('192.0.2.1 expires=invalid', '0.0.0.0/0', '192.0.2.1 surprise=yes'):
            with self.assertRaises(ValueError):
                ignore_ips(invalid, {}, now)

    def test_whitelist_cli_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, str(ROOT / 'lib/ssh_whitelist.py'), tmp+'/missing', tmp+'/cache'], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.split(), RESCUE)

    def test_writer_preserves_private_parent_and_log_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            shell('''source lib/common.sh
VPSKIT_LOG_FILE="$1/log"
mkdir -m 700 "$1/private"
write_file_idempotent "$1/private/config" 600 <<< secret
_write_log_file INFO test
[[ $(stat -c %a "$1/private") == 700 ]]
[[ $(stat -c %a "$VPSKIT_LOG_FILE") == 600 ]]
'''.replace('$1', tmp))

    def test_firewall_sshd_jail_with_managed_edge(self):
        result = shell("""source modules/05-firewall.sh
edge_managed() { return 0; }
log_info() { :; }; log_ok() { :; }
apt_install_safe() { :; }; systemctl() { return 0; }
ufw() { echo 'Status: active'; }
_firewall_ssh_ignore_ips() { echo '127.0.0.0/8 ::1 192.0.2.9/32'; }
write_file_idempotent() { cat; }
firewall_setup_fail2ban 22222
""")
        self.assertIn('[sshd]', result.stdout)
        self.assertIn('mode = aggressive', result.stdout)
        self.assertIn('ignoreip = 127.0.0.0/8 ::1 192.0.2.9/32', result.stdout)
        self.assertNotIn('[DEFAULT]', result.stdout)

    def test_cli_alias_and_log_action(self):
        script = (ROOT / 'vpskit.sh').read_text().removesuffix('main "$@"\n')
        script = script.replace('readonly VPSKIT_ROOT="$(_resolve_root_dir)"',
                                'readonly VPSKIT_ROOT="$PWD"')
        script += """
parse_args --create-user legacy --ssh-user sshgate --ssh-logs
[[ $CLI_CREATE_USER == legacy && $CLI_SSH_USER == sshgate && $ACTION_MODE == ssh-logs ]]
"""
        result = subprocess.run(['bash', '-c', script], cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
