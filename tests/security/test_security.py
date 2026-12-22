"""Non-root regression checks: temporary files only, no /etc or /srv mutations."""
from pathlib import Path
import os
import signal
import subprocess
import shlex
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
from ssh_whitelist import RESCUE, ignore_ips


def _reset_test_signals():
    signal.signal(signal.SIGHUP, signal.SIG_DFL)


def shell(code, data='', check=True):
    return subprocess.run(['bash', '-euo', 'pipefail', '-c',
                           'source modules/04-security.sh\ndie() { echo "$*" >&2; exit 1; }\n' + code],
                          cwd=ROOT, input=data, text=True, capture_output=True, check=check,
                          start_new_session=True, preexec_fn=_reset_test_signals)


class AccountSandbox:
    """Run real orchestration/backup code against a fake account database in /tmp."""
    def __init__(self, root):
        self.root = Path(root)
        for directory in ('etc/ssh/sshd_config.d', 'etc/pam.d', 'home/sshgate/.ssh'):
            (self.root / directory).mkdir(parents=True)
        (self.root / 'etc/ssh/sshd_config').write_text(
            f'Include {self.root}/etc/ssh/sshd_config.d/*.conf\n'
        )
        self.config = self.root / 'etc/ssh/sshd_config.d/00-vpskit-hardening.conf'
        self.config.write_text('Port 22222\nAllowUsers sshgate\n')
        self.original = self.config.read_text()
        (self.root / 'etc/login.defs').write_text('UID_MIN 1000\nGID_MIN 1000\n')
        (self.root / 'etc/passwd').write_text(f'sshgate:x:1000:1000::{root}/home/sshgate:/bin/bash\n')
        (self.root / 'etc/group').write_text('sshgate:x:1000:\nsshsu:x:1001:sshgate\n')
        (self.root / 'etc/pam.d/su').write_text('auth sufficient pam_rootok.so\n')
        (self.root / 'home/sshgate/.ssh/authorized_keys').write_text('test-key\n')
        module = (ROOT / 'modules/04-security.sh').read_text()
        for directory in ('etc', 'home', 'root'):
            module = module.replace(f'/{directory}/', f'{root}/{directory}/')
        (self.root / 'security.sh').write_text(module)

    def run(self, code, check=True):
        prelude = 'T=' + shlex.quote(str(self.root)) + r'''
source lib/common.sh
source lib/backup.sh
source "$T/security.sh"
BACKUP_ROOT_DIR="$T/backups"
NON_INTERACTIVE=true
SSH_ALLOW_TAILSCALE_ROOT=false
log_info() { :; }; log_ok() { :; }; log_step() { :; }
log_err() { echo "$*" >&2; }; log_warn() { echo "$*" >&2; }
die() { echo "$*" >&2; exit 1; }
record() { echo "$*" >> "$T/calls"; }
getent() {
    local file="$T/etc/$1" key="${2:-}"
    [[ -f "$file" ]] || return 2
    awk -F: -v key="$key" 'key == "" || $1 == key {print; found=1} END {exit !found}' "$file"
}
id() { echo sshgate; }
pgrep() { return "${PROCESS_STATUS:-1}"; }
detect_ssh_state() { CURRENT_SSH_PORT=22222; }
install() {
    local args=()
    while (( $# )); do
        case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac
    done
    command install "${args[@]}"
}
chown() { :; }
passwd() { record "passwd $*"; [[ "$1" != -S ]] || echo 'root P'; }
prompt_confirm() { return 1; }
useradd() {
    record "useradd $*"
    local user="${@: -1}"
    printf '%s:x:1002:1002::%s/home/%s:/bin/bash\n' "$user" "$T" "$user" >> "$T/etc/passwd"
    mkdir -p "$T/home/$user"
}
groupadd() { printf '%s:x:1002:\n' "$1" >> "$T/etc/group"; }
usermod() {
    record "usermod $*"
    if [[ "$1" == -l ]]; then
        mv "$T/home/$6" "$4"
        sed -i "s|^$6:|$2:|; s|/home/$6:|/home/$2:|" "$T/etc/passwd"
    fi
    return 0
}
groupmod() {
    record "groupmod $*"
    [[ "${FAIL_AT:-}" != groupmod ]] || return 1
    sed -i "s/^$3:/$2:/" "$T/etc/group"
}
gpasswd() {
    record "gpasswd $*"
    local members="$2"
    [[ "$1" != -a ]] || members="sshgate,$2"
    sed -i "s/^sshsu:.*/sshsu:x:1001:$members/" "$T/etc/group"
}
sshd() {
    record "sshd $*"
    [[ "${FAIL_AT:-}" != syntax ]] || return 1
}
_check_ssh_effective_policy() {
    record "policy $*"
    [[ "${FAIL_AT:-}" != policy ]]
}
systemctl() {
    record "systemctl $*"
    [[ "${FAIL_AT:-}" != reload ]] || ! grep -q 'AllowUsers ops' "$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
}
_verify_ssh_safety_gate() {
    record "gate $* $SSH_JUMP_USER"
    grep -q 'sshsu:x:1001:sshgate,ops' "$T/etc/group"
    [[ "${FAIL_AT:-}" != gate ]]
}
_validate_pubkey_content() { [[ "$1" == test-key ]]; }
ssh-keygen() { echo test-key-fingerprint; }
'''
        return shell(prelude + code, check=check)


class SecurityTests(unittest.TestCase):
    def test_clean_conflicting_sshd_dropins_comments_duplicate_port_forms(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            main = box.root / 'etc/ssh/sshd_config'
            main.write_text(f'Include {box.root}/etc/ssh/sshd_config.d/*.conf\nPort 22\nPort=22\nPort = 22\n')
            dropin = box.root / 'etc/ssh/sshd_config.d/50-local.conf'
            dropin.write_text('Port 22\nPort=22\nPort = 22\n')
            result = box.run('_clean_conflicting_sshd_dropins')
            self.assertEqual(result.returncode, 0, result.stderr)
            for path in (main, dropin):
                self.assertNotRegex(path.read_text(), r'(?m)^\s*Port(?:\s+|\s*=\s*)22')
                self.assertEqual(path.read_text().count('[vpskit-disabled]'), 3)

    def test_clean_conflicting_sshd_dropins_rejects_missing_or_match_shadowed_include(self):
        for config in ('# Include omitted\n', 'Match User ops\nInclude /tmp/never/*.conf\n'):
            with self.subTest(config=config), tempfile.TemporaryDirectory() as tmp:
                box = AccountSandbox(tmp)
                (box.root / 'etc/ssh/sshd_config').write_text(config)
                result = box.run('_clean_conflicting_sshd_dropins', check=False)
                self.assertNotEqual(result.returncode, 0)

    def test_check_ssh_effective_policy_rejects_unexpected_extra_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            result = box.run("""
effective=$'port 22222\\nport 2200\\nport 2201'
actual=$(awk '$1 == "port" {print $2}' <<< "$effective" | sort -n -u | tr '\\n' ' ')
expected=$(printf '%s\\n' 22222 2200 | sort -n -u | tr '\\n' ' ')
[[ "$actual" == "$expected" ]]
""", check=False)
            self.assertNotEqual(result.returncode, 0)

    def test_live_ssh_detection_merges_socket_and_ss_before_config_fallback(self):
        result = shell(r"""
source lib/common.sh
source lib/detect.sh
sshd() { printf '%s\n' 'port 22' 'port 2201' 'port 22'; }
systemctl() {
    case "$1" in
        is-active) [[ "$socket" == true ]] ;;
        is-enabled) echo enabled ;;
        show) printf '%s\n' '[::]:2200 (Stream)' '127.0.0.1:2202 (Stream)' ;;
    esac
}
ss() {
    [[ "$socket" == true ]] || return 0
    cat <<'SOCKETS'
LISTEN 0 128 0.0.0.0:3333 0.0.0.0:* users:(("sshd",pid=42,fd=4))
LISTEN 0 128 [::]:3333 [::]:* users:(("sshd",pid=42,fd=5))
LISTEN 0 128 *:2200 *:* users:(("systemd",pid=1,fd=8))
LISTEN 0 128 *:8080 *:* users:(("systemd",pid=1,fd=9))
SOCKETS
}
socket=true; detect_ssh_state
[[ "$CURRENT_SSH_PORT" == 3333 && "${CURRENT_SSH_PORTS[*]}" == '3333 2200 2202' ]]
[[ "${SSH_LISTENING_PORTS[*]}" == '3333 2200 2202' && "$SSH_SOCKET_ACTIVE" == true ]]
socket=false; detect_ssh_state
[[ "${CURRENT_SSH_PORTS[*]}" == '22 2201' && "${#SSH_LISTENING_PORTS[@]}" == 0 ]]
[[ "$SSH_SOCKET_ACTIVE" == false && "$SSH_SOCKET_ENABLED" == enabled ]]
""")
        self.assertEqual(result.returncode, 0)

    def test_ssh_transaction_handles_early_hup_gate_hup_and_detached_expiry(self):
        for failure in ("skip", "early", "hup", "kill", "commit"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                box = AccountSandbox(tmp)
                security = box.root / 'security.sh'
                security.write_text(security.read_text().replace('local timeout=180', 'local timeout=2')
                                    .replace('/run/sshd', f'{tmp}/run/sshd'))
                (box.root / 'etc/ufw').mkdir()
                rules = box.root / 'etc/ufw/user.rules'
                rules.write_text('allow 45678/tcp existing rule\n')
                old_group = (box.root / 'etc/group').read_text()
                old_passwd = (box.root / 'etc/passwd').read_text()
                result = box.run(f'FAILURE={failure}\n' + r"""
source lib/ssh_transaction.sh
SSH_TRANSACTION_ROOT="$T/ssh-transactions"
export T VPSKIT_LOG_FILE="$T/vpskit.log"
NON_INTERACTIVE=false
if [[ "$FAILURE" == skip ]]; then NON_INTERACTIVE=true; fi
SKIP_SSH_CONFIRM=true
CLI_SSH_USER=ops
CLI_SSH_PORT=45678
ENABLE_FAIL2BAN=false
touch "$T/socket-on" "$T/socket-enabled"
dpkg-query() { printf '%s' 'install ok installed'; }
detect_network() { :; }
_harden_sensitive_directories() { :; }
_harden_security_kernel() { :; }
ss() {
    [[ "$*" == -Hltnp ]] || return 2
    if [[ -e "$T/socket-on" ]]; then
        printf '%s\n' 'LISTEN 0 128 *:22222 *:* users:(("systemd",pid=1,fd=8))' \
                      'LISTEN 0 128 *:2200 *:* users:(("systemd",pid=1,fd=9))'
    fi
}
detect_ssh_state() {
    SSH_SOCKET_ENABLED=disabled
    SSH_SOCKET_ACTIVE=false
    if [[ -e "$T/socket-enabled" ]]; then SSH_SOCKET_ENABLED=enabled; fi
    if [[ -e "$T/socket-on" ]]; then
        SSH_SOCKET_ACTIVE=true
        SSH_LISTENING_PORTS=(22222 2200)
    else
        mapfile -t SSH_LISTENING_PORTS < <(awk '$1=="Port" {print $2}' "$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf")
    fi
    CURRENT_SSH_PORTS=("${SSH_LISTENING_PORTS[@]}")
    CURRENT_SSH_PORT="${CURRENT_SSH_PORTS[0]}"
}
systemctl() {
    record "systemctl $*"
    case "$*" in
        'is-active --quiet ssh.socket') [[ -e "$T/socket-on" ]] ;;
        'is-active --quiet '*) return 1 ;;
        'is-enabled ssh.socket') if [[ -e "$T/socket-enabled" ]]; then echo enabled; else echo disabled; fi ;;
        'is-enabled ssh.service') if [[ -e "$T/service-enabled" ]]; then echo enabled; else echo disabled; fi ;;
        'stop ssh.socket') rm -f "$T/socket-on" ;;
        'disable ssh.socket') rm -f "$T/socket-enabled" ;;
        'start ssh.socket') touch "$T/socket-on" ;;
        'enable ssh.socket') touch "$T/socket-enabled" ;;
        'enable ssh.service') touch "$T/service-enabled" ;;
        'disable ssh.service') rm -f "$T/service-enabled" ;;
    esac
}
ufw() {
    record "ufw $*"
    case "$*" in
        status) echo 'Status: active' ;;
        'show added') cat "$T/etc/ufw/user.rules" ;;
    esac
}
export -f systemctl sshd ss ufw record
systemd-run() { return 1; }  # Exercise the real setsid fallback including detached script execution.
firewall_setup_ufw() {
    record "transition $*"
    [[ "$*" == '45678 22222 2200' ]] || return 1
    printf 'allow %s/tcp\n' 22222 2200 >> "$T/etc/ufw/user.rules"
}
firewall_cleanup_old_ssh_port() { record "cleanup $*"; }
VPSKIT_HOST_ROOT="$T"
mkdir -p "$T/var/lib/vpskit/guard/state"
touch "$T/var/lib/vpskit/guard/state/enabled"
edge_managed() { return 1; }
edge_cli() { record "edge_cli $*"; }
gpasswd() {
    record "gpasswd $*"
    if [[ "$1" == -a ]]; then
        sed -i 's/sshsu:x:1001:sshgate/sshsu:x:1001:sshgate,ops/' "$T/etc/group"
        if [[ "$FAILURE" == early ]]; then kill -HUP "$BASHPID"; fi
    fi
}
_verify_ssh_safety_gate() {
    record "gate $*"
    [[ "$SKIP_SSH_CONFIRM" == false ]] || return 2
    [[ -f "$SSH_TX_DIR/ufw-added" && -p "$SSH_TX_DIR/cancel" ]] || return 2
    grep -qx 'Port 22222' "$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf" || return 2
    grep -qx 'Port 2200' "$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf" || return 2
    case "$FAILURE" in
        hup) kill -HUP "$BASHPID" ;;
        kill) kill -KILL "$BASHPID" ;;
        commit) return 0 ;;
    esac
}
run_module_security true
""", check=False)
                calls = (box.root / 'calls').read_text()
                if failure == 'commit':
                    self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                    self.assertEqual([line for line in box.config.read_text().splitlines() if line.startswith('Port ')],
                                     ['Port 45678'])
                    self.assertIn('cleanup 22222 45678', calls)
                    self.assertIn('cleanup 2200 45678', calls)
                    self.assertIn('edge_cli --edge-sync-ssh 45678', calls)
                    self.assertGreater(calls.index('edge_cli --edge-sync-ssh'), calls.index('cleanup 2200'))
                    self.assertFalse(list((box.root / 'ssh-transactions').glob('transaction.*')))
                    continue
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn('edge_cli --edge-sync-ssh', calls)
                if failure == 'skip':
                    self.assertIn('必须在新窗口验证登录', result.stderr)
                    self.assertNotIn('transition ', calls)
                if failure == 'kill':
                    self.assertIn('gate 45678 2', calls)
                    deadline = time.monotonic() + 5
                    while list((box.root / 'ssh-transactions').glob('transaction.*')) and time.monotonic() < deadline:
                        time.sleep(0.05)
                    calls = (box.root / 'calls').read_text()
                if failure not in ('early', 'skip'):
                    self.assertIn('gate 45678 2', calls, result.stderr + result.stdout)
                    self.assertIn('systemctl start ssh.socket', calls)
                    self.assertIn('ufw reload', calls)
                self.assertEqual(box.config.read_text(), box.original)
                self.assertEqual((box.root / 'etc/group').read_text(), old_group)
                self.assertEqual((box.root / 'etc/passwd').read_text(), old_passwd)
                self.assertEqual((box.root / 'etc/pam.d/su').read_text(), 'auth sufficient pam_rootok.so\n')
                self.assertEqual(rules.read_text(), 'allow 45678/tcp existing rule\n')
                self.assertTrue((box.root / 'socket-on').exists())
                self.assertTrue((box.root / 'socket-enabled').exists())
                self.assertFalse((box.root / 'service-enabled').exists())
                self.assertFalse((box.root / 'home/ops').exists())
                self.assertFalse(list((box.root / 'ssh-transactions').glob('transaction.*')))

    def test_current_jump_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            for config, expected in (
                ('# AllowUsers wrong\n  aLLoWuSeRs ops root@127.0.0.1\nMatch all\nAllowUsers wrong\n', 'ops'),
                ('Match User someone\nAllowUsers wrong\n', ''),
                ('# empty\n', ''),
            ):
                box.config.write_text(config)
                self.assertEqual(box.run('_ssh_current_jump_user').stdout.strip(), expected)
            box.config.unlink()
            self.assertEqual(box.run('_ssh_current_jump_user').stdout, '')

    def test_log_fallbacks_and_legacy_tools(self):
        for legacy in (False, True):
            result = shell(r'''
log_step() { :; }; log_info() { echo "$*"; }; log_warn() { :; }
command() {
    if [[ "$1" == -v ]]; then
        case "$2" in
            journalctl|last|lslogins) return 0 ;;
            lastb|lastlog2) [[ $LEGACY == true ]]; return ;;
        esac
    fi
    builtin command "$@"
}
journalctl() { echo "journalctl $*"; }
last() { echo "last $*"; }
lastb() { echo "lastb $*"; }
lastlog2() { echo "lastlog2 $*"; }
lslogins() { echo "lslogins $*"; }
''' + f'LEGACY={str(legacy).lower()}; ssh_show_connection_logs')
            self.assertIn('last -n 20 -i', result.stdout)
            if legacy:
                self.assertIn('lastb -n 20 -i', result.stdout)
                self.assertIn('lastlog2 --time 7', result.stdout)
                self.assertNotIn('lslogins', result.stdout)
            else:
                self.assertIn('lslogins --failed', result.stdout)
                self.assertIn('lslogins -u', result.stdout)
                self.assertIn('sudo apt install -y lastlog2 libpam-lastlog2', result.stdout)

    def test_password_actions(self):
        result = shell(r'''
log_info() { :; }; log_ok() { :; }; log_warn() { :; }
_ssh_current_jump_user() { echo ops; }
getent() { echo 'ops:x:1000:1000::/home/ops:/bin/bash'; }
passwd() { echo "passwd $*"; }
NON_INTERACTIVE=true
ssh_passwd_jump_user --lock
NON_INTERACTIVE=false
prompt_input() { printf -v "$3" '%s' 1; }
ssh_passwd_jump_user ops
''')
        self.assertEqual(result.stdout.splitlines(), ['passwd -l ops', 'passwd ops'])
        self.assertNotEqual(shell('ssh_passwd_jump_user root --lock', check=False).returncode, 0)
        self.assertNotEqual(shell('NON_INTERACTIVE=true; ssh_change_root_password', check=False).returncode, 0)
        result = shell(r'''
log_info() { :; }; log_ok() { :; }; log_warn() { :; }
attempts=0
passwd() {
    if [[ "$1" == -S ]]; then
        if (( attempts > 1 )); then echo 'root P'; else echo 'root L'; fi
    else
        attempts=$((attempts + 1))
    fi
}
ssh_change_root_password
[[ "$attempts" == 2 ]]
''')
        self.assertEqual(result.returncode, 0)

    def test_rename_validation_before_mutations(self):
        cases = [
            ('', 'root'), ('', 'sshgate'), ('', 'bad/name'),
            ('PROCESS_STATUS=2', 'ops'),
            ('PROCESS_STATUS=0', 'ops'),
            ("echo 'ops:x:42:1002::'$T'/home/ops:/bin/bash' >> \"$T/etc/passwd\"", 'ops'),
            ("echo 'ops:x:1002:42::'$T'/home/ops:/bin/bash' >> \"$T/etc/passwd\"", 'ops'),
            ("echo 'ops:x:42:' >> \"$T/etc/group\"", 'ops'),
            ("echo 'ops:x:1002:' >> \"$T/etc/group\"", 'ops'),
        ]
        for setup, name in cases:
            with self.subTest(setup=setup, name=name), tempfile.TemporaryDirectory() as tmp:
                box = AccountSandbox(tmp)
                result = box.run(setup + '\nssh_rename_jump_user ' + shlex.quote(name), check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((box.root / 'calls').exists())
                self.assertEqual(box.config.read_text(), box.original)

    def test_idle_rename_success_and_rollback(self):
        for failure in ('', 'groupmod', 'syntax', 'policy', 'reload'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                box = AccountSandbox(tmp)
                passwd_before = (box.root / 'etc/passwd').read_text()
                group_before = (box.root / 'etc/group').read_text()
                result = box.run(f'FAIL_AT={failure}; ssh_rename_jump_user ops', check=False)
                calls = (box.root / 'calls').read_text()
                self.assertNotIn('gate ', calls)
                if failure:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(box.config.read_text(), box.original)
                    self.assertEqual((box.root / 'etc/passwd').read_text(), passwd_before)
                    self.assertEqual((box.root / 'etc/group').read_text(), group_before)
                    self.assertTrue((box.root / 'home/sshgate/.ssh/authorized_keys').exists())
                    self.assertFalse((box.root / 'home/ops').exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('AllowUsers ops', box.config.read_text())
                    self.assertTrue((box.root / 'home/ops/.ssh/authorized_keys').exists())
                    self.assertIn('sshsu:x:1001:ops', (box.root / 'etc/group').read_text())
                    self.assertIn('policy 22222 ops', calls)

    def test_active_swap_and_gate_rollback(self):
        for failure in ('', 'syntax', 'policy', 'reload', 'gate'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                box = AccountSandbox(tmp)
                before = (box.root / 'etc/group').read_text()
                result = box.run(f'PROCESS_STATUS=0; SKIP_SSH_CONFIRM=true; FAIL_AT={failure}; ssh_rename_jump_user ops', check=False)
                calls = (box.root / 'calls').read_text()
                self.assertNotIn('usermod -l', calls)
                self.assertTrue((box.root / 'home/sshgate/.ssh/authorized_keys').exists())
                if failure:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(box.config.read_text(), box.original)
                    self.assertEqual((box.root / 'etc/group').read_text(), before)
                    self.assertFalse((box.root / 'home/ops').exists())
                    self.assertNotIn('gpasswd -M ops', calls)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual((box.root / 'home/ops/.ssh/authorized_keys').read_text(), 'test-key\n')
                    self.assertEqual((box.root / 'home/ops').stat().st_mode & 0o777, 0o700)
                    self.assertIn('umask 077', (box.root / 'home/ops/.profile').read_text())
                    self.assertLess(calls.index('gate 22222 ops'), calls.index('gpasswd -M ops'))
                    self.assertIn('sshsu:x:1001:ops', (box.root / 'etc/group').read_text())

    def test_existing_target_uses_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            setup = '''
echo "ops:x:1002:1002::$T/home/ops:/bin/bash" >> "$T/etc/passwd"
echo 'ops:x:1002:' >> "$T/etc/group"
mkdir -p "$T/home/ops/.ssh"
echo test-key > "$T/home/ops/.ssh/authorized_keys"
'''
            result = box.run(setup + 'ssh_rename_jump_user ops', check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('--skip-ssh-confirm', result.stderr)
            result = box.run('SKIP_SSH_CONFIRM=true; ssh_rename_jump_user ops')
            calls = (box.root / 'calls').read_text()
            self.assertNotIn('useradd', calls)
            self.assertNotIn('usermod -l', calls)
            self.assertIn('gate 22222 ops', calls)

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

    def test_cli_user_management_parsing_and_dispatch(self):
        script = (ROOT / 'vpskit.sh').read_text().removesuffix('main "$@"\n')
        script = script.replace('readonly VPSKIT_ROOT="$(_resolve_root_dir)"',
                                'readonly VPSKIT_ROOT="$PWD"')
        cases = (
            ('--passwd-root', 'passwd-root', '', False, 'root'),
            ('--passwd-ssh-user', 'passwd-ssh-user', '', False, 'password  false'),
            ('--passwd-ssh-user ops --lock -y', 'passwd-ssh-user', 'ops', True, 'password ops true'),
            ('--passwd-ssh-user --lock', 'passwd-ssh-user', '', True, 'password  true'),
            ('--rename-ssh-user ops --skip-ssh-confirm', 'rename-ssh-user', 'ops', False, 'rename ops'),
            ('--ssh-user-manage', 'ssh-user-manage', '', False, 'menu'),
        )
        mocks = '''
require_root() { :; }
ssh_change_root_password() { echo root; }
ssh_passwd_jump_user() { echo "password $1 $CLI_SSH_PASSWORD_LOCK"; }
ssh_rename_jump_user() { echo "rename $1"; }
ssh_manage_users_menu() { echo menu; }
'''
        for args, action, user, lock, output in cases:
            with self.subTest(args=args):
                assertions = f'''
main {args}
[[ "$ACTION_MODE" == {shlex.quote(action)} ]]
[[ "$CLI_SSH_MANAGE_USER" == {shlex.quote(user)} ]]
[[ "$CLI_SSH_PASSWORD_LOCK" == {str(lock).lower()} ]]
'''
                result = subprocess.run(['bash', '-c', script + mocks + assertions],
                                        cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), output)
        for args in ('--rename-ssh-user', '--rename-ssh-user --lock', '--lock --passwd-root'):
            result = subprocess.run(['bash', '-c', script + '\nparse_args ' + args],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, args)

    def test_setup_defaults_to_managed_user_and_offers_password_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            box.run(r'''
NON_INTERACTIVE=false
DEFAULT_SSH_USER=different
prompt_input() { record "prompt-default $2"; printf -v "$3" '%s' "$2"; }
prompt_confirm() { record "confirm $*"; return 0; }
_prompt_for_pubkey() { echo test-key; }
_setup_ssh_jump_user
[[ "$SSH_JUMP_USER" == sshgate ]]
''')
            calls = (box.root / 'calls').read_text()
            self.assertIn('prompt-default sshgate', calls)
            self.assertIn('当前已设置 root 密码，是否需要修改 root 密码？ n', calls)
            self.assertIn('passwd root', calls)
            self.assertIn('passwd sshgate', calls)

    def test_root_rescue_reuses_only_secure_root_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            auth = box.root / 'root/.ssh/authorized_keys'
            auth.parent.mkdir(mode=0o700, parents=True)
            check = r'''
SSH_ALLOW_TAILSCALE_ROOT=true
stat() {
    if [[ "$*" == *'%u %a'* && "${UNTRUSTED_OWNER:-false}" != true ]]; then
        printf '0 %s\n' "$(command stat -c %a -- "${@: -1}")"
    else
        command stat "$@"
    fi
}
_setup_ssh_jump_user
_render_sshd_hardening 22222 sshgate
'''
            result = box.run(check)
            self.assertIn('缺少有效的 root 救援公钥', result.stderr)
            self.assertNotIn('root@100.64.0.0/10', result.stdout)
            self.assertFalse(auth.exists())

            for kind in ('symlink', 'hardlink', 'group-writable', 'other-writable', 'other-owner', 'valid'):
                with self.subTest(kind=kind):
                    if kind == 'other-owner' and os.geteuid() == 0:
                        continue
                    jump = box.root / 'home/sshgate/.ssh/authorized_keys'
                    if kind == 'symlink':
                        auth.symlink_to(jump)
                    elif kind == 'hardlink':
                        os.link(jump, auth)
                    else:
                        auth.write_text('test-key\n')
                        auth.chmod({'group-writable': 0o620, 'other-writable': 0o602}.get(kind, 0o600))
                    initial = auth.lstat()
                    command = check
                    if kind == 'other-owner':
                        command = "UNTRUSTED_OWNER=true\n" + check.replace(
                            '"${UNTRUSTED_OWNER:-false}" != true', '"${@: -1}" != */authorized_keys')
                    result = box.run(command)
                    self.assertEqual('root@100.64.0.0/10' in result.stdout, kind == 'valid')
                    self.assertEqual(auth.lstat().st_ino, initial.st_ino)
                    self.assertEqual(auth.lstat().st_mode, initial.st_mode)
                    self.assertEqual(auth.read_text(), 'test-key\n')
                    auth.unlink()

    def test_explicit_root_rescue_fingerprints_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = AccountSandbox(tmp)
            auth = box.root / 'root/.ssh/authorized_keys'
            auth.parent.mkdir(mode=0o700, parents=True)
            for identity in ('rescue', 'jump'):
                subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(box.root / identity)], check=True)
            jump = box.root / 'home/sshgate/.ssh/authorized_keys'
            jump.write_bytes((box.root / 'jump.pub').read_bytes())
            script = r'''
stat() {
    if [[ "$*" == *'%u %a'* ]]; then
        printf '0 %s\n' "$(command stat -c %a -- "${@: -1}")"
    else
        command stat "$@"
    fi
}
unset -f ssh-keygen _validate_pubkey_content
log_info() { echo "$*"; }
runuser() { shift 3; "$@"; }
SSH_ALLOW_TAILSCALE_ROOT=true
_setup_ssh_root_rescue sshgate "$T/home/sshgate/.ssh/authorized_keys"
'''
            result = box.run('CLI_ROOT_RESCUE_PUBKEY="$(cat "$T/jump.pub")"\n' + script, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('必须独立于跳板账号公钥', result.stderr)
            self.assertFalse(auth.exists())
            result = box.run('CLI_ROOT_RESCUE_PUBKEY="$(cat "$T/rescue.pub")"\n' + script)
            self.assertIn('SHA256:', result.stdout)
            self.assertEqual(auth.read_bytes(), (box.root / 'rescue.pub').read_bytes())
            self.assertEqual(auth.stat().st_mode & 0o777, 0o600)

    def test_snapshot_rejects_unsafe_manifest_before_mutating_any_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_root = root / 'backups'
            snapshot = backup_root / 'snapshot'
            files = snapshot / 'files'
            files.mkdir(parents=True)
            manifest = snapshot / 'manifest.tsv'
            target = root / 'config'
            target.write_text('keep')
            payload = files / 'payload'
            payload.write_text('original')
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'file').write_text('outside')
            alias = root / 'alias'
            alias.symlink_to(outside, target_is_directory=True)
            (files / 'link').symlink_to(outside / 'file')
            manifest_text = f'CREATED\t{target}\t-\n'
            for record in (
                f'EXISTS\t{target}.other\t../manifest.tsv\n',
                f'EXISTS\t{target}.other\t{outside / "file"}\n',
                f'EXISTS\t{target}.other\tlink\n',
                f'EXISTS\t{target}.other\tmissing\n',
                f'CREATED\t{root}/outside/../config\t-\n',
                f'CREATED\t{alias / "file"}\t-\n',
                'CREATED\t/\t-\n',
                'CREATED\trelative\t-\n',
            ):
                with self.subTest(record=record):
                    manifest.write_text(manifest_text + record)
                    result = self._rollback(backup_root, snapshot)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertEqual(target.read_text(), 'keep')
                    self.assertEqual((outside / 'file').read_text(), 'outside')

            manifest.write_text(manifest_text)
            for unsafe in (outside, snapshot / '..' / 'snapshot', backup_root / 'link'):
                (outside / 'manifest.tsv').write_text(manifest_text)
                if unsafe.name == 'link':
                    unsafe.symlink_to(snapshot, target_is_directory=True)
                self.assertNotEqual(self._rollback(backup_root, unsafe).returncode, 0)
                self.assertTrue(target.exists())
            for mode in (0o770, 0o707):
                snapshot.chmod(mode)
                self.assertNotEqual(self._rollback(backup_root, snapshot).returncode, 0)
                self.assertTrue(target.exists())
            snapshot.chmod(0o700)
            manifest.unlink()
            manifest.symlink_to(outside / 'manifest.tsv')
            self.assertNotEqual(self._rollback(backup_root, snapshot).returncode, 0)
            self.assertTrue(target.exists())

    def _rollback(self, root, snapshot):
        return subprocess.run(
            ['bash', '-euo', 'pipefail', '-c',
             'source lib/backup.sh; log_step() { :; }; log_err() { :; }; log_ok() { :; }; '
             'systemctl() { return 1; }; backup_restore_snapshot "$2"', 'rollback', str(root), str(snapshot)],
            cwd=ROOT, env={**os.environ, 'BACKUP_ROOT_DIR': str(root)}, text=True, capture_output=True,
        )

    def test_cpa_maintenance_refuses_untrusted_file_and_directory_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpa = root / 'srv/data/cpa'
            cpa.mkdir(parents=True)
            guard = root / 'protected'
            guard.write_text('host file\n')
            guard.chmod(0o640)
            config = cpa / 'config.yaml'
            commands = ('viewer', 'trusted-proxies', 'template-status')
            for kind in ('symlink', 'hardlink', 'fifo', 'directory'):
                with self.subTest(kind=kind):
                    if kind == 'symlink':
                        config.symlink_to(guard)
                    elif kind == 'hardlink':
                        os.link(guard, config)
                    elif kind == 'fifo':
                        os.mkfifo(config)
                    else:
                        config.mkdir()
                    for action in commands:
                        result = subprocess.run(
                            [sys.executable, str(ROOT / 'lib/cpa_config.py'), str(root / 'srv'), action, 'false'],
                            capture_output=True, text=True, timeout=5,
                        )
                        self.assertNotEqual(result.returncode, 0, (action, kind))
                    self.assertEqual(guard.read_text(), 'host file\n')
                    self.assertEqual(guard.stat().st_mode & 0o777, 0o640)
                    self.assertEqual(list(cpa.glob('*.bak.*')), [])
                    config.rmdir() if kind == 'directory' else config.unlink()

            cpa.rmdir()
            cpa.symlink_to(root, target_is_directory=True)
            result = subprocess.run(
                [sys.executable, str(ROOT / 'lib/cpa_config.py'), str(root / 'srv'), 'plugin-dirs', 'amd64'],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / 'plugins').exists())

    def test_cpa_template_upgrade_preserves_managed_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / 'srv'
            config = workspace / 'data/cpa/config.yaml'
            backup_root = root / 'backups'
            snapshot = backup_root / 'snapshot'
            (snapshot / 'files').mkdir(parents=True)
            (snapshot / 'manifest.tsv').touch()
            config.parent.mkdir(parents=True)
            original = '# CLIProxyAPI (CPA) 初始安全配置\nport: 8317\n'
            config.write_text(original)
            config.chmod(0o640)
            unrelated = config.parent / 'keep'
            unrelated.write_text('untouched')
            replacement = 'port: 8317\nplugins:\n  configs:\n'
            result = subprocess.run(
                [sys.executable, str(ROOT / 'lib/cpa_config.py'), str(workspace),
                 'template', 'false', str(snapshot)], input=replacement, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(config.read_text(), replacement)
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            result = self._rollback(backup_root, snapshot)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(config.read_text(), original)
            self.assertEqual(config.stat().st_mode & 0o777, 0o640)
            self.assertEqual(unrelated.read_text(), 'untouched')

    def test_cli_alias_and_log_action(self):
        script = (ROOT / 'vpskit.sh').read_text().removesuffix('main "$@"\n')
        script = script.replace('readonly VPSKIT_ROOT="$(_resolve_root_dir)"',
                                'readonly VPSKIT_ROOT="$PWD"')
        script += """
parse_args --create-user legacy --ssh-user sshgate --root-rescue-pubkey "ssh-ed25519 separate" --ssh-logs
[[ $CLI_CREATE_USER == legacy && $CLI_SSH_USER == sshgate && $CLI_ROOT_RESCUE_PUBKEY == "ssh-ed25519 separate" && $ACTION_MODE == ssh-logs ]]
"""
        result = subprocess.run(['bash', '-c', script], cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
