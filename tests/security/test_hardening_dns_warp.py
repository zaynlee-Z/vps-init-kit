"""Hardening regressions using temporary config files and mocked service commands."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ('lib/common.sh', 'modules/02-base.sh', 'modules/03-docker.sh',
           'modules/07-srv-stacks.sh', 'modules/99-status.sh')
UNITS = ROOT / 'templates/srv/systemd'
DEFAULT_DNS = ['1.1.1.1', '8.8.8.8']


def shell(script, **overrides):
    env = os.environ.copy()
    for key in ('DOCKER_DNS_SERVERS', 'WARP_RESTART_CALENDAR', 'SWAP_THRESHOLD_MB'):
        env.pop(key, None)
    env.update(overrides)
    prelude = '''
source config/defaults.conf
source lib/common.sh
log_info() { :; }
log_ok() { :; }
log_warn() { echo "$*" >&2; }
'''
    run = subprocess.run(['bash', '-euo', 'pipefail', '-c', prelude + script],
                         cwd=ROOT, env=env, capture_output=True, text=True)
    if run.returncode:
        raise AssertionError(run.stderr or run.stdout)
    return run.stdout


class HardeningTests(unittest.TestCase):
    def test_shell_syntax(self):
        for name in SCRIPTS:
            with self.subTest(name=name):
                subprocess.run(['bash', '-n', name], cwd=ROOT, check=True)

    def test_defaults_and_empty_overrides(self):
        script = 'printf "%s\\n" "$SWAP_THRESHOLD_MB" "$DOCKER_DNS_SERVERS" "$WARP_RESTART_CALENDAR"'
        self.assertEqual(shell(script).splitlines(),
                         ['4500', ','.join(DEFAULT_DNS), 'Sun *-*-* 04:30:00'])
        self.assertEqual(shell(script, DOCKER_DNS_SERVERS='', WARP_RESTART_CALENDAR='').splitlines(),
                         ['4500', '', ''])

    def test_docker_dns_merge(self):
        for initial, override, expected, changed in (
            (None, None, DEFAULT_DNS, 'true'),
            ({'dns': []}, ' , 9.9.9.9,\t\n 2001:db8::53,', ['9.9.9.9', '2001:db8::53'], 'true'),
            ({'dns': ['10.0.0.2']}, None, ['10.0.0.2'], 'false'),
            ({}, '', None, 'false'),
            ({'dns': []}, ' , \t', [], 'false'),
        ):
            with self.subTest(initial=initial, override=override), tempfile.TemporaryDirectory() as tmp:
                file = Path(tmp, 'daemon.json')
                if initial is not None:
                    file.write_text(json.dumps(dict(initial, debug=True)))
                settings = {'DOCKER_DNS_SERVERS': override} if override is not None else {}
                output = shell('''
source modules/03-docker.sh
_configure_docker_daemon_json
echo "$DOCKER_DAEMON_DNS_CHANGED"
_configure_docker_daemon_json
echo "$DOCKER_DAEMON_DNS_CHANGED"
''', DOCKER_DAEMON_JSON_FILE=str(file), **settings)
                self.assertEqual(output.splitlines(), [changed, 'false'])
                config = json.loads(file.read_text())
                if expected is None:
                    self.assertNotIn('dns', config)
                else:
                    self.assertEqual(config['dns'], expected)
                if initial is not None:
                    self.assertIs(config['debug'], True)

    def test_docker_log_options_follow_driver(self):
        for driver, options in (
            (None, {'labels': 'app'}), ('json-file', {'max-size': '1m'}), ('local', {'compress': 'false'}),
            ('syslog', {'syslog-address': 'tcp://192.0.2.1:514'}), ('journald', {'tag': '{{.Name}}'}),
            ('fluentd', None),
        ):
            with self.subTest(driver=driver), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp, 'daemon.json')
                data = {} if driver is None else {'log-driver': driver}
                if options is not None:
                    data['log-opts'] = options
                path.write_text(json.dumps(data))
                shell('source modules/03-docker.sh\n_configure_docker_daemon_json\n',
                      DOCKER_DAEMON_JSON_FILE=str(path), DOCKER_LOG_MAX_SIZE='12m', DOCKER_LOG_MAX_FILE='4')
                if driver in (None, 'json-file', 'local'):
                    self.assertEqual(json.loads(path.read_text())['log-opts'],
                                     options | {'max-size': '12m', 'max-file': '4'})
                else:
                    self.assertEqual(json.loads(path.read_text()).get('log-opts'), options)
                self.assertEqual(json.loads(path.read_text())['log-driver'], driver or 'json-file')

    def test_docker_service_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            etc = Path(tmp, 'etc')
            keyrings = etc / 'apt/keyrings'
            keyrings.mkdir(parents=True)
            (keyrings / 'docker.asc').write_text('existing key')
            module = Path(tmp, 'docker.sh')
            module.write_text((ROOT / 'modules/03-docker.sh').read_text().replace('/etc/', f'{etc}/'))
            for changed, reload_ok, expected in (
                ('true', 'true', ['restart docker']),
                ('false', 'true', ['reload docker']),
                ('false', 'false', ['reload docker', 'restart docker']),
            ):
                with self.subTest(changed=changed, reload_ok=reload_ok):
                    output = shell('''
source "$MODULE"
log_step() { :; }
backup_init_session() { :; }
stat() { [[ "$*" == *docker.asc ]] && echo 0:0; }
detect_network() { :; }
apt_install_safe() { :; }
apt_update_safe() { :; }
dpkg() { [[ "$1" == --print-architecture ]] && echo amd64; }
_configure_docker_daemon_json() { DOCKER_DAEMON_DNS_CHANGED="$CHANGED"; }
docker() { if [[ "$1" == ps ]]; then echo container; fi; }
systemctl() { echo "$*"; [[ "$1" != reload || "$RELOAD_OK" == true ]]; }
log_warn() { echo "$*" >> "$WARNINGS"; }
run_module_docker
''', MODULE=str(module), CHANGED=changed, RELOAD_OK=reload_ok, WARNINGS=str(Path(tmp, 'warnings')))
                    self.assertEqual(output.splitlines(), ['enable --now docker', *expected])
                    warnings = Path(tmp, 'warnings')
                    if changed == 'true':
                        self.assertIn('docker restart $(docker ps -q)', warnings.read_text())
                        warnings.unlink()
                    else:
                        self.assertFalse(warnings.exists())

    def test_existing_docker_key_permissions_and_file_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            etc = Path(tmp, 'etc')
            key = etc / 'apt/keyrings/docker.asc'
            key.parent.mkdir(parents=True)
            key.write_text('existing key')
            key.chmod(0o600)
            module = Path(tmp, 'docker.sh')
            module.write_text((ROOT / 'modules/03-docker.sh').read_text().replace('/etc/', f'{etc}/'))
            script = '''
source "$MODULE"
log_step() { :; }; log_err() { echo "$*"; }
backup_init_session() { :; }; detect_network() { :; }
apt_install_safe() { :; }; apt_update_safe() { :; }
curl() { echo "unexpected download"; return 1; }
dpkg() { [[ "$1" == --print-architecture ]] && echo amd64; }
stat() { echo "$KEY_OWNER"; }
docker() { :; }; systemctl() { :; }
_configure_docker_daemon_json() { DOCKER_DAEMON_DNS_CHANGED=false; }
if run_module_docker; then echo SUCCESS; else echo REJECTED; fi
'''
            self.assertIn('SUCCESS', shell(script, MODULE=str(module), KEY_OWNER='0:0'))
            self.assertEqual(key.stat().st_mode & 0o777, 0o644)
            self.assertIn('REJECTED', shell(script, MODULE=str(module), KEY_OWNER='1000:0'))
            target = Path(tmp, 'key')
            key.rename(target)
            target.chmod(0o600)
            key.symlink_to(target)
            output = shell(script, MODULE=str(module), KEY_OWNER='0:0')
            self.assertIn('REJECTED', output)
            self.assertNotIn('unexpected download', output)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            key.unlink()
            os.mkfifo(key)
            self.assertIn('REJECTED', shell(script, MODULE=str(module), KEY_OWNER='0:0'))

    def test_bbr_can_be_disabled(self):
        script = '''
source modules/02-base.sh
log_info() { echo "$*"; }
modprobe() { echo "$*" >> "$CALLS"; }
sysctl() { echo "$*" >> "$CALLS"; echo bbr; }
write_file_idempotent() { cat > "$CONFIG"; }
_configure_sysctl_bbr
'''
        with tempfile.TemporaryDirectory() as tmp:
            calls, config = Path(tmp, 'calls'), Path(tmp, 'sysctl.conf')
            output = shell(script, ENABLE_BBR='false', CALLS=str(calls), CONFIG=str(config))
            self.assertIn('ENABLE_BBR=false', output)
            self.assertFalse(calls.exists())
            self.assertFalse(config.exists())
            shell(script, ENABLE_BBR='true', CALLS=str(calls), CONFIG=str(config))
            self.assertIn('tcp_bbr\n--system\n', calls.read_text())
            self.assertIn('net.ipv4.tcp_congestion_control = bbr', config.read_text())

    def test_hostname_mapping(self):
        cases = (
            ('# 127.0.0.8 node\n127.0.0.1 localhost node-old # node', 'node', True),
            ('127.0.0.1 localhost\n', 'node', True),
            ('', 'node', True),
            ('192.0.2.1 alias node # mapped', 'node', False),
            ('', 'localhost', False),
            ('', 'two words', False),
        )
        for original, name, append in cases:
            with self.subTest(original=original, name=name), tempfile.TemporaryDirectory() as tmp:
                file = Path(tmp, 'hosts')
                file.write_text(original)
                backups = shell('''
source modules/02-base.sh
backup_register_target() { echo "$1"; }
_ensure_hosts_hostname
_ensure_hosts_hostname
''', HOSTS_FILE=str(file), HOSTNAME_OVERRIDE=name)
                expected = original
                if append:
                    if original and not original.endswith('\n'):
                        expected += '\n'
                    expected += f'127.0.1.1 {name}\n'
                self.assertEqual(file.read_text(), expected)
                self.assertEqual(backups.splitlines(), [str(file)] if append else [])

    def test_warp_compose_and_units(self):
        compose = (ROOT / 'templates/srv/stacks/08-warp/compose.yaml').read_text().splitlines()
        self.assertIn('    mem_limit: 512m', compose)
        self.assertIn('    mem_reservation: 128m', compose)
        service = (UNITS / 'vpskit-warp-restart.service').read_text()
        for directive in ('Type=oneshot', '--filter name=^/warp$', '--filter status=running',
                          'docker restart warp'):
            self.assertIn(directive, service)
        timer = (UNITS / 'vpskit-warp-restart.timer').read_text().splitlines()
        for directive in ('OnCalendar=__WARP_RESTART_CALENDAR__', 'RandomizedDelaySec=10m',
                          'Persistent=false', 'WantedBy=timers.target'):
            self.assertIn(directive, timer)

    def test_timer_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = shell('''
source <(sed "s#/etc/systemd/system/#$UNIT_DIR/#g" modules/07-srv-stacks.sh)
VPSKIT_ROOT="$PWD"
systemctl() { echo "$*"; }
write_file_idempotent() { cat > "$1"; }
backup_register_target() { :; }
_setup_warp_maintenance_timer
grep -qxF 'OnCalendar=Mon *-*-* 01:00:00' "$UNIT_DIR/vpskit-warp-restart.timer"
cmp "$UNIT_DIR/vpskit-warp-restart.service" templates/srv/systemd/vpskit-warp-restart.service
unset WARP_RESTART_CALENDAR
_setup_warp_maintenance_timer
[[ -f "$UNIT_DIR/vpskit-warp-restart.timer" ]]
WARP_RESTART_CALENDAR=""
_setup_warp_maintenance_timer
[[ ! -e "$UNIT_DIR/vpskit-warp-restart.timer" && ! -e "$UNIT_DIR/vpskit-warp-restart.service" ]]
_setup_warp_maintenance_timer
''', UNIT_DIR=tmp, WARP_RESTART_CALENDAR='Mon *-*-* 01:00:00')
            self.assertEqual(output.splitlines(), ['daemon-reload', 'enable --now vpskit-warp-restart.timer',
                                                   'disable --now vpskit-warp-restart.timer vpskit-warp-restart.service',
                                                   'daemon-reload'])

    def test_warp_disabled_audit_checks_without_running_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = shell('''
source <(sed "s#/etc/systemd/system/#$UNIT_DIR/#g" modules/99-status.sh)
_audit_pass() { echo "PASS $*"; }; _audit_warn() { :; }; _audit_fail() { echo "FAIL $*"; }
_tailscale_corp_dns() { return 1; }
docker() { :; }
systemctl() { return 1; }
_audit_dns_hostname_warp
touch "$UNIT_DIR/vpskit-warp-restart.service"
_audit_dns_hostname_warp
''', UNIT_DIR=tmp, WARP_RESTART_CALENDAR='')
            self.assertIn('PASS WARP 维护定时器已按配置停用', output)
            self.assertIn('FAIL WARP_RESTART_CALENDAR 为空', output)

    def test_tailscale_guidance(self):
        stacks = (ROOT / 'modules/07-srv-stacks.sh').read_text()
        self.assertIn('tailscale up --accept-dns=false', stacks)
        self.assertNotRegex(stacks, r'\btailscale up\b(?! --accept-dns=false\b)')

    def test_dashboard_sums_active_fail2ban_jails(self):
        output = shell(r'''
source modules/99-status.sh
log_step() { :; }
detect_os() { OS_ID=debian OS_VERSION_ID=13 OS_CODENAME=trixie CPU_ARCH=x86_64; }
detect_virt() { VIRT_TYPE=kvm; }
detect_ssh_state() { CURRENT_SSH_PORT=22222; }
detect_network() { :; }
_ssh_isolation_status() { :; }
edge_status_summary_line() { :; }
systemctl() { [[ "$*" == 'is-active --quiet fail2ban' ]]; }
ufw() { return 1; }
fail2ban-client() {
    local count=0
    case "$2" in
        npmplus-scan) return 1 ;;
        sshd-intrusion|ufw-trap-scan|ufw-udp-scan|npmplus-slow-scan|vpskit-recidive)
            if [[ "$WITH_BANS" == yes ]]; then count=2; fi ;;
    esac
    printf '   |- Currently banned:\t%s\n' "$count"
}
WITH_BANS=yes run_module_status
WITH_BANS=no run_module_status
''')
        with_bans, without_bans = [line for line in output.splitlines() if 'Fail2ban 防护' in line]
        self.assertIn('总封禁=10 (11个Jail在线)', with_bans)
        for jail in ('sshd-intrusion', 'ufw-trap-scan', 'ufw-udp-scan', 'npmplus-slow-scan', 'vpskit-recidive'):
            self.assertIn(f'{jail}=2', with_bans)
        self.assertNotIn('sshd=', with_bans)
        self.assertNotIn('npmplus-scan=', with_bans)
        self.assertTrue(without_bans.endswith('总封禁=0 (11个Jail在线)'))

    def test_security_audit_reports_auto_blacklist_timer_for_managed_edge(self):
        for managed, timer_active, expected in (
            ('yes', 'yes', '准实时双轨自动黑名单定时器 (vpskit-blacklist-auto.timer) 已启用'),
            ('yes', 'no', '自动黑名单定时器 (vpskit-blacklist-auto.timer) 未启用'),
            ('no', 'no', None),
        ):
            with self.subTest(managed=managed, timer_active=timer_active):
                output = shell(r'''
source <(sed 's#"/srv/ops/ports.env"#/dev/null#g' modules/99-status.sh)
require_root() { :; }
log_step() { :; }
detect_os() { :; }
detect_virt() { :; }
detect_ssh_state() { CURRENT_SSH_PORT=22222; }
_audit_ssh_isolation() { :; }
_audit_docker_user() { :; }
_audit_directory_kernel_security() { :; }
_audit_dns_hostname_warp() { :; }
edge_managed() { [[ "$MANAGED" == yes ]]; }
edge_cli() { [[ "$*" == --edge-audit ]]; }
systemctl() { [[ "$*" == 'is-active --quiet vpskit-blacklist-auto.timer' && "$TIMER_ACTIVE" == yes ]]; }
sshd() { echo 'passwordauthentication no'; }
ufw() { echo 'Status: active'; }
ss() { :; }
run_module_security_audit
''', MANAGED=managed, TIMER_ACTIVE=timer_active)
                if expected is None:
                    self.assertNotIn('vpskit-blacklist-auto.timer', output)
                else:
                    result = 'PASS' if timer_active == 'yes' else 'WARN'
                    self.assertRegex(output, rf'\[{result}\][^\n]*{re.escape(expected)}')

    def test_audit_cli_exit_status_and_menu_continuation(self):
        script = r'''
source <(sed -e 's#readonly VPSKIT_ROOT=.*#readonly VPSKIT_ROOT="$PWD"#' -e '$d' vpskit.sh)
source <(sed 's#"/srv/ops/ports.env"#/dev/null#g' modules/99-status.sh)
require_root() { :; }
log_step() { :; }
detect_os() { :; }
detect_virt() { :; }
run_all_detections() { :; }
detect_ssh_state() { CURRENT_SSH_PORT=22222; }
_audit_ssh_isolation() { :; }
_audit_directory_kernel_security() { _audit_warn 'fixture warning'; }
_audit_dns_hostname_warp() { :; }
_audit_docker_user() { :; }
edge_managed() { return 1; }
systemctl() { return 1; }
sshd() { echo "passwordauthentication $SSH_PASSWORD"; }
ufw() { echo 'Status: active'; }
ss() { :; }
if [[ "$1" == menu ]]; then
    ui_screen_header() { :; }
    prompt_input() { read -r "$3"; }
    status_and_audit_menu <<< $'2\n0'
    echo menu-returned
else
    main "$@"
fi
'''
        for args, password, status in (
            (['--audit'], 'no', 0), (['--audit'], 'yes', 1),
            (['--module', 'audit'], 'yes', 1), (['menu'], 'yes', 0),
        ):
            with self.subTest(args=args, password=password):
                result = subprocess.run(['bash', '-c', script, 'audit-fixture', *args], cwd=ROOT, text=True,
                                        capture_output=True, env=dict(os.environ, SSH_PASSWORD=password))
                self.assertEqual(result.returncode, status, result.stderr + result.stdout)
                self.assertIn(f"FAIL={int(password == 'yes')}", result.stdout)
                self.assertNotIn('异常退出', result.stderr)
                if args == ['menu']:
                    self.assertIn('menu-returned', result.stdout)

    def test_container_dns_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'hosts').write_text('127.0.1.1 node\n')
            (root / 'daemon.json').write_text(json.dumps({'dns': DEFAULT_DNS}))
            (root / 'warp').write_text('nameserver 100.100.100.100\n')
            (root / 'app').write_text('nameserver 127.0.0.11\n# ExtServers: [host(100.100.100.100)]\n')
            (root / 'other').write_text('nameserver 100.100.100.1000\n')
            def audit(corp_dns):
                return shell('''
source modules/02-base.sh
source modules/99-status.sh
_audit_pass() { echo "PASS $*"; }
_audit_fail() { echo "FAIL $*"; }
_audit_warn() { echo "WARN $*"; }
_tailscale_corp_dns() { echo "$PREF"; }
docker() {
    case "$1 $3" in
        "ps {{.Names}}") printf '%s\\n' warp app other ;;
        "inspect {{.ResolvConfPath}}") echo "$DIR/$4" ;;
        "inspect {{.HostConfig.Memory}}") echo 536870912 ;;
        *) return 1 ;;
    esac
}
systemctl() { return 0; }
_audit_dns_hostname_warp
''', PREF=corp_dns, DIR=tmp, HOSTS_FILE=str(root / 'hosts'), HOSTNAME_OVERRIDE='node',
                             DOCKER_DAEMON_JSON_FILE=str(root / 'daemon.json'))
            self.assertRegex(audit('false'), r'FAIL .*sudo docker restart warp app\n')
            for pref in ('true', ''):
                self.assertRegex(audit(pref), r'WARN .*warp app .*100\.100\.100\.100')
            for name in ('app', 'warp'):
                (root / name).write_text('nameserver 1.1.1.1\n')
            clean = audit('false')
            self.assertRegex(clean, r'PASS .*100\.100\.100\.100')
            self.assertIn('PASS warp 内存上限为 512 MiB', clean)
            self.assertIn('PASS vpskit-warp-restart.timer', clean)
            (root / 'app').unlink()
            partial = audit('false')
            self.assertIn('WARN 无法读取以下容器的 ResolvConfPath: app', partial)
            self.assertNotRegex(partial, r'PASS .*100\.100\.100\.100')
