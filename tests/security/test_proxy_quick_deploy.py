"""Offline proxy regressions: private temporary roots, mocked hosts, loopback API.

The HTTP fixture models alireza0/s-ui v1.6.11's form API, including its
deliberately incomplete client list. No Docker daemon or internet is needed.
"""
from contextlib import closing, contextmanager
import copy
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import stat
import subprocess
import runpy
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
import edge_runtime as runtime
import guard_engine as guard
import host_manifest as host
import proxy_runtime as proxy

SECRET_FIELDS = ("sui_admin_password", "reality_uuid", "reality_private_key")
PRIVATE_KEY, PUBLIC_KEY = "A" * 43, "B" * 43
TOKEN = "offline-komari-secret-do-not-print"


class _PipeSocket:
    """Socket interface for actual HTTP bytes over two anonymous local pipes."""
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    def sendall(self, data):
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(self.writer, remaining):]

    def makefile(self, mode, buffering=-1):
        return os.fdopen(os.dup(self.reader if "r" in mode else self.writer), mode, buffering)

    def close(self):
        pass  # The fixture owns descriptors across separate HTTP connections.


def _pipe_http_connect(connection):
    """Retain HTTP framing/cookies when a sandbox forbids even local sockets."""
    if connection.host != "127.0.0.1" or connection.port != 18080:
        raise AssertionError("unexpected HTTP destination")
    writer, reader = map(int, os.environ["VPSKIT_TEST_HTTP_FDS"].split(","))
    connection.sock = _PipeSocket(reader, writer)


def _http_fds():
    return tuple(map(int, os.environ.get("VPSKIT_TEST_HTTP_FDS", "").split(","))) if os.environ.get("VPSKIT_TEST_HTTP_FDS") else ()


def runtime_cli():
    """Subprocess entry for the real runtime, with only its transport adapted."""
    sys.argv[0] = str(ROOT / "lib/proxy_runtime.py")
    if os.environ.get("VPSKIT_TEST_HTTP_FDS"):
        with mock.patch.object(http.client.HTTPConnection, "connect", _pipe_http_connect):
            runpy.run_path(sys.argv[0], run_name="__main__")
    else:
        runpy.run_path(sys.argv[0], run_name="__main__")


def create_sui_db(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE settings (name TEXT PRIMARY KEY)")
        db.execute("INSERT INTO settings VALUES ('offline fixture')")


class ProxySandbox(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="proxy-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        # Runtime CLI inventory must never consult the real host's sockets.
        self.file("bin/ss", "#!/bin/sh\nexit 0\n", 0o700)
        self.release = self.file("os-release", "ID=debian\nVERSION_ID=13\n")
        self.plan = proxy.parse_config(overrides={
            "ssh_allowlist": "198.51.100.7,2001:db8:1::7/64",
            "reality_allowlist": "any",
        })

    def file(self, relative, text, mode=0o600):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        return path

    def env(self, **extra):
        return {"PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT / "lib"),
                "VPSKIT_HOST_ROOT": str(self.root), "T": str(self.root),
                "TMPDIR": str(self.root), "VPSKIT_LOG_FILE": str(self.root / "vpskit.log"),
                "OS_RELEASE_FILE": str(self.release),
                "KOMARI_UNIT_FILE": str(self.root / "komari-agent.service"),
                "KOMARI_AGENT_BIN": str(self.root / "opt/komari/agent"),
                "VPSKIT_TEST_HTTP_FDS": os.environ.get("VPSKIT_TEST_HTTP_FDS", ""), **extra}

    def cli(self, command, *args, ok=True):
        result = subprocess.run(
            [sys.executable, "-B", "-c",
             "from tests.security.test_proxy_quick_deploy import runtime_cli; runtime_cli()", command,
             "--root", str(self.root), *map(str, args)], env=self.env(), cwd=ROOT,
            capture_output=True, text=True, timeout=30, pass_fds=_http_fds())
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr + result.stdout)
        return result

    def shell(self, code, *, ok=True, stdin="", **env):
        # Load actual CLI dispatch, but never source a developer's local secrets.
        entry = (ROOT / "vpskit.sh").read_text()
        entry = entry.replace('readonly VPSKIT_ROOT="$(_resolve_root_dir)"',
                              "readonly VPSKIT_ROOT=" + shlex.quote(str(ROOT)))
        entry = entry.replace('if [[ -f "${VPSKIT_ROOT}/config/local.conf" ]]; then',
                              "if false; then")
        entry = entry.rsplit('\nmain "$@"', 1)[0]
        prelude = r'''
trap - ERR
require_root() { :; }
blocked() { printf 'UNMOCKED HOST COMMAND: %s\n' "$*" >&2; return 97; }
systemctl() { blocked systemctl "$@"; }
docker() { blocked docker "$@"; }
ufw() { blocked ufw "$@"; }
ss() { :; }
ip() { :; }
curl() { blocked curl "$@"; }
wget() { blocked wget "$@"; }
apt-get() { blocked apt-get "$@"; }
dnf() { blocked dnf "$@"; }
chown() { :; }
install() {
    local -a args=()
    while (( $# )); do
        case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac
    done
    command install "${args[@]}"
}
record() { printf '%s\n' "$*" >> "$T/calls"; }
firewall_detect_caller_ip() { printf '%s\n' "${CALLER_IP:-198.51.100.7}"; }
'''
        result = subprocess.run(["bash", "-c", entry + prelude + code], cwd=ROOT,
                                env=self.env(**env), input=stdin, text=True,
                                capture_output=True, timeout=45, pass_fds=_http_fds())
        self.assertEqual(result.returncode == 0, ok, result.stderr + result.stdout)
        self.assertNotIn("UNMOCKED HOST COMMAND", result.stderr + result.stdout)
        return result

    def ensure(self, *, keys=True):
        with mock.patch.object(proxy, "_run", return_value=b""), \
                mock.patch.object(proxy, "_x25519", return_value=(PRIVATE_KEY, PUBLIC_KEY)):
            proxy.ensure_instance(self.root, self.plan, gen_keys=keys)
        return self.state()

    def state(self):
        return json.loads((self.root / proxy.STATE / "instance.json").read_text())

    def assert_no_secrets(self, output, state=None):
        for value in [TOKEN, *((state or {}).get(k, "") for k in SECRET_FIELDS)]:
            if value:
                self.assertNotIn(value, output)

    def calls(self):
        path = self.root / "calls"
        return path.read_text().splitlines() if path.exists() else []


class ConfigTests(ProxySandbox):
    def test_example_defaults_and_secret_free_plan(self):
        result = self.cli("parse-config", "--config", proxy.TEMPLATES / "proxy.conf.example")
        plan = json.loads(result.stdout)
        self.assertEqual(plan, proxy.parse_config(proxy.TEMPLATES / "proxy.conf.example"))
        self.assertEqual((plan["swap_mb"], plan["port_min"], plan["port_max"]), (1024, 10000, 60000))
        self.assertEqual(plan["sui_image"], "docker.io/alireza7/s-ui:v1.6.11")
        self.assertEqual(plan["ssh_user"], "sshgate")
        self.assertTrue(plan["komari_disable_web_ssh"])
        self.assertFalse(plan["komari_ignore_cert"])
        self.assertFalse(plan["komari_token_provided"])
        self.assertFalse(plan["reality_any"])
        self.assertEqual(plan["warnings"], [])
        self.assertTrue(all(plan[k] == [] for k in
                            ("ssh_allowlist", "sui_admin_allowlist", "reality_allowlist")))
        for key in (*SECRET_FIELDS, "komari_token"):
            self.assertNotIn(key, plan)

    def test_swap_accepts_only_supported_1g_or_2g_values(self):
        for value in (1024, 2048, "1024", "2048"):
            with self.subTest(value=value):
                self.assertEqual(proxy.parse_config(overrides={"swap_mb": value})["swap_mb"], int(value))
        for value in (0, 512, 1536, 4096):
            with self.subTest(value=value), self.assertRaisesRegex(
                    ValueError, r"swap_mb only supports 1024 \(1G\) or 2048 \(2G\)"):
                proxy.parse_config(overrides={"swap_mb": value})

    def test_shared_config_rejects_secrets_and_shell_syntax_without_execution(self):
        for key in ("KOMARI_TOKEN", "SUI_ADMIN_PASSWORD", "REALITY_PRIVATE_KEY",
                    "PROXY_KOMARI_TOKEN", "PROXY_REALITY_UUID"):
            with self.subTest(key=key):
                path = self.file("proxy.conf", f'{key}="never-public"\n')
                with self.assertRaisesRegex(ValueError, "secret or unknown"):
                    proxy.parse_config(path)
        for value in ("$(touch sentinel)", "`touch sentinel`", "a;b", "a|b", "a&b",
                      "a<b", "a>b", "a\\b"):
            with self.subTest(value=value):
                path = self.file("proxy.conf", f'PROXY_NODE_REMARK="{value}"\n')
                with self.assertRaises(ValueError):
                    proxy.parse_config(path)
        for text in ('source other.conf\n', 'PROXY_SWAP_MB="512"\nPROXY_SWAP_MB="1"\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                proxy.parse_config(self.file("proxy.conf", text))
        self.assertFalse((self.root / "sentinel").exists())

    def test_interactive_init_config_writes_only_supported_swap_choices(self):
        for choice, expected in (("1", "1024"), ("2G", "2048")):
            with self.subTest(choice=choice):
                result = self.shell(r'''
NON_INTERACTIVE=false
SWAP_CHOICE=''' + choice + r'''
prompt_confirm() { return 0; }
prompt_input() {
    local answer=''
    case "$1" in
        防火墙*) answer=host-ufw ;;
        Swap*) answer="$SWAP_CHOICE" ;;
    esac
    printf -v "$3" '%s' "$answer"
}
                _proxy_init_config "$T/etc/vpskit/proxy/config-$SWAP_CHOICE.conf"
''')
                self.assertIn(f'PROXY_SWAP_MB="{expected}"',
                              (self.root / f"etc/vpskit/proxy/config-{choice}.conf").read_text())

        result = self.shell(r'''
NON_INTERACTIVE=false
prompt_confirm() { return 0; }
prompt_input() {
    local answer=''
    case "$1" in
        防火墙*) answer=host-ufw ;;
        Swap*) answer=512 ;;
    esac
    printf -v "$3" '%s' "$answer"
}
_proxy_init_config "$T/etc/vpskit/proxy/invalid.conf"
''', ok=False)
        self.assertFalse((self.root / "etc/vpskit/proxy/invalid.conf").exists())

    def test_proxy_helpers_report_memory_and_preview_guard_mode(self):
        result = self.shell(r'''
VPSKIT_PROXY_RAM_MB=512
[[ "$(_proxy_host_ram_mb)" == 512 ]]
plan="$T/plan.json"
python3 - "$plan" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
    "firewall_mode": "host-ufw", "swap_mb": 1024,
    "sui_image": "docker.io/alireza7/s-ui:v1.6.11", "komari_endpoint": "",
    "ssh_allowlist": [], "sui_admin_allowlist": [], "reality_allowlist": [],
    "caller_covered": False,
}))
PY
_proxy_preview 198.51.100.7 deploy false < "$plan"
_proxy_preview 198.51.100.7 deploy true < "$plan"
''')
        self.assertIn("独立 Host-Guard（含 Fail2ban）：跳过（最低配模式）", result.stdout)
        self.assertIn("独立 Host-Guard（含 Fail2ban）：启用", result.stdout)
        skipped = result.stdout.split("独立 Host-Guard（含 Fail2ban）：启用", 1)[0]
        self.assertIn("排除组件：NPMplus、Shield、CPA、Fail2ban、CrowdSec", skipped)
        self.assertIn("排除组件：NPMplus、Shield、CPA、CrowdSec", result.stdout.split("独立 Host-Guard（含 Fail2ban）：启用", 1)[1])

    def test_interactive_apply_uses_selected_swap_and_enables_guard_in_one_shot(self):
        result = self.shell(r'''
NON_INTERACTIVE=false
OS_TIER=1
VPSKIT_PROXY_RAM_MB=1024
CLI_PROXY_SKIP_SNI_CHECK=true
host_profile() { printf 'uninitialized\n'; }
cap_enabled() { return 1; }
vpskit_load_capabilities() { :; }
run_all_detections() { CURRENT_SSH_PORTS=(22); }
backup_init_session() { :; }
backup_register_target() { :; }
run_module_clean() { record clean; }
run_module_base() { [[ "$SWAP_SIZE_MB:$CLI_SWAP_MB" == 2048:2048 ]] || return 1; record base-2048; }
run_module_docker() { record docker; }
_proxy_security() { record security; }
_proxy_firewall() { record firewall; }
_proxy_deploy_sui() { record sui; }
_proxy_komari() { :; }
_proxy_mark() { :; }
_proxy_check_existing_panel() { :; }
_proxy_ssh_signature() { printf signature; }
_proxy_backup() { record backup; }
_proxy_wait_sui() { :; }
proxy_verify_and_report() { record verify; }
_host_manifest() { record manifest; mkdir -p "$T/etc/vpskit"; : > "$T/etc/vpskit/host.json"; }
_proxy_enable_guard() { record guard; }
firewall_detect_caller_ip() { printf '198.51.100.7'; }
prompt_input() {
    local answer=''
    case "$1" in
        Swap*) answer=2 ;;
        部署模式*) answer=1 ;;
        SSH*) answer=198.51.100.7 ;;
        REALITY*) answer=any ;;
    esac
    printf -v "$3" '%s' "$answer"
}
prompt_confirm() { return 0; }
prompt_confirm_yes() { return 0; }
proxy_profile_apply
''')
        self.assertIn("检测到主机物理内存：1024 MB", result.stdout)
        self.assertIn("1C1G 及以上）可按需开启独立 Host-Guard", result.stdout)
        self.assertIn("base-2048", self.calls())
        self.assertIn("guard", self.calls())

    def test_management_allowlists_reject_every_form_of_world_access(self):
        for field in ("ssh_allowlist", "sui_admin_allowlist"):
            for value in ("0.0.0.0/0", "::/0", "0.0.0.0/1,128.0.0.0/1", "::/1,8000::/1",
                          "0.0.0.0/2,64.0.0.0/2,128.0.0.0/1", "any", "fe80::1%eth0"):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    proxy.parse_config(overrides={field: value})

    def test_dual_stack_normalization_deduplication_and_panel_fallback(self):
        sources = "198.51.100.7,198.51.100.9/24 2001:0db8::7,2001:db8:1::1234/64,198.51.100.7"
        plan = proxy.parse_config(overrides={"ssh_allowlist": sources})
        expected = ["198.51.100.7/32", "198.51.100.0/24", "2001:db8::7/128", "2001:db8:1::/64"]
        self.assertEqual(plan["ssh_allowlist"], expected)
        self.assertEqual(plan["sui_admin_allowlist"], [])
        self.assertIs(plan["sui_admin_inherit_ssh"], False)
        inherited = proxy.parse_config(overrides={"ssh_allowlist": sources,
                                                  "sui_admin_allowlist": "SaMe-As-SsH"})
        self.assertIs(inherited["sui_admin_inherit_ssh"], True)
        self.assertEqual(inherited["sui_admin_allowlist"], expected)
        self.plan = inherited
        saved = self.ensure()["config"]
        updated = proxy.parse_config(saved=saved, overrides={"ssh_allowlist": "203.0.113.5"})
        self.assertIs(updated["sui_admin_inherit_ssh"], True)
        self.assertEqual(updated["sui_admin_allowlist"], ["203.0.113.5/32"])
        explicit = proxy.parse_config(overrides={"ssh_allowlist": sources,
                                                "sui_admin_allowlist": "203.0.113.8"})
        self.assertEqual(explicit["sui_admin_allowlist"], ["203.0.113.8/32"])

    def test_reality_requires_explicit_any_and_warns(self):
        plan = proxy.parse_config(overrides={"reality_allowlist": "203.0.113.9,2001:db8::9/64"})
        self.assertEqual(plan["reality_allowlist"], ["203.0.113.9/32", "2001:db8::/64"])
        self.assertFalse(plan["reality_any"])
        self.assertEqual(plan["warnings"], [])
        self.assertEqual(self.plan["reality_allowlist"], ["any"])
        self.assertTrue(self.plan["reality_any"])
        self.assertTrue(self.plan["warnings"])
        for value in ("0.0.0.0/0", "::/0", "any,203.0.113.9"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                proxy.parse_config(overrides={"reality_allowlist": value})

    def test_latest_root_invalid_ports_and_endpoint_credentials_rejected(self):
        for overrides in ({"sui_image": "docker.io/alireza7/s-ui:latest"}, {"ssh_user": "root"},
                          {"port_min": "60000", "port_max": "10000"}, {"port_max": "65536"},
                          {"komari_endpoint": "https://user:secret@example.test"},
                          {"komari_endpoint": "https://example.test?token=secret"}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                proxy.parse_config(overrides=overrides)

    def test_secret_file_directly_under_tmp_requires_0600_and_stays_separate(self):
        with tempfile.NamedTemporaryFile(dir="/tmp", prefix="proxy-secrets-", mode="w") as stream:
            secret = Path(stream.name)
            stream.write(f'KOMARI_TOKEN="{TOKEN}"\n')
            stream.flush()
            secret.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "0600"):
                proxy.parse_config(secrets_file=secret)
            secret.chmod(0o600)
            plan = proxy.parse_config(secrets_file=secret)
            self.assertTrue(plan["komari_token_provided"])
            self.assert_no_secrets(json.dumps(plan))
            secret.write_text('KOMARI_TOKEN="token"\nSUI_ADMIN_PASSWORD="bad"\n')
            with self.assertRaises(ValueError):
                proxy.parse_config(secrets_file=secret)

    def test_caller_coverage_includes_only_allowlist_and_rescue_networks(self):
        for caller, expected in (("198.51.100.7", True), ("2001:db8:1::99", True),
                                 ("100.64.0.9", True), ("fd7a:115c:a1e0::9", True),
                                 ("127.3.2.1", True), ("::1", True),
                                 ("203.0.113.4", False), ("2001:db8:2::1", False), (None, False)):
            with self.subTest(caller=caller):
                plan = proxy.parse_config(saved=self.plan, caller_ip=caller)
                self.assertIs(plan["caller_covered"], expected)


class InstanceTests(ProxySandbox):
    def test_random_allocation_avoids_all_port_inventories(self):
        self.file("srv/ops/ports.env", "EXISTING_PORT=10001\n")
        self.file("etc/ssh/sshd_config.d/custom.conf", "Port 10002\nPort=10003\n")
        raw = b"tcp LISTEN 0 128 0.0.0.0:10004 0.0.0.0:*\n"
        with mock.patch.object(proxy, "_run", return_value=raw), \
                mock.patch.object(proxy.secrets, "randbelow", return_value=0) as random:
            occupied = proxy.used_ports(self.root, ["10000,10005"])
            proxy.ensure_instance(self.root, self.plan, extra_ports=["10000,10005"])
        self.assertTrue({22, 41641, 2096, *range(10000, 10006)} <= occupied)
        self.assertEqual(random.call_count, 1)
        state = self.state()
        self.assertEqual((state["sui_panel_port"], state["reality_port"]), (10006, 18475))
        self.assertTrue(all(10000 <= state[k] <= 60000 and state[k] not in occupied for k in proxy.PORTS))

    def test_occupied_default_reality_port_falls_back_to_random(self):
        self.file("srv/ops/ports.env", "EXISTING_PORT=10001\n")
        self.file("etc/ssh/sshd_config.d/custom.conf", "Port 10002\nPort=10003\n")
        raw = b"tcp LISTEN 0 128 0.0.0.0:10004 0.0.0.0:*\n"
        extra = ["10000,10005,18475"]
        with mock.patch.object(proxy, "_run", return_value=raw), \
                mock.patch.object(proxy.secrets, "randbelow", return_value=0) as random:
            occupied = proxy.used_ports(self.root, extra)
            proxy.ensure_instance(self.root, self.plan, extra_ports=extra)
        state = self.state()
        self.assertEqual(random.call_count, 2)
        self.assertEqual((state["reality_port"], state["sui_panel_port"]), (10006, 10007))
        self.assertTrue(all(state[k] not in occupied for k in proxy.PORTS))

    def test_set_reality_port_python_and_cli_validation(self):
        original = self.ensure()
        path = self.root / proxy.STATE / "instance.json"
        raw = path.read_bytes()
        with mock.patch.object(proxy, "used_ports", return_value={28444}):
            self.assertTrue(proxy.set_reality_port(self.root, 28443, check_only=True)["changed"])
            self.assertEqual(path.read_bytes(), raw)
            for port in (9999, 60001, original["sui_panel_port"], 28444):
                with self.subTest(api="python", port=port), self.assertRaises(ValueError):
                    proxy.set_reality_port(self.root, port)
            self.assertFalse(proxy.set_reality_port(self.root, original["reality_port"])["changed"])
        self.assertEqual(path.read_bytes(), raw)
        checked = self.cli("set-reality-port", "--port", 28443, "--check-only")
        self.assertTrue(json.loads(checked.stdout)["changed"])
        self.assertEqual(path.read_bytes(), raw)
        for port in (9999, 60001, original["sui_panel_port"], 28444):
            with self.subTest(api="cli", port=port):
                self.cli("set-reality-port", "--port", port, "--used-ports", "28444", ok=False)
                self.assertEqual(path.read_bytes(), raw)
        changed = self.cli("set-reality-port", "--port", 28443)
        self.assertTrue(json.loads(changed.stdout)["changed"])
        self.assertEqual(self.state(), original | {"reality_port": 28443})
        same = self.cli("set-reality-port", "--port", 28443)
        self.assertFalse(json.loads(same.stdout)["changed"])
        with mock.patch.object(proxy, "used_ports", return_value=set()):
            self.assertTrue(proxy.set_reality_port(self.root, 28445)["changed"])
        self.assertEqual(self.state(), original | {"reality_port": 28445})

    def test_cli_instance_reruns_never_regenerate_and_checkpoints_are_idempotent(self):
        first = self.cli("ensure-instance", "--gen-keys", "--mark-step", "clean_base")
        original = self.state()
        self.assert_no_secrets(first.stdout, original)
        self.assertEqual(stat.S_IMODE((self.root / proxy.STATE).stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.root / proxy.STATE / "instance.json").stat().st_mode), 0o600)
        uuid.UUID(original["reality_uuid"])
        for step in ("clean_base", "docker", "docker", "ssh_and_firewall"):
            result = self.cli("ensure-instance", "--gen-keys", "--mark-step", step,
                              "--used-ports", ",".join(str(original[k]) for k in proxy.PORTS))
            self.assert_no_secrets(result.stdout, original)
        after = self.state()
        for key in (*proxy.PORTS, *SECRET_FIELDS, "reality_short_id", "reality_public_key"):
            self.assertEqual(original[key], after[key], key)
        self.assertEqual(after["steps_completed"], ["clean_base", "docker", "ssh_and_firewall"])
        with mock.patch.object(proxy, "used_ports", side_effect=AssertionError("reallocated")), \
                mock.patch.object(proxy, "_x25519", side_effect=AssertionError("regenerated")), \
                mock.patch.object(proxy.secrets, "token_urlsafe", side_effect=AssertionError("new password")), \
                mock.patch.object(proxy.uuid, "uuid4", side_effect=AssertionError("new UUID")):
            proxy.ensure_instance(self.root, self.plan, gen_keys=True)

    def test_insufficient_ports_and_corrupt_state_fail_without_replacement(self):
        plan = proxy.parse_config(overrides={"port_min": "10000", "port_max": "10001"})
        with mock.patch.object(proxy, "_run", return_value=b""), self.assertRaises(ValueError):
            proxy.ensure_instance(self.root, plan, extra_ports=["10000"])
        self.assertFalse((self.root / proxy.STATE / "instance.json").exists())
        original = self.ensure()
        path = self.root / proxy.STATE / "instance.json"
        for changed in ({"sui_panel_port": original["reality_port"]}, {"reality_private_key": "bad"},
                        {"reality_uuid": "bad"}):
            with self.subTest(changed=changed):
                raw = json.dumps(original | changed)
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    proxy.ensure_instance(self.root, self.plan, gen_keys=True)
                self.assertEqual(path.read_text(), raw)


@contextmanager
def official_sui_server():
    """Cookie-authenticated upstream form API with partial Select(client list)."""
    records = {kind: [] for kind in ("tls", "inbounds", "clients")}
    requests, saves, errors = [], [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, obj, *, login=False):
            payload = json.dumps({"success": True, "obj": obj}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            if login:
                self.send_header("Set-Cookie", "session=offline; Path=/app/; HttpOnly")
            self.end_headers()
            self.wfile.write(payload)

        def reject(self, reason):
            errors.append(reason)
            self.send_error(400, reason)

        def do_POST(self):
            requests.append(("POST", self.path))
            if self.headers.get("X-Requested-With") != "XMLHttpRequest":
                return self.reject("missing XMLHttpRequest header")
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.reject("expected a form")
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            if self.path == "/app/api/login":
                if set(form) != {"user", "pass"} or not all(form.values()):
                    return self.reject("invalid login form")
                return self.reply(None, login=True)
            if self.headers.get("Cookie") != "session=offline":
                return self.reject("missing session")
            if self.path == "/app/api/restartSb":
                return self.reply(None)
            if self.path != "/app/api/save" or set(form) != {"object", "action", "data"}:
                return self.reject("unknown POST")
            kind, action = form["object"][0], form["action"][0]
            if kind not in records or action not in ("new", "edit"):
                return self.reject("unexpected edit or object")
            data = json.loads(form["data"][0])
            if action == "edit":
                matches = [i for i, row in enumerate(records[kind]) if row["id"] == data.get("id")]
                if kind != "inbounds" or len(matches) != 1:
                    return self.reject("invalid edit")
                records[kind][matches[0]] = data
            else:
                data["id"] = len(records[kind]) + 1
                records[kind].append(data)
            saves.append((kind, copy.deepcopy(data)))
            self.reply(data["id"])

        def do_GET(self):
            requests.append(("GET", self.path))
            if self.headers.get("Cookie") != "session=offline":
                return self.reject("missing session")
            url = urlsplit(self.path)
            kind = url.path.removeprefix("/app/api/")
            query = parse_qs(url.query)
            if kind == "keypairs" and query == {"k": ["reality"]}:
                return self.reply(["PrivateKey: " + PRIVATE_KEY, "PublicKey: " + PUBLIC_KEY])
            if kind == "status" and query == {"r": ["sbd"]}:
                return self.reply({"sbd": {"running": True}})
            if kind not in records:
                return self.reject("unknown GET")
            rows = copy.deepcopy(records[kind])
            if kind == "clients":
                if "id" in query:
                    rows = [r for r in rows if r["id"] == int(query["id"][0])]
                else:
                    for row in rows:
                        del row["config"]
            self.reply(rows)

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        # Hardened runners can prohibit socket(), bind(), and socketpair().
        # Serve the SAME HTTP handler through anonymous pipes in that case;
        # urllib still performs real form encoding, headers, response parsing,
        # authentication cookies, and client-detail requests. No test is skipped.
        server_reader, client_writer = os.pipe()
        client_reader, server_writer = os.pipe()
        stopped = threading.Event()

        def serve():
            while not stopped.is_set():
                Handler(_PipeSocket(server_reader, server_writer), ("127.0.0.1", 18080), None)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            with mock.patch.dict(os.environ, {"VPSKIT_TEST_HTTP_FDS": f"{client_writer},{client_reader}"}), \
                    mock.patch.object(http.client.HTTPConnection, "connect", _pipe_http_connect):
                yield "http://127.0.0.1:18080/app/", records, saves, requests, errors
        finally:
            stopped.set()
            os.close(client_writer)
            worker.join(timeout=5)
            for fd in (client_reader, server_reader, server_writer):
                os.close(fd)
    else:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/app/", records, saves, requests, errors
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)


class SuiAPITests(ProxySandbox):
    def test_official_api_provisions_vision_and_is_fully_idempotent_ipv4_and_ipv6(self):
        for address in ("198.51.100.42", "2001:db8::42"):
            with self.subTest(address=address), official_sui_server() as fixture:
                url, rows, saves, requests, errors = fixture
                # Start each host without keys, so the official keypairs endpoint is exercised.
                state_path = self.root / proxy.STATE / "instance.json"
                if state_path.exists():
                    state_path.unlink()
                original = self.ensure(keys=False)
                first = self.cli("provision-sui", "--base-url", url, "--public-host", address)
                state = self.state()
                self.assert_no_secrets(first.stdout, state)
                self.assertTrue(json.loads(first.stdout)["sing_box_running"])
                self.assertEqual([k for k, _ in saves], ["tls", "inbounds", "clients"])
                tls, inbound, client = [rows[k][0] for k in ("tls", "inbounds", "clients")]
                self.assertEqual(tls["server"]["reality"]["private_key"], PRIVATE_KEY)
                self.assertEqual(tls["client"]["reality"]["public_key"], PUBLIC_KEY)
                self.assertEqual(inbound["listen_port"], original["reality_port"])
                self.assertEqual((inbound["type"], inbound["listen"], inbound["tls_id"]), ("vless", "::", tls["id"]))
                self.assertEqual(client["inbounds"], [inbound["id"]])
                self.assertEqual(client["config"]["vless"]["flow"], "xtls-rprx-vision")
                self.assertEqual(client["config"]["vless"]["uuid"], original["reality_uuid"])
                delivery_path = self.root / proxy.STATE / "delivery.json"
                delivery = json.loads(delivery_path.read_text())
                parsed = urlsplit(delivery["vless_uri"])
                self.assertEqual((parsed.scheme, parsed.hostname, parsed.port, parsed.username),
                                 ("vless", address, state["reality_port"], state["reality_uuid"]))
                params = parse_qs(parsed.query)
                self.assertEqual(params["flow"], ["xtls-rprx-vision"])
                self.assertEqual(params["security"], ["reality"])
                self.assertEqual(params["pbk"], [PUBLIC_KEY])
                self.assertEqual(params["sid"], [state["reality_short_id"]])
                self.assertEqual(params["sni"], [self.plan["reality_sni"]])
                if ":" in address:
                    self.assertIn("@[" + address + "]:", delivery["vless_uri"])
                for name in ("delivery.json", "delivery.txt"):
                    self.assertEqual(stat.S_IMODE((self.root / proxy.STATE / name).stat().st_mode), 0o600)
                self.assertIn(delivery["vless_uri"], (self.root / proxy.STATE / "delivery.txt").read_text())
                old_rows = copy.deepcopy(rows)
                second = self.cli("provision-sui", "--base-url", url, "--public-host", address)
                self.assert_no_secrets(second.stdout, state)
                self.assertEqual(len(saves), 3, "repeat provision must issue zero save POSTs")
                self.assertEqual(rows, old_rows)
                self.assertEqual(self.state(), state)
                self.assertEqual(json.loads(delivery_path.read_text()), delivery)
                self.assertIn(("GET", "/app/api/clients?id=1"), requests)
                self.assertEqual(requests.count(("GET", "/app/api/keypairs?k=reality")), 1)
                self.assertEqual(requests.count(("POST", "/app/api/login")), 2)
                self.assertEqual(errors, [])

    def test_reality_port_update_edits_inbound_and_delivery(self):
        original = self.ensure()
        with official_sui_server() as (url, rows, saves, requests, errors):
            proxy.provision_sui(self.root, self.plan, host="198.51.100.1", base_url=url)
            previous = copy.deepcopy(rows)
            self.cli("set-reality-port", "--port", 28443)
            with self.assertRaisesRegex(ValueError, "conflicting S-UI inbounds"):
                proxy.provision_sui(self.root, self.plan, host="198.51.100.1", base_url=url)
            self.assertEqual(rows, previous)
            proxy.provision_sui(self.root, self.plan, host="198.51.100.1", base_url=url,
                                update_reality_port=True)
            self.assertTrue(rows["inbounds"][0]["tag"].startswith("vpskit-"))
            self.assertEqual(rows["inbounds"][0], previous["inbounds"][0] | {"listen_port": 28443})
            self.assertEqual(rows["tls"], previous["tls"])
            self.assertEqual(rows["clients"], previous["clients"])
            self.assertEqual(len(saves), 4)
            self.assertEqual(saves[-1], ("inbounds", rows["inbounds"][0]))
            self.assertIn(("POST", "/app/api/restartSb"), requests)
            for key in (*SECRET_FIELDS, "reality_public_key", "reality_short_id", "sui_panel_port"):
                self.assertEqual(self.state()[key], original[key])
            delivery = json.loads((self.root / proxy.STATE / "delivery.json").read_text())
            self.assertEqual(urlsplit(delivery["vless_uri"]).port, 28443)
            self.assertIn(delivery["vless_uri"], (self.root / proxy.STATE / "delivery.txt").read_text())
            self.assertEqual(errors, [])

    def test_conflicting_existing_client_is_not_overwritten(self):
        self.ensure()
        with official_sui_server() as (url, rows, saves, requests, errors):
            proxy.provision_sui(self.root, self.plan, host="198.51.100.1", base_url=url)
            rows["clients"][0]["config"]["vless"]["uuid"] = str(uuid.uuid4())
            before = copy.deepcopy(rows)
            with self.assertRaisesRegex(ValueError, "conflicting S-UI clients"):
                proxy.provision_sui(self.root, self.plan, base_url=url)
            self.assertEqual(rows, before)
            self.assertEqual(len(saves), 3)
            self.assertEqual(errors, [])

    def test_live_checks_require_matching_tls_inbound_and_client(self):
        self.ensure()
        with official_sui_server() as (url, rows, saves, requests, errors):
            proxy.provision_sui(self.root, self.plan, host="198.51.100.1", base_url=url)
            state = self.state()
            api = proxy.SuiAPI
            with mock.patch.object(proxy, "SuiAPI", side_effect=lambda s, p: api(s, p, base_url=url)), \
                    mock.patch.object(proxy, "_read", side_effect=FileNotFoundError), \
                    mock.patch.object(proxy, "_run", side_effect=FileNotFoundError), \
                    mock.patch.object(proxy.docker_user_audit, "main", side_effect=FileNotFoundError):
                for removed, expected in ((None, (True, True, True)),
                                          ("tls", (False, False, True)),
                                          ("clients", (True, True, False))):
                    with self.subTest(removed=removed):
                        record = rows[removed].pop() if removed else None
                        try:
                            facts = proxy._live_checks(self.plan, state, komari={}, skip_sni_check=True)
                            self.assertIs(facts["sing_box_running"], True)
                            self.assertEqual(tuple(facts[key] for key in ("tls_configured", "inbound_configured",
                                                                         "client_configured")), expected)
                            self.assertEqual(len(rows["inbounds"]), 1)
                        finally:
                            if removed:
                                rows[removed].append(record)
            self.assertEqual(errors, [])


class FirewallTests(ProxySandbox):
    def setUp(self):
        super().setUp()
        self.instance = self.ensure()
        self.rules = proxy.firewall_plan(self.plan, self.instance)
        self.rules_path = self.file("rules.json", json.dumps(self.rules))

    def ufw_fixture(self):
        """Stateful UFW: grants appear only after allow; numeric deletes shift IDs."""
        initial = [
            {"port": 22, "chain": "INPUT", "from": "0.0.0.0/0", "tag": ""},
            {"port": 22, "chain": "INPUT", "from": "::/0", "tag": ""},
            {"port": 22, "chain": "INPUT", "from": "203.0.113.8/32", "tag": "VPSKit Proxy SSH"},
            {"port": 19999, "chain": "ROUTE", "from": "203.0.113.8/32", "tag": "VPSKit Proxy S-UI Panel"},
            {"port": 443, "chain": "INPUT", "from": "0.0.0.0/0", "tag": "unrelated"},
        ]
        self.file("ufw-state.json", json.dumps(initial))
        self.file("etc/default/ufw", "IPV6=no\n")
        self.file("bin/ufw", "#!" + sys.executable + "\n" + r'''
import ipaddress, json, os, sys
from pathlib import Path
p = Path(os.environ['T']) / 'ufw-state.json'
rows = json.loads(p.read_text())
args = sys.argv[1:]
if args[:1] == ['status']:
    print('Status: active')
    print('Default: deny (incoming), allow (outgoing), deny (routed)')
    for i, r in enumerate(rows, 1):
        v6 = ipaddress.ip_network(r['from']).version == 6
        target = r.get('target', str(r['port']) + '/tcp') + (' (v6)' if v6 else '')
        source = 'Anywhere' if r['from'] in ('0.0.0.0/0', '::/0') else r['from']
        action = r.get('action', 'ALLOW')
        direction = 'FWD' if r['chain'] == 'ROUTE' else 'IN'
        prefix = f'[{i:2}] ' if 'numbered' in args else ''
        print(f"{prefix}{target} {action} {direction} {source} # {r['tag']}")
elif args[:2] == ['--force', 'delete']:
    rows.pop(int(args[2]) - 1)
elif 'allow' in args and args[0] != 'default':
    if 'from' in args:
        row = dict(port=int(args[args.index('port')+1]),
                   chain='ROUTE' if args[0] == 'route' else 'INPUT',
                   **{'from': args[args.index('from')+1]}, tag=args[args.index('comment')+1])
        if row not in rows:
            rows.append(row)
    else:
        for net in ('0.0.0.0/0', '::/0'):
            row = dict(port=22, chain='INPUT', **{'from': net}, tag='VPSKit SSH')
            if row not in rows:
                rows.append(row)
p.write_text(json.dumps(rows))
''', 0o700)

    def firewall_shell(self, action, *, ok=True, **env):
        return self.shell(r'''
ufw() { record "ufw $*"; command ufw "$@"; }
backup_register_target() { record "snapshot $*"; }
_inject_ufw_docker_rules() { record guard4; }
_inject_ufw_docker_ipv6_rules() { record guard6; }
_firewall_verify_docker_user() { record docker-user-audit; }
''' + action, ok=ok, **env)

    def test_firewall_plan_dual_stack_chains_rescue_and_cloud_order(self):
        actual = json.loads(self.cli("firewall-plan").stdout)
        self.assertEqual(actual, self.rules)
        for label, port, chains in (("SSH", 22, {"INPUT"}),
                                    ("S-UI Panel", self.instance["sui_panel_port"], {"INPUT", "ROUTE"}),
                                    ("REALITY", self.instance["reality_port"], {"INPUT", "ROUTE"})):
            rows = [r for r in actual["rules"] if r["tag"] == "VPSKit Proxy " + label]
            self.assertEqual({r["chain"] for r in rows}, chains)
            self.assertEqual({r["family"] for r in rows}, {4, 6})
            self.assertEqual({r["port"] for r in rows}, {port})
            for row in rows:
                self.assertEqual(row["action"], "allow")
                self.assertEqual(row["protocol"], "tcp")
                self.assertEqual(row["docker_user"], row["chain"] == "ROUTE")
            if label != "REALITY":
                self.assertTrue(set(proxy.TAILSCALE) <= {r["from"] for r in rows})
                self.assertTrue(all(ipaddress.ip_network(r["from"]).prefixlen > 0 for r in rows))
                if label == "S-UI Panel":
                    self.assertEqual({(r["chain"], r["from"]) for r in rows},
                                     {(chain, net) for chain in chains for net in proxy.TAILSCALE})
            else:
                self.assertEqual({r["from"] for r in rows}, {"0.0.0.0/0", "::/0"})
        cloud = actual["cloud_security_group"]
        self.assertEqual(cloud["default"], "deny")
        self.assertEqual([r["port"] for r in cloud["ingress"]],
                         [22, self.instance["sui_panel_port"], self.instance["reality_port"]])
        self.assertEqual(len(cloud["order"]), 4)
        for text, keyword in zip(cloud["order"], ("rescue", "IPv4 and IPv6", "cloud", "Test")):
            self.assertIn(keyword, text)

    def test_reconciliation_adds_all_grants_and_docker_guards_before_deletion(self):
        self.ufw_fixture()
        self.firewall_shell('firewall_reconcile_proxy_rules "$T/rules.json"')
        calls = self.calls()
        grants = [i for i, line in enumerate(calls) if "allow proto" in line]
        deletes = [i for i, line in enumerate(calls) if "--force delete" in line]
        self.assertEqual(len(grants), len(self.rules["rules"]))
        self.assertTrue(deletes)
        self.assertLess(max(grants), min(deletes))
        self.assertLess(calls.index("guard4"), min(deletes))
        self.assertLess(calls.index("guard6"), min(deletes))
        self.assertLess(calls.index("ufw reload"), calls.index("docker-user-audit"))
        self.assertEqual([calls[i] for i in deletes],
                         ["ufw --force delete 4", "ufw --force delete 3",
                          "ufw --force delete 2", "ufw --force delete 1"])
        rows = json.loads((self.root / "ufw-state.json").read_text())
        self.assertIn({"port": 443, "chain": "INPUT", "from": "0.0.0.0/0", "tag": "unrelated"}, rows)
        self.assertIn("IPV6=yes", (self.root / "etc/default/ufw").read_text())
        status = self.firewall_shell("ufw status verbose").stdout
        self.assertEqual(proxy._ufw_checks(status, self.rules["rules"]),
                         {"ufw_active": True, "ssh_allowlist_ok": True, "proxy_rules_ok": True,
                          "unsafe_ports": []})

    def test_ssh_tighten_removes_broad_ipv4_ipv6_but_preserves_panel_rules(self):
        self.ufw_fixture()
        self.firewall_shell('firewall_tighten_ssh_allowlist 22 "198.51.100.7,2001:db8:1::/64"')
        calls = self.calls()
        self.assertLess(max(i for i, s in enumerate(calls) if "allow proto" in s),
                        min(i for i, s in enumerate(calls) if "--force delete" in s))
        rows = json.loads((self.root / "ufw-state.json").read_text())
        ssh = [r for r in rows if r["port"] == 22]
        self.assertEqual({r["from"] for r in ssh}, set(self.plan["ssh_allowlist"]) | set(proxy.TAILSCALE))
        self.assertTrue(any(r["port"] == 19999 for r in rows))
        self.assertNotIn("guard4", calls)

    def test_uninstall_restores_broad_ssh_before_removing_any_proxy_allowlist(self):
        self.ufw_fixture()
        self.firewall_shell("firewall_remove_proxy_rules true")
        calls = self.calls()
        grant = calls.index("ufw allow 22/tcp comment VPSKit SSH")
        self.assertLess(grant, min(i for i, s in enumerate(calls) if "--force delete" in s))
        rows = json.loads((self.root / "ufw-state.json").read_text())
        self.assertFalse(any(r["tag"].startswith("VPSKit Proxy") for r in rows))
        self.assertTrue({"0.0.0.0/0", "::/0"} <= {r["from"] for r in rows if r["port"] == 22})

    def test_missing_new_rule_fails_closed_and_keeps_old_rules(self):
        self.ufw_fixture()
        self.firewall_shell(r'''
ufw() {
    record "ufw $*"
    if [[ "$*" == *'from fd7a:115c:a1e0::/48'* ]]; then return 0; fi
    command ufw "$@"
}
firewall_reconcile_proxy_rules "$T/rules.json"
''', ok=False)
        self.assertFalse(any("--force delete" in s for s in self.calls()))

    def test_ufw_checks_rejects_untagged_broad_anywhere_both_families(self):
        self.ufw_fixture()
        self.firewall_shell('firewall_reconcile_proxy_rules "$T/rules.json"')
        clean = self.firewall_shell("ufw status verbose").stdout
        for target, source, failed in (
                ("22/tcp", "Anywhere", "ssh_allowlist_ok"),
                ("22/tcp (v6)", "Anywhere (v6)", "ssh_allowlist_ok"),
                ("OpenSSH (v6)", "Anywhere (v6)", "ssh_allowlist_ok"),
                (str(self.instance["sui_panel_port"]) + "/tcp", "Anywhere", "proxy_rules_ok"),
                (str(self.instance["sui_panel_port"]) + "/tcp (v6)", "Anywhere (v6)", "proxy_rules_ok"),
                ("1:65535/tcp", "Anywhere", "proxy_rules_ok")):
            with self.subTest(target=target):
                result = proxy._ufw_checks(clean + f"\n{target} ALLOW IN {source}\n", self.rules["rules"])
                self.assertFalse(result[failed])
        missing = proxy._ufw_checks("Status: active\nDefault: deny (incoming)\n", self.rules["rules"])
        self.assertFalse(missing["ssh_allowlist_ok"])
        self.assertFalse(missing["proxy_rules_ok"])
        self.assertFalse(proxy._ufw_checks(clean.replace("deny (routed)", "allow (routed)"),
                                           self.rules["rules"])["ufw_active"])

    def test_ufw_checks_and_cli_reject_shadowed_or_unsafe_ssh_grants(self):
        tag = "VPSKit Proxy SSH"
        desired = [{"port": 22, "chain": "INPUT", "from": "198.51.100.7/32", "tag": tag}]
        tsv = self.file("ssh.tsv", f"INPUT\t22\ttcp\t198.51.100.7/32\t{tag}\n")
        header = "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
        allow = f"22/tcp ALLOW IN 198.51.100.7 # {tag}\n"
        for rule, before, allowed in (
                ("22/tcp DENY IN 198.51.100.0/24", True, False),
                ("22/tcp REJECT IN Anywhere", True, False),
                ("22/tcp DENY IN 198.51.100.0/24", False, True),
                (f"22/tcp LIMIT IN 198.51.100.7 # {tag}", False, False),
                (f"22/tcp on eth0 ALLOW IN 198.51.100.7 # {tag}", False, False),
                (f"192.0.2.1 22/tcp ALLOW IN 198.51.100.7 # {tag}", False, False)):
            with self.subTest(rule=rule, before=before):
                extra = rule + "\n"
                status = header + (extra + allow if before else allow + extra)
                expected = {"ufw_active": True, "ssh_allowlist_ok": allowed, "proxy_rules_ok": True,
                            "unsafe_ports": [] if allowed else [22]}
                self.assertEqual(proxy._ufw_checks(status, desired), expected)
                result = self.cli("check-ufw", "--rules-tsv", tsv,
                                  "--status-file", self.file("ufw-status", status), ok=allowed)
                self.assertEqual(json.loads(result.stdout), expected)

    def test_reconciliation_rejects_conflicts_that_survive_ufw_reload(self):
        for conflict in ({"action": "DENY"}, {"target": "22/tcp on eth0"}):
            with self.subTest(conflict=conflict):
                (self.root / "calls").unlink(missing_ok=True)
                self.ufw_fixture()
                path = self.root / "ufw-state.json"
                rows = json.loads(path.read_text())
                remaining = {"port": 22, "chain": "INPUT", "from": "198.51.100.7/32", "tag": ""} | conflict
                path.write_text(json.dumps([remaining, *rows]))
                result = self.firewall_shell('firewall_reconcile_proxy_rules "$T/rules.json"', ok=False)
                calls = self.calls()
                self.assertLess(calls.index("ufw reload"), calls.index("ufw status verbose"))
                self.assertIn(remaining, json.loads(path.read_text()))
                self.assertNotIn("docker-user-audit", calls)
                self.assertIn("UFW 规则生效校验失败", result.stderr + result.stdout)

    def test_reconciliation_fails_when_docker_user_protection_audit_fails(self):
        self.ufw_fixture()
        result = self.firewall_shell(r'''
_firewall_verify_docker_user() { record docker-user-audit; return 1; }
firewall_reconcile_proxy_rules "$T/rules.json"
''', ok=False)
        calls = self.calls()
        self.assertLess(calls.index("ufw status verbose"), calls.index("docker-user-audit"))
        self.assertTrue(json.loads(result.stdout)["proxy_rules_ok"])


class SSHSafetyTests(ProxySandbox):
    def caller_detection_shell(self, action, **env):
        return self.shell(r'''
unset SSH_CONNECTION SSH_CLIENT
source "$VPSKIT_ROOT/modules/05-firewall.sh"
# Use a private procfs fixture so the test never walks the runner's process tree.
eval "$(declare -f firewall_detect_caller_ip | sed 's|/proc/|$T/proc/|g')"
''' + action, CALLER_IP="", **env)

    def test_unknown_caller_requires_explicit_override_or_uppercase_confirmation(self):
        code = r'''
NON_INTERACTIVE="$TEST_NON_INTERACTIVE"
ps() { printf '0 bash\n'; }
ss() { :; }
prompt_input() {
    local value=""
    printf '%s\n' "$1" >&2
    read -r value || true
    printf -v "$3" '%s' "$value"
}
[[ -z "$(firewall_detect_caller_ip)" ]] || exit 97
_ssh_allowlist_preflight 198.51.100.7
'''
        rejected = self.caller_detection_shell(code, TEST_NON_INTERACTIVE="true", ok=False)
        self.assertIn("防失联拦截：无法识别当前 SSH 来源 IP", rejected.stderr + rejected.stdout)
        self.caller_detection_shell(code, TEST_NON_INTERACTIVE="true", VPSKIT_ALLOW_UNKNOWN_SSH_CALLER="true")
        for answer in ("", "yes\n", "YES\n"):
            with self.subTest(answer=answer):
                result = self.caller_detection_shell(code, TEST_NON_INTERACTIVE="false", stdin=answer,
                                                     ok=answer == "YES\n")
                self.assertIn("未识别当前 SSH 来源 IP", result.stderr + result.stdout)

    def test_detect_caller_recovers_from_ancestor_sshd_socket(self):
        self.file("proc/4242/stat", "4242 (sshd-session) S 1\n")
        result = self.caller_detection_shell(r'''
ps() {
    [[ "$*" == "-o ppid=,comm= -p $$" ]] || return 1
    record ps-fallback
    printf '4242 bash\n'
}
ss() {
    [[ "$*" == '-Htnp state established' ]] || return 1
    printf '%s\n' \
        'ESTAB 0 0 [::]:22 [2001:db8::99]:42323 users:(("sshd",pid=42420,fd=4))' \
        'ESTAB 0 0 [::]:22 [::ffff:198.51.100.7]:42324 users:(("sshd-session",pid=4242,fd=4))'
}
firewall_detect_caller_ip
''')
        self.assertEqual(result.stdout.strip(), "198.51.100.7")
        self.assertEqual(self.calls(), ["ps-fallback"])

    def test_noninteractive_preflight_prevents_transaction_and_any_host_mutation(self):
        result = self.shell(r'''
NON_INTERACTIVE=true
VPSKIT_SSH_ALLOWLIST=198.51.100.7
_ssh_tx_begin() { record MUTATION; return 1; }
_run_ssh_security_transaction true
''', CALLER_IP="203.0.113.9", ok=False)
        self.assertIn("防失联拦截", result.stderr + result.stdout)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.root / "etc").exists())
        for caller in ("198.51.100.7", "127.0.0.1", "::1", "100.64.0.7", "fd7a:115c:a1e0::7"):
            with self.subTest(caller=caller):
                self.shell('NON_INTERACTIVE=true; _ssh_allowlist_preflight 198.51.100.7', CALLER_IP=caller)

    def test_two_phase_transaction_keeps_22_open_until_confirm_and_atomically_rolls_back(self):
        # Real transaction, snapshot, and atomic restore; only host service and
        # account operations are replaced. Every configuration path is relocated.
        source = (ROOT / "modules/04-security.sh").read_text()
        source = source.replace("/etc/", str(self.root) + "/etc/")
        source = source.replace("/run/sshd", str(self.root) + "/run/sshd")
        self.file("security-test.sh", source)
        originals = {"etc/ssh/sshd_config": "Port 22\n",
                     "etc/ssh/sshd_config.d/00-vpskit-hardening.conf": "Port 22\nPasswordAuthentication yes\n",
                     "etc/default/ufw": "IPV6=yes\n", "etc/ufw/ufw.conf": "ENABLED=yes\n",
                     "etc/ufw/user.rules": "broad 22/tcp\n",
                     "etc/ufw/user6.rules": "broad6 22/tcp\n"}
        for failure in ("gate1", "tighten", "gate2", "success"):
            with self.subTest(failure=failure):
                for name, data in originals.items():
                    self.file(name, data)
                (self.root / "calls").unlink(missing_ok=True)
                result = self.shell(r'''
source "$T/security-test.sh"
BACKUP_ROOT_DIR="$T/backups"
SSH_TRANSACTION_ROOT="$T/transactions"
VPSKIT_SSH_ALLOWLIST=198.51.100.7
NON_INTERACTIVE=false
SKIP_SSH_CONFIRM=false
ENABLE_FAIL2BAN=false
SSH_JUMP_USER=sshgate
SSH_SOCKET_ACTIVE=false
SSH_SOCKET_ENABLED=disabled
detect_ssh_state() { CURRENT_SSH_PORT=22; CURRENT_SSH_PORTS=(22); SSH_LISTENING_PORTS=(22); }
detect_network() { :; }
systemctl() {
    case "$1" in
        is-active) [[ "$3" == ssh.service ]] ;;
        is-enabled) if [[ "$2" == ssh.socket ]]; then echo disabled; else echo enabled; fi ;;
        *) record "systemctl $*" ;;
    esac
}
ss() { echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=42,fd=4))'; }
sshd() { :; }
ufw() {
    record "ufw $*"
    case "$*" in
        status) echo 'Status: active' ;;
        'show added') cat "$T/etc/ufw/user.rules" ;;
    esac
}
_select_target_ssh_port() { echo 22; }
_ssh_backup_accounts() { :; }
_setup_ssh_jump_user() { :; }
_harden_cloud_init_ssh_compat() { :; }
_clean_conflicting_sshd_dropins() { :; }
_harden_sensitive_directories() { :; }
_harden_security_kernel() { :; }
_ssh_tx_start_timer() {
    record "timer ${1##*/} $2"
    touch "$1/offline-timer-armed"
}
firewall_setup_ufw() { record broad-open; echo 'broad 22/tcp' > "$T/etc/ufw/user.rules"; }
_ssh_apply_listener_config() {
    record hardened-ssh
    printf 'Port 22\nPasswordAuthentication no\n' > "$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
}
_verify_ssh_safety_gate() {
    [[ -f "$SSH_TX_DIR/offline-timer-armed" ]] || return 10
    if [[ ! -e "$T/confirmed" ]]; then
        grep -qx 'broad 22/tcp' "$T/etc/ufw/user.rules" || return 11
        grep -qx 'broad6 22/tcp' "$T/etc/ufw/user6.rules" || return 11
        record "gate1 ${SSH_TX_DIR##*/} $2"
        [[ "$FAILURE" != gate1 ]] || return 1
        touch "$T/confirmed"
    else
        grep -qx 'allowlist only' "$T/etc/ufw/user.rules" || return 12
        grep -qx 'allowlist6 only' "$T/etc/ufw/user6.rules" || return 12
        record "gate2 ${SSH_TX_DIR##*/} $2"
        [[ "$FAILURE" != gate2 ]]
    fi
}
firewall_tighten_ssh_allowlist() {
    [[ -e "$T/confirmed" ]] || return 12
    record tighten
    printf 'allowlist only\n' > "$T/etc/ufw/user.rules"
    printf 'allowlist6 only\n' > "$T/etc/ufw/user6.rules"
    [[ "$FAILURE" != tighten ]]
}
_run_ssh_security_transaction true
''', FAILURE=failure, ok=failure == "success")
                calls = self.calls()
                timers = [line for line in calls if line.startswith("timer ")]
                first_gate = timers[0].replace("timer ", "gate1 ", 1)
                self.assertLess(calls.index("broad-open"), calls.index(timers[0]))
                self.assertLess(calls.index(timers[0]), calls.index(first_gate))
                if failure == "gate1":
                    self.assertNotIn("tighten", calls)
                else:
                    self.assertLess(calls.index(first_gate), calls.index("tighten"))
                if failure in ("gate2", "success"):
                    self.assertEqual(len(timers), 2)
                    self.assertNotEqual(timers[0].split()[1], timers[1].split()[1])
                    second_gate = timers[1].replace("timer ", "gate2 ", 1)
                    self.assertLess(calls.index("tighten"), calls.index(timers[1]))
                    self.assertLess(calls.index(timers[1]), calls.index(second_gate))
                else:
                    self.assertEqual(len(timers), 1)
                    self.assertFalse(any(line.startswith("gate2 ") for line in calls))
                if failure != "success":
                    for name, data in originals.items():
                        self.assertEqual((self.root / name).read_text(), data, name)
                    self.assertIn("ufw reload", calls)
                    self.assertIn("systemctl reload-or-restart ssh.service", calls)
                    if failure == "gate2":
                        self.assertLess(calls.index(second_gate), calls.index("ufw reload"))
                        self.assertLess(calls.index(second_gate), calls.index("systemctl reload-or-restart ssh.service"))
                    self.assertIn("正在恢复 SSH 事务", result.stdout + result.stderr)
                else:
                    self.assertEqual((self.root / "etc/ufw/user.rules").read_text(), "allowlist only\n")
                    self.assertEqual((self.root / "etc/ufw/user6.rules").read_text(), "allowlist6 only\n")
                    self.assertIn("PasswordAuthentication no", (self.root / host.SSH_MARKER).read_text())
                self.assertFalse(list((self.root / "transactions").glob("transaction.*")))
                (self.root / "confirmed").unlink(missing_ok=True)


class DeployTests(ProxySandbox):
    def apply(self, api_url, *, fail="", caller="198.51.100.7", ok=True):
        return self.shell(r'''
NON_INTERACTIVE=true
SKIP_SSH_CONFIRM=true
CLI_PROXY_SKIP_SNI_CHECK=true
CLI_SSH_ALLOWLIST=198.51.100.7,2001:db8:1::/64
CLI_REALITY_ALLOWLIST=any
CLI_KOMARI_ENDPOINT=https://controller.example.test
CLI_KOMARI_TOKEN="$TEST_TOKEN"
OS_TIER=1
BACKUP_ROOT_DIR="$T/snapshots"
CURRENT_SSH_PORTS=(22)
run_all_detections() { CURRENT_SSH_PORTS=(22); }
_require_root_password() { record root-pw-check; }
_check_ssh_effective_policy() { return 0; }
_proxy_ssh_rules_current() { return 0; }
run_module_clean() { record clean; log_info 'Offline clean step'; }
run_module_base() {
    [[ "$SWAP_SIZE_MB:$CLI_SWAP_MB" == 1024:1024 ]] || return 21
    record base-1024
}
run_module_docker() { record docker; }
run_module_security() {
    [[ "$CLI_SSH_PORT:$DEFAULT_SSH_PORT:$ENABLE_FAIL2BAN:$ENABLE_UFW" == 22:22:false:true ]] || return 22
    record security-22-no-fail2ban
    local marker="$T/etc/ssh/sshd_config.d/00-vpskit-hardening.conf"
    backup_register_target "$marker" || return 1
    mkdir -p "${marker%/*}"
    printf 'Port 22\nPasswordAuthentication no\n' > "$marker"
}
firewall_reconcile_proxy_rules() {
    [[ -s "$1" ]] || return 23
    record firewall
}
_proxy_compose() { record "compose $*"; }
_proxy_wait_sui() { :; }
komari_detect_status() { KOMARI_INSTALL_STATE=not-installed; }
komari_install_zig_agent() {
    [[ "$CLI_KOMARI_TOKEN" == "$TEST_TOKEN" && "$CLI_KOMARI_DISABLE_WEB_SSH" == true ]] || return 24
    record komari
    log_info 'Offline Komari installed'
}
eval "$(declare -f _host_manifest | sed '1s/_host_manifest/_real_host_manifest/')"
_host_manifest() {
    [[ "$1" != write ]] || record host.json
    _real_host_manifest "$@"
}
eval "$(declare -f _proxy_backup | sed '1s/_proxy_backup/_real_proxy_backup/')"
_proxy_backup() { record backup; _real_proxy_backup "$@"; }
eval "$(declare -f _proxy_mark | sed '1s/_proxy_mark/_real_proxy_mark/')"
_proxy_mark() {
    [[ "$1" != config_and_instance ]] || record config_and_instance
    _real_proxy_mark "$@"
}
proxy_verify_and_report() {
    [[ -f "$T/etc/vpskit/host.json" ]] || return 25
    record verify
    log_info 'Offline verification complete'
}
_proxy_rt() {
    local cmd="$1" arg
    shift
    if [[ "$cmd" == provision-sui ]]; then
        record sui
        [[ "$FAIL_AT" != sui ]] || return 42
        local -a args=()
        for arg in "$@"; do [[ "$arg" == --configure-panel ]] || args+=("$arg"); done
        # The real panel bootstrap needs Docker; its API runs against the fixture.
        # Create a persistent DB stand-in only once, like a successful bootstrap.
        if [[ ! -f "$T/srv/data/s-ui/db/s-ui.db" ]]; then
            python3 -B -c 'import sys; from tests.security.test_proxy_quick_deploy import create_sui_db; create_sui_db(sys.argv[1])' \
                "$T/srv/data/s-ui/db/s-ui.db" || return 1
        fi
        python3 -B -c 'from tests.security.test_proxy_quick_deploy import runtime_cli; runtime_cli()' \
            "$cmd" "${args[@]}" --base-url "$API_URL"
    else
        python3 -B "$VPSKIT_ROOT/lib/proxy_runtime.py" "$cmd" "$@"
    fi
}
proxy_profile_apply
''', API_URL=api_url, TEST_TOKEN=TOKEN, FAIL_AT=fail, CALLER_IP=caller, ok=ok)

    def events(self):
        return [s for s in self.calls() if not s.startswith("compose ")]

    def test_fresh_deploy_order_and_successful_rerun_preserve_database_and_credentials(self):
        with official_sui_server() as (url, rows, saves, requests, errors):
            first = self.apply(url)
            expected = ["root-pw-check", "clean", "base-1024", "config_and_instance", "docker",
                        "security-22-no-fail2ban", "firewall", "sui", "komari", "host.json", "backup", "verify"]
            self.assertEqual(self.events(), expected)
            self.assertEqual(host.resolve_host(self.root)["profile"], "proxy")
            original = self.state()
            db = self.root / proxy.DATA / "db/s-ui.db"
            database = db.read_bytes()
            old_rows = copy.deepcopy(rows)
            before = len(self.events())
            second = self.apply(url)
            self.assertEqual(self.events()[before:],
                             ["config_and_instance", "firewall", "sui", "komari", "host.json", "verify"])
            self.assertEqual(self.state(), original)
            self.assertEqual(db.read_bytes(), database)
            self.assertEqual(rows, old_rows)
            self.assertEqual(len(saves), 3)
            self.assertEqual(errors, [])
            for output in (first.stdout, first.stderr, second.stdout, second.stderr,
                           (self.root / "vpskit.log").read_text()):
                self.assert_no_secrets(output, original)
            archives = list((self.root / proxy.BACKUPS).glob("*.tar.gz"))
            self.assertEqual(len(archives), 1)
            self.assertEqual(stat.S_IMODE(archives[0].stat().st_mode), 0o600)
            self.assertIn("verify_and_report", original["steps_completed"])

    def test_midway_failure_resumes_without_repeating_bootstrap_or_regenerating_secrets(self):
        with official_sui_server() as (url, rows, saves, requests, errors):
            failed = self.apply(url, fail="sui", ok=False)
            state = self.state()
            self.assertEqual(state["steps_completed"], ["config_and_instance", "clean_base", "docker", "ssh_and_firewall"])
            self.assertFalse((self.root / proxy.HOST).exists())
            self.assertEqual(host.resolve_host(self.root)["mode"], "legacy")
            before = len(self.events())
            resumed = self.apply(url)
            self.assertEqual(self.events()[before:],
                             ["config_and_instance", "firewall", "sui", "komari", "host.json", "backup", "verify"])
            after = self.state()
            for key in (*proxy.PORTS, "sui_admin_password", "reality_uuid", "reality_short_id"):
                self.assertEqual(after[key], state[key])
            self.assertEqual(host.resolve_host(self.root)["profile"], "proxy")
            self.assert_no_secrets(failed.stdout + resumed.stdout, after)
            self.assert_no_secrets((self.root / "vpskit.log").read_text(), after)
            self.assertEqual(errors, [])

    def test_apply_outside_allowlist_never_starts_clean_or_allocates_instance(self):
        result = self.apply("http://127.0.0.1:1/app/", caller="203.0.113.9", ok=False)
        self.assertIn("防失联拦截", result.stdout + result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.root / proxy.STATE / "instance.json").exists())

    def test_apply_checks_locked_root_password_before_bootstrap(self):
        result = self.shell(r'''
NON_INTERACTIVE=true
SKIP_SSH_CONFIRM=true
CLI_PROXY_SKIP_SNI_CHECK=true
CLI_SSH_ALLOWLIST=198.51.100.7
OS_TIER=1
run_all_detections() { CURRENT_SSH_PORTS=(22); }
passwd() { record "passwd $*"; printf 'root L 2026-01-01 0 99999 7 -1\n'; }
run_module_clean() { record clean; }
run_module_base() { record base; }
proxy_profile_apply
''', ok=False)
        self.assertEqual(self.calls(), ["passwd -S root"])
        self.assertIn("root 密码未设置或已锁定", result.stderr + result.stdout)
        self.assertFalse((self.root / proxy.STATE / "instance.json").exists())


class KomariStatusTests(ProxySandbox):
    def status(self, *, active="active", load="loaded", journal="", socket="", endpoint=None, binary=True):
        endpoint = endpoint or "https://controller.example.test:8443"
        agent = self.root / "opt/komari/agent"
        if binary:
            self.file("opt/komari/agent", "#!/bin/sh\nexit 0\n", 0o700)
        else:
            agent.unlink(missing_ok=True)
        if load != "not-found":
            self.file("komari-agent.service", f"[Service]\nExecStart={agent} --endpoint {endpoint} --token {TOKEN}\n")
        else:
            (self.root / "komari-agent.service").unlink(missing_ok=True)
        return self.shell(r'''
systemctl() {
    case "$*" in
        'is-active --quiet komari-agent.service') [[ "$ACTIVE" == active ]] ;;
        'show -p LoadState --value komari-agent.service') echo "$LOAD" ;;
        'show -p ActiveState --value komari-agent.service') echo "$ACTIVE" ;;
        'show -p MainPID --value komari-agent.service') echo 4242 ;;
        'show -p ExecStart --value komari-agent.service')
            printf '{ path=%s ; argv[]=%s --endpoint %s --token %s ; ignore_errors=no ; }\n' \
                "$KOMARI_AGENT_BIN" "$KOMARI_AGENT_BIN" "$ENDPOINT" "$TEST_TOKEN" ;;
        *) return 1 ;;
    esac
}
journalctl() { printf '%s\n' "$JOURNAL"; }
ss() { printf '%s\n' "$SOCKETS"; }
getent() { printf '203.0.113.10 STREAM controller.example.test\n'; }
ps() { echo 2048; }
pgrep() { return 1; }
komari_detect_status
printf 'detected_endpoint=%s\ndetected_detail=%s\nstatus_line=%s\nonline_line=%s\n' \
    "$KOMARI_CONFIGURED_ENDPOINT" "$KOMARI_ONLINE_DETAIL" "$KOMARI_STATUS_LINE" "$KOMARI_ONLINE_LINE"
komari_status_kv
''', ACTIVE=active, LOAD=load, JOURNAL=journal, SOCKETS=socket,
                          ENDPOINT=endpoint, TEST_TOKEN=TOKEN).stdout

    def test_install_process_controller_online_are_independent(self):
        cases = [
            ({"journal": "Report websocket connected"}, "installed", "running", "online"),
            ({"journal": "Report websocket connected\nWebSocket connect failed"}, "installed", "running", "error"),
            ({"journal": "HttpUnauthorized"}, "installed", "running", "error"),
            ({}, "installed", "running", "unknown"),
            ({"active": "activating"}, "installed", "activating", "offline"),
            ({"active": "failed"}, "installed", "failed", "offline"),
            ({"active": "inactive", "load": "not-found"}, "binary-only", "stopped", "offline"),
            ({"active": "inactive", "binary": False}, "broken", "stopped", "offline"),
        ]
        for options, installed, process, online in cases:
            with self.subTest(options=options):
                output = self.status(**options)
                facts = proxy._komari_kv(output)
                self.assertEqual(facts["install_state"], installed)
                self.assertEqual(facts["process_state"], process)
                self.assertEqual(facts["online_state"], online)
                if online == "unknown":
                    self.assertIn("待核实", output)
                if installed == "binary-only":
                    self.assertNotIn("未安装", output)
                self.assert_no_secrets(output)
                self.assertNotIn("--token", output)

    def test_established_socket_must_match_endpoint_ip_port_and_process(self):
        for peer, pid, matches in (("203.0.113.10:8443", 4242, True),
                                   ("203.0.113.11:8443", 4242, False),
                                   ("203.0.113.10:443", 4242, False),
                                   ("203.0.113.10:8443", 99, False)):
            with self.subTest(peer=peer, pid=pid):
                output = self.status(socket=f'ESTAB 0 0 192.0.2.2:34567 {peer} users:(("agent",pid={pid},fd=3))')
                facts = proxy._komari_kv(output)
                self.assertEqual(facts["online_state"], "unknown")
                self.assertEqual("TCP 连接" in facts["online_detail"], matches)
                if matches:
                    self.assertIn("缺少当前周期鉴权/上报日志确认", facts["online_detail"])
        # A current auth failure takes precedence over an established socket.
        output = self.status(journal="HttpUnauthorized", socket=
                             'ESTAB 0 0 192.0.2.2:34567 203.0.113.10:8443 users:(("agent",pid=4242,fd=3))')
        self.assertEqual(proxy._komari_kv(output)["online_state"], "error")

    def test_journal_event_filters_to_recent_logs_from_the_current_invocation(self):
        invocation = "0123456789abcdef" * 2
        for value, filters in ((invocation, f" _SYSTEMD_INVOCATION_ID={invocation}"), ("0" * 32, "")):
            with self.subTest(invocation=value):
                (self.root / "calls").unlink(missing_ok=True)
                result = self.shell(r'''
systemctl() {
    [[ "$*" == 'show -p InvocationID --value komari-agent.service' ]] || return 1
    printf '%s\n' "$INVOCATION"
}
journalctl() { record "journalctl $*"; printf 'Report websocket connected\n'; }
_komari_journal_event
''', INVOCATION=value)
                self.assertEqual(self.calls(), ["journalctl -u komari-agent.service -n 40 --no-pager --since -15min"
                                                + filters])
                self.assertTrue(result.stdout.startswith("online:"))

    def test_redacts_tokens_in_endpoint_credentials_query_fragment_and_path(self):
        for endpoint in (f"https://user:{TOKEN}@controller.example.test:8443/?token={TOKEN}#{TOKEN}",
                         f"https://controller.example.test/{TOKEN}",
                         "https://controller.example.test/" + "".join(f"%{ord(c):02x}" for c in TOKEN)):
            with self.subTest(endpoint=endpoint):
                output = self.status(endpoint=endpoint, journal=f"HttpUnauthorized --token {TOKEN}")
                self.assert_no_secrets(output)
                self.assertNotIn("--token", output)
                self.assertNotIn("user:", output)
                facts = proxy._komari_kv(output)
                self.assertTrue(facts["endpoint"].startswith("https://controller.example.test"))
                self.assertNotIn("?", facts["endpoint"])


class ListenerInventoryTests(unittest.TestCase):
    def test_debian_gcp_resolved_llmnr_listeners(self):
        sockets = (
            'udp UNCONN 0 0 10.148.0.2%ens4:68 0.0.0.0:* users:(("systemd-network",pid=5,fd=3))\n'
            'udp UNCONN 0 0 0.0.0.0:5355 0.0.0.0:* users:(("systemd-resolve",pid=6,fd=3))\n'
            'udp UNCONN 0 0 [::]:5355 [::]:* users:(("systemd-resolve",pid=6,fd=4))\n'
            'tcp LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:* users:(("systemd-resolve",pid=6,fd=5))\n'
            'tcp LISTEN 0 4096 [::]:5355 [::]:* users:(("systemd-resolve",pid=6,fd=6))\n'
            'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=6,fd=7))\n'
            'tcp LISTEN 0 4096 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=6,fd=8))\n'
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n'
            'tcp LISTEN 0 4096 0.0.0.0:2053 0.0.0.0:* users:(("docker-proxy",pid=8,fd=3))\n'
            'tcp LISTEN 0 4096 [::]:443 [::]:* users:(("docker-proxy",pid=9,fd=3))'
        )
        state = {"sui_panel_port": 2053, "reality_port": 443}
        self.assertEqual(proxy._unexpected(list(proxy._listeners(sockets)), state), [])
        for proto, status in (("tcp", "LISTEN"), ("udp", "UNCONN")):
            with self.subTest(proto=proto):
                rogue = f'{proto} {status} 0 128 0.0.0.0:5355 0.0.0.0:* users:(("rogue",pid=10,fd=3))'
                self.assertEqual(proxy._unexpected(list(proxy._listeners(sockets + "\n" + rogue)), state), [5355])

    def test_debian_udp_services_are_ignored_but_unexpected_listeners_are_reported(self):
        listeners = list(proxy._listeners(
            'udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("systemd-network",pid=5,fd=3))\n'
            'udp UNCONN 0 0 [::]:546 [::]:* users:(("systemd-network",pid=5,fd=4))\n'
            'udp UNCONN 0 0 0.0.0.0:123 0.0.0.0:* users:(("systemd-timesyn",pid=6,fd=3))\n'
            'udp UNCONN 0 0 [fe80::1%eth0]:546 [::]:*\n'
            'udp UNCONN 0 0 fe80::1%eth0:546 [::]:*\n'
            'udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("tailscaled",pid=7,fd=3))\n'
            'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n'
            'tcp LISTEN 0 128 0.0.0.0:111 0.0.0.0:* users:(("rpcbind",pid=8,fd=3),("systemd",pid=1,fd=4))'
        ))
        self.assertEqual(proxy._unexpected(listeners, {}), [111, 8080])
        self.assertEqual(proxy._unexpected_details(listeners, {}), ["111/tcp(rpcbind)", "8080/tcp"])

    def test_cloud_mode_only_exempts_tcp_sshd_listeners(self):
        sockets = (
            'tcp LISTEN 0 128 0.0.0.0:22222 0.0.0.0:* users:(("sshd",pid=5,fd=3))\n'
            'tcp LISTEN 0 128 [::]:22223 [::]:* users:(("sshd-session",pid=6,fd=3))\n'
            'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("fake-sshd",pid=7,fd=3))\n'
            'udp UNCONN 0 0 [::]:22222 [::]:* users:(("sshd",pid=5,fd=4))'
        )
        listeners = list(proxy._listeners(sockets))
        self.assertEqual(proxy._unexpected(listeners, {}), [8080, 22222, 22223])
        self.assertEqual(proxy._unexpected(listeners, {}, cloud_managed=True), [8080, 22222])
        self.assertEqual(proxy._unexpected_details(listeners, {}, cloud_managed=True),
                         ["22222/udp(sshd)", "8080/tcp(fake-sshd)"])

        def run(*args):
            if args == ("ss", "-Htulnp"):
                return sockets.encode()
            raise FileNotFoundError(args[0])

        with mock.patch.object(proxy, "_run", side_effect=run), \
                mock.patch.object(proxy, "_read", side_effect=FileNotFoundError), \
                mock.patch.object(proxy, "SuiAPI", side_effect=FileNotFoundError):
            facts = proxy._live_checks({"firewall_mode": "cloud-sg"}, {}, komari={}, skip_sni_check=True)
        self.assertEqual(facts["unexpected_public_ports"], [8080, 22222])
        self.assertEqual(facts["unexpected_public_port_details"], ["22222/udp(sshd)", "8080/tcp(fake-sshd)"])


class VerificationAndBackupTests(ProxySandbox):
    def setUp(self):
        super().setUp()
        self.instance = self.ensure()
        proxy.render_compose(self.root, self.plan, self.instance)
        host.write_manifest(self.root, host.expand_profile("proxy"))
        create_sui_db(self.file(proxy.ARCHIVE_DB, ""))
        self.file(str(proxy.STATE / "delivery.json"), json.dumps({
            "sui_admin_password": self.instance["sui_admin_password"],
            "vless_uri": "vless://" + self.instance["reality_uuid"] + "@198.51.100.1:10000"}))
        self.file(str(proxy.STATE / "delivery.txt"), self.instance["sui_admin_password"])

    def healthy_facts(self):
        return {"ram_mb": 512, "swap_mb": 512, "disk_free_mb": 1024, "failed_units": [],
                "password_authentication": "no", "key_only": True, "ufw_active": True,
                "ipv6_enabled": True, "ssh_allowlist_ok": True, "docker_active": True,
                "sui_running": True, "sui_healthy": True, "sui_image": self.plan["sui_image"],
                "restart_policy": "unless-stopped", "sing_box_running": True,
                "tls_configured": True, "inbound_configured": True, "client_configured": True,
                "sni_verified": True, "docker_user_ipv4": True,
                "docker_user_ipv6": True, "proxy_rules_ok": True,
                "listening_ports": [22, *[self.instance[k] for k in proxy.PORTS]],
                "komari_installed": True, "komari_running": True, "komari_online": True,
                "db_exists": True, "private_files_ok": True, "backup_exists": True,
                "unexpected_public_ports": [], "server_ipv4": ["198.51.100.1"],
                "server_ipv6": ["2001:db8::1"]}

    def test_verify_cli_pass_manual_and_redacted_default_output(self):
        path = self.file("facts.json", json.dumps(self.healthy_facts()))
        result = self.cli("verify-host", "--mock-state", path)
        report = json.loads(result.stdout)
        checks = report["checks"]
        self.assertEqual(len(checks), 9)
        self.assertEqual(checks["external_connectivity"]["status"], "MANUAL_CONFIRM")
        self.assertTrue(all(c["status"] == "PASS" for k, c in checks.items() if k != "external_connectivity"))
        self.assert_no_secrets(result.stdout, self.instance)
        # Even explicit --show-secrets cannot disclose credentials to a pipe.
        result = self.cli("verify-host", "--mock-state", path, "--show-secrets")
        self.assertNotIn("credentials", json.loads(result.stdout))
        self.assert_no_secrets(result.stdout, self.instance)
        text = self.cli("verify-host", "--mock-state", path, "--format", "text").stdout
        self.assertIn("PASS", text)
        self.assertIn("MANUAL_CONFIRM", text)
        self.assert_no_secrets(text, self.instance)

    def test_delivery_and_text_verification_show_panel_transport_warning(self):
        server = "198.51.100.1"
        data = proxy._delivery(self.plan, self.instance, server, "offline")
        delivery = proxy._delivery_text(data, ssh_user=self.plan["ssh_user"], server=server)
        self.file(proxy.STATE / "instance.json", json.dumps(self.instance | {"server": server}))
        facts = self.file("facts.json", json.dumps(self.healthy_facts()))
        report = self.cli("verify-host", "--mock-state", facts, "--format", "text").stdout
        port = self.instance["sui_panel_port"]
        for output in (delivery, report):
            self.assertIn("HTTP 流量未加密", output)
            self.assertIn("Tailscale", output)
            self.assertIn(f"ssh -L {port}:127.0.0.1:{port} {self.plan['ssh_user']}@{server}", output)

    def test_verify_host_text_reports_unexpected_listeners_or_port_numbers(self):
        ports = [111, 8080]
        for changes, expected in (
            ({"unexpected_public_ports": ports, "unexpected_public_port_details": ["111/tcp(rpcbind)", "8080/tcp"]},
             "发现未预期监听: 111/tcp(rpcbind), 8080/tcp"),
            ({"unexpected_public_ports": ports}, "发现未预期端口: 111, 8080"),
            ({"unexpected_public_ports": ports, "unexpected_public_port_details": ["111/tcp(rpcbind)", 8080]},
             "发现未预期端口: 111, 8080"),
            ({"unexpected_public_ports": None}, "inventory"),
        ):
            with self.subTest(changes=changes):
                path = self.file("facts.json", json.dumps(self.healthy_facts() | changes))
                result = self.cli("verify-host", "--mock-state", path, "--format", "text", ok=False)
                self.assertIn(f"  [FAIL] 额外公网监听 {expected}", result.stdout.splitlines())

    def test_skip_sni_check_requires_manual_confirmation_and_still_checks_client(self):
        for client, status in ((True, "MANUAL_CONFIRM"), (False, "FAIL")):
            with self.subTest(client_configured=client):
                data = self.healthy_facts() | {"client_configured": client, "sni_verified": False}
                facts = self.file("facts.json", json.dumps(data))
                result = self.cli("verify-host", "--mock-state", facts, "--skip-sni-check", ok=client)
                reality = json.loads(result.stdout)["checks"]["reality_node"]
                self.assertEqual(reality["status"], status)
                if client:
                    self.assertIs(reality["skipped_sni_check"], True)
                else:
                    self.assertEqual(reality["failed"], ["client_configured"])

    def test_each_verification_check_fails_closed_on_bad_or_missing_evidence(self):
        cases = (
            ("system_resources_and_services", {"ram_mb": 0, "swap_mb": 0}),
            ("system_resources_and_services", {"failed_units": ["failed.service"]}),
            ("system_resources_and_services", {"disk_free_mb": 0}),
            ("ssh_security", {"password_authentication": "yes"}),
            ("ssh_security", {"key_only": False}),
            ("ssh_security", {"ssh_allowlist_ok": False}),
            ("docker_and_sui", {"sui_healthy": False}),
            ("docker_and_sui", {"sui_image": "other:v1"}),
            ("docker_and_sui", {"restart_policy": "no"}),
            ("reality_node", {"inbound_configured": False}),
            ("reality_node", {"tls_configured": False}),
            ("reality_node", {"client_configured": False}),
            ("reality_node", {"sing_box_running": False}),
            ("reality_node", {"sni_verified": False}),
            ("ipv4_ipv6_access_control", {"docker_user_ipv6": False}),
            ("ipv4_ipv6_access_control", {"docker_user_ipv4": False}),
            ("ipv4_ipv6_access_control", {"proxy_rules_ok": False}),
            ("persistence_and_backup", {"db_exists": False}),
            ("persistence_and_backup", {"private_files_ok": False}),
            ("persistence_and_backup", {"backup_exists": False}),
            ("unexpected_public_ports", {"unexpected_public_ports": [8080, 9000]}),
        )
        for check, changes in cases:
            with self.subTest(check=check, changes=changes):
                path = self.file("facts.json", json.dumps(self.healthy_facts() | changes))
                result = self.cli("verify-host", "--mock-state", path, ok=False)
                report = json.loads(result.stdout)
                self.assertEqual(report["checks"][check]["status"], "FAIL")
                self.assertEqual(report["checks"]["external_connectivity"]["status"], "MANUAL_CONFIRM")
                self.assert_no_secrets(result.stdout, self.instance)
        empty = proxy.verify_host(self.root, self.plan, self.instance, mock={})
        for name in ("ssh_security", "docker_and_sui", "reality_node", "ipv4_ipv6_access_control",
                     "unexpected_public_ports"):
            self.assertEqual(empty["checks"][name]["status"], "FAIL")

    def test_komari_unknown_requires_confirmation_and_error_fails_cli(self):
        facts = self.file("facts.json", json.dumps(self.healthy_facts()))
        for online, expected in (("online", "PASS"), ("unknown", "MANUAL_CONFIRM"),
                                 ("error", "FAIL"), ("offline", "FAIL")):
            with self.subTest(online=online):
                komari = self.file("komari.json", json.dumps({"install_state": "installed",
                                                             "process_state": "running", "online_state": online}))
                report = json.loads(self.cli("verify-host", "--mock-state", facts, "--komari-status-json",
                                             komari, ok=expected != "FAIL").stdout)
                self.assertEqual(report["checks"]["komari_agent"]["status"], expected)
                self.assertEqual(report["checks"]["external_connectivity"]["status"], "MANUAL_CONFIRM")

    def test_verify_host_rejects_a_healthy_agent_reporting_to_a_different_controller(self):
        expected = "https://controller.example.test:8443"
        facts = self.file("facts.json", json.dumps(self.healthy_facts()))
        status = {"install_state": "installed", "process_state": "running", "online_state": "online"}
        for endpoint, matches in ((expected + "/", True), ("https://other.example.test:8443", False)):
            with self.subTest(endpoint=endpoint):
                komari = self.file("komari.json", json.dumps(status | {"endpoint": endpoint}))
                result = self.cli("verify-host", "--mock-state", facts, "--komari-endpoint", expected,
                                  "--komari-status-json", komari, ok=matches)
                agent = json.loads(result.stdout)["checks"]["komari_agent"]
                self.assertEqual(agent, {"status": "PASS" if matches else "FAIL",
                                         "failed": [] if matches else ["komari_endpoint_mismatch"]})

    def archive(self):
        return Path(json.loads(self.cli("backup-archive").stdout)["archive"])

    def rewrite_archive(self, source, name, changes):
        """Change tar members and rebuild the matching checksum manifest."""
        dest = self.root / (name + ".tar.gz")
        with tarfile.open(source) as original, tarfile.open(dest, "w:gz") as archive:
            manifest = json.load(original.extractfile("manifest.json"))
            files = {}
            for member in original:
                if member.isdir():
                    archive.addfile(member)
                elif member.name != "manifest.json":
                    files[member.name] = original.extractfile(member).read()
            files.update({str(path): payload for path, payload in changes.items()})
            files = {path: payload for path, payload in files.items() if payload is not None}
            manifest["sha256s"] = {path: hashlib.sha256(payload).hexdigest() for path, payload in files.items()}
            files["manifest.json"] = json.dumps(manifest).encode()
            for path, payload in files.items():
                member = tarfile.TarInfo(path)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        dest.chmod(0o600)
        return dest

    def test_backup_archive_manifest_hashes_permissions_and_valid_restore(self):
        archive = self.archive()
        self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
        self.assertTrue(json.loads(self.cli("validate-archive", "--archive", archive).stdout)["ok"])
        with tarfile.open(archive) as tar:
            manifest = json.load(tar.extractfile("manifest.json"))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["sui_image"], self.plan["sui_image"])
            self.assertTrue(manifest["created_at"])
            hashes = {item.name: hashlib.sha256(tar.extractfile(item).read()).hexdigest()
                      for item in tar if item.isfile() and item.name != "manifest.json"}
            self.assertEqual(manifest["sha256s"], hashes)
            self.assertIn(str(proxy.HOST), hashes)
            self.assertIn(str(proxy.STATE / "instance.json"), hashes)
        database = self.root / proxy.DATA / "db/s-ui.db"
        original = database.read_bytes()
        database.write_text("changed database")
        self.file(str(proxy.STATE / "instance.json"), "broken")
        result = self.cli("restore-archive", "--archive", archive)
        self.assertEqual(json.loads(result.stdout)["restored"], len(hashes))
        self.assertEqual(database.read_bytes(), original)
        self.assertEqual(self.state(), self.instance)
        for name in hashes:
            mode = 0o644 if Path(name) == proxy.COMPOSE / "compose.yaml" else 0o600
            self.assertEqual(stat.S_IMODE((self.root / name).stat().st_mode), mode, name)

    def test_archive_commands_reject_invalid_payloads_and_readable_permissions(self):
        good = self.archive()
        instance = self.instance.copy()
        del instance["sui_admin_password"]
        variants = (
            ("missing-db", {proxy.ARCHIVE_DB: None}, "incomplete archive"),
            ("empty-db", {proxy.ARCHIVE_DB: b""}, "SQLite database header"),
            ("non-sqlite", {proxy.ARCHIVE_DB: b"not an S-UI database"}, "SQLite database header"),
            ("corrupt-sqlite", {proxy.ARCHIVE_DB: b"SQLite format 3\0" + b"\0" * 512}, "SQLite database"),
            ("wrong-profile", {proxy.HOST: json.dumps(host.expand_profile("guard-only")).encode()},
             "must contain a proxy host manifest"),
            ("missing-password", {proxy.STATE / "instance.json": json.dumps(instance).encode()},
             "incomplete proxy instance"),
            ("extra-compose-file", {proxy.COMPOSE / "override.yaml": b"services: {}\n"},
             "unexpected proxy archive path"),
            ("readable-archive", {}, "exclude group and other access"),
        )
        with tarfile.open(good) as archive:
            baseline = {self.root / member.name: archive.extractfile(member).read() for member in archive
                        if member.isfile() and member.name != "manifest.json"}
        for name, changes, error in variants:
            bad = self.rewrite_archive(good, name, changes)
            if name == "readable-archive":
                bad.chmod(0o644)
            for command in ("validate-archive", "restore-archive"):
                with self.subTest(archive=name, command=command):
                    result = self.cli(command, "--archive", bad, ok=False)
                    self.assertIn(error, result.stderr)
                    self.assertFalse((self.root / proxy.COMPOSE / "override.yaml").exists())
                    for path, payload in baseline.items():
                        self.assertEqual(path.read_bytes(), payload, path)

    def test_restore_regenerates_compose_and_env_even_with_matching_archive_hashes(self):
        compose = proxy.COMPOSE / "compose.yaml"
        env = proxy.COMPOSE / ".env"
        trusted = (proxy.TEMPLATES / "s-ui/compose.yaml").read_bytes()
        expected_env = (self.root / env).read_bytes()
        archive = self.rewrite_archive(self.archive(), "tampered-compose", {
            compose: b"services: {}\n", env: b"SUI_IMAGE=untrusted:latest\n",
        })
        self.assertTrue(json.loads(self.cli("validate-archive", "--archive", archive).stdout)["ok"])
        self.file(compose, "old compose\n")
        self.file(env, "old env\n")
        self.cli("restore-archive", "--archive", archive)
        self.assertEqual((self.root / compose).read_bytes(), trusted)
        self.assertEqual((self.root / env).read_bytes(), expected_env)

    def test_restore_rejects_traversal_links_duplicates_and_tampered_checksums_before_writes(self):
        good = self.archive()
        baseline = {p: p.read_bytes() for base in (proxy.DATA, proxy.COMPOSE, proxy.STATE)
                    for p in (self.root / base).rglob("*") if p.is_file()}
        for attack in ("traversal", "absolute", "symlink", "hardlink", "checksum", "duplicate"):
            with self.subTest(attack=attack):
                bad = self.root / (attack + ".tar.gz")
                with tarfile.open(good) as source, tarfile.open(bad, "w:gz") as destination:
                    for original in source:
                        item = copy.copy(original)
                        payload = source.extractfile(original).read() if original.isfile() else None
                        if attack == "checksum" and original.name == str(proxy.DATA / "db/s-ui.db"):
                            payload = b"tampered database"
                            item.size = len(payload)
                        destination.addfile(item, io.BytesIO(payload) if payload is not None else None)
                    if attack != "checksum":
                        item = tarfile.TarInfo({"traversal": "../../escape", "absolute": "/etc/passwd",
                                               "duplicate": "manifest.json"}.get(attack, str(proxy.DATA / "db/link")))
                        if attack in ("symlink", "hardlink"):
                            item.type = tarfile.SYMTYPE if attack == "symlink" else tarfile.LNKTYPE
                            item.linkname = "/etc/passwd"
                        destination.addfile(item, io.BytesIO(b""))
                bad.chmod(0o600)
                with self.assertRaises((ValueError, OSError)):
                    proxy.restore_archive(self.root, bad)
                for path, data in baseline.items():
                    self.assertEqual(path.read_bytes(), data)
                self.assertFalse((self.root.parent / "escape").exists())

    def test_restore_rolls_back_every_published_file_on_mid_commit_failure(self):
        archive = self.archive()
        baseline = {}
        with tarfile.open(archive) as tar:
            hashes = json.load(tar.extractfile("manifest.json"))["sha256s"]
        for name in hashes:
            path = self.root / name
            path.write_text("current contents: " + name)
            baseline[path] = path.read_bytes()
        replace = os.replace
        commits = 0

        def fail_second_commit(src, dst, *args, **kwargs):
            nonlocal commits
            # replace_file stages as 'payload'; restore commits use equal names.
            if src == dst and "src_dir_fd" in kwargs:
                commits += 1
                if commits == 2:
                    raise OSError("injected rename failure")
            return replace(src, dst, *args, **kwargs)

        with mock.patch.object(proxy.os, "replace", side_effect=fail_second_commit), \
                self.assertRaisesRegex(OSError, "injected"):
            proxy.restore_archive(self.root, archive)
        self.assertGreaterEqual(commits, 2)
        for path, data in baseline.items():
            self.assertEqual(path.read_bytes(), data)
        self.assertFalse([p for p in self.root.rglob("*") if p.name.startswith(".vpskit-")])


class LifecycleTests(ProxySandbox):
    def setUp(self):
        super().setUp()
        self.original = self.ensure()
        proxy.render_compose(self.root, self.plan, self.original)
        host.write_manifest(self.root, host.expand_profile("proxy"))
        self.database = self.file(proxy.ARCHIVE_DB, "")
        create_sui_db(self.database)

    def command(self, action, *, ok=True, stdin="", **env):
        return self.shell(r'''
# Supply terminal input through stdin while keeping the real uppercase YES parser.
prompt_input() { local value=""; read -r value || true; printf -v "$3" '%s' "$value"; }
eval "$(declare -f _proxy_backup | sed '1s/_proxy_backup/_real_proxy_backup/')"
_proxy_backup() { record backup; _real_proxy_backup "$@"; }
_proxy_compose() {
    record "compose $*"
    if [[ "$*" == *--force-recreate* ]]; then
        echo 'upgraded DB contents' > "$T/srv/data/s-ui/db/s-ui.db"
    fi
}
_proxy_wait_sui() {
    record healthcheck
    if [[ "$FAIL_AT" == health && ! -e "$T/health-failed-once" ]]; then
        touch "$T/health-failed-once"
        return 1
    fi
}
_proxy_firewall() {
    record restore-firewall
    if [[ -d "$T/archived-files" && ! -e "$T/archive-checked" ]]; then
        touch "$T/archive-checked"
        local path
        for path in srv/data/s-ui/db/s-ui.db srv/proxy/s-ui/{compose.yaml,.env} \
                    etc/vpskit/{proxy/instance.json,proxy/config.conf,host.json}; do
            cmp -s "$T/$path" "$T/archived-files/$path" || return 1
        done
        record archive-published
        [[ "$FAIL_AT" != firewall ]] || return 1
    fi
}
docker() {
    record "docker $*"
    case "$*" in
        'inspect --format {{.Image}} s-ui') echo sha256:original ;;
        'inspect --format {{.Config.Image}} s-ui') echo docker.io/alireza7/s-ui:v1.6.11 ;;
    esac
}
_proxy_rt() {
    if [[ "$1" == provision-sui ]]; then
        record provision
        if [[ "$FAIL_AT" == provision && ! -e "$T/provision-failed-once" ]]; then
            touch "$T/provision-failed-once"
            return 1
        fi
    else
        python3 -B "$VPSKIT_ROOT/lib/proxy_runtime.py" "$@"
    fi
}
firewall_remove_proxy_rules() {
    # Exercise the actual function's rescue-before-delete ordering separately
    # with stateful UFW in FirewallTests; retain it here too.
    record uninstall-firewall
    _real_remove_proxy_rules "$@"
}
eval "$(sed -n '/^firewall_remove_proxy_rules()/,$p' modules/05-firewall.sh | sed '1s/firewall_remove_proxy_rules/_real_remove_proxy_rules/')"
ufw() { record "ufw $*"; }
_firewall_proxy_ipv6() { :; }
_firewall_ufw_delete_by_comment() { record "remove $*"; }
CLI_SUI_IMAGE="${NEW_IMAGE:-}"
proxy_command "$ACTION" "$ARG"
''', ACTION=action, ARG=env.pop("ARG", ""), FAIL_AT=env.pop("FAIL_AT", ""),
                          stdin=stdin, ok=ok, **env)

    def test_upgrade_rejects_latest_before_backup_or_service_mutation(self):
        result = self.command("upgrade", NEW_IMAGE="docker.io/alireza7/s-ui:latest", ok=False)
        self.assertIn("pinned image", result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.state(), self.original)

    def test_upgrade_backs_up_first_and_rolls_back_database_compose_and_image_on_failure(self):
        for failure in ("health", "provision"):
            with self.subTest(failure=failure):
                (self.root / "calls").unlink(missing_ok=True)
                database = self.database.read_bytes()
                env = (self.root / proxy.COMPOSE / ".env").read_bytes()
                result = self.command("upgrade", NEW_IMAGE="docker.io/alireza7/s-ui:v1.6.12",
                                      FAIL_AT=failure, ok=False)
                calls = self.calls()
                self.assertLess(calls.index("backup"), calls.index("compose pull"))
                self.assertLess(calls.index("backup"), calls.index("compose up -d --force-recreate"))
                self.assertIn("compose stop s-ui", calls)
                self.assertIn("restore-firewall", calls)
                self.assertIn("docker image rm", calls[-1])
                self.assertTrue(any(s.startswith("docker image tag vpskit-local/s-ui-rollback:")
                                    and s.endswith(" docker.io/alireza7/s-ui:v1.6.11") for s in calls))
                self.assertEqual(self.database.read_bytes(), database)
                self.assertEqual((self.root / proxy.COMPOSE / ".env").read_bytes(), env)
                self.assertEqual(self.state(), self.original)
                self.assertIn("正在恢复原镜像", result.stdout + result.stderr)
                self.assert_no_secrets(result.stdout, self.original)
                self.assertTrue(list((self.root / proxy.BACKUPS).glob("*.tar.gz")))

    def test_restore_validates_archive_before_stopping_sui(self):
        bad = self.file("invalid.tar.gz", "invalid gzip archive\n")
        database = self.database.read_bytes()
        result = self.command("restore", ARG=bad, stdin="YES\n", ok=False)
        self.assertIn("during validate-archive", result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.database.read_bytes(), database)
        self.assertEqual(self.state(), self.original)

    def test_restore_rolls_back_db_compose_proxy_state_and_host_on_post_restore_failure(self):
        config = proxy.STATE / "config.conf"
        compose = proxy.COMPOSE / "compose.yaml"
        env = proxy.COMPOSE / ".env"
        instance = proxy.STATE / "instance.json"
        self.file(config, 'PROXY_SSH_ALLOWLIST="198.51.100.7"\n')
        archive = Path(json.loads(self.cli("backup-archive").stdout)["archive"])
        paths = (proxy.ARCHIVE_DB, compose, env, instance, config, proxy.HOST)
        for path in paths:
            saved = self.root / "archived-files" / path
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes((self.root / path).read_bytes())

        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO settings VALUES ('current database')")
        self.cli("ensure-instance", "--ssh-allowlist", "203.0.113.19", "--sui-image", "docker.io/alireza7/s-ui:v1.6.12")
        self.cli("render-compose")
        self.file(compose, (self.root / compose).read_text() + "\n# current compose\n", 0o644)
        self.file(config, 'PROXY_SSH_ALLOWLIST="203.0.113.19"\n')
        self.file(proxy.HOST, (self.root / proxy.HOST).read_text() + "\n")
        paths += (proxy.STATE / "current-only", proxy.DATA / "db/current-only")
        for path in paths[-2:]:
            self.file(path, "existing before restore\n")
        baseline = {path: ((self.root / path).read_bytes(), stat.S_IMODE((self.root / path).stat().st_mode))
                    for path in paths}
        for failure in ("firewall", "health"):
            with self.subTest(failure=failure):
                for name in ("calls", "archive-checked"):
                    (self.root / name).unlink(missing_ok=True)
                result = self.command("restore", ARG=archive, FAIL_AT=failure, stdin="YES\n", ok=False)
                self.assertIn("正在回滚数据库、Compose、代理配置和 host.json", result.stderr + result.stdout)
                calls = self.calls()
                expected = ["compose stop s-ui", "restore-firewall", "archive-published"]
                if failure == "health":
                    expected += ["compose up -d", "healthcheck"]
                self.assertEqual(calls, expected + ["compose stop s-ui", "restore-firewall", "compose up -d"])
                for path, (payload, mode) in baseline.items():
                    self.assertEqual((self.root / path).read_bytes(), payload, path)
                    self.assertEqual(stat.S_IMODE((self.root / path).stat().st_mode), mode, path)

    def test_uninstall_requires_uppercase_yes_and_keeps_all_data_by_default(self):
        original_db = self.database.read_bytes()
        for answer in ("", "yes\n", "no\n"):
            with self.subTest(answer=answer):
                self.command("uninstall", stdin=answer, ok=False)
                self.assertEqual(self.calls(), [])
                self.assertTrue(self.database.exists())
        self.command("uninstall", stdin="YES\n")
        calls = self.calls()
        self.assertLess(calls.index("backup"), calls.index("compose down"))
        self.assertLess(calls.index("ufw allow 22/tcp comment VPSKit SSH"),
                        calls.index("remove VPSKit Proxy SSH"))
        self.assertEqual(self.database.read_bytes(), original_db)
        self.assertEqual(self.state(), self.original)
        self.assertTrue((self.root / proxy.COMPOSE / "compose.yaml").exists())
        self.assertTrue(list((self.root / proxy.BACKUPS).glob("*.tar.gz")))

    def test_uninstall_purges_only_with_explicit_purge_data_and_still_keeps_backup(self):
        original_db = self.database.read_bytes()
        self.command("uninstall", ARG="--purge-data", stdin="YES\n")
        for path in (proxy.DATA, proxy.COMPOSE, proxy.STATE):
            self.assertFalse((self.root / path).exists())
        archives = list((self.root / proxy.BACKUPS).glob("*.tar.gz"))
        self.assertEqual(len(archives), 1)
        self.assertEqual(stat.S_IMODE(archives[0].stat().st_mode), 0o600)
        with tarfile.open(archives[0]) as tar:
            self.assertEqual(tar.extractfile(str(proxy.ARCHIVE_DB)).read(), original_db)


class RealityPortToolboxTests(ProxySandbox):
    def setUp(self):
        super().setUp()
        self.original = self.ensure()

    def test_cli_parser_and_profile_rejects_custom_port(self):
        self.shell(r'''
parse_args --proxy set-reality-port 28443
[[ "$ACTION_MODE" == proxy && "$PROXY_ACTION" == set-reality-port && "$PROXY_ACTION_ARG" == 28443 ]]
''')
        result = self.shell('parse_args --profile apply proxy --reality-port 28443', ok=False)
        self.assertIn('--reality-port', result.stdout + result.stderr)

    def test_toolbox_menu_prompts_confirms_and_dispatches(self):
        result = self.shell(r'''
ui_screen_header() { :; }
cap_enabled() { return 1; }
prompt_input() {
    record "prompt $1"
    local answer; read -r answer
    printf -v "$3" '%s' "$answer"
}
prompt_confirm_yes() { record "confirm $1"; return 0; }
proxy_command() { record "dispatch $*"; }
proxy_manage_menu
''', stdin="14\n28443\n0\n")
        self.assertIn('[14] 修改 REALITY 端口', result.stdout)
        calls = self.calls()
        self.assertTrue(any('请输入新的 REALITY 端口' in call for call in calls))
        self.assertTrue(any(call.startswith('confirm ') and '28443/tcp' in call for call in calls))
        self.assertIn('dispatch set-reality-port 28443', calls)

    def test_port_change_lifecycle_and_rollback(self):
        for mode in ("host-ufw", "cloud-sg"):
            for failure in ("", "provision"):
                with self.subTest(mode=mode, failure=failure):
                    (self.root / "calls").unlink(missing_ok=True)
                    (self.root / proxy.STATE / "instance.json").write_text(json.dumps(self.original))
                    self.shell(r'''
_proxy_lock() { :; }
_proxy_backup() { record backup; printf '%s\n' "$T/backup.tar.gz"; }
_proxy_restore() { record "restore $*"; }
_proxy_firewall_mode() { printf '%s\n' "$MODE"; }
cap_enabled() { [[ "$1" == host_guard ]]; }
_proxy_compose() { record "compose $*"; }
_proxy_wait_sui() { record health; }
_proxy_firewall() { record firewall; }
_proxy_configure_guard_ufw() { record "guard $*"; }
proxy_verify_and_report() { record verify; }
_proxy_rt() {
    record "runtime $*"
    if [[ "$1" == provision-sui ]]; then
        [[ "$FAIL_AT" != provision ]]
    else
        python3 -B "$VPSKIT_ROOT/lib/proxy_runtime.py" "$@"
    fi
}
proxy_command set-reality-port 28443
''', MODE=mode, FAIL_AT=failure, ok=not failure)
                    calls = self.calls()
                    self.assertIn('backup', calls)
                    self.assertTrue(any('set-reality-port' in c and '--check-only' in c for c in calls))
                    self.assertTrue(any('render-compose' in c for c in calls))
                    self.assertIn('compose up -d --force-recreate', calls)
                    self.assertTrue(any('provision-sui' in c and '--update-reality-port' in c for c in calls))
                    if failure:
                        self.assertIn('restore ' + str(self.root / 'backup.tar.gz'), calls)
                        self.assertNotIn('verify', calls)
                    else:
                        self.assertFalse(any(c.startswith('restore ') for c in calls))
                        self.assertIn('verify', calls)
                        self.assertIn('firewall' if mode == 'host-ufw' else
                                      f"guard cloud-sg {self.original['sui_panel_port']} 28443", calls)


class StandaloneProxyTests(ProxySandbox):
    def setUp(self):
        super().setUp()
        self.plan = proxy.parse_config(saved=self.plan, overrides={"sui_admin_allowlist": "same-as-ssh"})
        self.instance = self.ensure()
        host.write_manifest(self.root, host.expand_profile("proxy"))

    def test_standalone_firewall_delegates_to_proxy_sync(self):
        self.shell(r'''
ENABLE_UFW=true
ENABLE_FAIL2BAN=true
proxy_command() { record "proxy_command $*"; }
firewall_setup_ufw() { record "firewall_setup_ufw $*"; }
ufw() { record "ufw $*"; }
firewall_setup_fail2ban() { record "firewall_setup_fail2ban $*"; }
run_module_firewall
''')
        self.assertEqual(self.calls(), ["proxy_command sync-firewall"])

    def test_standalone_security_uses_persisted_ssh_allowlist_and_proxy_policy(self):
        self.shell(r'''
unset VPSKIT_SSH_ALLOWLIST
CLI_SSH_PORT=2222
ENABLE_FAIL2BAN=true
ENABLE_UFW=false
detect_ssh_state() { CURRENT_SSH_PORT=22; }
_run_ssh_security_transaction() {
    record "security $* $CLI_SSH_PORT $ENABLE_FAIL2BAN $ENABLE_UFW $VPSKIT_SSH_ALLOWLIST"
}
run_module_security true
''')
        sources = ",".join(self.instance["config"]["ssh_allowlist"])
        self.assertEqual(self.calls(), [f"security true 22 false true {sources}"])

    def test_sync_firewall_previews_edited_allowlists_and_preserves_panel_inheritance(self):
        ssh = ["198.51.100.7/32", "203.0.113.9/32", "2001:db8:2::/64"]
        reality = ["203.0.113.11/32"]
        self.file(proxy.STATE / "config.conf", 'PROXY_SSH_ALLOWLIST="198.51.100.7,203.0.113.9,2001:db8:2::/64"\n'
                  'PROXY_REALITY_ALLOWLIST="203.0.113.11"\n')
        result = self.shell(r'''
NON_INTERACTIVE=true
firewall_reconcile_proxy_rules() { cp "$1" "$T/applied-rules.json"; }
proxy_command sync-firewall
''')
        self.assertIn("SSH 允许来源 " + ", ".join(ssh), result.stdout)
        self.assertIn("S-UI 允许来源 " + ", ".join(ssh), result.stdout)
        self.assertIn("REALITY 允许来源 " + ", ".join(reality), result.stdout)
        self.assertIn("caller_covered: true", result.stdout)
        self.assertNotIn("2001:db8:1::/64", result.stdout)
        state = self.state()
        config = state["config"]
        self.assertEqual(config["ssh_allowlist"], ssh)
        self.assertEqual(config["sui_admin_allowlist"], ssh)
        self.assertIs(config["sui_admin_inherit_ssh"], True)
        self.assertEqual(config["reality_allowlist"], reality)
        self.assertEqual({k: v for k, v in state.items() if k != "config"},
                         {k: v for k, v in self.instance.items() if k != "config"})
        rules = json.loads((self.root / "applied-rules.json").read_text())["rules"]
        for label, sources in (("SSH", set(ssh) | set(proxy.TAILSCALE)),
                               ("S-UI Panel", set(ssh) | set(proxy.TAILSCALE)), ("REALITY", set(reality))):
            self.assertEqual({row["from"] for row in rules if row["tag"] == "VPSKit Proxy " + label}, sources)
        self.assert_no_secrets(result.stdout + result.stderr, state)


class BaseFailureTests(ProxySandbox):
    def test_package_install_failure_propagates_in_a_negated_conditional(self):
        self.shell(r'''
PKG_MANAGER=apt
BASE_PACKAGES=(bind9-dnsutils)
backup_init_session() { :; }
pkg_refresh() { :; }
pkg_install() { record "install $*"; return 1; }
_configure_timezone_and_ntp() { record timezone; }
_ensure_hosts_hostname() { record hosts; }
_configure_swap() { record swap; }
_configure_sysctl_bbr() { record sysctl; }
if ! run_module_base; then record base-failed; else exit 1; fi
''')
        self.assertEqual(self.calls(), ["install bind9-dnsutils", "install dnsutils", "base-failed"])

    def test_mkswap_failure_propagates_without_activating_or_persisting_swap(self):
        source = (ROOT / "modules/02-base.sh").read_text()
        source = source.replace("/etc/fstab", str(self.root / "etc/fstab"))
        source = source.replace("/proc/meminfo", str(self.root / "meminfo"))
        self.file("base-test.sh", source)
        self.file("meminfo", "MemTotal: 524288 kB\nSwapTotal: 0 kB\n")
        original = "# current fstab\n"
        fstab = self.file("etc/fstab", original)
        self.shell(r'''
source "$T/base-test.sh"
AUTO_SWAP=true
CLI_SWAP_MB=512
SWAP_FILE="$T/swapfile"
stat() { printf 'ext2/ext3\n'; }
fallocate() { record "allocate $1 $2"; touch "$3"; }
mkswap() { record mkswap; return 1; }
swapon() { record swapon; }
backup_register_target() { record fstab-backup; }
if ! _configure_swap; then record swap-failed; else exit 1; fi
''')
        self.assertEqual(self.calls(), ["allocate -l 512M", "mkswap", "swap-failed"])
        self.assertEqual(fstab.read_text(), original)


class ProfileCompatibilityTests(ProxySandbox):
    def test_profile_plan_proxy_is_json_with_human_stderr_and_zero_mutation(self):
        before = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        result = self.shell("main --profile plan proxy")
        self.assertEqual(json.loads(result.stdout), host.expand_profile("proxy"))
        self.assertIn("代理部署计划", result.stderr)
        after = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(after, before)
        self.assertFalse((self.root / "etc").exists())
        self.assertFalse((self.root / "srv").exists())

    def test_existing_five_profiles_keep_exact_capabilities_and_cli_plan_dispatch(self):
        expected = {
            "full": set(host.CAPABILITIES),
            "no-panel": set(host.CAPABILITIES) - {"shield", "komari_server", "komari_agent"},
            "guard-only": {"ssh", "firewall", "fail2ban", "host_guard"},
            "bootstrap-only": {"bootstrap", "ssh", "firewall", "fail2ban"},
            "custom": {"ssh", "firewall", "fail2ban"},
        }
        for name, enabled in expected.items():
            with self.subTest(profile=name):
                plan = host.expand_profile(name)
                self.assertEqual({k for k, v in plan["capabilities"].items() if v}, enabled)
                result = self.shell("main --profile plan " + name)
                self.assertEqual(json.loads(result.stdout), plan)
        self.assertFalse((self.root / proxy.HOST).exists())

    def test_profile_apply_rejects_the_same_invalid_proxy_options_as_plan(self):
        for options in ("--guard-layout standalone", "--stacks 01-npmplus"):
            with self.subTest(options=options):
                before = {p.relative_to(self.root): p.read_bytes() if p.is_file() else None
                          for p in self.root.rglob("*")}
                results = []
                for action in ("plan", "apply"):
                    results.append(self.shell(
                        "proxy_profile_apply() { record unexpected-apply; }\n"
                        f"main --profile {action} proxy {options}", ok=False))
                plan, apply = results
                self.assertTrue(apply.stderr.strip())
                self.assertEqual(plan.stderr.splitlines()[-1:], apply.stderr.splitlines())
                self.assertEqual(plan.returncode, apply.returncode)
                self.assertEqual(self.calls(), [])
                after = {p.relative_to(self.root): p.read_bytes() if p.is_file() else None
                         for p in self.root.rglob("*")}
                self.assertEqual(after, before)

    def test_proxy_dispatch_rejects_incompatible_managed_profiles(self):
        for name in ("full", "no-panel", "guard-only", "bootstrap-only", "custom"):
            with self.subTest(profile=name):
                host.write_manifest(self.root, host.expand_profile(name))
                before = (self.root / proxy.HOST).read_bytes()
                result = self.shell('proxy_command() { record BAD-DISPATCH; }; main --proxy status', ok=False)
                self.assertIn("不兼容", result.stdout + result.stderr)
                self.assertEqual(self.calls(), [])
                self.assertEqual((self.root / proxy.HOST).read_bytes(), before)


class CloudProxyConfigTests(ProxySandbox):
    def test_firewall_mode_defaults_and_cloud_configuration(self):
        defaults = proxy.parse_config()
        self.assertEqual(defaults["firewall_mode"], "host-ufw")
        legacy = self.ensure()["config"]
        del legacy["firewall_mode"]
        self.assertEqual(proxy.parse_config(saved=legacy)["firewall_mode"], "host-ufw")

        config = self.file("cloud.conf", 'PROXY_FIREWALL_MODE="cloud-sg"\n')
        file_plan = proxy.parse_config(config)
        self.assertEqual(file_plan["firewall_mode"], "cloud-sg")
        self.assertEqual(json.loads(self.cli("parse-config", "--config", config).stdout), file_plan)
        self.assertEqual(json.loads(self.cli("parse-config", "--firewall-mode", "cloud-sg").stdout), file_plan)

    def test_invalid_firewall_mode_is_rejected_by_both_clis(self):
        runtime = self.cli("parse-config", "--firewall-mode", "invalid", ok=False)
        shell = self.shell("main --profile plan proxy --firewall-mode invalid", ok=False)
        self.assertEqual(shell.returncode, 1)
        self.assertIn("invalid firewall_mode", runtime.stderr)
        self.assertIn("--firewall-mode 仅接受 host-ufw 或 cloud-sg", shell.stderr)
        self.assertEqual((runtime.stdout, shell.stdout), ("", ""))

    def test_cloud_proxy_plan_outputs_json_and_chinese_preview_without_mutation(self):
        def snapshot():
            return {p.relative_to(self.root): (stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns,
                                               p.read_bytes() if p.is_file() else None)
                    for p in (self.root, *self.root.rglob("*"))}

        before = snapshot()
        result = self.shell("main --profile plan proxy --firewall-mode cloud-sg")
        self.assertEqual(json.loads(result.stdout), host.expand_profile("proxy"))
        self.assertRegex(result.stderr, r"代理部署计划.*cloud-sg.*云安全组")
        self.assertEqual(snapshot(), before)

    def test_cloud_mode_is_rejected_for_non_proxy_profile(self):
        result = self.shell("main --firewall-mode cloud-sg --profile plan full", ok=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("仅用于 --proxy 或 --profile plan/apply proxy", result.stderr)
        self.assertFalse((self.root / proxy.HOST).exists())


class CloudProxySandbox(ProxySandbox):
    def setUp(self):
        super().setUp()
        self.plan = proxy.parse_config(overrides={"firewall_mode": "cloud-sg"})

    def assert_cloud_firewall_plan(self, plan, *, sources=((), (), ())):
        self.assertEqual(plan["firewall_mode"], "cloud-sg")
        self.assertEqual(plan["rules"], [])
        group = plan["cloud_security_group"]
        self.assertEqual(group["default"], "deny")
        self.assertEqual(group["ingress"], [
            {"tag": "VPSKit Proxy " + name, "port": port, "protocol": "tcp", "sources": list(allowed)}
            for name, port, allowed in zip(
                ("SSH", "S-UI Panel", "REALITY"), (22, *(self.instance[k] for k in proxy.PORTS)), sources)
        ])
        self.assertEqual(len(group["order"]), 4)
        for step, instructions in zip(group["order"],
                                      (("SSH 22/tcp", "trusted admin sources"),
                                       ("S-UI panel", "SSH port forwarding"),
                                       ("REALITY", "client or relay sources"),
                                       ("Komari Agent", "outbound"))):
            for instruction in instructions:
                self.assertIn(instruction, step)

    def healthy_cloud_facts(self):
        return {"ram_mb": 512, "swap_mb": 512, "disk_free_mb": 1024, "failed_units": [],
                "docker_active": True, "sui_running": True, "sui_healthy": True,
                "sui_image": self.plan["sui_image"], "restart_policy": "unless-stopped",
                "sing_box_running": True, "tls_configured": True, "inbound_configured": True,
                "client_configured": True, "sni_verified": True,
                "listening_ports": [22, *(self.instance[k] for k in proxy.PORTS)],
                "unexpected_public_ports": []}


class CloudProxyVerificationTests(CloudProxySandbox):
    def setUp(self):
        super().setUp()
        self.instance = self.ensure() | {"server": "198.51.100.1"}
        self.file(proxy.STATE / "instance.json", json.dumps(self.instance))

    def verify(self, *args, ok=True, **changes):
        facts = self.healthy_cloud_facts() | {"db_exists": True, "private_files_ok": True, "backup_exists": True}
        path = self.file("facts.json", json.dumps(facts | changes))
        return self.cli("verify-host", "--mock-state", path, *args, ok=ok)

    def test_cloud_firewall_plan_contains_only_security_group_rules(self):
        plan = proxy.parse_config(saved=self.plan, overrides={
            "ssh_allowlist": "198.51.100.7,2001:db8::7", "sui_admin_allowlist": "203.0.113.5",
            "reality_allowlist": "any",
        })
        self.assert_cloud_firewall_plan(proxy.firewall_plan(plan, self.instance), sources=(
            ["198.51.100.7/32", "2001:db8::7/128"], ["203.0.113.5/32"], ["0.0.0.0/0", "::/0"],
        ))

    def test_verify_host_passes_without_local_ssh_or_firewall_facts(self):
        result = self.verify()
        report = json.loads(result.stdout)
        self.assertEqual(report["firewall_mode"], "cloud-sg")
        checks = report["checks"]
        for name in ("ssh_security", "ipv4_ipv6_access_control"):
            with self.subTest(check=name):
                self.assertEqual(checks[name]["status"], "MANUAL_CONFIRM")
                self.assertIs(checks[name]["cloud_managed"], True)
        for name in ("docker_and_sui", "reality_node", "persistence_and_backup",
                     "unexpected_public_ports", "system_resources_and_services"):
            with self.subTest(check=name):
                self.assertEqual(checks[name]["status"], "PASS")
        self.assert_no_secrets(result.stdout, self.instance)

    def test_verify_host_fails_closed_on_non_cloud_checks(self):
        for name, fact, value, failure in (
            ("docker_and_sui", "sui_healthy", False, "sui_healthy"),
            ("reality_node", "client_configured", False, "client_configured"),
            ("persistence_and_backup", "backup_exists", False, "backup_exists"),
            ("unexpected_public_ports", "unexpected_public_ports", [8080], "inventory"),
        ):
            with self.subTest(check=name):
                report = json.loads(self.verify(ok=False, **{fact: value}).stdout)
                self.assertEqual(report["firewall_mode"], "cloud-sg")
                self.assertEqual(report["checks"][name]["status"], "FAIL")
                self.assertEqual(report["checks"][name]["failed"], [failure])

    def test_verify_host_text_uses_cloud_sources_and_existing_ssh_user_placeholder(self):
        output = self.verify("--format", "text").stdout
        self.assertIn("防火墙与 SSH 模式  cloud-sg", output)
        port = self.instance["sui_panel_port"]
        lines = output.splitlines()
        index = lines.index("云安全组端口")
        self.assertEqual(lines[index + 1:index + 4], [
            "  VPSKit Proxy SSH  22/tcp",
            f"  VPSKit Proxy S-UI Panel  {port}/tcp",
            f"  VPSKit Proxy REALITY  {self.instance['reality_port']}/tcp",
        ])
        self.assertNotIn("云安全组操作顺序", output)
        tip, = [line for line in output.splitlines() if "ssh -L" in line]
        self.assertIn(f"ssh -L {port}:127.0.0.1:{port} <ssh_user>@198.51.100.1", tip)
        self.assertNotIn("sshgate", tip)
        self.assert_no_secrets(output, self.instance)

    def test_cloud_reports_show_configured_sources_only_on_applicable_rows(self):
        self.cli("ensure-instance", "--ssh-allowlist", "198.51.100.7,2001:db8::7")
        port = self.instance["sui_panel_port"]
        self.file(proxy.STATE / "delivery.json", json.dumps({"sui_panel_url": f"http://198.51.100.1:{port}/"}))
        for output in (self.verify("--format", "text").stdout, self.shell("proxy_command report").stdout):
            with self.subTest(output=output):
                lines = output.splitlines()
                index = lines.index("云安全组端口")
                self.assertEqual(lines[index + 1:index + 4], [
                    "  VPSKit Proxy SSH  22/tcp  198.51.100.7/32, 2001:db8::7/128",
                    f"  VPSKit Proxy S-UI Panel  {port}/tcp",
                    f"  VPSKit Proxy REALITY  {self.instance['reality_port']}/tcp",
                ])
                self.assertNotRegex(output, r"(?m)^  [1-4]\. ")
                self.assertNotIn("请在云厂商控制台放行下列端口及可信来源", output)
                self.assertNotIn("请在云安全组指定允许来源", output)


class CloudProxyDeployTests(CloudProxySandbox):
    def apply(self, api_url, *, fail_at="", ok=True):
        return self.shell(r'''
NON_INTERACTIVE=true
CLI_PROXY_FIREWALL_MODE=cloud-sg
SKIP_SSH_CONFIRM=false
CALLER_IP=""
unset PROXY_SSH_ALLOWLIST PROXY_KOMARI_ENDPOINT
CLI_PROXY_SKIP_SNI_CHECK=true
OS_TIER=1
BACKUP_ROOT_DIR="$T/snapshots"
firewall_detect_caller_ip() { printf '%s\n' "$CALLER_IP"; }
run_all_detections() { CURRENT_SSH_PORTS=(22); PUBLIC_IPV4=198.51.100.1; }
unexpected() { record "unexpected $*"; return 97; }
run_module_security() { unexpected run_module_security; }
firewall_reconcile_proxy_rules() { unexpected firewall_reconcile_proxy_rules; }
ufw() { unexpected ufw "$@"; }
_require_root_password() { unexpected _require_root_password; }
_ssh_allowlist_preflight() { unexpected _ssh_allowlist_preflight; }
komari_detect_status() { unexpected komari_detect_status; }
komari_install_zig_agent() { unexpected komari_install_zig_agent; }
komari_status_kv() { unexpected komari_status_kv; }
prompt_input() { unexpected prompt_input; }
run_module_clean() { record clean; }
run_module_base() {
    [[ "$SWAP_SIZE_MB:$CLI_SWAP_MB" == 1024:1024 ]] || return 21
    record base-1024
}
run_module_docker() { record docker; }
_proxy_compose() { :; }
_proxy_wait_sui() { :; }
eval "$(declare -f _host_manifest | sed '1s/_host_manifest/_real_host_manifest/')"
_host_manifest() {
    [[ "$1" != write ]] || record host.json
    _real_host_manifest "$@"
}
proxy_verify_and_report() {
    [[ -s "$T/etc/vpskit/host.json" ]] || return 25
    record verify
}
_proxy_rt() {
    local cmd="$1" arg
    shift
    case "$cmd" in
        provision-sui)
            record sui
            local -a args=()
            # Replace the Docker-backed panel bootstrap, then use the real S-UI API client.
            for arg in "$@"; do
                if [[ "$arg" == --configure-panel ]]; then
                    python3 -B -c 'import sys; from tests.security.test_proxy_quick_deploy import create_sui_db; create_sui_db(sys.argv[1])' \
                        "$T/srv/data/s-ui/db/s-ui.db" || return 1
                else
                    args+=("$arg")
                fi
            done
            python3 -B -c 'from tests.security.test_proxy_quick_deploy import runtime_cli; runtime_cli()' \
                "$cmd" "${args[@]}" --base-url "$API_URL" || return 1
            # Interrupt after S-UI persists credentials but before the shell checkpoint.
            [[ "$FAIL_AT" != sui ]] || return 42 ;;
        *)
            [[ "$cmd" != backup-archive ]] || record backup
            python3 -B "$VPSKIT_ROOT/lib/proxy_runtime.py" "$cmd" "$@" ;;
    esac
}
proxy_profile_apply
''', API_URL=api_url, FAIL_AT=fail_at, ok=ok)

    def assert_deployed_cloud_proxy(self):
        state = self.state()
        config = state["config"]
        self.assertEqual(config["firewall_mode"], "cloud-sg")
        self.assertEqual(config["ssh_allowlist"], [])
        self.assertEqual(config["komari_endpoint"], "")
        self.assertEqual(json.loads((self.root / proxy.HOST).read_text())["profile"], "proxy")
        self.assertIn("verify_and_report", state["steps_completed"])
        self.assertNotIn("ssh_and_firewall", state["steps_completed"])
        return state

    def test_unattended_deploy_and_rerun_preserve_database_and_credentials(self):
        with official_sui_server() as (url, rows, saves, requests, errors):
            self.apply(url)
            first_calls = ["clean", "base-1024", "docker", "sui", "host.json", "backup", "verify"]
            self.assertEqual(self.calls(), first_calls)
            original = self.assert_deployed_cloud_proxy()
            database = self.root / proxy.ARCHIVE_DB
            original_db = database.read_bytes()
            original_rows = copy.deepcopy(rows)
            self.assertEqual([kind for kind, _ in saves], ["tls", "inbounds", "clients"])
            first_requests = len(requests)

            self.apply(url)
            self.assertEqual(self.calls(), first_calls + ["sui", "host.json", "verify"])
            self.assertEqual(self.state(), original)
            self.assertEqual(database.read_bytes(), original_db)
            self.assertEqual(rows, original_rows)
            self.assertNotIn(("POST", "/app/api/save"), requests[first_requests:])
            self.assertEqual(len(saves), 3)
            self.assertEqual(errors, [])
            self.assertEqual(len(list((self.root / proxy.BACKUPS).glob("*.tar.gz"))), 1)

    def test_unattended_deploy_resumes_after_sui_failure(self):
        with official_sui_server() as (url, _, saves, requests, errors):
            self.apply(url, fail_at="sui", ok=False)
            first_calls = ["clean", "base-1024", "docker", "sui"]
            self.assertEqual(self.calls(), first_calls)
            interrupted = self.state()
            self.assertEqual(interrupted["config"]["firewall_mode"], "cloud-sg")
            self.assertEqual(interrupted["steps_completed"], ["config_and_instance", "clean_base", "docker"])
            self.assertFalse((self.root / proxy.HOST).exists())
            self.assertEqual((interrupted["reality_private_key"], interrupted["reality_public_key"]),
                             (PRIVATE_KEY, PUBLIC_KEY))
            database = self.root / proxy.ARCHIVE_DB
            original_db = database.read_bytes()
            first_requests = len(requests)

            self.apply(url)
            self.assertEqual(self.calls(), first_calls + ["sui", "host.json", "backup", "verify"])
            resumed = self.assert_deployed_cloud_proxy()
            for key in (*proxy.PORTS, *SECRET_FIELDS, "reality_public_key", "reality_short_id"):
                self.assertEqual(resumed[key], interrupted[key], key)
            self.assertEqual(database.read_bytes(), original_db)
            self.assertNotIn(("POST", "/app/api/save"), requests[first_requests:])
            self.assertNotIn(("GET", "/app/api/keypairs?k=reality"), requests[first_requests:])
            self.assertEqual([kind for kind, _ in saves], ["tls", "inbounds", "clients"])
            self.assertEqual(errors, [])

    def test_existing_panel_rejects_switch_from_cloud_sg_to_host_ufw(self):
        with official_sui_server() as (url, _, _, _, _):
            self.apply(url)
        original = self.state()
        self.assertIn("inbound_id", original)
        plan = self.file("host-ufw-plan.json", self.cli("parse-config", "--firewall-mode", "host-ufw").stdout)
        result = self.shell(r'''
root="$T"
plan="$NEXT_PLAN"
_proxy_check_existing_panel
''', NEXT_PLAN=str(plan), ok=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("已有代理实例使用 cloud-sg 模式，不能直接切换为 host-ufw 模式", result.stderr)
        self.assertEqual(self.state(), original)


class CloudProxyLifecycleTests(CloudProxySandbox):
    def setUp(self):
        super().setUp()
        self.instance = self.ensure()
        proxy.render_compose(self.root, self.plan, self.instance)
        host.write_manifest(self.root, host.expand_profile("proxy"))
        self.database = self.file(proxy.ARCHIVE_DB, "")
        create_sui_db(self.database)
        self.file(proxy.STATE / "delivery.json", "{}\n")
        self.file(proxy.STATE / "delivery.txt", "offline delivery\n")
        self.file(proxy.STATE / "config.conf", 'PROXY_FIREWALL_MODE="cloud-sg"\n')
        self.file("facts.json", json.dumps(self.healthy_cloud_facts()))

        # Only these host utilities are visible to lifecycle commands. UFW is absent
        # even on runners where it is installed.
        for name in ("chmod", "cmp", "cp", "date", "dirname", "flock", "grep", "install",
                     "mktemp", "mv", "rm", "sed", "stat", "tail", "touch"):
            executable = shutil.which(name)
            self.assertIsNotNone(executable, name)
            (self.bin / name).symlink_to(executable)
        (self.bin / "python3").symlink_to(sys.executable)

    def lifecycle(self, action, *, arg="", stdin="", fail_at="", ok=True):
        return self.shell(r'''
PATH="$T/bin"
unset -f ufw
unset VPSKIT_SSH_ALLOWLIST
FIREWALL_BACKEND=ufw
unexpected() { record "unexpected $*"; return 97; }
command_not_found_handle() { unexpected "$@"; }
if command -v ufw >/dev/null; then unexpected ufw-present; exit 1; fi
vpskit_load_capabilities || exit 1
_ssh_allowlist_preflight() { unexpected _ssh_allowlist_preflight; }
_run_ssh_security_transaction() { unexpected _run_ssh_security_transaction; }
_proxy_firewall() { unexpected _proxy_firewall; }
firewall_reconcile_proxy_rules() { unexpected firewall_reconcile_proxy_rules; }
firewall_remove_proxy_rules() { unexpected firewall_remove_proxy_rules; }
docker() {
    [[ "$*" == 'inspect --format {{.State.Status}} s-ui' ]] || { unexpected docker "$@"; return 97; }
    printf 'running\n'
}
komari_detect_status() {
    KOMARI_INSTALL_STATE=not-installed
    KOMARI_PROCESS_STATE=stopped
    KOMARI_ONLINE_STATE=unknown
    KOMARI_CONFIGURED_ENDPOINT=""
    KOMARI_RSS_MB=""
    KOMARI_ONLINE_DETAIL=""
    KOMARI_STATUS_LINE="未安装"
    KOMARI_ONLINE_LINE="未配置"
}
# Keep the real uppercase YES parser and feed its prompt from stdin.
prompt_input() {
    local value
    printf '%s\n' "$1" >&2
    IFS= read -r value || return 1
    printf -v "$3" '%s' "$value"
}
_proxy_compose() { record "compose $*"; }
_proxy_wait_sui() {
    record healthcheck
    local path
    for path in srv/data/s-ui/db/s-ui.db srv/proxy/s-ui/{compose.yaml,.env} \
                etc/vpskit/{proxy/instance.json,proxy/config.conf,host.json}; do
        cmp -s "$T/$path" "$T/archived-files/$path" || return 1
    done
    record archive-published
    [[ "$FAIL_AT" != health ]]
}
_proxy_rt() {
    case "$1" in
        provision-sui) record provision; return ;;
        backup-archive) record backup ;;
        verify-host) record verify; set -- "$@" --mock-state "$T/facts.json" ;;
    esac
    python3 -B "$VPSKIT_ROOT/lib/proxy_runtime.py" "$@"
}
case "$ACTION" in
    firewall) run_module_firewall ;;
    security) run_module_security ;;
    audit)
        detect_os() { :; }
        detect_virt() { :; }
        detect_ssh_state() { CURRENT_SSH_PORTS=(22); }
        _audit_dns_hostname_warp() { :; }
        run_module_security_audit ;;
    *) proxy_command "$ACTION" "$ARG" ;;
esac
''', ACTION=action, ARG=str(arg), FAIL_AT=fail_at, stdin=stdin, ok=ok)

    def test_status_succeeds_without_ufw(self):
        result = self.lifecycle("status")
        self.assertIn("防火墙模式  cloud-sg", result.stdout)
        self.assertIn(f'S-UI  running  {self.instance["sui_panel_port"]}/tcp', result.stdout)
        self.assertEqual(self.calls(), [])

    def test_sync_and_standalone_firewall_print_cloud_checklist_without_ufw(self):
        for action in ("sync-firewall", "firewall"):
            with self.subTest(action=action):
                result = self.lifecycle(action)
                self.assertIn("云安全组端口清单", result.stdout + result.stderr)
                self.assert_cloud_firewall_plan(json.loads(result.stdout[result.stdout.index("{"):]))
                self.assertEqual(self.calls(), [])
                self.assertEqual(self.state(), self.instance)

    def test_standalone_security_warns_and_skips_ssh_transaction(self):
        result = self.lifecycle("security")
        self.assertRegex(result.stderr, r"\[WARN\].*cloud-sg.*已跳过 04-security")
        self.assertEqual(self.calls(), [])

    def snapshot_files(self, paths):
        return {path: ((self.root / path).read_bytes(), stat.S_IMODE((self.root / path).stat().st_mode))
                for path in paths}

    def prepare_restore(self):
        config = proxy.STATE / "config.conf"
        paths = (proxy.ARCHIVE_DB, *proxy.COMPOSE_FILES, proxy.STATE / "instance.json", config, proxy.HOST)
        archive = Path(json.loads(self.cli("backup-archive").stdout)["archive"])
        archived = self.snapshot_files(paths)
        for path, (payload, _) in archived.items():
            saved = self.root / "archived-files" / path
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes(payload)

        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO settings VALUES ('new live data')")
        self.cli("ensure-instance", "--sui-image", "docker.io/alireza7/s-ui:v1.6.12")
        self.cli("render-compose")
        self.file(config, 'PROXY_FIREWALL_MODE="cloud-sg"\nPROXY_REALITY_ALLOWLIST="203.0.113.19"\n')
        self.file(proxy.HOST, (self.root / proxy.HOST).read_text() + "\n")
        live_only = (proxy.STATE / "current-only", proxy.DATA / "db/current-only")
        for path in live_only:
            self.file(path, "live data outside archive\n")
        return archive, archived, self.snapshot_files((*paths, *live_only))

    def test_restore_publishes_cloud_archive_without_firewall_reconciliation(self):
        archive, archived, _ = self.prepare_restore()
        self.lifecycle("restore", arg=archive, stdin="YES\n")
        self.assertEqual(self.calls(), ["compose stop s-ui", "compose up -d", "healthcheck",
                                        "archive-published", "provision", "verify"])
        self.assertEqual(self.snapshot_files(archived), archived)
        self.assertEqual(self.state()["config"]["firewall_mode"], "cloud-sg")
        self.assertEqual(list(self.database.parent.parent.glob(".restore.*")), [])

    def test_restore_healthcheck_failure_rolls_back_without_firewall_reconciliation(self):
        archive, _, live = self.prepare_restore()
        result = self.lifecycle("restore", arg=archive, stdin="YES\n", fail_at="health", ok=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("正在回滚数据库、Compose、代理配置和 host.json", result.stderr)
        self.assertEqual(self.calls(), ["compose stop s-ui", "compose up -d", "healthcheck",
                                        "archive-published", "compose stop s-ui", "compose up -d"])
        self.assertEqual(self.snapshot_files(live), live)

    def test_uninstall_requires_uppercase_yes_and_backs_up_before_compose_down(self):
        original_db = self.database.read_bytes()
        for answer in ("\n", "yes\n"):
            with self.subTest(answer=answer):
                rejected = self.lifecycle("uninstall", stdin=answer, ok=False)
                self.assertIn("输入大写 YES 确认", rejected.stderr)
                self.assertEqual(self.calls(), [])
                self.assertEqual(list((self.root / proxy.BACKUPS).glob("*.tar.gz")), [])

        result = self.lifecycle("uninstall", stdin="YES\n")
        self.assertIn("输入大写 YES 确认", result.stderr)
        self.assertEqual(self.calls(), ["compose stop s-ui", "backup", "compose up -d", "compose down"])
        archive, = (self.root / proxy.BACKUPS).glob("*.tar.gz")
        self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
        with tarfile.open(archive) as tar:
            self.assertEqual(tar.extractfile(str(proxy.ARCHIVE_DB)).read(), original_db)
            archived_state = json.load(tar.extractfile(str(proxy.STATE / "instance.json")))
            self.assertEqual(archived_state["config"]["firewall_mode"], "cloud-sg")
        self.assertEqual(self.database.read_bytes(), original_db)

    def test_security_audit_warns_for_absent_ufw_and_passes_proxy_checks(self):
        self.cli("backup-archive")
        result = self.lifecycle("audit")
        self.assertRegex(result.stdout, r"\[WARN\].*cloud-sg.*未启用本机 UFW")
        for name in ("ssh_security", "ipv4_ipv6_access_control"):
            self.assertIn(f"[WARN] {name}（需要外部确认）", result.stdout)
        for name in ("docker_and_sui", "reality_node", "persistence_and_backup", "unexpected_public_ports"):
            self.assertIn(f"[PASS] {name}", result.stdout)
        self.assertIn("FAIL=0", result.stdout)
        self.assertNotIn("[FAIL]", result.stdout + result.stderr)
        self.assertEqual(self.calls(), ["verify"])

class ProxyHostGuardTests(ProxySandbox):
    def declare(self):
        host.write_manifest(self.root, host.expand_profile("proxy", with_guard=True))

    def test_fail2ban_overlay_retries_until_jail_action_switches(self):
        self.declare()
        edge = runtime.Edge(self.root)
        action_call = mock.call("fail2ban-client", "get", "sshd", "actions")
        for switches in (True, False):
            with self.subTest(switches=switches):
                polls = iter(["", "vpskit-edge"] if switches else [""] * 25)

                def run(*args):
                    return next(polls) if args == action_call.args else ""

                with (mock.patch.object(edge, "jails", return_value={"sshd": {}}),
                      mock.patch.object(edge, "_restore_contexts"),
                      mock.patch.object(runtime, "run", side_effect=run) as command,
                      mock.patch.object(runtime.time, "sleep") as sleep):
                    if switches:
                        edge._sync_fail2ban_overlay(overlay={})
                    else:
                        with self.assertRaisesRegex(ValueError, "^sshd did not switch$"):
                            edge._sync_fail2ban_overlay(overlay={})
                    calls = command.call_args_list
                    self.assertLess(calls.index(mock.call("systemctl", "restart", "fail2ban")),
                                    calls.index(action_call))
                    self.assertEqual(calls.count(action_call), 2 if switches else 25)
                    self.assertEqual(sleep.call_count, 1 if switches else 24)
                    sleep.assert_called_with(0.4)

    def test_fail2ban_overlay_upgrade_restarts_only_when_reload_leaves_no_action(self):
        self.declare()
        edge = runtime.Edge(self.root)
        action = mock.call("fail2ban-client", "get", "sshd", "actions")
        restart = mock.call("systemctl", "restart", "fail2ban")
        for needs_restart in (False, True):
            with self.subTest(needs_restart=needs_restart):
                restarted = False

                def run(*args):
                    nonlocal restarted
                    if args == restart.args:
                        restarted = True
                    if args == action.args:
                        if needs_restart and not restarted:
                            return "No actions for jail sshd"
                        return "vpskit-edge"
                    return ""

                with (mock.patch.object(edge, "jails", return_value={"sshd": {}}),
                      mock.patch.object(edge, "_restore_contexts"),
                      mock.patch.object(runtime, "run", side_effect=run) as command,
                      mock.patch.object(runtime.time, "sleep") as sleep):
                    edge._sync_fail2ban_overlay(upgrade=True, overlay={})

                expected = [mock.call("fail2ban-client", "-t"), mock.call("fail2ban-client", "reload")]
                if needs_restart:
                    expected.extend([action] * 5 + [restart])
                self.assertEqual(command.call_args_list, expected + [action])
                self.assertEqual(sleep.call_args_list, [mock.call(0.4)] * (4 if needs_restart else 0))

    def test_fail2ban_overlay_upgrade_restores_files_and_restarts_on_failure(self):
        self.declare()
        edge = runtime.Edge(self.root)
        existing = self.file("etc/fail2ban/jail.d/99-vpskit-edge.local", "[sshd]\naction = ufw\n")
        new = edge.etc / "fail2ban/action.d/vpskit-edge.conf"
        original = existing.read_bytes()
        overlay = {existing: b"[sshd]\naction = vpskit-edge\n", new: b"[Definition]\n"}
        action = mock.call("fail2ban-client", "get", "sshd", "actions")
        restart = mock.call("systemctl", "restart", "fail2ban")
        restart_configs = []

        def run(*args):
            if args == restart.args:
                restart_configs.append((existing.read_bytes(), new.read_bytes() if new.exists() else None))
            if args == action.args:
                return "No actions for jail sshd"
            return ""

        with (mock.patch.object(edge, "jails", return_value={"sshd": {}}),
              mock.patch.object(edge, "_restore_contexts") as restore_contexts,
              mock.patch.object(runtime, "run", side_effect=run) as command,
              mock.patch.object(runtime.time, "sleep")):
            with self.assertRaisesRegex(ValueError, "^sshd did not switch$"):
                edge._sync_fail2ban_overlay(upgrade=True, overlay=overlay)

        self.assertEqual(command.call_args_list,
                         [mock.call("fail2ban-client", "-t"), mock.call("fail2ban-client", "reload")]
                         + [action] * 5 + [restart] + [action] * 25 + [restart])
        self.assertEqual(restore_contexts.call_args_list, [mock.call(overlay), mock.call([existing])])
        self.assertEqual(restart_configs, [(overlay[existing], overlay[new]), (original, None)])
        self.assertEqual(existing.read_bytes(), original)
        self.assertFalse(new.exists())

    def test_publish_guard_requires_only_debian_12_nft_features(self):
        self.declare()
        edge = runtime.Edge(self.root)
        edge.paths.prepare()
        runtime.atomic(edge.topology, guard.GuardConfig.discover(None, ["eth0"], offline=True))
        features = {"nft -j": True, "fib daddr type local": True, "auto-merge": True,
                    "timeout": True, "destroy element": False}
        with (mock.patch.object(guard, "probe_nft_features", return_value=features),
              mock.patch.object(runtime, "table_exists", return_value=False),
              mock.patch.object(edge, "ssh_rescue", return_value=""),
              mock.patch.object(edge, "_fail2ban_overlay", return_value={}),
              mock.patch.object(edge, "_nft") as nft,
              mock.patch.object(edge, "_preflight_upgrade") as preflight,
              mock.patch("builtins.print")):
            edge.publish_guard(preview=True)
            self.assertTrue(nft.call_args.kwargs["check"])
            for name in ("nft -j", "fib daddr type local", "auto-merge", "timeout"):
                with self.subTest(feature=name), mock.patch.dict(features, {name: False}):
                    with self.assertRaisesRegex(ValueError, f"不支持 {name}"):
                        edge.publish_guard(preview=True)
            preflight.assert_called_once()
            nft.assert_called_once()

    def test_write_ticket_falls_back_to_delete_then_add_on_debian_12(self):
        self.declare()
        edge = runtime.Edge(self.root)
        edge.state.mkdir(mode=0o700, parents=True)
        addr = "192.0.2.7"
        destroy = f"destroy element inet vpskit_edge f2b_ssh_v4 {{ {addr} }}\n"
        delete = f"delete element inet vpskit_edge f2b_ssh_v4 {{ {addr} }}\n"
        add = f"add element inet vpskit_edge f2b_ssh_v4 {{ {addr} timeout 60s }}\n"
        command = ("nft", "-f", "-")
        ok = subprocess.CompletedProcess(command, 0, "", "")
        unsupported = subprocess.CompletedProcess(command, 1, "", f"Error: syntax error, unexpected element\n{destroy}")
        absent = subprocess.CompletedProcess(command, 1, "", "Error: Could not process rule: No such file or directory")
        for results, batches in (([unsupported, absent, ok], [destroy + add, delete, add]),
                                 ([ok], [destroy + add])):
            with mock.patch.object(runtime.subprocess, "run", side_effect=results) as run:
                edge.write_ticket("ssh", addr, {f"ssh/{addr}": 160}, 100, protected=[])
                self.assertEqual([call.args[0] for call in run.call_args_list], [command] * len(batches))
                self.assertEqual([call.kwargs["input"] for call in run.call_args_list], [batch + "\n" for batch in batches])

    def test_unban_deletes_elements_individually_on_debian_12(self):
        self.declare()
        edge = runtime.Edge(self.root)
        rows = [{"kind": "ssh", "ip": "192.0.2.7"}, {"kind": "recidive", "ip": "2001:db8::7"}]
        elements = ["inet vpskit_edge f2b_ssh_v4 { 192.0.2.7 }\n",
                    "inet vpskit_edge f2b_recidive_v6 { 2001:db8::7 }\n"]
        expected = [mock.call("".join(f"destroy element {element}" for element in elements)),
                    *(mock.call(f"delete element {element}") for element in elements)]
        unsupported = RuntimeError("destroy element: Syntax error")
        absent = RuntimeError("ENOENT")
        denied = RuntimeError("Operation not permitted")
        with (mock.patch.object(runtime, "run", return_value=""),
              mock.patch.object(edge, "bans", return_value=rows),
              mock.patch.object(edge, "_nft", side_effect=[unsupported, absent, None]) as nft):
            edge.unban("all")
            self.assertEqual(nft.call_args_list, expected)

            nft.reset_mock(side_effect=True)
            nft.side_effect = [unsupported, absent, denied]
            with self.assertRaisesRegex(RuntimeError, "Operation not permitted"):
                edge.unban("all")
            self.assertEqual(nft.call_args_list, expected)

    def test_destroy_table_deletes_only_an_existing_table_on_debian_12(self):
        self.declare()
        edge = runtime.Edge(self.root)
        destroy = mock.call("nft", "destroy", "table", "inet", "vpskit_edge")
        delete = mock.call("nft", "delete", "table", "inet", "vpskit_edge")
        for exists in (True, False):
            with (self.subTest(exists=exists),
                  mock.patch.object(runtime, "run", side_effect=[RuntimeError("destroy table: unexpected table"), ""]) as run,
                  mock.patch.object(runtime, "table_exists", return_value=exists) as table_exists):
                edge._destroy_table()
                table_exists.assert_called_once_with()
                self.assertEqual(run.call_args_list, [destroy, delete] if exists else [destroy])

    def test_manifest_defaults_guard_and_cli_plan_write(self):
        default = host.expand_profile("proxy")
        self.assertEqual((default["capabilities"]["host_guard"], default["capabilities"]["fail2ban"],
                          default["guard_layout"]), (False, False, "none"))
        expected = host.expand_profile("proxy", with_guard=True)
        caps = expected["capabilities"]
        self.assertEqual((caps["host_guard"], caps["fail2ban"], expected["guard_layout"]),
                         (True, True, "standalone"))
        self.assertTrue(all(not caps[k] for k in ("web_edge", "geoip", "shield", "srv", "komari_server")))
        self.assertEqual(expected["stacks"], [])
        for command in ("plan", "write"):
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, "-B", str(ROOT / "lib/host_manifest.py"),
                                         command, "proxy", "--with-guard", "--root", str(self.root)],
                                        env=self.env(), capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                if command == "plan":
                    self.assertEqual(json.loads(result.stdout), expected)
                else:
                    self.assertEqual(json.loads((self.root / proxy.HOST).read_text()), expected)

    def test_manifest_rejects_incompatible_guard_combinations(self):
        for layout in ("none", "srv"):
            with self.subTest(layout=layout), self.assertRaises(ValueError):
                host.expand_profile("proxy", with_guard=True, guard_layout=layout)
        for capability in ("web_edge", "shield", "srv"):
            data = host.expand_profile("proxy", with_guard=True)
            data["capabilities"][capability] = True
            with self.subTest(capability=capability), self.assertRaises(ValueError):
                host.validate_manifest(data)
        with self.assertRaises(ValueError):
            host.expand_profile("bootstrap-only", with_guard=True)
        result = subprocess.run([sys.executable, "-B", str(ROOT / "lib/host_manifest.py"), "plan",
                                 "bootstrap-only", "--with-guard", "--root", str(self.root)],
                                env=self.env(), capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)

    def test_standalone_edge_runtime_and_cli_isolation(self):
        import edge_runtime
        import guard_engine
        self.declare()
        expected = {"sshd", "sshd-intrusion", "ufw-port-scan", "ufw-trap-scan", "ufw-udp-scan", "vpskit-recidive"}
        self.assertEqual(set(guard_engine.HOST_JAILS), expected)
        self.assertEqual(set(edge_runtime.managed_jails(self.root)), expected)
        def edge(*args):
            return subprocess.run([sys.executable, "-B", str(ROOT / "lib/edge_cli.py"), *args,
                                   "--root", str(self.root)], env=self.env(), capture_output=True,
                                  text=True, timeout=30)
        result = edge("--edge-init", "--wan", "eth0", "--no-units")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        nft, = self.root.rglob("guard.nft")
        self.assertNotIn("@admin_tcp", nft.read_text())
        for path in self.root.rglob("*"):
            self.assertNotRegex(path.name.lower(), r"npmplus|nginx|geoip|shield|country\.mmdb")
        for command in ("--geo", "--site"):
            result = edge(command, "list")
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def ufw_fixture(self):
        self.file("ufw-state.json", json.dumps([
            "22/tcp ALLOW IN Anywhere # VPSKit Proxy Guard SSH",
            "2222/tcp ALLOW IN Anywhere # VPSKit Proxy Guard SSH",
            "19999/tcp ALLOW IN Anywhere # VPSKit Proxy Guard S-UI Panel",
            "19998/tcp ALLOW FWD Anywhere # VPSKit Proxy Guard REALITY",
            "443/tcp ALLOW IN Anywhere # unrelated"]))
        self.file("bin/ufw", "#!" + sys.executable + "\n" + r'''
import json, os, sys
from pathlib import Path
p = Path(os.environ['T']) / 'ufw-state.json'
rows = json.loads(p.read_text())
args = sys.argv[1:]
with (p.parent / 'calls').open('a') as out:
    out.write('ufw ' + ' '.join(args) + '\n')
if args[:1] == ['status']:
    print('Status: ' + os.environ.get('UFW_STATUS', 'active'))
    print('Logging: ' + os.environ.get('UFW_LOGGING', 'off'))
    if 'numbered' in args:
        for i, row in enumerate(rows, 1): print(f'[{i:2}] {row}')
elif args[:2] == ['--force', 'delete']:
    rows.pop(int(args[2]) - 1)
p.write_text(json.dumps(rows))
''', 0o700)

    def test_cloud_guard_ufw_order_and_pruning(self):
        self.ufw_fixture()
        self.shell(r'''
unset -f ufw
CURRENT_SSH_PORTS=(22 2222)
_firewall_proxy_ipv6() { record ipv6; }
_inject_ufw_docker_rules() { record guard4; }
_inject_ufw_docker_ipv6_rules() { record guard6; }
_proxy_configure_guard_ufw cloud-sg 20001 20002
''')
        calls = self.calls()
        for port in (22, 2222):
            self.assertIn(f"ufw allow {port}/tcp comment VPSKit Proxy Guard SSH", calls)
        for port, tag in ((20001, "S-UI Panel"), (20002, "REALITY")):
            self.assertIn(f"ufw allow {port}/tcp comment VPSKit Proxy Guard {tag}", calls)
            self.assertIn(f"ufw route allow proto tcp from any to any port {port} comment VPSKit Proxy Guard {tag}", calls)
        for call in ("ufw default deny incoming", "ufw default allow outgoing", "guard4", "guard6", "ufw logging low", "ufw reload"):
            self.assertIn(call, calls)
        deletes = [i for i, call in enumerate(calls) if call.startswith("ufw --force delete")]
        self.assertEqual(len(deletes), 2)
        self.assertLess(calls.index("ufw --force enable"), min(deletes))
        self.assertGreater(calls.index("ufw reload"), max(deletes))
        rows = json.loads((self.root / "ufw-state.json").read_text())
        self.assertEqual(len([row for row in rows if "Guard SSH" in row]), 2)
        self.assertFalse(any("Guard S-UI" in row or "Guard REALITY" in row for row in rows))

    def test_host_ufw_requires_active_and_only_enables_logging(self):
        self.ufw_fixture()
        self.shell('unset -f ufw; _proxy_configure_guard_ufw host-ufw 20001 20002', ok=False, UFW_STATUS="inactive")
        self.assertEqual(self.calls(), ["ufw status verbose"])
        (self.root / "calls").unlink()
        original = (self.root / "ufw-state.json").read_text()
        self.shell('unset -f ufw; _proxy_configure_guard_ufw host-ufw 20001 20002', UFW_STATUS="active")
        self.assertEqual(self.calls(), ["ufw status verbose", "ufw logging low"])
        self.assertEqual((self.root / "ufw-state.json").read_text(), original)

    def test_enable_guard_cli_updates_host_manifest(self):
        self.ensure()
        host.write_manifest(self.root, host.expand_profile("proxy"))

        result = self.shell("main --proxy enable-guard")
        self.assertNotIn("未知 --proxy 子命令", result.stdout + result.stderr)
        self.assertIn("独立 Host-Guard 已启用", result.stdout)
        data = json.loads((self.root / proxy.HOST).read_text())
        self.assertIs(data["capabilities"]["host_guard"], True)
        self.assertIs(data["capabilities"]["fail2ban"], True)
        self.assertEqual(data["guard_layout"], "standalone")

        self.shell(r'''
parse_args --proxy enable-guard
[[ "$ACTION_MODE" == proxy && "$PROXY_ACTION" == enable-guard && -z "$PROXY_ACTION_ARG" ]]
''')

    def test_enable_guard_unlocks_only_guard_menus(self):
        self.ensure()
        host.write_manifest(self.root, host.expand_profile("proxy"))
        self.shell(r'''
OS_TIER=1
vpskit_load_capabilities
for pair in 'main 1' 'main 2' 'main 4'; do ! _menu_allowed $pair || exit 1; done
proxy_command enable-guard || exit 1
vpskit_load_capabilities || exit 1
for pair in 'main 1' 'main 2' 'main 4'; do _menu_allowed $pair || exit 1; done
for pair in 'main s' 'init 7' 'init 8'; do ! _menu_allowed $pair || exit 1; done
''')
        data = json.loads((self.root / proxy.HOST).read_text())
        self.assertTrue(data["capabilities"]["host_guard"])
        self.assertTrue(data["capabilities"]["fail2ban"])
        self.assertEqual(data["guard_layout"], "standalone")

    def test_proxy_guard_menu_offers_refresh_without_web_profiles(self):
        self.declare()
        result = self.shell(r'''
vpskit_load_capabilities
_edge_is_standalone_host || exit 1
_main_menu_edge_brief() { printf offline; }
prompt_input() { printf -v "$3" '%s' 0; }
guard_only_menu
''')
        self.assertIn("重新探测并刷新 Host-Guard", result.stdout)
        self.assertNotIn("no-panel", result.stdout)
        self.assertNotIn("full", result.stdout)

    def test_cloud_uninstall_preserves_ssh_rules(self):
        self.plan = proxy.parse_config(overrides={"firewall_mode": "cloud-sg"})
        self.ensure()
        self.declare()
        self.ufw_fixture()
        self.shell(r'''
unset -f ufw
vpskit_load_capabilities
prompt_confirm_yes() { :; }
_proxy_backup() { printf 'offline-backup\n'; }
_proxy_compose() { :; }
proxy_command uninstall
''')
        rows = json.loads((self.root / "ufw-state.json").read_text())
        self.assertEqual(len([row for row in rows if "Guard SSH" in row]), 2)
        self.assertEqual(len(rows), 3)
        self.assertTrue(any("unrelated" in row for row in rows))
        self.assertIn("ufw reload", self.calls())

    def test_cloud_guard_audit_checks_ufw_docker_and_edge(self):
        self.plan = proxy.parse_config(overrides={"firewall_mode": "cloud-sg"})
        self.ensure()
        self.declare()
        self.ufw_fixture()
        result = self.shell(r'''
unset -f ufw
vpskit_load_capabilities
FIREWALL_BACKEND=ufw
detect_os() { :; }
detect_virt() { :; }
detect_ssh_state() { CURRENT_SSH_PORTS=(22); }
_audit_docker_user() { record "docker-user $*"; }
_audit_dns_hostname_warp() { :; }
proxy_audit_check() { :; }
edge_cli() { record "edge $*"; }
run_module_security_audit
''')
        self.assertIn("UFW 防火墙处于激活状态", result.stdout)
        self.assertNotIn("本机 DOCKER-USER 未纳管", result.stdout)
        self.assertIn("docker-user 4 /etc/ufw/after.rules", self.calls())
        self.assertIn("docker-user 6 /etc/ufw/after6.rules", self.calls())
        self.assertIn("edge --edge-audit", self.calls())

    def test_profile_apply_rerun_preserves_guard(self):
        self.plan = proxy.parse_config(overrides={"firewall_mode": "cloud-sg"})
        self.ensure()
        self.declare()
        self.shell(r'''
OS_TIER=1
NON_INTERACTIVE=true
CLI_PROXY_FIREWALL_MODE=cloud-sg
CLI_PROXY_SKIP_SNI_CHECK=true
BACKUP_ROOT_DIR="$T/snapshots"
_proxy_check_existing_panel() { :; }
_proxy_deploy_sui() { :; }
_proxy_komari() { :; }
_proxy_backup() { :; }
_proxy_wait_sui() { :; }
proxy_verify_and_report() { :; }
run_module_clean() { :; }
run_module_base() { :; }
run_module_docker() { :; }
proxy_profile_apply
''')
        data = json.loads((self.root / proxy.HOST).read_text())
        self.assertTrue(data["capabilities"]["host_guard"])
        self.assertTrue(data["capabilities"]["fail2ban"])
        self.assertEqual(data["guard_layout"], "standalone")


if __name__ == "__main__":
    unittest.main()
