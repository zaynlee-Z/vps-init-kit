"""Offline coverage for the standalone s-ui Reality SNI utility."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "lib" / "sui_sni.py"
spec = importlib.util.spec_from_file_location("sui_sni", LIB)
sui_sni = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sui_sni)


class SuiSniTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.db = self.base / "s-ui.db"
        self._create_db()

    def _create_db(self, multiple=False, unexpected=False):
        self.db.unlink(missing_ok=True)
        conn = sqlite3.connect(self.db)
        if unexpected:
            conn.execute("CREATE TABLE tls (id INTEGER PRIMARY KEY, name TEXT, server TEXT)")
        else:
            conn.execute("CREATE TABLE tls (id INTEGER PRIMARY KEY, name TEXT, server TEXT, client TEXT)")
            server = {"enabled": True, "reality": {"enabled": True, "handshake": {"server": "www.berkeley.edu", "server_port": 443}}, "server_name": "www.berkeley.edu"}
            client = {"reality": {}, "utls": {}, "server_name": "www.berkeley.edu"}
            conn.execute("INSERT INTO tls VALUES (1,?,?,?)", ("tls-reality", json.dumps(server), json.dumps(client)))
            if multiple:
                server["server_name"] = "www.ucla.edu"
                server["reality"]["handshake"]["server"] = "www.ucla.edu"
                conn.execute("INSERT INTO tls VALUES (2,?,?,?)", ("tls-reality-2", json.dumps(server), json.dumps(client)))
            wildcard = {"enabled": True, "certificate_path": "/x/cert", "key_path": "/x/key"}
            conn.execute("INSERT INTO tls VALUES (9,?,?,?)", ("tls-wildcard", json.dumps(wildcard), json.dumps({})))
        conn.commit()
        conn.close()
        os.chmod(self.db, 0o640)

    def test_standalone_import_uses_only_stdlib(self):
        source = LIB.read_text()
        self.assertNotIn("from vpskit", source)
        self.assertNotIn("import requests", source)
        self.assertEqual(sui_sni.validate_domain("WWW.Berkeley.EDU"), "www.berkeley.edu")

    def test_domain_validation(self):
        for value in ("www.example.org", "a-b.example.co.uk", "WWW.PYTHON.ORG."):
            self.assertTrue(sui_sni.validate_domain(value))
        for value in ("", "example", "127.0.0.1", "::1", "foo bar.com", "foo;id.com", "localhost", "x.local"):
            with self.assertRaises(ValueError, msg=value):
                sui_sni.validate_domain(value)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for the offline TLS probe test")
    def test_probe_uses_full_openssl_output_and_negotiates_tls13_h2_loopback(self):
        cert = self.base / "loopback-cert.pem"
        key = self.base / "loopback-key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=loopback.example.org",
            "-days", "1",
        ], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2"])
        context.load_cert_chain(str(cert), str(key))
        try:
            listener = socket.socket()
        except PermissionError:
            self.skipTest("sandbox does not permit loopback sockets")
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        negotiated = []

        def serve_once():
            try:
                raw, _ = listener.accept()
                with context.wrap_socket(raw, server_side=True) as tls_socket:
                    negotiated.append(tls_socket.selected_alpn_protocol())
                    tls_socket.recv(1)
            finally:
                listener.close()

        server = threading.Thread(target=serve_once, daemon=True)
        server.start()
        calls = []

        def run_probe_command(command, timeout=10, input_text=None):
            calls.append(list(command))
            if command[0] == "openssl":
                routed = list(command)
                connect_index = routed.index("-connect") + 1
                routed[connect_index] = "127.0.0.1:%d" % port
                return subprocess.run(routed, input=input_text, text=True, capture_output=True,
                                       timeout=timeout, check=False)
            return subprocess.CompletedProcess(command, 0, "200 0.001", "")

        with patch.object(sui_sni, "_run", side_effect=run_probe_command):
            result = sui_sni.probe_domain("loopback.example.org")
        server.join(5)
        self.assertTrue(result["ok"], result)
        openssl_call = calls[0]
        self.assertNotIn("-brief", openssl_call)
        self.assertEqual(negotiated, ["h2"])

    def test_mode_detection(self):
        docker_db = self.base / "docker.db"
        host_db = self.base / "host.db"
        with patch.object(sui_sni, "DOCKER_DB", docker_db), patch.object(sui_sni, "SYSTEMD_DB", host_db):
            self.assertEqual(sui_sni.detect_mode_db(), ("none", Path("")))
            docker_db.write_bytes(b"x")
            self.assertEqual(sui_sni.detect_mode_db()[0], "docker")
            docker_db.unlink()
            host_db.write_bytes(b"x")
            self.assertEqual(sui_sni.detect_mode_db()[0], "systemd")
            self.assertEqual(sui_sni.detect_mode_db(db=str(self.db)), ("none", self.db))

    def test_probe_command_omits_brief_and_parses_alpn(self):
        calls = []

        def fake_run(command, timeout=10, input_text=None):
            calls.append(list(command))
            if command[0] == "openssl":
                return subprocess.CompletedProcess(command, 0,
                    "Protocol version: TLSv1.3\nServer Temp Key: X25519, 253 bits\nALPN protocol: h2\n", "")
            return subprocess.CompletedProcess(command, 0, "200 0.001", "")

        with patch.object(sui_sni, "_run", side_effect=fake_run):
            result = sui_sni.probe_domain("www.example.org")
        self.assertTrue(result["ok"], result)
        self.assertNotIn("-brief", calls[0])

    def test_status_and_schema_ignore_non_reality(self):
        self.assertEqual(len(sui_sni.reality_rows(self.db)), 1)
        output = io.StringIO()
        sui_sni._print_status(self.db, "none")
        with patch.object(sui_sni, "_print_status", return_value=0) as status:
            self.assertEqual(status(self.db, "none"), 0)
        self._create_db(unexpected=True)
        with self.assertRaises(sui_sni.SuiSniError):
            sui_sni.reality_rows(self.db)

    def test_select_row_reports_empty_reality_table(self):
        self.db.unlink()
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE tls (id INTEGER PRIMARY KEY, name TEXT, server TEXT, client TEXT)")
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(sui_sni.SuiSniError, "no Reality TLS rows found in s-ui.db"):
            sui_sni._select_row(self.db, None)

    def test_main_without_action_uses_tty_interactive_else_help(self):
        with patch.object(sui_sni.sys.stdin, "isatty", return_value=True), \
             patch.object(sui_sni, "_interactive", return_value=7) as interactive:
            self.assertEqual(sui_sni.main(["--db", str(self.db)]), 7)
        interactive.assert_called_once()
        with patch.object(sui_sni.sys.stdin, "isatty", return_value=False), \
             patch("argparse.ArgumentParser.print_help") as print_help:
            self.assertEqual(sui_sni.main(["--db", str(self.db)]), 0)
        print_help.assert_called_once()

    def test_interactive_empty_choices_are_safe_and_rollback_confirms(self):
        with patch.object(sui_sni, "rollback", return_value=0) as rollback_call, \
             patch("builtins.input", side_effect=["4", "n", "0"]):
            self.assertEqual(sui_sni._interactive("none", self.db), 0)
        rollback_call.assert_called_once_with(self.db, "none", yes=False)

        with patch.object(sui_sni, "probe_domains", return_value=([], [])), \
             patch("builtins.input", side_effect=["1", "0"]), \
             patch.object(sui_sni, "set_sni") as set_call:
            self.assertEqual(sui_sni._interactive("none", self.db), 0)
        set_call.assert_not_called()

        passing = ([{"domain": "www.ucla.edu", "rtt": 0.1}], [])
        with patch.object(sui_sni, "probe_domains", return_value=passing), \
             patch("builtins.input", side_effect=["1", "", "0"]), \
             patch.object(sui_sni, "set_sni") as set_call:
            self.assertEqual(sui_sni._interactive("none", self.db), 0)
        set_call.assert_not_called()

        with patch("builtins.input", side_effect=["2", "", "0"]), \
             patch.object(sui_sni, "set_sni") as set_call:
            self.assertEqual(sui_sni._interactive("none", self.db), 0)
        set_call.assert_not_called()

    def test_set_updates_reality_preserves_wildcard_and_permissions(self):
        with patch.object(sui_sni, "probe_domain", return_value={"ok": True}), \
             patch.object(sui_sni, "_service_action", return_value=True) as service, \
             patch.object(sui_sni, "_service_running", return_value=True), \
             patch.object(sui_sni, "_wait_running", return_value=True), \
             patch.object(sui_sni, "_subboost_refresh", return_value=True):
            self.assertEqual(sui_sni.set_sni(self.db, "systemd", "www.ucla.edu", no_probe=False, yes=True), 0)
        self.assertEqual([call.args for call in service.call_args_list], [("systemd", "stop"), ("systemd", "start")])
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o640)
        rows = sui_sni.reality_rows(self.db)
        self.assertEqual(rows[0]["server_name"], "www.ucla.edu")
        conn = sqlite3.connect(self.db)
        wildcard = conn.execute("SELECT server FROM tls WHERE name='tls-wildcard'").fetchone()[0]
        client = json.loads(conn.execute("SELECT client FROM tls WHERE id=1").fetchone()[0])
        conn.close()
        self.assertIn("certificate_path", json.loads(wildcard))
        self.assertEqual(client["server_name"], "www.ucla.edu")
        backups = list((self.base / ".sui-sni-backups").glob("*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(stat.S_IMODE((self.base / ".sui-sni-backups").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

    def test_subboost_post_uses_local_endpoint_without_secret_output(self):
        env = self.base / "subboost.env"
        env.write_text("SUBBOOST_LOCAL_PORT=39001\nCRON_SECRET=do-not-print-this\n")
        request_seen = {}

        class Response:
            status = 204
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def fake_urlopen(request, timeout):
            request_seen["url"] = request.full_url
            request_seen["auth"] = request.get_header("Authorization")
            request_seen["timeout"] = timeout
            return Response()

        with patch.object(sui_sni, "SUBBOOST_ENV_PATH", env), \
             patch.object(sui_sni, "_run", return_value=subprocess.CompletedProcess([], 0, "true\n", "")), \
             patch.object(sui_sni.urllib.request, "urlopen", side_effect=fake_urlopen):
            output = io.StringIO()
            self.assertTrue(sui_sni._subboost_refresh())
        self.assertEqual(request_seen["url"], "http://127.0.0.1:39001/api/cron/update-subscriptions")
        self.assertEqual(request_seen["auth"], "Bearer do-not-print-this")
        self.assertEqual(request_seen["timeout"], 5)
        self.assertNotIn("do-not-print-this", output.getvalue())

    def test_set_rolls_back_when_service_start_fails(self):
        with patch.object(sui_sni, "probe_domain", return_value={"ok": True}), \
             patch.object(sui_sni, "_service_action", side_effect=lambda mode, action: action != "start"), \
             patch.object(sui_sni, "_wait_running", return_value=False), \
             patch.object(sui_sni, "_service_running", return_value=False):
            with self.assertRaises(sui_sni.SuiSniError):
                sui_sni.set_sni(self.db, "systemd", "www.ucla.edu", no_probe=True, yes=True)
        self.assertEqual(sui_sni.reality_rows(self.db)[0]["server_name"], "www.berkeley.edu")

    def test_explicit_rollback_and_multiple_rows_need_tls(self):
        self._create_db(multiple=True)
        with self.assertRaises(sui_sni.SuiSniError):
            sui_sni.set_sni(self.db, "none", "www.ucla.edu", no_probe=True, yes=True)
        with patch.object(sui_sni, "_service_action", return_value=True), patch.object(sui_sni, "_wait_running", return_value=True):
            sui_sni.set_sni(self.db, "none", "www.ucla.edu", tls_name="tls-reality", no_probe=True, yes=True)
        backup = sorted((self.base / ".sui-sni-backups").glob("*.bak"))[0]
        with patch.object(sui_sni, "_subboost_refresh", return_value=True):
            sui_sni.rollback(self.db, "none", str(backup), yes=True, no_subboost=True)
        self.assertEqual(sui_sni.reality_rows(self.db)[0]["server_name"], "www.berkeley.edu")

    def test_vpskit_help_and_menu_wiring(self):
        help_result = subprocess.run(["bash", str(ROOT / "vpskit.sh"), "--help"], text=True, capture_output=True)
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("--sui-sni", help_result.stdout)
        menu = (ROOT / "modules" / "07-srv-stacks.sh").read_text()
        self.assertIn("srv_sui_sni_menu", menu)
        self.assertIn("s-ui Reality", menu)
        vpskit = (ROOT / "vpskit.sh").read_text()
        self.assertIn("sui_sni_help", vpskit)
        self.assertIn("[[ \"$sui_sni_help\" == true ]] || require_root", vpskit)
        self.assertEqual(subprocess.run(["bash", "-n", str(ROOT / "vpskit.sh"), str(ROOT / "modules/07-srv-stacks.sh")]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
