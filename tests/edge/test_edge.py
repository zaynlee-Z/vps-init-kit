"""Run from a copy below /tmp. Uses no network, live host services or real credentials."""

import configparser
import contextlib
import datetime
import gzip
import io
import json
import os
from pathlib import Path
import py_compile
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
if not REPO.is_relative_to("/tmp"):
    raise SystemExit("Copy the repository to /tmp before running the offline suite")
sys.path.insert(0, str(REPO / "lib"))
import edge_runtime as rt
import edge_policy as p
import edge_cli
from edge_access_log import parse_access_log
from shield_collector import parse_event
import srv_restore

CFG = p.TPL / "edge.example.json"
SNIPS = REPO / "templates/srv/nginx-snippets"


def ndjson(nets, **meta):
    return (
        "\n".join(
            json.dumps(row)
            for row in [
                *(dict(cidr=n, sblid="SBL-test", rir="test") for n in nets),
                dict(
                    type="metadata",
                    timestamp=100,
                    terms="fixture",
                    copyright="fixture",
                    records=len(nets),
                )
                | meta,
            ]
        )
        + "\n"
    ).encode()


class BatchOneTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.live = self.root / "srv"
        self.arc = self.root / "archive.tar.gz"
        self.ports = "".join(f"{key}={32000 + index}\n" for index, key in
                             enumerate(sorted(srv_restore.PORTS)))
        self.ports += (
            "SRV_DOMAIN=example.org\nSUI_ADMIN_USER=admin\nSUI_SUB_PATH=/sub/\n"
            "N100_TS_IP=100.64.0.254\nNPM_NET_IP=172.22.0.10\nSUI_NET_IP=172.22.0.20\n"
            "WARP_NET_IP=172.22.0.80\nPROM_SCRAPE_TOKEN=prom-fixture\nKEEPER_LOGIN_PASSWORD=keeper\n"
            "SUBBOOST_DB_PASSWORD=fixture\nSUBBOOST_ENCRYPTION_KEY=fixture\nSUBBOOST_JWT_SECRET=fixture\n"
            "SUBBOOST_CRON_SECRET=fixture\nSUBBOOST_SETUP_TOKEN=\n"
        )

    def archive(self, entries=(), *, ports=None):
        with tarfile.open(self.arc, "w:gz") as archive:
            if ports is not False:
                entries = (("srv/ops/ports.env", tarfile.REGTYPE, "", 0o600,
                            self.ports if ports is None else ports), *entries)
            for name, kind, link, mode, content in entries:
                item = tarfile.TarInfo(name)
                item.type, item.linkname, item.mode = kind, link, mode
                item.uid = os.geteuid()
                item.gid = os.getegid()
                data = content.encode()
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data) if item.isreg() else None)

    def restore(self):
        module = self.root / "srv-module.sh"
        module.write_text(
            (REPO / "modules/07-srv-stacks.sh").read_text()
            .replace('readonly SRV_ROOT="/srv"', f"readonly SRV_ROOT={shlex.quote(str(self.live))}")
            .replace('readonly SRV_PORTS_FILE="/srv/ops/ports.env"', 'readonly SRV_PORTS_FILE="$SRV_ROOT/ops/ports.env"')
            .replace('/run/vpskit-srv-archive.lock', '"$SRV_ROOT.lock"')
        )
        code = r'''
VPSKIT_ROOT="$1"
source "$VPSKIT_ROOT/lib/common.sh"
source "$2"
NON_INTERACTIVE=true
require_root() { :; }
detect_os() { :; }
detect_network() { PUBLIC_IPV4=192.0.2.48; }
edge_managed() { return 1; }
nft() { return 1; }
_ensure_service_uid() { :; }
chown() { :; }
_srv_stop_running_containers() { touch "$SRV_ROOT.stop-called"; }
docker() {
    [[ "$1 $2" == "network inspect" ]] || return 1
    echo '[{"Subnet":"172.22.0.0/24","Gateway":"172.22.0.1"}]'
}
_setup_tailscale_ufw_and_fail2ban() { [[ "$SRV_DOMAIN" == example.org ]]; }
_setup_warp_maintenance_timer() { :; }
_generate_srv_runbook() { :; }
edge_cli() { [[ "$*" == "--edge-render --domain example.org" ]]; }
srv_restore_archive "$3"
'''
        return subprocess.run(["bash", "-euo", "pipefail", "-c", code, "restore", str(REPO),
                               str(module), str(self.arc)], cwd=REPO, text=True,
                              env={**os.environ, "VPSKIT_LOG_FILE": str(self.root / "restore.log")},
                              capture_output=True, timeout=20)

    def test_restore_rejects_unsafe_members_and_bad_ports_before_live_changes(self):
        marker = self.root / "outside"
        marker.write_text("unchanged")
        archive_entries = (
            (str(marker), tarfile.REGTYPE, "", 0o600, "invalid"),
            ("srv/data/../outside", tarfile.REGTYPE, "", 0o600, "invalid"),
            ("srv/data/cpa/fifo", tarfile.FIFOTYPE, "", 0o600, ""),
            ("srv/data/cpa/character", tarfile.CHRTYPE, "", 0o600, ""),
            ("srv/data/cpa/block", tarfile.BLKTYPE, "", 0o600, ""),
            ("srv/data/cpa/setuid", tarfile.REGTYPE, "", 0o4755, "invalid"),
            ("srv/data/cpa/setgid", tarfile.REGTYPE, "", 0o2755, "invalid"),
            ("srv/data/cpa/link", tarfile.SYMTYPE, str(marker), 0o777, ""),
            ("srv/data/cpa/link", tarfile.SYMTYPE, "../../../outside", 0o777, ""),
            ("srv/data/cpa/link", tarfile.LNKTYPE, "srv/../outside", 0o600, ""),
            ("srv/data/cpa/link", tarfile.LNKTYPE, str(marker), 0o600, ""),
        )
        for entry in archive_entries:
            with self.subTest(entry=entry[0]):
                self.archive((entry,))
                result = self.restore()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse(self.live.exists())
                self.assertFalse(self.live.with_suffix(".stop-called").exists())
                self.assertEqual(marker.read_text(), "unchanged")
        for ports in (False, "SRV_DOMAIN=example.org\n",
                      self.ports + f'SRV_DOMAIN="$(touch {self.root / "executed"})"\n'):
            with self.subTest(ports=ports):
                self.archive(ports=ports)
                self.assertNotEqual(self.restore().returncode, 0)
                self.assertFalse((self.root / "executed").exists())
                self.assertFalse(self.live.exists())

    def test_restore_merges_valid_archive_and_never_sources_ports_env(self):
        marker = self.root / "executed"
        self.live.mkdir()
        outside = self.root / "keep"
        outside.write_text("unrelated data")
        outside.chmod(0o640)
        (self.live / "data").mkdir()
        (self.live / "data/existing").write_text("preserved")
        hmac = self.live / "data/cpa/plugin-data/reductant/hmac.key"
        hmac.parent.mkdir(parents=True)
        hmac.symlink_to(outside)
        (self.live / "logs/npmplus").mkdir(parents=True)
        (self.live / "logs/npmplus/access.log").symlink_to(outside)
        extra = f'BASH_ENV="$(touch {marker})"\n$(touch {marker})\n'
        self.archive((
            ("srv/data/cpa/config.yaml", tarfile.REGTYPE, "", 0o644, "port: 8317\n"),
            ("srv/data/npmplus/tls/cert", tarfile.REGTYPE, "", 0o600, "fixture"),
            ("srv/data/npmplus/tls/live-cert", tarfile.SYMTYPE, "cert", 0o777, ""),
            ("srv/data/npmplus/tls/copied-cert", tarfile.LNKTYPE, "srv/data/npmplus/tls/cert", 0o600, ""),
            ("srv/stacks/07-derper/.env", tarfile.REGTYPE, "", 0o640, "DERP_HOST=old.example.org\n"),
        ), ports=self.ports + extra)
        outcome = self.restore()
        self.assertEqual(outcome.returncode, 0, outcome.stdout + outcome.stderr)
        self.assertFalse(marker.exists())
        self.assertNotIn("BASH_ENV", (self.live / "ops/ports.env").read_text())
        self.assertEqual((self.live / "ops/ports.env").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.live / "data/existing").read_text(), "preserved")
        self.assertEqual((self.live / "data/cpa/config.yaml").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.live / "stacks/07-derper/.env").read_text(), "DERP_HOST=192.0.2.48\n")
        self.assertEqual((self.live / "data/npmplus/tls/live-cert").read_text(), "fixture")
        cert = self.live / "data/npmplus/tls/copied-cert"
        self.assertEqual(cert.read_text(), "fixture")
        self.assertEqual(cert.stat().st_nlink, 1)
        self.assertTrue((self.live / "logs/npmplus/access.log").is_symlink())
        self.assertTrue(hmac.is_symlink())
        self.assertEqual(outside.read_text(), "unrelated data")
        self.assertEqual(outside.stat().st_mode & 0o777, 0o640)

    def test_restore_preflight_refuses_existing_symlink_directory(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.live / "data").mkdir(parents=True)
        (self.live / "data/cpa").symlink_to(outside, target_is_directory=True)
        self.archive((("srv/data/cpa/config.yaml", tarfile.REGTYPE, "", 0o600, "fixture"),))
        result = self.restore()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.live.with_suffix(".stop-called").exists())
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((self.live / "ops/ports.env").exists())

    def test_edge_wizard_compiles_preview_and_propagates_discovery_errors(self):
        module = REPO / "modules/08-edge.sh"
        source = module.read_text()
        preview = source.split(' - <<\'PYTHON\'\n', 1)[1].split("\nPYTHON", 1)[0]
        snippet = self.root / "preview.py"
        snippet.write_text(preview + "\n")
        py_compile.compile(str(snippet), doraise=True)
        (self.root / "lib").mkdir()
        fixture = self.root / "lib/edge_runtime.py"
        fixture.write_text("""
class Edge:
    def __init__(self, root):
        pass
    def discover_srv_defaults(self):
        return dict(domain='example.org', wan=['ens7', 'ens8'],
                    web=[{'wan': 'ens7', 'address': '192.0.2.10'},
                         {'wan': 'ens8', 'address': '2001:db8::8'}],
                    ssh_tcp=[22222], admin_tcp=[], bridge_gateway='172.22.0.1')
""")
        code = r'''
VPSKIT_ROOT="$1"
source "$2"
NON_INTERACTIVE=true
require_root() { :; }
log_step() { :; }
log_ok() { :; }
log_info() { :; }
log_warn() { echo "$*" >&2; }
edge_managed() { return 1; }
nft() { return 1; }
edge_cli() { printf '%s\n' "$*" >> "$VPSKIT_ROOT/edge-called"; }
edge_init_from_srv_wizard
'''
        def wizard():
            return subprocess.run(["bash", "-euo", "pipefail", "-c", code, "wizard", str(self.root), str(module)],
                                  cwd=REPO, text=True, capture_output=True, timeout=15)

        result = wizard()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ens7=192.0.2.10 | ens8=2001:db8::8", result.stdout)
        calls = self.root / "edge-called"
        self.assertIn("--edge-init-from-srv", calls.read_text())
        calls.unlink()
        fixture.write_text(fixture.read_text().replace("ssh_tcp=[22222]", "ssh_tcp=[]"))
        result = wizard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("无法生成边缘拓扑预览", result.stderr)
        self.assertFalse(calls.exists())


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.edge = rt.Edge(self.root)
        self.edge.render(CFG)
        self.c = self.edge.conf()

    def test_redacted_zero_status_is_not_a_block(self):
        when = "2026-12-06T19:30:00Z"
        line = f"[{when}] peer=203.0.113.8 site=fallback method=OTHER reason=none status=000"
        self.assertEqual(parse_access_log(line).status, 0)
        self.assertIsNone(parse_access_log(line.replace("status=000", "status=099")).status)
        raw = f'[06/Dec/2026:19:30:00 +0000] sample.example 203.0.113.8 0.1 "GET / HTTP/1.1" 000'
        self.assertIsNone(parse_access_log(raw).status)
        event = parse_event("npm-fallback", line)
        self.assertEqual((event.status, event.reason, event.blocked), (0, "client_close", False))

    def test_whitelist_edit_replaces_in_place_and_honors_cli_expiry_options(self):
        path = self.edge.ops / "source-whitelist.conf"
        original = ("# Custom header\n  First.example.net # front\n\n"
                    "203.0.113.8 scope=source-exempt expires=2027-01-01T00:00:00Z # trusted # ingress\n"
                    "# Keep this comment\n2001:db8::1\n\n")
        path.write_text(original)
        self.assertEqual([row["note"] for row in p.whitelist(original)], ["front", "trusted # ingress", ""])
        self.assertEqual(p.whitelist("home.example.net # 同\u0085一\u202e行\t备注")[0]["note"], "同一行 备注")
        with self.assertRaises(ValueError):
            p.whitelist("home.example.net # bad\x1b")
        fd = path.open("rt")
        self.addCleanup(fd.close)
        (self.edge.state / "enabled").touch()
        with (contextlib.redirect_stdout(io.StringIO()) as output,
              patch.object(self.edge, "policy") as publish,
              patch.object(edge_cli, "Edge", return_value=self.edge),
              patch.object(edge_cli, "os") as cli_os):
            cli_os.geteuid.return_value = 0
            edge_cli.main(["--wl", "edit", "203.0.113.8", "--source", "Home.Example.Net",
                           "--permanent", "--note", "new note"])
            expected = original.replace(original.splitlines()[3], "home.example.net # new note")
            self.assertEqual(path.read_text(), expected)
            self.assertEqual(fd.read(), original)
            edited = p.whitelist(path.read_text())[1]
            self.assertEqual(edited, {"source": "home.example.net", "scope": "geo", "expiry": None,
                                      "note": "new note"})
            edge_cli.main(["--wl", "edit", "home.example.net", "--days", "15", "--exempt", "--note", "temporary"])
            edited = p.whitelist(path.read_text())[1]
            self.assertEqual((edited["source"], edited["scope"], edited["note"]),
                             ("home.example.net", "source-exempt", "temporary"))
            self.assertAlmostEqual(edited["expiry"], time.time() + 15 * 86400, delta=2)
            self.edge.wl("list")
            self.assertIn("# temporary", output.getvalue())
            now = path.read_text()
            for old, source in (("home.example.net", "FIRST.example.net"),
                                ("home.example.net", "2001:0db8::1/128"),
                                ("missing.example.net", "another.example.net"),
                                ("home.example.net", "1.2.3.4/24")):
                with self.assertRaises(ValueError):
                    self.edge.wl("edit", source, old_source=old)
                self.assertEqual(path.read_text(), now)
        self.assertEqual(publish.call_count, 2)
        outside = self.root / "outside.conf"
        outside.write_text(original)
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaises(OSError):
            self.edge.wl("edit", "home.example.net", old_source="203.0.113.8")
        self.assertEqual(outside.read_text(), original)

    def test_npmplus_configured_hosts_reads_only_bounded_regular_configs(self):
        base = self.root / "srv/data/npmplus/nginx"
        proxy = base / "proxy_host"
        redirects = base / "redirection_host"
        redirects.mkdir(parents=True)
        (redirects / "1.conf").write_text("server { server_name redirect.example.net; }\n")
        self.assertIsNone(rt.npmplus_configured_hosts(self.root))
        proxy.mkdir()
        outside = self.root / "outside.conf"
        outside.write_text("server_name linked.example.net;\n")
        (proxy / "1.conf").symlink_to(outside)
        os.mkfifo(proxy / "2.conf")
        (proxy / "3.conf").write_text("server_name large.example.net;\n" + " " * (256 * 1024))
        self.assertIsNone(rt.npmplus_configured_hosts(self.root))
        (proxy / "4.conf").write_text("server {\n # server_name comment.example.net;\n"
                                     "  server_name FIRST.Example.Net second.example.net\n"
                                     "    sub.example.com *.ignored.example.net _ $host; # safe\n}\n")
        self.assertEqual(rt.npmplus_configured_hosts(self.root),
                         {"first.example.net", "second.example.net", "sub.example.com", "redirect.example.net"})
        self.assertEqual(self.edge.conf()["domain"], "example.com")
        sites = {site["host"]: site["exists_in_npm"] for site in self.edge.site_inventory(self.c)}
        self.assertEqual(sites["api.example.com"], False)
        self.assertEqual(sites["sub.example.com"], True)
        self.assertNotIn("redirect.example.net", sites)
        proxy.rename(base / "real_proxy")
        proxy.symlink_to(base / "real_proxy", target_is_directory=True)
        self.assertIsNone(rt.npmplus_configured_hosts(self.root))

    def test_t01_cpa_current_workspace(self):
        s = (SNIPS / "cpa-v1-guard.conf").read_text()
        self.assertLess(s.index("include /etc/vpskit-edge/ordinary.conf;"), s.index("# 1. 仅放行"))
        path, ws, query, *creds = re.findall(r'^if \(\$\w+ [!~*]+ "([^"]+)"\)', s, re.M)
        for route in ["/v1/models", "/v1beta/models"]:
            self.assertRegex(route, path)
            self.assertNotRegex(route, ws)
        self.assertNotRegex("/management.html", path)
        self.assertRegex("/v1/ws", ws)
        self.assertRegex("model=x&key=SAMPLE", query)
        self.assertEqual(len(creds), 3)
        for label, regex in zip(("Bearer ", "", ""), creds):
            self.assertIn(r"\S{6,}", regex)
            for key, ok in [("abcdef", True), ("abcde", False), ("", False), ("ab cd!", False)]:
                self.assertEqual(bool(re.fullmatch(regex, label + key, re.I)), ok)
        for line in [
            "# if ($request_method = OPTIONS)",
            "proxy_request_buffering off;",
            "proxy_buffering off;",
        ]:
            self.assertIn(line, s)

    def test_t02_probe_config_and_decisions(self):
        for codes, count in [(["US"], 3), ([], 2)]:
            ver, probes = self.edge.version(self.c, codes, [], b"fixture-db")
            cfg = (self.edge.ng / ver / "policy.conf").read_text()
            allowed = set(re.findall(r"^    ([A-Z]{2}) 0;", cfg, re.M))
            self.assertEqual(allowed, p.ISO - set(codes))
            self.assertEqual(len(probes), count)
            for name, addr, country, deny in probes:
                self.assertEqual(country not in allowed, bool(deny))
                self.assertIn(f'set $vpskit_peer "{addr}";', cfg)
            self.assertIn("listen unix:/run/vpskit-edge-active.sock;", cfg)
            self.assertNotIn("/tmp/vpskit-edge-active.sock", cfg)
            self.assertIn("source=$vpskit_peer", cfg)
            self.assertIn("if ($vpskit_region_deny) { return 451; }", cfg)
            probe_cfg = (self.edge.ng / ver / "probe.conf").read_text()
            self.assertIn("error_log /dev/null crit;", probe_cfg)
            self.assertNotIn("error_log stderr", probe_cfg)
            self.assertIn("client_body_temp_path /tmp/vpskit-edge-body_temp;", probe_cfg)
            self.assertIn(f"include /etc/vpskit-edge/{ver}/region.conf;", probe_cfg)
            self.assertEqual(self.edge.probe_socket(ver, "active"), "/run/vpskit-edge-active.sock")
            self.assertEqual(self.edge.probe_socket(ver, "candidate"), "/tmp/vpskit-edge-candidate.sock")
            with patch.object(rt, "run", return_value="HTTP/1.1 200 OK\r\n\r\nwrong") as mock_probe:
                with self.assertRaises(ValueError):
                    self.edge.probe(ver, probes, "candidate")
                self.assertIn("/tmp/vpskit-edge-candidate.sock", mock_probe.call_args.args)
            with patch.object(rt, "run", return_value="HTTP/1.1 200 OK\r\n\r\nwrong") as mock_active:
                with self.assertRaises(ValueError):
                    self.edge.probe(ver, probes, "active")
                self.assertIn("/run/vpskit-edge-active.sock", mock_active.call_args.args)
        legacy_dir = self.edge.ng / ("0" * 24)
        legacy_dir.mkdir(exist_ok=True)
        (legacy_dir / "policy.conf").write_text("server {\n    listen unix:/tmp/vpskit-edge-active.sock;\n}\n")
        self.assertEqual(self.edge.probe_socket("0" * 24, "active"), "/tmp/vpskit-edge-active.sock")
        ver, probes = self.edge.version(self.c, ["US"], [], b"fixture-db")
        seen = []

        def fake_run(*args, **kw):
            seen.append(args)
            if "-c" in args and "-t" not in args and "-s" not in args:
                raise RuntimeError("daemon timeout")
            return ""

        with patch.object(rt, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "daemon timeout"):
                self.edge.candidate(ver, probes)
        self.assertTrue(any("-s" in a and "stop" in a for a in seen))
        self.assertTrue(any("rm" in a and "/tmp/vpskit-edge-candidate.sock" in a for a in seen))
        with self.assertRaises(ValueError):
            self.edge.version(self.c, ["CN"], [], b"db")

    def test_t03_lists_empty_expiry_and_gateway(self):
        self.assertEqual(p.whitelist((self.edge.ops / "source-whitelist.conf").read_text()), [])
        self.assertEqual(p.countries("  US # x\nUS\n"), ["US"])
        self.assertEqual(p.countries("!CN\n"), sorted(p.ISO - {"CN"}))
        for raw in ["XX", "us", "# comment\x00", "AUS", "US CN", "!CN\nUS", "!XX"]:
            with self.assertRaises(ValueError):
                p.countries(raw)
        eff_cn = self.edge.with_probes(self.c, p.countries("!CN\n"))
        self.assertEqual(eff_cn["allow_probe"][1], "CN")
        self.assertIn(eff_cn["deny_probe"][1], p.countries("!CN\n"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.edge.wl("add", "1.2.3.4", exempt=True, days=7, note="friend", sync=False)
            self.edge.wl("add", "home.example.org", sync=False)
            rows_wl = p.whitelist((self.edge.ops / "source-whitelist.conf").read_text())
            self.assertEqual([r["source"] for r in rows_wl], ["1.2.3.4/32", "home.example.org"])
            self.assertEqual(rows_wl[0]["scope"], "source-exempt")
            self.assertIsNotNone(rows_wl[0]["expiry"])
            self.edge.wl("del", "1.2.3.4", sync=False)
            rows_wl = p.whitelist((self.edge.ops / "source-whitelist.conf").read_text())
            self.assertEqual([r["source"] for r in rows_wl], ["home.example.org"])
            self.edge.geo("allow-only", ["cn"], sync=False)
            self.assertEqual(p.countries((self.edge.ops / "geo-deny-countries.conf").read_text()), sorted(p.ISO - {"CN"}))
            self.edge.geo("allow", ["jp"], sync=False)
            self.assertEqual(
                p.countries((self.edge.ops / "geo-deny-countries.conf").read_text()),
                sorted(p.ISO - {"CN", "JP"}),
            )
            self.edge.geo("deny", ["jp"], sync=False)
            self.assertEqual(p.countries((self.edge.ops / "geo-deny-countries.conf").read_text()), sorted(p.ISO - {"CN"}))
            self.edge.geo("reset", sync=False)
            self.assertEqual(p.countries((self.edge.ops / "geo-deny-countries.conf").read_text()), [])
            self.edge.geo("deny", ["kp", "ir"], sync=False)
            self.assertEqual(p.countries((self.edge.ops / "geo-deny-countries.conf").read_text()), ["IR", "KP"])
            self.edge.geo("allow", ["kp"], sync=False)
            self.assertEqual(p.countries((self.edge.ops / "geo-deny-countries.conf").read_text()), ["IR"])
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "1.2.3.4/24",
            "*.com",
            "1.2.3.04",
            "name.ddns scope=no",
            "host.xx target=ssh",
            "host.xx scope=geo scope=geo",
            "host.xx expires=2026-02-30T12:00:00Z",
            "host.xx;foo",
        ]:
            with self.assertRaises(ValueError):
                p.whitelist(bad)
        rows = p.whitelist("192.0.2.44 scope=source-exempt expires=2026-01-01T00:00:00Z\n172.22.0.20")
        self.assertEqual(p.memberships(rows, {}, 1790000000, "172.22.0.1")[:2], (["172.22.0.20/32"], []))
        with self.assertRaises(ValueError):
            p.memberships(p.whitelist("172.22.0.0/24"), {}, 1, "172.22.0.1")

    def test_t04_nft_order_endpoints_and_empty_sets(self):
        cfg = p.firewall(self.c)
        self.assertIn("priority mangle;", cfg)
        self.assertLess(cfg.index("ct direction reply return"), cfg.index("saddr @f2b_guard"))
        self.assertLess(cfg.index("saddr @f2b_ssh_v6"), cfg.index("ct state !="))
        self.assertIn("elements = { 80, 443 }", cfg)
        rules = [line for line in cfg.splitlines() if "saddr @source_exempt" in line]
        self.assertEqual(len(rules), 6)
        web_rules = [rule for rule in rules if "source_exempt_web" in rule]
        ssh_rules = [rule for rule in rules if "source_exempt_ssh" in rule]
        self.assertEqual(len(web_rules), 4)
        self.assertEqual(len(ssh_rules), 2)
        self.assertTrue(all("fib daddr type local iifname ." in rule for rule in web_rules))
        self.assertTrue(all("ct state new" not in rule for rule in web_rules))
        prerouting = cfg.split("chain prerouting", 1)[1]
        for version, proto in ((4, "ip"), (6, "ip6")):
            rule = f"fib daddr type local tcp dport @ssh_ports {proto} saddr @source_exempt_ssh_v{version} return"
            self.assertIn(rule, prerouting)
            self.assertLess(prerouting.index("@admin_tcp"), prerouting.index(rule))
            self.assertLess(prerouting.index(rule), prerouting.index("ct state !="))
        self.c["web"][0]["udp"] = []
        cfg = p.firewall(self.c)
        self.assertRegex(cfg, r"set intel_exempt_web_udp_v4 \{[^}]+; \}")
        self.assertNotRegex(cfg, r"set intel_exempt_web_udp_v4 [^}]*elements")
        self.assertEqual(len(re.findall(r"set f2b_\w+ \{ type ipv[46]_addr; flags timeout; \}", cfg)), 12)
        self.assertIn("tcp dport != @ssh_ports ip saddr @f2b_proxy_v4 counter drop", cfg)
        self.assertIn("meta l4proto udp ip6 saddr @f2b_proxy_v6 counter drop", cfg)
        self.assertIn("tcp dport != @ssh_ports ip saddr @f2b_portscan_v4 counter drop", cfg)
        self.assertIn("ip saddr @f2b_recidive_v4 counter drop", cfg)

    def test_legacy_web_exempt_snapshot_upgrade(self):
        legacy = p.firewall(self.c, legacy_web_exempt=True)
        intel = legacy.split("chain intel_drop_check", 1)[1].split("chain prerouting", 1)[0]
        self.assertIn("ct state new fib daddr type local", intel)
        self.assertIn("@source_exempt_web_v4 return", intel)
        self.assertNotIn("public_tcp", legacy)
        self.assertNotIn("public_udp", legacy)
        self.assertNotIn("source_exempt_web", legacy.split("chain prerouting", 1)[1])

        e = self.edge
        e.paths.nft.write_text(legacy)
        rules = p.firewall(self.c, plan=e.plan)
        self.assertEqual(e.firewall_snapshot(self.c, rules), legacy)

        def run(*args, **kwargs):
            if args[:2] == ("nft", "-j"):
                return '{"nftables": []}'
            return ""

        with (patch.object(rt, "run", side_effect=run), patch.object(rt, "nft"),
              patch.object(e, "_preflight_upgrade"), patch.object(e, "_fail2ban_overlay", return_value={}),
              patch.object(e, "publish_sites"), patch.object(e, "_sync_blacklist_best_effort"),
              patch.object(e, "_sync_host_firewall")):
            e.upgrade_runtime()
        upgraded = e.paths.nft.read_text()
        self.assertIn("chain prerouting", upgraded)
        self.assertIn("@source_exempt_web_v4 return", upgraded.split("chain prerouting", 1)[1])
        self.assertNotIn("ct state new", upgraded)

    def test_t05_t08_routing_and_admin_guards(self):
        routing = json.loads((REPO / "templates/srv/s-ui-snippets/routing-and-warp.json").read_text())[
            "rules"
        ]
        self.assertTrue(routing[2]["auth_user"] and routing[3]["auth_user"])
        self.assertEqual(routing[4]["action"], "reject")
        self.assertIn("api.__SRV_DOMAIN__", routing[6]["domain"])
        self.assertIn("sub.__SRV_DOMAIN__", routing[6]["domain"])
        for f in SNIPS.glob("admin-*-guard.conf"):
            s = f.read_text()
            if f.name == "admin-shield-guard.conf":
                allow = "$admin_shield_allowed"
                self.assertIn('if ($ssl_server_name != "ops-kit.__SRV_DOMAIN__") { return 421; }', s)
                self.assertTrue(edge_cli.shield_lifecycle.live_sse_location(s))
                location = s.split("location = /api/live-inbound {", 1)[1].split("}", 1)[0]
                for option in ("proxy_buffering off;", "proxy_cache off;", "proxy_read_timeout 3600s;",
                               "proxy_ignore_client_abort off;"):
                    self.assertIn(option, location)
            else:
                allow = "$admin_rescue_allowed"
                self.assertNotIn("$ssl_server_name", s)
            self.assertLess(
                s.index('if ($http_host = "")'), s.index(f"set {allow} 0;")
            )
            self.assertNotIn("$remote_addr", s)
            self.assertNotIn("$http_x_forwarded_for", s)
            self.assertNotIn("ordinary.conf", s)
            self.assertIn("$vpskit_peer", s)
        self.assertEqual(len(list((REPO / "templates/srv/stacks").glob("*/compose.yaml"))), 10)
        custom = dict(self.c, status_sites=["kom"], api_sites=["api", "api2.example.org"])
        p.config(custom)
        custom_http = rt.base_http(
            custom["domain"],
            custom["admin_sites"],
            custom["fallback_names"],
            {"api": custom["api_sites"], "status": custom["status_sites"]},
        )
        self.assertIn('"kom.example.com" status;', custom_http)
        self.assertIn('"api2.example.org" api;', custom_http)
        self.assertIn('"sub.example.com" sub;', custom_http)

    def test_t06_t12_dynamic_deadlines_and_disjoint_jails(self):
        addr, expired = "45.44.40.7", "2606:4700:44::1"
        with (patch.object(rt, "nft") as nft, patch.object(time, "time", return_value=150),
              patch.object(self.edge, "protected", return_value=[]), patch.object(rt, "run", return_value="")):
            rows = [
                dict(ip=addr, kind="guard", expiry=250),
                dict(ip=expired, kind="ssh", expiry=120),
            ]
            p.atomic(self.edge.state / "handoff.json", rows)
            self.edge.replay_legacy()
            self.assertIn("timeout 100s", "".join(x.args[0] for x in nft.call_args_list))
            self.edge.ticket("ban", "guard", addr, 20)
            self.assertIn("timeout 100s", nft.call_args.args[0])
            self.edge.ticket("ban", "scan", addr, 40)
            self.assertIn(f"f2b_scan_v4 {{ {addr} timeout 40s", nft.call_args.args[0])
            self.edge.ticket("unban", "scan", addr)
            self.assertNotIn("add element", nft.call_args.args[0])
            self.edge.ticket("unban", "guard", addr)
            self.assertIn("timeout 100s", nft.call_args.args[0])
            self.edge.ticket("ban", "ssh", expired, 99, start=10)
            self.assertNotIn("add element", nft.call_args.args[0])
            nft.side_effect = RuntimeError("fixture")
            with self.assertRaises(RuntimeError):
                self.edge.ticket("ban", "ssh", addr, 25)
        with (
            patch.dict("os.environ", {"SSH_CONNECTION": f"::ffff:{addr} 54321 192.0.2.10 22222"}),
            patch.object(rt, "run", side_effect=RuntimeError("fail2ban stopped")),
            patch.object(
                self.edge, "bans", return_value=[dict(kind="guard", ip=addr, expiry=250)]
            ),
            patch.object(rt, "nft") as nft,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.edge.unban("self")
            self.assertEqual(p.read_json(self.edge.state / "handoff.json"), [rows[1]])
            self.assertIn(f"destroy element inet vpskit_edge f2b_guard_v4 {{ {addr} }}", nft.call_args.args[0])
            self.assertNotIn("add element", nft.call_args.args[0])
        self.assertEqual(rt.duration_seconds("1h2m3s500ms"), 3723.5)

    def test_t07_t09_t14_timestamp_strip_and_specific_addresses(self):
        fb = REPO / "templates/srv/fail2ban"
        names = ["guard", "auth-scan"]
        for name in names:
            filt = configparser.ConfigParser()
            path = fb / f"filter-npmplus-{name}.conf"
            filt.read(path)
            date = filt["Definition"]["datepattern"]
            pat = filt["Definition"]["failregex"].replace("<ADDR>", r"(?P<addr>[0-9A-Fa-f:.]+)")
            for addr in ["192.0.2.17", "2001:db8::15"]:
                for site, reason, status, match in [
                    ("fallback", "guard", 444, "guard"),
                    ("admin", "guard", 444, "guard"),
                    ("api", "guard", 444, "guard"),
                    ("api", "auth", 401, "auth-scan"),
                    ("sub", "auth", 403, "auth-scan"),
                    ("sub", "guard", 444, "guard"),
                    ("status", "guard", 444, "guard"),
                    ("status", "none", 401, ""),
                    ("api", "none", 429, ""),
                    ("api", "none", 451, ""),
                    ("sub", "none", 499, ""),
                    ("other", "none", 444, ""),
                    ("api", "none", 404, ""),
                    ("admin", "auth", 401, ""),
                ]:
                    stamp = "[2026-11-30T18:30:30-05:00]"
                    line = f"{stamp} peer={addr} site={site} method=GET reason={reason} status={status}"
                    self.assertTrue(date.startswith("^"))
                    import _strptime

                    fmt = date[1:].replace(r"\[", "[").replace(r"\]", "]")
                    timestamp = _strptime.TimeRE().compile(fmt).match(line)
                    self.assertIsNotNone(timestamp)
                    datetime.datetime.strptime(timestamp[0], fmt)
                    m = re.fullmatch(pat, line[timestamp.end() :])
                    self.assertEqual(
                        str(p.ip.ip_address(m["addr"])) if m else None, addr if name == match else None
                    )
                    if shutil.which("fail2ban-regex"):
                        file = self.root / "fixture.log"
                        file.write_text(line + "\n")
                        result = subprocess.check_output(
                            ["fail2ban-regex", "-o", "ip", str(file), str(path)], text=True
                        )
                        self.assertEqual(result.strip(), addr if name == match else "")
        raw = '[30/Nov/2026:18:30:30 -0500] 192.0.2.70:8443 192.0.2.17 0.000 "GET /fixture?key=FAKE HTTP/1.1" 444 0 0 - -'
        self.assertNotRegex(raw, pat)
        base = (self.edge.ng / "http-base.conf").read_text()
        self.assertIn("map $realip_remote_addr $vpskit_peer", base)
        self.assertNotIn("$http_x_forwarded_for", base)
        self.assertNotIn(
            "access_log",
            (SNIPS / "cpa-v1-guard.conf").read_text().split("# 1. 仅放行")[0].split("===\n")[-1],
        )

    def test_t10_drop_validation(self):
        nets = ["11.1.0.0/24", "11.1.0.0/24", "11.1.1.0/24"]
        info = p.validate_feed(ndjson(nets), 4, [], floor=1)
        self.assertEqual(
            (info["source_records"], info["distinct_cidrs"], info["networks"]), (3, 2, ["11.1.0.0/23"])
        )
        for v, wide, narrow in [(4, "11.0.0.0/8", "11.1.2.0/25"), (6, "2600::/19", "2600::/49")]:
            out = io.StringIO()
            with contextlib.redirect_stderr(out):
                p.validate_feed(ndjson([wide]), v, [], floor=1)
            self.assertIn("WARN", out.getvalue())
            with self.assertRaises(ValueError):
                p.validate_feed(ndjson([narrow]), v, [], floor=1)
        for bad in [
            ndjson(nets, records=2),
            ndjson(nets)[:-10],
            ndjson(nets) + b"{}\n",
            ndjson(nets, records=None),
            ndjson(["127.1.1.0/24"]),
            ndjson(["2001:db8::/32"]),
            ndjson(["8.0.0.0/7"]),
        ]:
            with self.assertRaises(ValueError):
                p.validate_feed(bad, 4, [], floor=1)
        with self.assertRaises(ValueError):
            p.validate_feed(ndjson(nets), 4, [p.ip.ip_network("11.1.0.1")], floor=1)
        with self.assertRaises(ValueError):
            p.validate_feed(ndjson(nets), 4, [])
        with self.assertRaises(ValueError):
            p.validate_feed(ndjson(nets, timestamp=101), 4, [], dict(info, source_records=4), floor=1)
        p.validate_feed(
            ndjson(nets + ["11.1.2.0/24"], timestamp=101), 4, [], dict(info, source_records=5), floor=1
        )
        self.assertEqual(p.MIN_RECORDS, {4: 1382, 6: 72})

    def test_t10_dual_family_update_and_preserved_snapshot(self):
        data = {4: ndjson(["11.1.0.0/24"] * 1382), 6: ndjson(["2600::/48"] * 72)}

        def fetch(url, timeout):
            response = io.BytesIO(data[4 if "v4" in url else 6])
            response.status = 200
            return response

        path = self.edge.state / "drop-status.json"
        with (
            patch.object(rt.urllib.request, "urlopen", side_effect=fetch),
            patch.object(self.edge, "protected", return_value=[]),
            patch.object(rt, "nft") as nft,
            patch.object(rt, "read_static", return_value=([], {"4": 1, "6": 1})),
        ):
            self.edge.drop()
            initial = p.read_json(path)["active"]
            self.assertEqual(initial["4"]["source_records"], 1382)
            self.assertEqual(initial["4"]["kernel_elements"], 1)
            writes = [c for c in nft.call_args_list if not c.kwargs.get("check")]
            self.assertEqual(len(writes), 1)
            self.assertIn("drop_v4", writes[0].args[0])
            self.assertIn("drop_v6", writes[0].args[0])
            nft.reset_mock()
            data[6] = data[6].splitlines()[0]
            with self.assertRaises(ValueError):
                self.edge.drop()
            nft.assert_not_called()
            self.assertEqual(p.read_json(path)["active"], initial)

    def test_t07_log_coverage_detects_bridge_gateway(self):
        logs = self.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        (logs / "access.log").touch()

        def check(peer, sites=("api", "sub", "status", "admin", "fallback"), full=True):
            def cmd(*args, **kwargs):
                if args[0] == "docker":
                    return "log_format alog '[$time_iso8601] peer=$vpskit_peer site=$vpskit_site method=$vpskit_method reason=$vpskit_reason status=$status';\naccess_log /data/nginx/logs/access.log alog;"
                return "\n".join(
                    f"[2026-12-01T06:30:35-05:00] peer={peer} site={site} method=GET reason=none status=200"
                    for site in sites
                )

            with patch.object(rt, "run", side_effect=cmd), contextlib.redirect_stdout(io.StringIO()):
                self.edge.check_logs(full_coverage=full)

        # Manual instances without fallback_access.log still pass C2 coverage and runtime audit.
        check("2001:db8::55")
        check("2001:db8::55", sites=("api",), full=False)
        with self.assertRaisesRegex(ValueError, "missing recent safe log classes"):
            check("2001:db8::55", sites=("api",), full=True)
        with self.assertRaisesRegex(ValueError, "桥网关"):
            check("172.22.0.1", sites=("api",), full=False)

    def test_t10_ddns(self):
        rows = p.whitelist("test.example scope=source-exempt")
        fn = lambda status, values: lambda _: (status, values)
        geo, exempt, cache = p.memberships(rows, {}, 100, "172.22.0.1", fn("ok", ["11.1.0.1/32"]))
        self.assertEqual(geo, exempt)
        for status, age, expected in [
            ("temporary", 14399, geo),
            ("temporary", 86400, []),
            ("absent", 1, []),
        ]:
            self.assertEqual(
                p.memberships(rows, cache, 100 + age, "172.22.0.1", fn(status, []))[0], expected
            )
        self.assertEqual(p.memberships(rows, {}, 123456, "172.22.0.1", fn("temporary", []))[0], [])

    def test_t10_publication_failure_restricts_previous_policy(self):
        e = self.edge
        (e.ops / "Country.mmdb").write_bytes(p.MMDB_METADATA_MARKER + b"fixture DB for transaction tests")
        (e.ops / "geo-deny-countries.conf").write_text("US\n")
        src = e.ops / "source-whitelist.conf"
        src.write_text("11.1.0.1 scope=source-exempt\n")
        with (
            patch.object(rt, "nft") as nft,
            patch.object(rt, "read_static", return_value=([], {})),
            patch.object(e, "candidate"),
            patch.object(e, "activate") as activate,
            patch.object(e, "_sync_host_firewall") as host_sync,
        ):
            e.policy()
            src.write_text("11.1.0.2 scope=source-exempt\n")
            with patch.object(e, "candidate", side_effect=ValueError("corrupt MMDB")):
                with self.assertRaises(ValueError):
                    e.policy()
            saved = p.read_json(e.state / "policy.json")
            self.assertEqual((saved["geo"], saved["exempt"]), ([], []))
            self.assertEqual(p.read_json(e.state / "publish.json")["stage"], "last-good")
            self.assertGreaterEqual(activate.call_count, 2)
            self.assertGreaterEqual(host_sync.call_count, 2)
            self.assertNotIn("f2b_", str(nft.call_args_list))
            self.assertEqual(rt.intersect(["11.1.0.0/24"], ["11.1.0.1/32"]), ["11.1.0.1/32"])

    def test_fail2ban_whitelist_policy_and_ddns_cache(self):
        e = self.edge
        path = e.etc / rt.WHITELIST_DEFAULTS
        self.assertNotIn(path, e.overlay())
        (e.ops / "Country.mmdb").write_bytes(p.MMDB_METADATA_MARKER + b"fixture DB")
        (e.ops / "source-whitelist.conf").write_text(
            "203.0.113.0/24\n2001:db8::8 scope=source-exempt\nhome.example\n"
            "stale.example\n198.51.100.7 expires=2000-01-01T00:00:00Z\n"
        )
        now = time.time()
        p.atomic(e.state / "ddns.json", {
            "home.example": {"time": now, "answers": ["198.51.100.8/32", "2001:db8::9/128"]},
            "stale.example": {"time": now - 86401, "answers": ["198.51.100.9/32"]},
        })

        def cached(*args):
            return p.memberships(*args, lookup=lambda _: ("temporary", []))

        with (
            patch.object(rt, "memberships", side_effect=cached),
            patch.object(rt, "nft"),
            patch.object(rt, "read_static", return_value=([], {})),
            patch.object(e, "candidate"), patch.object(e, "activate"),
            patch.object(rt, "run") as run,
        ):
            for phase in (None, "installing", "active"):
                if phase:
                    p.atomic(e.state / "migration.json", {"phase": phase})
                e.policy()
                if phase != "active":
                    self.assertFalse(path.exists())
                    run.assert_not_called()
            expected = ["198.51.100.8/32", "203.0.113.0/24", "2001:db8::8/127"]
            self.assertEqual(p.read_json(e.state / "policy.json")["geo"], expected)
            self.assertEqual(path.read_text(), "[DEFAULT]\nvpskit_whitelist_ips = " +
                             " ".join(["198.51.100.8/32", "2001:db8::8/127", "203.0.113.0/24"]) + "\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual([c.args for c in run.call_args_list], [
                ("fail2ban-client", "-t"), ("fail2ban-client", "reload"),
            ])
            run.reset_mock()
            e.policy()
            run.assert_not_called()
            (e.ops / "source-whitelist.conf").write_text("")
            e.policy()
            self.assertEqual(path.read_text(), "[DEFAULT]\nvpskit_whitelist_ips = \n")
            run.assert_any_call("fail2ban-client", "reload")

    def test_fail2ban_whitelist_failed_validation_retries(self):
        e = self.edge
        p.atomic(e.state / "migration.json", {"phase": "active"})
        path = e.etc / rt.WHITELIST_DEFAULTS
        for previous in (None, b"[DEFAULT]\nvpskit_whitelist_ips = 203.0.113.1/32\n"):
            if previous:
                p.atomic(path, previous, 0o644)
            with patch.object(rt, "run", side_effect=RuntimeError("invalid configuration")) as run:
                with self.assertRaisesRegex(RuntimeError, "invalid configuration"):
                    e._sync_fail2ban_whitelist(["203.0.113.2/32"])
                run.assert_called_once_with("fail2ban-client", "-t")
            self.assertEqual(path.read_bytes() if path.exists() else None, previous)
        with patch.object(rt, "run") as run:
            e._sync_fail2ban_whitelist(["203.0.113.2/32"])
            run.assert_any_call("fail2ban-client", "reload")

    def test_fail2ban_whitelist_add_unbans_only_active_single_hosts(self):
        e = self.edge
        (e.ops / "Country.mmdb").write_bytes(p.MMDB_METADATA_MARKER + b"fixture DB")
        with (
            patch.object(rt, "nft"),
            patch.object(rt, "read_static", return_value=([], {})),
            patch.object(e, "candidate"), patch.object(e, "activate"),
            patch.object(rt, "run", return_value="vpskit-edge") as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            e.wl("add", "203.0.113.1")
            run.assert_not_called()
            p.atomic(e.state / "migration.json", {"phase": "active"})
            for source, addr in (("203.0.113.1", "203.0.113.1"), ("2001:db8::1/128", "2001:db8::1")):
                run.reset_mock()
                e.wl("add", source)
                calls = [c.args for c in run.call_args_list]
                for jail in rt.JAILS:
                    unban = ("fail2ban-client", "set", jail, "unbanip", addr)
                    self.assertIn(unban, calls)
                    self.assertLess(calls.index(("fail2ban-client", "reload")), calls.index(unban))
            run.reset_mock()
            e.wl("edit", "203.0.113.2", old_source="203.0.113.1", note="edited")
            ignore_config = (e.etc / rt.WHITELIST_DEFAULTS).read_text()
            self.assertIn("203.0.113.2", ignore_config)
            self.assertNotIn("203.0.113.1", ignore_config)
            calls = [c.args for c in run.call_args_list]
            self.assertLess(calls.index(("fail2ban-client", "reload")),
                            calls.index(("fail2ban-client", "set", "sshd", "unbanip", "203.0.113.2")))
            for source, options in (
                ("203.0.113.0/24", {}),
                ("203.0.113.9", {"expires": "2000-01-01T00:00:00Z"}),
                ("203.0.113.10", {"sync": False}),
            ):
                run.reset_mock()
                e.wl("add", source, **options)
                self.assertFalse(any("unbanip" in c.args for c in run.call_args_list))

    def test_fail2ban_whitelist_templates(self):
        defaults = configparser.ConfigParser()
        defaults.read(rt.FB / "edge-rescue-defaults.conf")
        self.assertEqual(defaults["DEFAULT"]["ignoreip"], "127.0.0.0/8 ::1")
        self.assertEqual(defaults["DEFAULT"]["vpskit_whitelist_ips"], "")
        jails = configparser.ConfigParser(interpolation=None)
        jails.read(rt.FB / "jail-vpskit-edge.local")
        self.assertEqual(jails["sshd"]["mode"], "aggressive")
        for jail in rt.JAILS:
            self.assertEqual(jails[jail]["ignoreip"],
                             "%(known/ignoreip)s %(vpskit_rescue_ips)s %(vpskit_whitelist_ips)s")

    def test_fail2ban_whitelist_force_cleanup_without_backups(self):
        e = self.edge
        path = e.etc / rt.WHITELIST_DEFAULTS
        for phase in (None, "active"):
            if phase:
                p.atomic(e.state / "migration.json", {"phase": phase})
            path.parent.mkdir(parents=True, exist_ok=True)
            p.atomic(path, "[DEFAULT]\nvpskit_whitelist_ips = 203.0.113.1/32\n", 0o644)

            def command(*args):
                if args == ("systemctl", "restart", "fail2ban"):
                    self.assertFalse(path.exists())
                return ""

            with (
                patch.object(e, "bans", return_value=[]),
                patch.object(rt, "run", side_effect=command) as run,
                patch.object(rt, "table_exists", return_value=False),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                e.rollback(False, True)
                self.assertFalse(path.exists())
                run.assert_any_call("systemctl", "restart", "fail2ban")

    def test_t11_image_log_adapter_and_rotation(self):
        conf = self.root / "nginx.conf"
        launch = self.root / "launch.sh"
        conf.write_text("""http {
 log_format alog '[$time_local] $host$is_request_port$request_port $remote_addr $request_time "$request" $status $body_bytes_sent $bytes_sent $http_referer $http_user_agent';
 access_log off; # http
}
""")
        launch.write_text(
            'if [ "$LOGROTATE" = "true" ]; then while true; do logrotate --verbose --state /data/nginx/logs/logrotate.state /etc/logrotate; sleep 25h; done; fi &\n'
            'while true; do nginx -e stderr; done &\n'
            'while true; do index.js; done\n'
        )
        subprocess.run(["sh", p.TPL / "npmplus/patch-logging.sh", conf, launch], check=True)
        patched_launch = launch.read_text()
        self.assertNotIn("logrotate", patched_launch)
        self.assertIn(
            "while true; do rm -f /run/nginx.sock /run/vpskit-edge-active.sock /tmp/vpskit-edge-active.sock; nginx -e stderr; done &",
            patched_launch,
        )
        self.assertIn(
            "while true; do rm -f /run/npmplus.sock; index.js; done",
            patched_launch,
        )
        subprocess.run(["sh", "-n", str(launch)], check=True)
        line = next(l for l in conf.read_text().splitlines() if "log_format" in l)
        self.assertEqual(
            re.findall(r"\$\w+", line),
            [
                "$time_iso8601",
                "$vpskit_peer",
                "$vpskit_site",
                "$vpskit_service",
                "$vpskit_method",
                "$vpskit_reason",
                "$status",
            ],
        )
        lr_tpl = (p.TPL / "logrotate/npmplus").read_text()
        self.assertIn("nginx -e /dev/null -s reopen", lr_tpl)
        self.assertIn("\n    create 0640 20010 20010\n", lr_tpl)
        self.assertNotIn("copytruncate", lr_tpl)
        jail_cfg = configparser.ConfigParser()
        jail_cfg.read(REPO / "templates/srv/fail2ban/jail-vpskit-edge.local")
        for jname in ("npmplus-guard", "npmplus-auth-scan"):
            self.assertEqual(jail_cfg[jname]["backend"], "auto")
            self.assertEqual(jail_cfg[jname]["logpath"], "/srv/logs/npmplus/*access.log")
        logrotate_bin = shutil.which("logrotate") or (
            "/usr/sbin/logrotate" if Path("/usr/sbin/logrotate").exists() else None
        )
        if logrotate_bin:
            lr_dir = self.root / "lr-logs"
            lr_dir.mkdir(mode=0o750)
            sample = lr_dir / "access.log"
            sample.write_text("entry\n")
            sample.chmod(0o600)
            lr_conf = self.root / "lr.conf"
            uid, gid = (20010, 20010) if os.geteuid() == 0 else (os.geteuid(), os.getegid())
            lr_conf.write_text(lr_tpl.replace("/srv/logs/npmplus", str(lr_dir))
                               .replace("/usr/bin/docker", "/bin/false")
                               .replace("create 0640 20010 20010", f"create 0640 {uid} {gid}"))
            subprocess.run(
                [logrotate_bin, "-f", "-s", str(self.root / "lr.state"), str(lr_conf)],
                check=True,
                capture_output=True,
            )
            self.assertTrue((lr_dir / "access.log.1").is_file())
            self.assertEqual(sample.stat().st_mode & 0o777, 0o640)
            self.assertEqual((sample.stat().st_uid, sample.stat().st_gid), (uid, gid))

    def test_t13_migration_absolute_expiry_rule_ownership(self):
        raw = "192.0.2.4  2026-11-30 18:30:30 + 43205 = 2026-12-01 06:30:35"
        records = [
            dict(p.parse_bans(raw, "npmplus-scan")[0], kind="guard"),
            dict(ip="192.0.2.8", kind="ssh", expiry=1999999999),
            dict(ip="2001:db8::8", kind="ssh", expiry=1999999999),
            dict(ip="192.0.2.9", kind="ssh", expiry=1999999999),
        ]
        self.assertEqual(records[0]["end"], "2026-12-01 06:30:35")
        status = "\n".join(
            [
                "[ 1] 443/tcp REJECT FWD 192.0.2.4",
                "[ 2] 443/udp REJECT FWD 192.0.2.4 # manual",
                "[ 3] 80/tcp ALLOW FWD 192.0.2.4",
                "[ 4] 443/tcp REJECT FWD 192.0.2.5",
                "[ 5] Anywhere REJECT IN 192.0.2.8 # by Fail2Ban after 5 attempts against sshd",
                "[ 6] Anywhere (v6) REJECT IN 2001:db8::8 # by Fail2Ban after 5 attempts against sshd",
                "[ 7] Anywhere REJECT IN 192.0.2.9 # manual ssh block",
            ]
        )
        self.assertEqual(
            rt.owned_rules(status, records),
            [
                [
                    "route",
                    "delete",
                    "reject",
                    "proto",
                    "tcp",
                    "from",
                    "192.0.2.4",
                    "to",
                    "any",
                    "port",
                    "443",
                ],
                ["delete", "reject", "from", "192.0.2.8", "to", "any"],
                ["delete", "reject", "from", "2001:db8::8", "to", "any"],
            ],
        )
        with self.assertRaises(ValueError):
            p.parse_bans(raw.replace("43205", "123"), "sshd")

    def test_shield_and_fail2ban_tickets_keep_independent_deadlines(self):
        addr = "45.141.233.18"
        key = f"guard/{addr}"
        tickets = self.edge.state / "tickets.json"
        p.atomic(tickets, {key: 250})
        with patch.object(rt, "nft") as nft, patch.object(time, "time", return_value=150):
            self.edge.ticket("ban", "guard", addr, 200, source="shield")
            self.assertEqual(p.read_json(tickets)[key], {"fail2ban": 250, "shield": 350})
            self.edge.ticket("ban", "guard", addr, 20, source="shield")
            self.edge.ticket("ban", "guard", addr, 25)
            self.assertIn("timeout 200s", nft.call_args.args[0])
            self.edge.ticket("unban", "guard", addr)
            self.assertEqual(p.read_json(tickets)[key], {"shield": 350})
            self.assertIn("timeout 200s", nft.call_args.args[0])
            self.edge.ticket("ban", "guard", addr, -1)
            self.assertIn(f"add element inet vpskit_edge f2b_guard_v4 {{ {addr} }}", nft.call_args.args[0])
            self.edge.ticket("unban", "guard", addr, source="shield")
            self.assertEqual(p.read_json(tickets)[key], {"fail2ban": -1})
            self.edge.ticket("ban", "guard", addr, 200, source="shield")
            with (patch.object(rt, "run"), patch.object(self.edge, "bans", return_value=[
                {"kind": "guard", "ip": addr, "expiry": -1}
            ])):
                self.edge.unban(addr)
            self.assertEqual(p.read_json(tickets), {})
            self.assertNotIn("add element", nft.call_args.args[0])

    def test_t13_rollback_force_from_failed_old_service(self):
        e = self.edge
        backup = e.state / "legacy-overlay"
        backup.mkdir()
        for path, raw in e.overlay().items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        p.atomic(e.state / "migration.json", {"phase": "active", "rescue_backup": True})
        p.atomic(e.state / "enabled", "1")
        grace = e.state / "auto-unbanned.json"
        p.atomic(grace, {"45.141.233.1/32": time.time() + 86400})
        rows = [dict(ip="192.0.2.11", kind="scan", expiry=time.time() + 600)]
        with (
            patch.object(e, "bans", return_value=rows),
            patch.object(rt, "run", side_effect=RuntimeError("service unavailable")),
            patch.object(rt, "table_exists", return_value=True),
            patch.object(rt, "nft") as nft,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(RuntimeError):
                e.rollback(False, False)
            nft.assert_not_called()

            def broken(*args, **kwargs):
                if args == ("nft", "destroy", "table", "inet", "vpskit_edge"):
                    return ""
                raise RuntimeError("service unavailable")

            with patch.object(rt, "run", side_effect=broken) as commands:
                e.rollback(False, True)
                commands.assert_any_call("nft", "destroy", "table", "inet", "vpskit_edge")
            self.assertFalse(any(path.exists() for path in e.overlay()))
            self.assertFalse(grace.exists())
            self.assertEqual(p.read_json(e.state / "last-rollback.json")["bans"], rows)

    def test_jail_claims_preserve_shared_kind_deadlines_and_legacy_calls(self):
        edge = self.edge
        addr = "45.141.233.7"
        key = f"guard/{addr}"
        store = edge.state / "tickets.json"
        action = (rt.FB / "action-vpskit-edge.conf").read_text()
        self.assertEqual(action.count("--jail <name>"), 2)
        jails = configparser.RawConfigParser()
        jails.read(rt.FB / "jail-vpskit-edge.local")
        for name, kind in rt.JAILS.items():
            self.assertEqual(jails[name]["action"], f"vpskit-edge[kind={kind}, name={name}]")
        with (patch.object(edge_cli, "Edge", return_value=edge), patch.object(edge_cli.os, "geteuid", return_value=0),
              patch.object(rt.time, "time", return_value=100),
              patch.object(rt, "nft") as nft):
            edge_cli.main(["--edge-ticket", "ban", "guard", addr, "50", "100"])
            edge_cli.main(["--edge-ticket", "ban", "guard", addr, "150", "100", "--jail", "npmplus-guard"])
            edge_cli.main(["--edge-ticket", "ban", "guard", addr, "20", "100", "--claim", "npmplus-tls-scan"])
            self.assertEqual(p.read_json(store)[key],
                             {"fail2ban": 150, "f2b:npmplus-guard": 250, "f2b:npmplus-tls-scan": 120})
            self.assertIn("timeout 150s", nft.call_args.args[0])
            edge_cli.main(["--edge-ticket", "unban", "guard", addr, "--jail", "npmplus-tls-scan"])
            self.assertIn("timeout 150s", nft.call_args.args[0])
            edge_cli.main(["--edge-ticket", "unban", "guard", addr])
            self.assertEqual(p.read_json(store)[key], {"f2b:npmplus-guard": 250})

            edge.ticket("ban", "recidive", addr, -1, jail="vpskit-recidive")
            edge.ticket("ban", "portscan", addr, 13, jail="ufw-trap-scan")
            self.assertIn("add element", nft.call_args.args[0])
            self.assertIn("timeout 13s", nft.call_args.args[0])
            edge.ticket("ban", "recidive", addr, 30, source="shield")
            edge.ticket("unban", "recidive", addr, jail="vpskit-recidive")
            self.assertIn("timeout 30s", nft.call_args.args[0])
            edge.ticket("unban", "recidive", addr, source="shield")
            self.assertNotIn("timeout", nft.call_args.args[0])

    def test_rollback_unban_clears_inventory_and_readbacks_under_publish_lock(self):
        edge = self.edge
        transfer = edge.state / "rollback.json"
        permanent = dict(kind="recidive", ip="45.141.233.7", expiry=-1)
        finite = dict(kind="guard", ip="2606:4700:45::7", expiry=time.time() + 300)
        live = [permanent, finite]
        p.atomic(transfer, {"bans": live, "inventory_ok": True})
        p.atomic(edge.state / "handoff.json", live)
        p.atomic(edge.state / "tickets.json", {f"recidive/{permanent['ip']}": {"f2b:vpskit-recidive": -1}})

        def nft(batch):
            with (edge.state / "publish.lock").open("a") as held:
                with self.assertRaises(BlockingIOError):
                    rt.fcntl.flock(held, rt.fcntl.LOCK_EX | rt.fcntl.LOCK_NB)
            for row in live[:]:
                if f"{{ {row['ip']} }}" in batch:
                    self.assertNotIn(row, p.read_json(transfer)["bans"])
                    live.remove(row)

        with (patch.object(rt, "run"), patch.object(edge, "bans", side_effect=lambda: live[:]) as bans,
              patch.object(rt, "nft", side_effect=nft), contextlib.redirect_stdout(io.StringIO())):
            edge.unban(permanent["ip"])
            self.assertEqual(bans.call_count, 4)
            self.assertEqual(p.read_json(transfer)["bans"], [finite])
            self.assertEqual(p.read_json(edge.state / "handoff.json"), [finite])
            self.assertEqual(p.read_json(edge.state / "tickets.json"), {})
            edge.ticket("ban", "recidive", permanent["ip"], -1, jail="vpskit-recidive")
            self.assertEqual(live, [finite])
            edge.unban("all")
            self.assertEqual(bans.call_count, 8)
            self.assertEqual(p.read_json(transfer)["released"], [permanent, finite])
            self.assertFalse(p.read_json(transfer)["bans"])
            self.assertFalse(live)

        with (patch.object(rt, "run"), patch.object(rt, "table_exists", return_value=True),
              patch.object(rt, "nft") as nft, patch.object(edge, "legacy") as legacy,
              contextlib.redirect_stdout(io.StringIO())):
            edge.rollback(finish=True, force=False)
            legacy.assert_not_called()
            nft.assert_called_once_with("delete table " + rt.TABLE)
        self.assertFalse(transfer.exists())
        self.assertEqual(p.read_json(edge.state / "last-rollback.json")["released"], [permanent, finite])

    def test_rollback_permanent_ticket_instructions_and_force_audit(self):
        edge = self.edge
        addr = "45.141.233.7"
        rows = [{"kind": "recidive", "ip": addr, "expiry": -1}]
        p.atomic(edge.state / "rollback.json", {"bans": rows, "inventory_ok": True})
        with (patch.object(rt, "run") as run, patch.object(rt, "nft") as nft,
              patch.object(edge, "bans", return_value=rows), contextlib.redirect_stdout(io.StringIO())):
            with self.assertRaisesRegex(ValueError, f"--edge-unban {addr}"):
                edge.rollback(finish=True, force=False)
            with self.assertRaisesRegex(ValueError, "kernel readback"):
                edge.unban(addr)
            self.assertNotIn("add element", nft.call_args.args[0])
            p.atomic(edge.state / "rollback.json", {"bans": rows, "inventory_ok": True})
            edge.rollback(finish=True, force=True)
        nft.assert_called_once()
        run.assert_any_call("nft", "destroy", "table", "inet", "vpskit_edge")
        audit = p.read_json(edge.state / "last-rollback.json")
        self.assertEqual(audit["bans"], rows)
        self.assertIn(addr, " ".join(audit["warnings"]))

    def test_rollback_with_npmplus_stopped_restores_fail2ban_and_finishes_handoff(self):
        edge = self.edge
        (edge.state / "legacy-overlay").mkdir()
        (edge.state / "enabled").touch()
        calls = []

        def run(*args):
            calls.append(args)
            if args[:2] == ("docker", "ps"):
                return ""
            self.assertNotEqual(args[:2], ("docker", "exec"))
            return ""

        for region_active in (False, True):
            with self.subTest(region_active=region_active):
                p.atomic(edge.state / "migration.json", {"phase": "active"})
                if region_active:
                    rt.switch_link(edge.ng / "current", "previous-region")
                with (patch.object(edge, "root", Path("/")), patch.object(rt, "run", side_effect=run),
                      patch.object(edge, "legacy", return_value=[]), patch.object(edge, "bans", return_value=[]),
                      patch.object(rt, "table_exists", return_value=True), patch.object(rt, "nft") as nft,
                      patch.object(rt, "switch_access_log") as restore_log, patch.object(rt, "npm_nginx") as nginx,
                      contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO())):
                    edge.rollback(finish=True, force=False)
                restore_log.assert_not_called()
                nginx.assert_not_called()
                nft.assert_called_once_with("delete table " + rt.TABLE)
                self.assertIn("npmplus 容器未运行", err.getvalue())
                self.assertEqual((edge.ng / "current").resolve().name, rt.BOOT)
                self.assertFalse((edge.state / "migration.json").exists())
                rescue = ("systemctl", "restart", "fail2ban")
                handoff = ("systemctl", "disable", "--now", "vpskit-edge-nft.service")
                self.assertLess(calls.index(rescue), calls.index(handoff))
                calls.clear()

    def test_t13_forward_commit_and_normal_rollback(self):
        e = self.edge
        (e.ops / "source-whitelist.conf").write_text("198.51.100.42\n")
        old_filter = e.etc / "fail2ban/filter.d/ufw-udp-scan.conf"
        old_filter.parent.mkdir(parents=True)
        old_filter.write_text("# pre-existing filter\n")
        old = True
        calls = []
        now = int(time.time())
        stamp = lambda epoch: datetime.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")
        raw = f"192.0.2.4  {stamp(now - 10)} + 600 = {stamp(now + 590)}"
        ssh_raw = f"192.0.2.8  {stamp(now - 10)} + 600 = {stamp(now + 590)}"
        ufw = "\n".join(
            [
                "[ 1] 443/tcp REJECT FWD 192.0.2.4",
                "[ 2] 80/tcp REJECT FWD 192.0.2.4",
                "[ 3] 443/udp REJECT FWD 192.0.2.4",
                "[ 4] Anywhere REJECT IN 192.0.2.8 # by Fail2Ban after 5 attempts against sshd",
                "[ 5] 443/tcp ALLOW FWD Anywhere # VPSKit Docker",
            ]
        )

        def cmd(*args, **kw):
            nonlocal old
            calls.append(args)
            if args[0] == "ip":
                return "[]"
            if args == ("fail2ban-client", "status"):
                return "Jail list: " + ("sshd, npmplus-scan" if old else ", ".join(rt.JAILS))
            if args[-1] == "actions":
                return "Actions:\n" + (
                    ("ufw" if args[2] == "sshd" else "vpskit-ufw-docker") if old else "vpskit-edge"
                )
            if args[-1] == "--with-time":
                return raw if args[2] == "npmplus-scan" else ssh_raw
            if args == ("systemctl", "restart", "fail2ban"):
                old = not (e.etc / "fail2ban/jail.d/99-vpskit-edge.local").exists()
                whitelist = e.etc / rt.WHITELIST_DEFAULTS
                if old:
                    self.assertFalse(whitelist.exists())
                else:
                    self.assertEqual(whitelist.read_text(),
                                     "[DEFAULT]\nvpskit_whitelist_ips = 198.51.100.42/32\n")
            if args == ("ufw", "status", "numbered"):
                return ufw
            return ""

        bans = [
            dict(kind="guard", ip="192.0.2.4", expiry=now + 590),
            dict(kind="ssh", ip="192.0.2.8", expiry=now + 590),
        ]
        (e.etc / "resolv.conf").write_text("nameserver 9.9.9.9\n")
        with (
            patch.object(rt, "run", side_effect=cmd),
            patch.object(rt, "nft") as nft,
            patch.object(e, "bans", return_value=bans),
            patch.object(rt, "table_exists", return_value=True),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            e.migrate(False)
            self.assertFalse(any(a[:2] == ("ufw", "route") for a in calls))
            f2b_booting = {"left": 1}

            def race_cmd(*args, **kw):
                if (
                    not old
                    and args[:2] == ("fail2ban-client", "get")
                    and args[-1] == "actions"
                    and f2b_booting["left"]
                ):
                    f2b_booting["left"] -= 1
                    raise RuntimeError("fail2ban-client get failed (255)")
                return cmd(*args, **kw)

            with patch.object(rt, "run", side_effect=race_cmd), patch.object(time, "sleep"):
                e.migrate(True)
            self.assertEqual(old_filter.read_bytes(), (rt.FB / "filter-ufw-udp-scan.conf").read_bytes())
            cleanup = [a for a in calls if a[0] == "ufw" and "delete" in a]
            self.assertEqual(len(cleanup), 4)
            self.assertLess(calls.index(("systemctl", "restart", "fail2ban")), calls.index(cleanup[0]))
            self.assertFalse(old)
            e.rollback(False, False)
            self.assertTrue(old)
            self.assertEqual(old_filter.read_text(), "# pre-existing filter\n")
            self.assertFalse((e.etc / "systemd/system/fail2ban.service.d/70-vpskit-edge.conf").exists())
            ufw = ""
            with self.assertRaises(ValueError):
                e.rollback(True, False)
            self.assertNotIn("delete table", str(nft.call_args_list))
            ufw = "\n".join(
                [
                    *(
                        f"[{i}] {port} REJECT FWD 192.0.2.4"
                        for i, port in enumerate(["80/tcp", "443/tcp", "443/udp"], 1)
                    ),
                    "[4] Anywhere REJECT IN 192.0.2.8 # by Fail2Ban after 5 attempts against sshd",
                ]
            )
            e.rollback(True, False)
            nft.assert_called_with("delete table inet vpskit_edge")

    def test_t14_runtime_permissions_and_mount(self):
        self.assertEqual(
            (self.edge.ng.stat().st_mode & 0o777, self.edge.state.stat().st_mode & 0o777), (0o755, 0o700)
        )
        self.assertEqual((self.edge.ops / "source-whitelist.conf").stat().st_mode & 0o777, 0o600)
        compose = (REPO / "templates/srv/stacks/01-npmplus/compose.yaml").read_text()
        self.assertIn("/srv/ops/edge-runtime/nginx:/etc/vpskit-edge:ro", compose)
        self.assertFalse(list(self.edge.ng.rglob("*.mmdb")))
        self.assertIn("/srv/data/vpskit-geoip:/etc/vpskit-geoip:ro", compose)
        self.assertNotIn("/data/goaccess/geoip/vpskit", compose)
        self.assertNotIn("source-whitelist.conf:", compose)
        self.assertNotIn("nginx-snippets:", compose)
        mounts = [
            {"Source": str(self.edge.ng), "Destination": "/etc/vpskit-edge", "RW": False},
            {"Source": str(self.edge.databases), "Destination": "/etc/vpskit-geoip", "RW": False},
        ]

        def inspect_cmd(*args, **kw):
            if args[:2] == ("docker", "ps"):
                return "npmplus\n"
            return json.dumps(mounts)

        with patch.object(rt, "run", side_effect=inspect_cmd):
            self.edge.audit_isolation()
            mounts[0]["RW"] = True
            with self.assertRaisesRegex(ValueError, "read-only"):
                self.edge.audit_isolation()
            mounts[0]["RW"] = False
            mounts.append(
                {
                    "Source": str(self.edge.ops / "source-whitelist.conf"),
                    "Destination": "/mnt/wl",
                    "RW": False,
                }
            )
            with self.assertRaisesRegex(ValueError, "private host path"):
                self.edge.audit_isolation()
            mounts[-1]["Source"] = str(self.edge.ops)
            with self.assertRaisesRegex(ValueError, "private host path"):
                self.edge.audit_isolation()
            mounts.pop()

            blacklist_path = self.edge.ops / "source-blacklist.conf"
            mounts.append({"Source": str(blacklist_path), "Destination": "/mnt/bl", "RW": False})
            with self.assertRaisesRegex(ValueError, r"private host path .*source-blacklist\.conf"):
                self.edge.audit_isolation()
            mounts.pop()
            for name in ("source-whitelist.conf", "source-blacklist.conf"):
                path = self.edge.ops / name
                path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, f"{re.escape(name)}: mode != 0600"):
                    self.edge.audit_isolation()
                path.chmod(0o600)
            self.edge.audit_isolation()

    def test_t15_cli_help_and_edge_toolbox_helpers(self):
        for cc in ("SG", "HK", "TW", "KR", "JP"):
            eff = self.edge.with_probes(self.c, [cc])
            self.assertEqual(eff["deny_probe"][1], cc)
        help_out = subprocess.check_output(["bash", str(REPO / "vpskit.sh"), "--help"], text=True)
        for token in (
            "--wl <list|add|edit|del>",
            "--wl edit OLD_SOURCE [--source NEW_SOURCE]",
            "--shield clear-unparsed | --panel clear-unparsed",
            "--geo <list|allow-only|deny|allow|reset>",
            "--diagnose [self|<IP>]",
            "| edge |",
        ):
            self.assertIn(token, help_out)
        ttl_out = subprocess.check_output(
            [
                "bash",
                "-c",
                f'VPSKIT_ROOT="{REPO}"; source "{REPO}/lib/common.sh"; source "{REPO}/modules/08-edge.sh"; '
                'printf "%s|%s|%s" "$(_edge_format_ttl 41157)" "$(_edge_format_ttl -1)" "$(_edge_format_ttl 45)"',
            ],
            text=True,
        )
        self.assertEqual(ttl_out, "11h25m (41157s)|永久|45s")

    def test_package3_whitelist_scope_mapping_and_drop_status_key(self):
        script = r'''
source lib/common.sh
source modules/08-edge.sh
log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_ok() { :; }
firewall_detect_caller_ip() { :; }
prompt_input() { IFS= read -r answer; printf -v "$3" '%s' "$answer"; }
prompt_confirm_yes() { IFS= read -r answer; return 0; }
edge_cli() { printf 'EDGE %s\n' "$*"; }
_edge_menu_wl_add
'''
        result = subprocess.run(
            ["bash", "-c", script], cwd=REPO, text=True,
            input="203.0.113.8\n1 2 1 3\n\n\nYES\n", capture_output=True, check=True,
        )
        self.assertIn("EDGE --wl add 203.0.113.8 --scopes web,web-drop,firewall", result.stdout)
        source = (REPO / "modules/08-edge.sh").read_text()
        self.assertIn('families = d.get("active") or d.get("families") or {}', source)
        self.assertIn("source-blacklist.conf 当前生效", source)

    def test_package3_scopes_reconcile_and_ddns_releases_all_dynamic_tickets(self):
        e = self.edge
        e._write_whitelist("")
        e.wl_set_scopes("home.example", {"web", "web-drop", "firewall"}, sync=False)
        rows = p.whitelist(e.whitelist_text())
        self.assertEqual({(row["scope"], row.get("target")) for row in rows}, {
            ("geo", "public-web"), ("source-exempt", "public-web"), ("source-exempt", "ssh"),
        })
        e.offline = True
        now = time.time()
        p.atomic(e.state / "ddns.json", {"home.example": {"time": now, "answers": ["45.141.233.18/32"]}})
        p.atomic(e.state / "tickets.json", {
            "proxy/45.141.233.18": {"fail2ban": now + 300},
            "guard/45.141.233.18": {"fail2ban": now + 300},
        })
        e._reconcile_whitelisted_bans(e.conf())
        self.assertEqual(p.read_json(e.state / "tickets.json"), {})

    def test_package3_ticket_fail_closed_and_dynamic_bans_kernel_scan(self):
        e = self.edge
        e._write_whitelist("8.8.8.8/32\n")
        with patch.object(e, "_ticket_protected", side_effect=RuntimeError("resolver unavailable")), \
             patch.object(rt, "nft") as nft:
            e.ticket("ban", "guard", "8.8.8.8", 60)
            nft.assert_not_called()
            e.ticket("ban", "guard", "9.9.9.9", 60)
            self.assertIn("add element", nft.call_args.args[0])

        def fake_run(*args):
            if args[:4] == ("nft", "-j", "-t", "list"):
                return json.dumps({"nftables": [{"set": {"name": "f2b_proxy_v4"}}]})
            if args[:3] == ("nft", "list", "set"):
                return "elements = { 9.9.9.9 timeout 30s, 8.8.8.8 timeout 30s, 7.7.7.7 expires 30s }"
            return ""
        with patch.object(rt, "run", side_effect=fake_run), patch.object(time, "time", return_value=100):
            rows = e.bans(include_all_kernel=True)
        self.assertEqual([(row["kind"], row["ip"]) for row in rows], [("proxy", "7.7.7.7")])

    def test_package3_cidr_floor_and_public_ddns_resolution(self):
        for source in ("0.0.0.0/1", "100.64.0.0/10"):
            with self.assertRaises(ValueError):
                p.whitelist(source)

        def dig(*args, **kwargs):
            rr = args[0][-1]
            if rr == "A":
                answer = "\n".join([
                    "name. 60 IN A 8.8.8.1", "name. 60 IN A 8.8.8.2", "name. 60 IN A 8.8.8.3",
                    "name. 60 IN A 8.8.8.4", "name. 60 IN A 8.8.8.5", "name. 60 IN A 10.0.0.1",
                ])
            else:
                answer = "\n".join([
                    "name. 60 IN AAAA 2001:4860:4860::1", "name. 60 IN AAAA 2001:4860:4860::2",
                    "name. 60 IN AAAA 2001:4860:4860::3", "name. 60 IN AAAA 2001:4860:4860::4",
                    "name. 60 IN AAAA 2001:4860:4860::5", "name. 60 IN AAAA fc00::1",
                ])
            return subprocess.CompletedProcess(args, 0, "status: NOERROR,\n" + answer, "")
        with patch.object(p.subprocess, "run", side_effect=dig):
            status, answers = p.resolve("home.example")
        self.assertEqual(status, "ok")
        self.assertEqual(len([a for a in answers if ":" not in a]), 4)
        self.assertEqual(len([a for a in answers if ":" in a]), 4)

    def test_package3_hard_and_strict_manual_blacklists_keep_their_kernel_blocks(self):
        records = p.blacklist(
            "203.0.113.0/24 # auto-24h(10ips,10hits)\n"
            "203.0.113.9/32\n"
            "203.0.114.0/24 mode=hard\n"
        )
        blocks = p.active_blacklist(records, time.time(), whitelist_nets=["203.0.113.0/24"])
        self.assertFalse(rt.in_networks(p.ip.ip_address("203.0.113.8"), map(p.ip.ip_network, blocks)))
        self.assertTrue(rt.in_networks(p.ip.ip_address("203.0.113.9"), map(p.ip.ip_network, blocks)))
        self.assertTrue(rt.in_networks(p.ip.ip_address("203.0.114.9"), map(p.ip.ip_network, blocks)))

    def test_toolbox_whitelist_edit_and_shield_clear_have_explicit_confirmation(self):
        script = r"""
source lib/common.sh
source modules/08-edge.sh
require_root() { :; }
ui_screen_header() { :; }
edge_cli() {
    if [[ "$*" == "--wl list" ]]; then
        echo "203.0.113.8/32 scope=source-exempt expires=2027-01-01T00:00:00Z # previous note"
        return
    fi
    echo "EDGE $*"
}
shield_cli() { echo "SHIELD $*"; }
prompt_input() {
    local answer
    IFS= read -r answer || exit 91
    printf -v "$3" '%s' "${answer:-$2}"
}
prompt_confirm() {
    local confirmation
    IFS= read -r confirmation || exit 91
    [[ "${confirmation:-$2}" == y ]]
}
_edge_menu_wl
_edge_menu_shield
"""
        for confirmation in ("", "y"):
            inputs = ("3", "1", "", "", "permanent", "", confirmation, "0", "c", confirmation, "", "0")
            result = subprocess.run(["bash", "-c", script], cwd=REPO, text=True, check=True,
                                    input="\n".join(inputs) + "\n", capture_output=True, timeout=5)
            self.assertIn("[3] 修改白名单条目", result.stdout)
            self.assertEqual("EDGE --wl edit 203.0.113.8/32 --source 203.0.113.8/32 --exempt"
                             " --permanent --note previous note" in result.stdout, confirmation == "y")
            self.assertEqual("SHIELD clear-unparsed" in result.stdout, confirmation == "y")

    def test_toolbox_domain_and_port_navigation(self):
        for name in ("config", "lib", "modules"):
            (self.root / name).symlink_to(REPO / name)
        entry = (REPO / "vpskit.sh").read_text()
        before, call = entry.rsplit('\nmain "$@"', 1)
        self.assertFalse(call.strip())
        # Keep the real dispatch and menus; replace host services and terminal input.
        stubs = r"""
VPSKIT_LOG_FILE="$VPSKIT_ROOT/test.log"
require_root() { :; }
detect_os() { :; }
detect_virt() { :; }
detect_ssh_state() { CURRENT_SSH_PORT=22; }
_edge_print_dashboard() { :; }
edge_managed() { return 0; }
edge_cli() {
    if [[ "$1" == "--edge-anomalies" && "$*" == *"--json"* ]]; then
        printf '%s\n' '{"hours":24,"categories":{"fw":38,"reality":18,"npm451":15},"ip_rows":[{"ip":"45.141.233.18","hits":38,"categories":{"fw":38},"banned":[],"blacklisted":false,"protected":false},{"ip":"111.222.33.44","hits":15,"categories":{"npm451":15},"banned":[],"blacklisted":false,"protected":true}],"top_ips":["45.141.233.18","111.222.33.44"],"subnets":[{"cidr":"69.5.169.0/24","distinct_ips":69,"hits":79,"sources":{"fw":79}}]}'
        return 0
    fi
    if [[ "$1" == "--edge-bans" ]]; then
        printf '%s\n' 'portscan 85.217.149.6 ttl 1000'
        return 0
    fi
    echo "EDGE $*"
}
ufw() {
    echo "UFW $*"
    [[ "$*" != "route allow proto tcp from any to any port 9999 comment VPSKit Docker 9999/tcp" ]]
}
docker() { echo "test-proxy 8080->80/tcp"; }
prompt_input() {
    local answer
    IFS= read -r answer || exit 91
    printf -v "$3" '%s' "${answer:-$2}"
}
main "$@"
"""
        script = self.root / "vpskit.sh"
        script.write_text(before + "\n" + stubs)
        selections = [
            # [5] 域名与端口 -> [1] 域名防护 -> [2] 端口放行 -> [0] 返回
            "5",
            "1", "1", "pan", "", "06-filebrowser", "1", "feed", "3", "", "2", "feed", "1", "api2", "2", "", "0",
            "2", "2", "443/icmp", "2", "9999", "2", "3478/udp", "3", "3478/udp",
            "1", "443/tcp", "4", "443/tcp", "0",
            "0",
            # [4] 访问控制 -> [4] 升级与同步 -> [1] 黑名单(YES门禁) -> [2] 白名单 -> [3] 地区策略(YES门禁) -> [0] 返回
            "4",
            "4", "1", "0",
            "1", "2", "0", "", "5", "", "5", "YES", "0",
            "2", "0",
            "3", "5", "", "5", "YES", "0",
            "0",
            # [2] 异常处置 -> [1] 强拉黑异常IP(1成功,2受保护回车取消) -> [2] 拉黑/24(S1,默认30天)
            # -> [3] 一键解封(2) -> [4] 加白名单(2,默认仅451,永久) -> [5] 按编号诊断1 -> [0] 返回
            "2",
            "1", "1 2", "", "",
            "2", "S1", "",
            "3", "2",
            "4", "2", "", "",
            "5", "1",
            "0",
            # [1] 封禁管理 -> [3] 升级为永久黑名单(1) -> [4] 清空动态封禁(回车取消) -> [0] 返回
            "1",
            "3", "1",
            "4", "",
            "0",
            "0",
        ]
        result = subprocess.run(["bash", str(script)], input="\n".join(selections) + "\n",
                                text=True, capture_output=True, check=True, timeout=10)
        lines = result.stdout.splitlines()
        for line in (
            "EDGE --site add pan --role status --stack 06-filebrowser", "EDGE --site add feed --role sub",
            "EDGE --site del feed", "EDGE --edge-upgrade", "EDGE --site add api2 --role api",
            "EDGE --geo list", "EDGE --geo reset", "EDGE --wl list", "EDGE --bl list",
            "EDGE --bl auto --hours 24 --min-ips 4 --days 30 --repeat-bans 0 --dry-run",
            "EDGE --bl clear-auto",
            "EDGE --bl add 45.141.233.18 --note manual-anomaly",
            "EDGE --bl add 69.5.169.0/24 --note manual-anomaly-subnet --days 30",
            "EDGE --edge-unban 111.222.33.44",
            "EDGE --wl add 111.222.33.44 --note from-anomaly",
            "EDGE --edge-diagnose 45.141.233.18",
            "EDGE --bl add 85.217.149.6 --note promoted-from-ban",
            "UFW route allow proto udp from any to any port 3478 comment VPSKit Docker 3478/udp",
            "UFW route delete allow proto udp from any to any port 3478",
            "UFW allow 443/tcp", "UFW delete allow 443/tcp", "test-proxy 8080->80/tcp",
        ):
            self.assertIn(line, lines)
        self.assertNotIn("EDGE --bl auto --hours 24 --min-ips 4 --days 30 --repeat-bans 0", lines)
        self.assertNotIn("EDGE --bl add 111.222.33.44 --note manual-anomaly", lines)
        self.assertNotIn("EDGE --edge-unban all", lines)
        self.assertIn("无效的容器端口", result.stderr)
        self.assertNotIn("已放行 Docker 容器公网转发规则 9999/tcp", result.stdout)

    def test_t16_diagnose_anomalies_and_five_layers(self):
        logs = self.root / "srv/logs/npmplus"
        logs.mkdir(parents=True, exist_ok=True)
        (logs / "access.log").write_text(
            "[2026-12-01T18:00:01-05:00] peer=172.22.0.20 site=status method=GET reason=none status=451\n"
            "[2026-12-01T18:00:02-05:00] peer=198.51.100.9 site=api method=POST reason=none status=451\n"
            "[2026-12-01T18:00:03-05:00] peer=198.51.100.9 site=admin method=GET reason=guard status=444\n"
        )
        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"SSH_CONNECTION": ""}),
            contextlib.redirect_stdout(buf),
        ):
            self.edge.diagnose()
        summary = buf.getvalue()
        self.assertIn("s-ui内网转发", summary)
        self.assertIn("HTTP 451 地区策略拒绝", summary)
        self.assertIn("444 后台白名单拦截", summary)

        def fake_run(*args, **kw):
            if args[:3] == ("nft", "list", "table"):
                return "table inet vpskit_edge {}"
            if args[:3] == ("nft", "get", "element"):
                return "elements = { 198.51.100.0/24 }"
            if args[0] == "tail":
                return (logs / "access.log").read_text()
            raise RuntimeError("unexpected")

        buf2 = io.StringIO()
        with (
            patch.object(rt, "run", side_effect=fake_run),
            patch.object(self.edge, "bans", return_value=[dict(kind="guard", ip="198.51.100.9", expiry=-1)]),
            patch.object(
                self.edge,
                "_probe_ip_geo",
                return_value=dict(mode="active", country="JP", wl="0", country_denied="1", gw="0", deny="1"),
            ),
            contextlib.redirect_stdout(buf2),
        ):
            self.edge.diagnose("198.51.100.9")
        detail = buf2.getvalue()
        self.assertIn("命中集合 f2b_guard_v4", detail)
        self.assertIn("198.51.100.0/24", detail)
        self.assertIn("Country.mmdb 归属=JP", detail)
        self.assertIn("vpskit --wl add 198.51.100.9", detail)

    def test_t17_edge_init_from_srv_and_migration_helpers(self):
        env = p.parse_ports_env(
            '# comment\nSRV_DOMAIN="example.org"\nDOCKGE_PORT=58081\n'
            "NPM_ADMIN_PORT=58080\nSUI_REALITY_PORT=54433\nCPA_MGMT_SECRET=\"secret123\"\n"
        )
        self.assertEqual(env["SRV_DOMAIN"], "example.org")
        self.assertEqual(env["DOCKGE_PORT"], "58081")
        self.assertEqual(env["CPA_MGMT_SECRET"], "secret123")

        r4 = json.dumps([{"dst": "default", "dev": "eth0"}])
        r6 = json.dumps([{"dst": "default", "dev": "eth0"}])
        addrs = json.dumps(
            [
                {"ifname": "lo", "addr_info": [{"scope": "host", "local": "127.0.0.1"}]},
                {"ifname": "tailscale0", "addr_info": [{"scope": "global", "local": "100.64.0.9"}]},
                {
                    "ifname": "eth0",
                    "addr_info": [
                        {"scope": "global", "local": "198.51.100.20"},
                        {"scope": "global", "local": "2001:db8::20"},
                        {"scope": "global", "local": "2001:db8::99", "temporary": True},
                        {"scope": "link", "local": "fe80::1"},
                    ],
                },
            ]
        )
        wans, wan_entries = p.parse_ip_addr_json(r4, r6, addrs)
        self.assertEqual(wans, ["eth0"])
        self.assertEqual(wan_entries, [("eth0", "198.51.100.20"), ("eth0", "2001:db8::20")])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            e = rt.Edge(root)
            e.ops.mkdir(parents=True, exist_ok=True)
            (e.ops / "ports.env").write_text(
                'SRV_DOMAIN="example.org"\n'
                "DOCKGE_PORT=58081\n"
                "NPM_ADMIN_PORT=58080\n"
                "SUI_PANEL_PORT=55001\n"
                "CPA_ADMIN_PORT=58317\n"
                "CPA_KEEPER_PORT=58082\n"
                "FB_PORT=52095\n"
                "SUI_REALITY_PORT=54433\n"
            )
            (e.ops / "edge.json.migrated-backup").write_text(
                json.dumps(
                    {
                        "domain": "old.example.com",
                        "admin_sites": ["ops-cpa", "ops-dg", "ops-npm", "ops-sui"],
                        "status_sites": ["kom"],
                        "fallback_names": ["_", "localhost"],
                        "wan": ["ens3"],
                        "web": [{"wan": "ens3", "address": "192.0.2.5", "tcp": [443], "udp": [443]}],
                        "ssh_tcp": [22222],
                        "admin_tcp": [58081],
                        "bridge_gateway": "172.22.0.1",
                        "protected": ["203.0.113.0/24"],
                        "allow_probe": ["223.5.5.5", "CN"],
                        "deny_probe": ["8.8.8.8", "US"],
                        "unknown_probe": "192.0.2.1",
                    }
                )
            )

            def fake_host(*args, **kw):
                if args[:2] == ("ip", "-j") and "-4" in args:
                    return r4
                if args[:2] == ("ip", "-j") and "-6" in args:
                    return r6
                if args[:3] == ("ip", "-j", "addr"):
                    return addrs
                if args == ("sshd", "-T"):
                    return "port 22222\n"
                if args[:3] == ("docker", "network", "inspect"):
                    return json.dumps([{"IPAM": {"Config": [{"Gateway": "172.22.0.1"}]}}])
                if args[:2] == ("docker", "ps"):
                    return ""
                raise RuntimeError(f"unexpected cmd: {args}")

            with patch.object(rt, "run", side_effect=fake_host):
                cfg = e.init_from_srv()
            self.assertEqual(cfg["domain"], "example.org")
            self.assertIn("ops-kit", cfg["admin_sites"])
            self.assertIn("SHIELD_ORIGIN=https://ops-kit.example.org",
                          (e.etc / "vpskit-shield/proxy.env").read_text())
            self.assertEqual(cfg["status_sites"], ["kom"])
            self.assertEqual(cfg["protected"], ["203.0.113.0/24"])
            self.assertEqual(cfg["wan"], ["eth0"])
            self.assertEqual(cfg["ssh_tcp"], [22222])
            self.assertNotIn(54433, cfg["admin_tcp"])
            self.assertEqual(sorted(cfg["admin_tcp"]), [52095, 55001, 58080, 58081, 58082, 58317])
            self.assertEqual((e.ops / "edge.json").stat().st_mode & 0o777, 0o600)
            self.assertTrue((e.nftdir / "edge.nft").exists())
            self.assertTrue((e.etc / "systemd/system/vpskit-edge-nft.service").exists())
            self.assertTrue((e.etc / "systemd/system/vpskit-drop-sync.timer").exists())
            self.assertIn("OnCalendar=*:0/10", (e.etc / "systemd/system/vpskit-blacklist-auto.timer").read_text())

            # Active edge must refuse overwriting topology
            (e.state / "enabled").write_text("1\n")
            with patch.object(rt, "run", side_effect=fake_host):
                with self.assertRaisesRegex(ValueError, "already active"):
                    e.init_from_srv()

        # Verify CLI help & offline CLI --edge-init-from-srv --root
        help_out = subprocess.check_output(["bash", str(REPO / "vpskit.sh"), "--help"], text=True)
        for token in ("--backup-srv", "--restore-srv", "--edge-init-from-srv"):
            self.assertIn(token, help_out)

        with tempfile.TemporaryDirectory() as tmp2:
            cli_out = subprocess.check_output(
                [
                    "bash",
                    str(REPO / "vpskit.sh"),
                    "--edge-init-from-srv",
                    "--root",
                    tmp2,
                    "--domain",
                    "example.net",
                    "--web",
                    "ens7=192.0.2.10",
                ],
                text=True,
            )
            summary = json.loads(cli_out)
            self.assertEqual(summary["wan"], ["ens7"])
            self.assertTrue((Path(tmp2) / "srv/ops/edge.json").exists())

    def test_t18_sui_reality_scan_filter(self):
        fb = REPO / "templates/srv/fail2ban"
        filt = configparser.ConfigParser()
        filt.read(fb / "filter-sui-reality-scan.conf")
        pat = filt["Definition"]["failregex"].replace("<ADDR>", r"(?P<addr>[0-9A-Fa-f:.]+)")
        date = filt["Definition"]["datepattern"]
        self.assertTrue(date.startswith("^"))

        bad_lines = [
            ("2026/12/03 22:56:01 ERROR - inbound/vless[us_reality] process connection from 198.51.100.42:26095: TLS handshake: REALITY: processed invalid connection", "198.51.100.42"),
            ("2026/12/03 22:56:01 ERROR - inbound/vless[us_reality] process connection from [2001:db8::9]:26095: TLS handshake: REALITY: processed invalid connection", "2001:db8::9"),
        ]
        for line, expected_addr in bad_lines:
            m_full = re.fullmatch(pat, line)
            self.assertIsNotNone(m_full)
            self.assertEqual(m_full["addr"], expected_addr)
            journal_line = f"vps vpskit-s-ui[771]: {line}\r"
            self.assertEqual(re.fullmatch(pat, journal_line)["addr"], expected_addr)
            stripped = line.split(" ", 2)[2]
            m_stripped = re.fullmatch(pat, stripped)
            self.assertIsNotNone(m_stripped)
            self.assertEqual(m_stripped["addr"], expected_addr)

        noise_lines = [
            "2026/12/03 10:22:45 ERROR - inbound/vless[us_reality] process connection from 198.51.100.2:55164: mux connection closed: read frame header: EOF",
            "2026/12/03 18:38:26 ERROR - connection connection download closed: stream 1652 canceled by remote with error code 0",
        ]
        for line in noise_lines:
            self.assertIsNone(re.fullmatch(pat, line))

        jails = configparser.ConfigParser()
        jails.read(fb / "jail-vpskit-edge.local")
        sec = jails["sui-reality-scan"]
        self.assertEqual(sec["enabled"], "true")
        self.assertEqual(sec["backend"], "systemd")
        self.assertEqual(filt["Definition"]["journalmatch"], "CONTAINER_NAME=s-ui")
        self.assertEqual(sec["action"], "vpskit-edge[kind=proxy, name=sui-reality-scan]")
        self.assertEqual(sec["bantime"], "1h")
        self.assertEqual(sec["maxretry"], "25")
        self.assertEqual(sec["findtime"], "60s")

        if shutil.which("fail2ban-regex"):
            sample = self.root / "sui.log"
            lines = [line for line, _ in bad_lines] + noise_lines
            sample.write_text("".join(f"vps vpskit-s-ui[771]: {line}\n" for line in lines))
            ips = subprocess.check_output(
                ["fail2ban-regex", "-o", "ip", str(sample), str(fb / "filter-sui-reality-scan.conf")],
                text=True,
            )
            self.assertEqual(ips.splitlines(), [ip for _, ip in bad_lines])

    def test_site_publish_and_default_migration(self):
        e = self.edge
        old = dict(self.c, sub_sites=["sub"])
        old.pop("site_defaults_version")
        base = e.ng / "http-base.conf"
        p.atomic(e.ops / "edge.json", old)
        base.write_text(rt.site_http(old))
        (e.state / "enabled").touch()
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            e.render(CFG)
            self.assertEqual(e.conf(), old)
            with patch.object(rt, "npm_nginx") as nginx:
                e.sites("add", "PAN", "status")
                nginx.assert_any_call("-t")
                nginx.assert_any_call("-s", "reload")
                self.assertIn('"boost.example.com" sub;', base.read_text())
                self.assertIn('"pan.example.com" status;', base.read_text())
                self.assertIn("sub|status):444$ guard", base.read_text())
                nginx.reset_mock()
                e.sites("add", "pan.example.com", "status")
                nginx.assert_not_called()
                for host in ("ops-cpa", "ops-kit", "pan", "bad/name", "*.example.com", "bad;name"):
                    with self.assertRaises(ValueError):
                        e.sites("add", host, "api")
                nginx.assert_not_called()
                e.sites("del", "boost")
                self.assertEqual(p.with_site_defaults(e.conf())["sub_sites"], ["sub"])
                before = base.read_bytes()
                cfg = e.conf()
                nginx.side_effect = RuntimeError("nginx test failed")
                with self.assertRaisesRegex(RuntimeError, "nginx test failed"):
                    e.sites("add", "news", "status")
                self.assertEqual(base.read_bytes(), before)
                self.assertEqual(e.conf(), cfg)
        for subs in ([], ["feed"], ["sub", "feed"]):
            self.assertEqual(p.with_site_defaults(dict(old, sub_sites=subs))["sub_sites"], subs)
        self.assertEqual(p.with_site_defaults(dict(old, api_sites=["boost"]))["sub_sites"], ["sub"])

    def test_site_stack_bindings_and_custom_shield_origin_lifecycle(self):
        e = self.edge
        base = e.ng / "http-base.conf"
        cfg = e.conf()
        self.assertNotIn("site_stacks", cfg)
        origin = "https://security.example.net:8443"
        lifecycle = edge_cli.shield_lifecycle
        lifecycle.write_proxy_config(e.root, origin, 20010)
        e.render()
        self.assertIn('"security.example.net" admin;', base.read_text())
        self.assertIn('"security.example.net" vpskit-shield;', base.read_text())
        self.assertIn('"ops-kit.example.com" vpskit-shield;', base.read_text())
        with self.assertRaisesRegex(ValueError, "Shield origin"):
            e.sites("add", "security.example.net", "status")

        (e.state / "enabled").touch()
        with patch.object(rt, "npm_nginx") as nginx:
            e.sites("add", "metrics", "status", stack="04-komari")
            e.sites("add", "billing", "api", stack="03-cpa")
            self.assertEqual(e.conf()["site_stacks"], {"metrics.example.com": "04-komari", "billing.example.com": "03-cpa"})
            self.assertIn('"metrics.example.com" komari;', base.read_text())
            self.assertIn('"billing.example.com" cpa-api;', base.read_text())
            e.sites("del", "metrics")
            self.assertNotIn("metrics.example.com", base.read_text())
            self.assertNotIn("metrics.example.com", e.conf()["site_stacks"])
            nginx.assert_any_call("-s", "reload")
            before = base.read_bytes()
            nginx.side_effect = RuntimeError("config check failed")
            with self.assertRaises(RuntimeError):
                e.sites("add", "billing", "api", stack="05-vaultwarden")
            self.assertEqual(base.read_bytes(), before)
            self.assertEqual(e.conf()["site_stacks"], {"billing.example.com": "03-cpa"})

        lifecycle.write_proxy_config(e.root, "https://new-shield.example.net", 20010)
        with (patch.object(rt, "run", return_value='{"nftables":[]}'),
              patch.object(rt, "nft"), patch.object(rt, "npm_nginx"),
              patch.object(e, "_preflight_upgrade") as preflight):
            e.upgrade_runtime()
        candidate = preflight.call_args.args[2]
        self.assertIn('"new-shield.example.net" vpskit-shield;', candidate)
        self.assertNotIn("security.example.net", base.read_text())
        self.assertIn('"billing.example.com" cpa-api;', base.read_text())

        proxy = e.root / lifecycle.PROXY_ENV.relative_to("/")
        proxy.unlink()
        with (patch.object(rt, "run"), patch.object(rt, "npm_nginx"),
              patch.object(e, "bans", return_value=[]), patch.object(rt, "table_exists", return_value=False)):
            e.rollback(finish=True, force=False)
        self.assertNotIn("new-shield.example.net", base.read_text())
        self.assertEqual(e.conf()["site_stacks"], {"billing.example.com": "03-cpa"})

        for binding in ([], {"not a domain": "04-komari"}, {"valid.example.net": "unmanaged"}):
            with self.subTest(binding=binding), self.assertRaisesRegex(ValueError, "site_stacks"):
                p.config(dict(cfg, site_stacks=binding))
        self.assertIn('"storage.example.net" filebrowser;',
                      rt.site_http(p.config(dict(cfg, site_stacks={"storage.example.net": "06-filebrowser"}))))
        inherited = p.build_edge_config(cfg["domain"], [("eth0", "8.8.8.8")], [22], [],
                                       inherited=dict(cfg, site_stacks={"storage.example.net": "06-filebrowser"}))
        self.assertEqual(inherited["site_stacks"], {"storage.example.net": "06-filebrowser"})

    def test_docker_udp_firewall_order(self):
        script = (REPO / "modules/05-firewall.sh").read_text()
        for marker, prefix in (("UFW-DOCKER", "ufw"), ("UFW6-DOCKER", "ufw6")):
            rules = script.split(f"# BEGIN VPSKIT {marker}\n", 1)[1].split("COMMIT", 1)[0]
            chain = [line for line in rules.splitlines() if line.startswith("-A DOCKER-USER ")]
            self.assertIn("RELATED,ESTABLISHED", chain[0])
            self.assertEqual(chain[1], f"-A DOCKER-USER -j {prefix}-user-forward")
            for iface in ("docker0", "br-+"):
                deny = f"-A DOCKER-USER -j {prefix}-docker-logging-deny -p udp -o {iface}"
                self.assertLess(chain.index(f"-A DOCKER-USER -i {iface} -j RETURN"), chain.index(deny))
                self.assertLess(chain.index(deny), len(chain) - 1)
            self.assertNotIn("--sport 53", rules)
            self.assertIn("-p udp -m conntrack --ctstate DNAT -d ", rules)
            self.assertNotRegex(rules, r"-A DOCKER-USER .* -s .*RETURN")

    def test_invalid_jail_upgrade_restores_previous_files(self):
        e = self.edge
        overlay = e.overlay()
        for path in overlay:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("previous")
        rescue = e.etc / rt.RESCUE_DEFAULTS
        rescue.unlink()
        with patch.object(rt, "run", side_effect=RuntimeError("invalid jail")) as run:
            with self.assertRaisesRegex(RuntimeError, "invalid jail"):
                e._sync_fail2ban_overlay(upgrade=True)
            run.assert_called_once_with("fail2ban-client", "-t")
        self.assertFalse(rescue.exists())
        self.assertFalse((e.etc / rt.WHITELIST_DEFAULTS).exists())
        self.assertTrue(all(path.read_text() == "previous" for path in overlay if path != rescue))

    def test_subboost_bindings_and_guard(self):
        snippet = (SNIPS / "subboost-guard.conf").read_text()
        self.assertIn('if ($uri ~ "^/api/cron(?:/|$)")', snippet)
        e = self.edge
        for name, bind, allowed in (
            ("subboost", "127.0.0.1", True), ("subboost", "::", False),
            ("vaultwarden", "0.0.0.0", False), ("subboost-db", "127.0.0.1", False),
            ("subboost-cron", "0.0.0.0", False),
        ):
            bindings = {"3000/tcp": [{"HostIp": bind, "HostPort": "31337"}]}
            with patch.object(rt, "run", side_effect=[name, json.dumps(bindings)]), contextlib.redirect_stdout(io.StringIO()):
                if allowed:
                    e.check_ports()
                else:
                    with self.assertRaises(ValueError):
                        e.check_ports()

    def test_upgrade_preflight_rejects_each_component_before_publication(self):
        e = self.edge
        (e.state / "enabled").touch()
        p.atomic(e.state / "migration.json", {"phase": "active"})
        watch = [e.ops / "edge.json", e.nftdir / "edge.nft", e.ng / "http-base.conf",
                 e.state / "migration.json", e.state / "ddns.json", e.state / "upgrade.json"]
        baseline = [path.read_bytes() if path.is_file() else None for path in watch]
        real = rt.run

        for failure in ("shield", "nft", "fail2ban", "nginx"):
            with self.subTest(failure=failure):
                def run(*args, **kwargs):
                    if args[:2] == ("nft", "-j"):
                        return '{"nftables":[]}'
                    if args[:2] == ("fail2ban-client", "-c"):
                        staged_jail = Path(args[2]) / "jail.d/99-vpskit-edge.local"
                        self.assertIn("[npmplus-guard]", staged_jail.read_text())
                        self.assertFalse((e.etc / "fail2ban/jail.d/99-vpskit-edge.local").exists())
                        if failure == "fail2ban":
                            raise RuntimeError("invalid staged Fail2ban")
                        return ""
                    if args[-2:] == ("cat", rt.NPM_MAIN_CONF):
                        return f"events {{}}\nhttp {{\n  include {rt.MOUNT}/http-base.conf;\n}}\n"
                    if "mktemp" in args:
                        return rt.NPM_MAIN_CONF + ".vpskit-upgrade.12345678"
                    if args[:2] == ("sh", "-n"):
                        return real(*args, **kwargs)
                    return ""

                def nft(batch, *, check=False):
                    self.assertTrue(check, "preflight attempted a live nft write")
                    if failure == "nft":
                        raise RuntimeError("invalid staged nft")

                def nginx(*args):
                    self.assertEqual(args[0], "-t")
                    staged, = e.ng.glob(".upgrade-*/http-base.conf")
                    self.assertIn('"ops-kit.example.com" admin;', staged.read_text())
                    if failure == "nginx":
                        raise RuntimeError("invalid staged Nginx")

                def shield(cfg):
                    if failure == "shield":
                        with patch.object(edge_cli.shield_lifecycle, "WEB_ROOT", Path("missing-web")):
                            return edge_cli.shield_lifecycle.preflight_release(self.root, cfg["domain"], run)

                with (patch.object(e, "root", Path("/")),
                      patch.object(e, "_fail2ban_whitelist_content", return_value=b"[DEFAULT]\nvpskit_whitelist_ips =\n"),
                      patch.object(rt, "run", side_effect=run), patch.object(rt, "nft", side_effect=nft),
                      patch.object(rt, "npm_nginx", side_effect=nginx),
                      patch.object(e, "publish_sites") as sites):
                    with self.assertRaisesRegex(RuntimeError, "本次尚未发布"):
                        e.upgrade_runtime(preflight=shield)
                    sites.assert_not_called()
                self.assertEqual([path.read_bytes() if path.is_file() else None for path in watch], baseline)
                self.assertFalse(list(e.ng.glob(".upgrade-*")))

        (e.ops / "edge.json").write_text('{"domain": "invalid path"}')
        with patch.object(rt, "run") as run, self.assertRaisesRegex(RuntimeError, "本次尚未发布"):
            e.upgrade_runtime()
        run.assert_not_called()

    def test_upgrade_failure_journal_is_actionable_and_resume_keeps_original_generation(self):
        e = self.edge
        rotate = e.base / "npmplus.logrotate"
        rotate.write_text(rotate.read_text().replace("create 0640 20010 20010", "create"))
        (e.state / "enabled").touch()
        p.atomic(e.state / "migration.json", {"phase": "active"})
        before = p.sha((e.nftdir / "edge.nft").read_bytes())
        with (patch.object(rt, "run", return_value='{"nftables":[]}'),
              patch.object(rt, "nft"), patch.object(e, "_sync_fail2ban_overlay") as fail2ban):
            fail2ban.side_effect = RuntimeError("jail switch failed")
            with self.assertRaisesRegex(RuntimeError, "切换 Fail2ban.*--edge-upgrade.*--edge-rollback"):
                e.upgrade_runtime(shield_generation="old-shield")
            journal = p.read_json(e.state / "upgrade.json")
            self.assertEqual(journal["status"], "failed")
            self.assertEqual(journal["before"]["firewall"], before)
            self.assertEqual(journal["before"]["shield"], "old-shield")
            fail2ban.side_effect = None
            def fail_shield(_):
                raise RuntimeError("offline Shield install failure")

            with self.assertRaisesRegex(RuntimeError, "Shield.*--edge-rollback"):
                e.upgrade_runtime(finish=fail_shield)
            self.assertEqual(p.read_json(e.state / "upgrade.json")["before"], journal["before"])
            e.upgrade_runtime(shield_generation="later-shield")
            result = p.read_json(e.state / "upgrade.json")
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["before"], journal["before"])
            self.assertEqual(rotate.read_bytes(), (p.TPL / "logrotate/npmplus").read_bytes())

    def test_legacy_stack_defaults_ports_and_active_upgrade_reconciles_bans(self):
        e = self.edge
        original_admin = list(self.c["admin_tcp"])
        (e.ops / "ports.env").write_text(
            "SUI_REALITY_PORT=54433\nSUI_ANYTLS_PORT=54434\nSUI_HY2_PORT=54435\n"
        )
        self.assertIsNone(e.selected_stacks())
        updated = e.stack_defaults(self.c)
        self.assertEqual(updated["public_tcp"], [54433, 54434])
        self.assertEqual(updated["public_udp"], [54435])
        self.assertEqual(updated["admin_tcp"], original_admin)

        p.atomic(e.state / "migration.json", {"phase": "active"})
        with (
            patch.object(rt, "run", return_value='{"nftables":[]}'),
            patch.object(rt, "nft"),
            patch.object(e, "_fail2ban_overlay", return_value={}),
            patch.object(e, "_preflight_upgrade"),
            patch.object(e, "backup_rescue_default"),
            patch.object(e, "backup_extra_filters"),
            patch.object(e, "_sync_fail2ban_overlay"),
            patch.object(e, "publish_sites"),
            patch.object(e, "_sync_blacklist_best_effort"),
            patch.object(e, "_sync_host_firewall"),
            patch.object(e, "_reconcile_whitelisted_bans") as reconcile,
        ):
            e.upgrade_runtime()
        self.assertEqual(p.read_json(e.state / "upgrade.json")["status"], "complete")
        reconcile.assert_called_once()
        self.assertEqual(reconcile.call_args.args[0]["public_tcp"], updated["public_tcp"])

    def test_cli_timer_enable_and_active_failures_propagate_for_every_unit(self):
        e = self.edge
        (e.state / "enabled").touch()
        for timer in rt.SYNC_TIMERS:
            for command in ("enable", "is-active"):
                with self.subTest(timer=timer, command=command):
                    def run(*args, **kwargs):
                        if args[:2] == ("nft", "-j"):
                            return '{"nftables":[]}'
                        if args[:2] == ("systemctl", command) and args[-1] == timer:
                            raise RuntimeError(f"systemctl {command} failed (1)")
                        return ""

                    lifecycle = edge_cli.shield_lifecycle
                    with (patch.object(e, "root", Path("/")), patch.object(edge_cli, "Edge", return_value=e),
                          patch.object(edge_cli.os, "geteuid", return_value=0),
                          patch.object(edge_cli, "stage_admin_bindings"),
                          patch.object(lifecycle, "preflight_release", return_value=(None, {})),
                          patch.object(lifecycle, "render_gateway"), patch.object(lifecycle, "stage_npmplus_mount"),
                          patch.object(lifecycle, "install"), patch.object(lifecycle, "refresh"),
                          patch.object(e, "_preflight_nginx_upgrade"),
                          patch.object(e, "_fail2ban_whitelist_content", return_value=b"[DEFAULT]\nvpskit_whitelist_ips =\n"),
                          patch.object(rt, "run", side_effect=run) as calls, patch.object(rt, "nft")):
                        with self.assertRaisesRegex(RuntimeError, f"{timer}.*systemctl {command} failed"):
                            edge_cli.main(["--edge-upgrade"])
                        calls.assert_any_call("systemctl", "enable", "--now", timer)
                        if command == "is-active":
                            calls.assert_any_call("systemctl", "is-active", "--quiet", timer)
                    journal = p.read_json(e.state / "upgrade.json")
                    self.assertEqual(journal["status"], "failed")
                    self.assertIn(timer, journal["step"])

    def test_sync_timer_menu_reports_inactive_timer(self):
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", r"""
source "$1"
systemctl() {
    echo "$*"
    [[ "$1" != is-active ]]
}
log_err() { printf '%s\n' "$*" >&2; }
_edge_enable_sync_timer vpskit-drop-sync.timer
""", "edge-menu-timer", str(REPO / "modules/08-edge.sh")],
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("enable --now vpskit-drop-sync.timer", result.stdout)
        self.assertIn("is-active --quiet vpskit-drop-sync.timer", result.stdout)
        self.assertIn("vpskit-drop-sync.timer", result.stderr)

    def test_sui_upgrade_from_active_pre_proxy_snapshot(self):
        e = self.edge
        snapshot = e.nftdir / "edge.nft"
        current = snapshot.read_text()
        # The previous release had neither proxy, extended bans, nor manual_block sets/rules.
        legacy = "".join(
            line for line in current.splitlines(True)
            if not any(tok in line for tok in ("f2b_proxy_", "f2b_portscan_", "f2b_recidive_", "manual_block_"))
        )
        snapshot.write_text(legacy)
        old_conf = dict(self.c, sub_sites=["sub"])
        old_conf.pop("site_defaults_version")
        old_conf["admin_sites"] = [site for site in old_conf["admin_sites"] if site != "ops-kit"]
        p.atomic(e.ops / "edge.json", old_conf)
        (e.ng / "http-base.conf").write_text(rt.site_http(old_conf))
        (e.state / "enabled").touch()
        with contextlib.redirect_stderr(io.StringIO()) as notice:
            e.render()
        self.assertIn("--edge-upgrade", notice.getvalue())
        self.assertEqual(snapshot.read_text(), legacy)
        proposed = self.root / "change.json"
        p.atomic(proposed, dict(self.c, ssh_tcp=[2223]))
        with self.assertRaisesRegex(ValueError, "active topology changed"):
            e.render(proposed)
        self.assertEqual(snapshot.read_text(), legacy)

        live_sets = []

        def run(*args, **kw):
            if args[0] == "nft":
                return json.dumps({"nftables": live_sets})
            if args[-1] == "actions":
                return "vpskit-edge"
            return ""

        p.atomic(e.state / "migration.json", {"phase": "active"})
        backup = e.state / "legacy-overlay"
        backup.mkdir()
        (backup / "2").write_text("previous action")
        rescue = e.etc / rt.RESCUE_DEFAULTS
        rescue.parent.mkdir(parents=True)
        rescue.write_text("# previous rescue configuration")
        (e.ops / "source-whitelist.conf").write_text("198.51.100.42\n")
        (e.etc / "fail2ban/action.d").mkdir(parents=True)
        with patch.object(rt, "run", side_effect=run) as calls, patch.object(rt, "nft") as nft:
            e.upgrade_runtime()
            self.assertIn("ops-kit", e.conf()["admin_sites"])
            self.assertIn('"ops-kit.example.com" admin;', (e.ng / "http-base.conf").read_text())
            self.assertEqual((e.etc / rt.WHITELIST_DEFAULTS).read_text(),
                             "[DEFAULT]\nvpskit_whitelist_ips = 198.51.100.42/32\n")
            checks = [call for call in nft.call_args_list if call.kwargs.get("check")]
            writes = [call for call in nft.call_args_list if not call.kwargs.get("check")]
            self.assertEqual(len(checks), 2)
            self.assertEqual(len(writes), 1)
            self.assertEqual(checks[-1].args, writes[0].args)
            commands = writes[0].args[0].splitlines()
            self.assertGreater(len(commands), 24)
            for version, proto in ((4, "ip"), (6, "ip6")):
                self.assertTrue(any(command.startswith(f"add set inet vpskit_edge source_exempt_ssh_v{version} ") for command in commands))
                self.assertIn(
                    f"add rule inet vpskit_edge prerouting fib daddr type local tcp dport @ssh_ports {proto} saddr @source_exempt_ssh_v{version} return",
                    commands,
                )
            for v in (4, 6):
                for name, flags, rules_fn in (
                    (f"f2b_proxy_v{v}", "flags timeout;", p.proxy_drop_rules),
                    (f"f2b_portscan_v{v}", "flags timeout;", p.portscan_drop_rules),
                    (f"f2b_recidive_v{v}", "flags timeout;", p.recidive_drop_rules),
                    (f"manual_block_v{v}", "flags interval; auto-merge;", p.manual_block_drop_rules),
                ):
                    self.assertIn(f"add set inet vpskit_edge {name} {{ type ipv{v}_addr; {flags} }}", commands)
                    for rule in rules_fn(v):
                        self.assertIn(f"add rule inet vpskit_edge prerouting {rule}", commands)
                    live_sets.append({"set": {"name": name}})
            self.assertEqual(snapshot.read_text(), current)
            self.assertEqual(e.conf()["sub_sites"], ["sub", "boost"])
            self.assertIn('"boost.example.com" sub;', (e.ng / "http-base.conf").read_text())
            self.assertIn(
                "rm -f /run/nginx.sock /run/vpskit-edge-active.sock /tmp/vpskit-edge-active.sock",
                (e.base / "npmplus-build/patch-logging.sh").read_text(),
            )
            (e.etc / "systemd/system").mkdir(parents=True, exist_ok=True)
            with (patch.object(e, "root", Path("/")), patch.object(e, "protected", return_value=[]),
                  patch.object(e, "_preflight_nginx_upgrade")):
                e.upgrade_runtime()
            commands = [call.args for call in calls.call_args_list]
            enable = ("systemctl", "enable", "--now", "vpskit-blacklist-auto.timer")
            restart = ("systemctl", "restart", "vpskit-blacklist-auto.timer")
            self.assertLess(commands.index(enable), commands.index(restart))
            for timer in rt.SYNC_TIMERS:
                calls.assert_any_call("systemctl", "enable", "--now", timer)
                calls.assert_any_call("systemctl", "is-active", "--quiet", timer)
            calls.assert_any_call("fail2ban-client", "reload")
            self.assertTrue((e.etc / "fail2ban/filter.d/sui-reality-scan.conf").is_file())
            for rel_dst, _, _ in rt.EXTRA_FILTERS:
                self.assertTrue((e.etc / rel_dst).is_file())
            with patch.object(e, "bans", return_value=[]), contextlib.redirect_stdout(io.StringIO()):
                e.rollback(False, False)
            self.assertEqual((e.etc / "fail2ban/action.d/vpskit-edge.conf").read_text(), "previous action")
            self.assertEqual(rescue.read_text(), "# previous rescue configuration")
            self.assertFalse((e.etc / rt.WHITELIST_DEFAULTS).exists())
            self.assertFalse((e.etc / "fail2ban/filter.d/sui-reality-scan.conf").exists())
            for rel_dst, _, _ in rt.EXTRA_FILTERS:
                self.assertFalse((e.etc / rel_dst).exists())

    def test_manual_blacklist_and_tls_scan_filter(self):
        # 1) Parser & safety rejections
        recs = p.blacklist(
            "45.141.233.0/24 # scanner\n"
            "3.76.72.143 expires=2099-01-01T00:00:00Z\n"
            "198.51.100.7 expires=2020-01-01T00:00:00Z # expired\n"
        )
        self.assertEqual([r["source"] for r in recs], ["45.141.233.0/24", "3.76.72.143/32", "198.51.100.7/32"])
        active = p.active_blacklist(recs, 1800000000.0, ["127.0.0.0/8", "100.64.0.0/10"])
        self.assertEqual(active, ["3.76.72.143/32", "45.141.233.0/24"])
        for bad in ("0.0.0.0/0", "example.com", "not-an-ip", "1.2.3.4 scope=geo"):
            with self.assertRaises(ValueError):
                p.blacklist(bad)
        with self.assertRaisesRegex(ValueError, "overlaps protected"):
            p.active_blacklist(p.blacklist("100.64.0.5"), 1800000000.0, ["100.64.0.0/10"])

        # 2) Edge.bl add/list/del + caller SSH protection + nft sync
        e = self.edge
        with patch.dict(rt.os.environ, {"SSH_CONNECTION": "198.51.100.55 50000 203.0.113.10 22222"}):
            with self.assertRaisesRegex(ValueError, "refusing to blacklist current SSH client"):
                e.bl("add", "198.51.100.0/24", sync=False)
        (e.state / "enabled").touch()
        nft_batches = []

        def fake_run(*args, **kw):
            if args[:4] == ("nft", "-j", "-t", "list"):
                return json.dumps({"nftables": [{"set": {"name": "manual_block_v4"}}, {"set": {"name": "manual_block_v6"}}]})
            return ""

        with (
            patch.object(rt, "run", side_effect=fake_run),
            patch.object(rt, "nft", side_effect=lambda b, check=False: nft_batches.append((check, b))),
            patch.object(e, "protected", return_value=[p.ip.ip_network("127.0.0.0/8"), p.ip.ip_network("100.64.0.0/10")]),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            e.bl("add", "45.141.233.0/24", note="mass scan")
            e.bl("add", "3.76.72.143", days=7, note="tls reject")
            e.bl("list")
            e.bl("del", "3.76.72.143")
        self.assertIn("45.141.233.0/24 status=active", out.getvalue())
        self.assertTrue(any("add element inet vpskit_edge manual_block_v4 { 45.141.233.0/24 }" in b for _, b in nft_batches))

        # 3) NPMplus 443 TLS reject Fail2ban filter regex matches real attack samples only
        flt = (REPO / "templates/srv/fail2ban/filter-npmplus-tls-scan.conf").read_text()
        m_re = re.search(r"^failregex\s*=\s*(.+)$", flt, re.M)
        self.assertIsNotNone(m_re)
        pat = re.compile(m_re.group(1).replace("<ADDR>", r"(?P<addr>[0-9a-fA-F:.]+)"))
        hits = [
            " [info] 866#866: *288 handshake rejected while SSL handshaking, client: 3.76.72.143, server: 0.0.0.0:443",
            " [info] 866#866: *294 SSL_do_handshake() failed (SSL: error:100000f7:SSL routines:OPENSSL_internal:WRONG_VERSION_NUMBER) while SSL handshaking, client: 100.51.195.110, server: 0.0.0.0:443",
        ]
        extracted = [pat.search(line).group("addr") for line in hits]
        self.assertEqual(extracted, ["3.76.72.143", "100.51.195.110"])
        benign = " [info] 866#866: *301 client closed connection while SSL handshaking, client: 203.0.113.9, server: 0.0.0.0:443"
        self.assertIsNone(pat.search(benign))

    def test_portscan_slow_scan_recidive_and_subnet_suggest(self):
        fb = REPO / "templates/srv/fail2ban"

        # 1) ufw-port-scan: catches random closed ports, ignores 80/443/123
        ufw_flt = (fb / "filter-ufw-port-scan.conf").read_text()
        ufw_re = re.compile(re.search(r"^failregex\s*=\s*(.+)$", ufw_flt, re.M).group(1).replace("<ADDR>", r"(?P<addr>[0-9a-fA-F:.]+)"))
        ufw_ign = re.compile(re.search(r"^ignoreregex\s*=\s*(.+)$", ufw_flt, re.M).group(1))
        scan_line = "[UFW BLOCK] IN=ens7 OUT= MAC=aa SRC=45.141.233.18 DST=198.51.100.1 LEN=40 PROTO=TCP SPT=51234 DPT=30585 WINDOW=1024"
        self.assertEqual(ufw_re.search(scan_line).group("addr"), "45.141.233.18")
        self.assertIsNone(ufw_ign.search(scan_line))
        for benign_port in (80, 443, 123):
            bline = f"[UFW BLOCK] IN=ens7 OUT= SRC=198.51.100.9 DST=198.51.100.1 PROTO=TCP SPT=50000 DPT={benign_port}"
            self.assertIsNotNone(ufw_ign.search(bline))

        # 2) npmplus-slow-scan: catches ONLY 444 guard & 443 TLS reject, NEVER normal 200/401/429/451/499
        slow_cfg = configparser.ConfigParser()
        slow_cfg.read(fb / "filter-npmplus-slow-scan.conf")
        slow_pats = [
            re.compile(line.strip().replace("<ADDR>", r"(?P<addr>[0-9a-fA-F:.]+)"))
            for line in slow_cfg["Definition"]["failregex"].splitlines()
            if line.strip()
        ]
        def slow_match(text):
            for pat in slow_pats:
                m = pat.search(text)
                if m:
                    return m.group("addr")
            return None

        self.assertEqual(slow_match(" peer=45.141.233.18 site=fallback method=GET reason=guard status=444"), "45.141.233.18")
        self.assertEqual(
            slow_match(" [info] 866#866: *288 handshake rejected while SSL handshaking, client: 3.76.72.143, server: 0.0.0.0:443"),
            "3.76.72.143",
        )
        for safe_line in (
            " peer=1.2.3.4 site=api method=POST reason=none status=200",
            " peer=1.2.3.4 site=api method=POST reason=auth status=401",
            " peer=1.2.3.4 site=api method=POST reason=none status=429",
            " peer=1.2.3.4 site=sub method=GET reason=none status=451",
            " peer=1.2.3.4 site=api method=POST reason=none status=499",
            " [info] 866#866: *301 client closed connection while SSL handshaking, client: 1.2.3.4, server: 0.0.0.0:443",
        ):
            self.assertIsNone(slow_match(safe_line), msg=f"unexpected match on {safe_line}")

        # 3) vpskit-recidive: catches Ban from other jails, never self-loops or matches Unban/Found
        rec_flt = (fb / "filter-vpskit-recidive.conf").read_text()
        rec_re = re.compile(re.search(r"^failregex\s*=\s*(.+)$", rec_flt, re.M).group(1).replace("<ADDR>", r"(?P<addr>[0-9a-fA-F:.]+)"))
        self.assertEqual(rec_re.search(" fail2ban.actions        [456]: NOTICE  [sshd] Ban 85.217.149.65").group("addr"), "85.217.149.65")
        self.assertIsNone(rec_re.search(" fail2ban.actions [456]: NOTICE [ufw-port-scan] Restore Ban 45.141.233.18"))
        for non_hit in (
            " fail2ban.actions [456]: NOTICE [vpskit-recidive] Ban 85.217.149.65",
            " fail2ban.actions [456]: NOTICE [sshd] Unban 85.217.149.65",
            " fail2ban.filter [456]: INFO [sshd] Found 85.217.149.65",
        ):
            self.assertIsNone(rec_re.search(non_hit))

        # 4) /24 subnet suggestion excludes ANY /24 with a legitimate IP or already blacklisted
        events = [
            ("85.217.149.1", "fw"), ("85.217.149.3", "fw"), ("85.217.149.15", "fw"),
            ("85.217.149.43", "fw"), ("85.217.149.65", "f2b"), ("85.217.149.65", "fw"),
            # Another noisy /24 that ALSO has 1 legitimate user IP -> MUST be excluded!
            ("45.141.233.1", "fw"), ("45.141.233.2", "fw"), ("45.141.233.3", "fw"),
            ("45.141.233.4", "fw"), ("45.141.233.5", "fw"),
            # Already blacklisted /24 -> excluded
            ("91.191.209.1", "fw"), ("91.191.209.2", "fw"), ("91.191.209.3", "fw"),
            ("91.191.209.4", "fw"), ("91.191.209.5", "fw"),
        ]
        ranked = p.suggest_blacklist_subnets(
            events,
            safe_ips=["45.141.233.99"],
            protected_nets=["127.0.0.0/8", "100.64.0.0/10"],
            existing_blacklist=["91.191.209.0/24"],
            min_ips=5,
        )
        self.assertEqual([r["cidr"] for r in ranked], ["85.217.149.0/24"])
        self.assertEqual(ranked[0]["distinct_ips"], 5)
        self.assertEqual(ranked[0]["hits"], 6)

        # 5) bl_auto: adds high-risk /24 with expiry, prunes expired auto- entries, preserves manual entries
        e = self.edge
        access_log = e.root / "srv/logs/npmplus/access.log"
        access_log.parent.mkdir(parents=True)
        access_log.touch()
        (e.ops / "source-blacklist.conf").write_text(
            "198.51.100.7 expires=2020-01-01T00:00:00Z # auto-24h(5ips,10hits)\n"
            "203.0.113.9 expires=2020-01-01T00:00:00Z # manual keep\n"
        )
        (e.state / "enabled").touch()
        nft_calls = []

        def fake_nft_run(*args, **kw):
            if "--lines=+1" in args:
                return "1000000000.000000 host systemd[1]: boot"
            if args[:4] == ("nft", "-j", "-t", "list"):
                return json.dumps({"nftables": [{"set": {"name": "manual_block_v4"}}, {"set": {"name": "manual_block_v6"}}]})
            if args[:2] == ("journalctl", "-k"):
                return "\n".join(f"[UFW BLOCK] IN=eth0 OUT= SRC=85.217.149.{host} "
                                 "DST=8.8.8.8 PROTO=TCP DPT=30585" for host in (1, 3, 15, 43, 65, 65))
            return ""

        with (
            patch.object(rt, "run", side_effect=fake_nft_run),
            patch.object(rt, "nft", side_effect=lambda b, check=False: nft_calls.append((check, b))),
            patch.object(e, "protected", return_value=[p.ip.ip_network("127.0.0.0/8"), p.ip.ip_network("100.64.0.0/10")]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            dry = e.bl_auto(days=30, dry_run=True)
            self.assertEqual(len(dry), 1)
            self.assertEqual(nft_calls, [])
            added = e.bl_auto(days=30, dry_run=False)
            self.assertEqual(len(added), 1)
        bl_text = (e.ops / "source-blacklist.conf").read_text()
        self.assertIn("85.217.149.0/24 expires=", bl_text)
        self.assertIn("# auto-24h(5ips,6hits)", bl_text)
        self.assertNotIn("198.51.100.7", bl_text)
        self.assertIn("203.0.113.9", bl_text)
        self.assertTrue(any("add element inet vpskit_edge manual_block_v4 { 85.217.149.0/24 }" in b for _, b in nft_calls))

        # 5b) bl_clear_auto removes only # auto- entries and preserves manual entries
        nft_calls.clear()
        with (
            patch.object(rt, "run", side_effect=fake_nft_run),
            patch.object(rt, "nft", side_effect=lambda b, check=False: nft_calls.append((check, b))),
            patch.object(e, "protected", return_value=[p.ip.ip_network("127.0.0.0/8"), p.ip.ip_network("100.64.0.0/10")]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            removed_cnt = e.bl_clear_auto()
        self.assertEqual(removed_cnt, 1)
        bl_after_clear = (e.ops / "source-blacklist.conf").read_text()
        self.assertNotIn("85.217.149.0/24", bl_after_clear)
        self.assertIn("203.0.113.9", bl_after_clear)
        self.assertTrue(any("flush set inet vpskit_edge manual_block_v4" in b for _, b in nft_calls))

        # 5c) bl_suggest protects s-ui authenticated client /24 subnets (both TCP & UDP)
        def fake_sui_suggest_run(*args, **kw):
            if args[:2] == ("journalctl", "-k"):
                return "\n".join(
                    [f"[UFW BLOCK] IN=ens7 OUT= SRC=111.222.33.{i} DST=1.1.1.1 PROTO=TCP SPT=1000{i} DPT=4000{i}" for i in range(1, 7)]
                    + [f"[UFW BLOCK] IN=ens7 OUT= SRC=111.222.44.{i} DST=1.1.1.1 PROTO=TCP SPT=1000{i} DPT=4000{i}" for i in range(1, 7)]
                    + [f"[UFW BLOCK] IN=ens7 OUT= SRC=85.217.149.{i} DST=1.1.1.1 PROTO=TCP SPT=1000{i} DPT=4000{i}" for i in range(1, 7)]
                )
            if "CONTAINER_NAME=s-ui" in args:
                return (
                    "INFO - inbound/vless[r] inbound connection from 111.222.33.99:51234\n"
                    "INFO - inbound/hysteria2[h] inbound packet connection from 111.222.44.88:60000\n"
                    "INFO - inbound/vless[r] inbound connection to 85.217.149.1:443\n"
                    "ERROR - inbound/vless[r] process connection from 85.217.149.2:50000: REALITY invalid\n"
                )
            return ""

        with (
            patch.object(rt, "run", side_effect=fake_sui_suggest_run),
            patch.object(e, "protected", return_value=[p.ip.ip_network("127.0.0.0/8"), p.ip.ip_network("100.64.0.0/10")]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            sui_ranked = e.bl_suggest(hours=24, min_ips=5, as_json=True)
        self.assertEqual([r["cidr"] for r in sui_ranked], ["85.217.149.0/24"])

        # 6) 24h full-chain anomaly summary (anomalies) + --anomalies help wiring
        logs_dir = e.root / "srv/logs/npmplus"
        logs_dir.mkdir(parents=True, exist_ok=True)
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        now_err = datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        (logs_dir / "access.log").write_text(
            f"[{now_iso}] peer=203.0.113.50 site=api method=POST reason=none status=200\n"
            f"[{now_iso}] peer=45.141.233.18 site=fallback method=GET reason=guard status=444\n"
            f"[{now_iso}] peer=198.51.100.77 site=sub method=GET reason=none status=451\n"
        )
        (logs_dir / "error.log").write_text(
            f"{now_err} [info] 866#866: *1 handshake rejected while SSL handshaking, client: 3.76.72.143, server: 0.0.0.0:443\n"
        )

        def fake_anom_run(*args, **kw):
            if args[:2] == ("journalctl", "-k"):
                return "[UFW BLOCK] IN=ens7 OUT= SRC=45.141.233.18 DST=1.1.1.1 PROTO=TCP SPT=12345 DPT=30585\n"
            if "sshd" in args:
                return "Invalid user root from 45.141.233.18 port 40000\n"
            if "CONTAINER_NAME=s-ui" in args:
                return "ERROR - inbound/vless[r] process connection from 3.76.72.143:51111: TLS handshake: REALITY: processed invalid connection\n"
            return ""

        with (
            patch.object(rt, "run", side_effect=fake_anom_run),
            patch.object(e, "bans", return_value=[{"kind": "portscan", "ip": "45.141.233.18", "expiry": -1}]),
            patch.object(e, "protected", return_value=[p.ip.ip_network("127.0.0.0/8"), p.ip.ip_network("100.64.0.0/10")]),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            summary = e.anomalies(hours=24, top=10)
        self.assertEqual(summary["categories"]["npm444"], 1)
        self.assertEqual(summary["categories"]["tls"], 1)
        self.assertEqual(summary["categories"]["fw"], 1)
        self.assertEqual(summary["categories"]["ssh_intrusion"], 1)
        self.assertEqual(summary["categories"]["reality"], 1)
        self.assertEqual(summary["top_ips"][0], "45.141.233.18")
        self.assertIn("已封:portscan", out.getvalue())
        with (
            patch.object(rt, "run", side_effect=fake_anom_run),
            patch.object(e, "bans", return_value=[{"kind": "portscan", "ip": "45.141.233.18", "expiry": -1}]),
            patch.object(e, "protected", return_value=[p.ip.ip_network("127.0.0.0/8"), p.ip.ip_network("100.64.0.0/10")]),
            contextlib.redirect_stdout(io.StringIO()) as jout,
        ):
            e.anomalies(hours=24, top=10, as_json=True)
        jdata = json.loads(jout.getvalue())
        self.assertEqual(jdata["ip_rows"][0]["ip"], "45.141.233.18")
        self.assertEqual(jdata["ip_rows"][0]["banned"], ["portscan"])
        self.assertFalse(jdata["ip_rows"][0]["protected"])
        help_out = subprocess.check_output(["bash", str(REPO / "vpskit.sh"), "--help"], text=True)
        self.assertIn("--anomalies", help_out)

    def test_blacklist_carves_active_whitelist_and_cached_ddns(self):
        e = self.edge
        (e.ops / "source-blacklist.conf").write_text(
            "45.141.233.0/24\n45.141.234.42\n2606:4700:44::/64\n"
        )
        (e.ops / "source-whitelist.conf").write_text(
            "45.141.233.64/26 scope=source-exempt\n45.141.234.0/24\nhome.example\n"
            "45.141.233.8 expires=2000-01-01T00:00:00Z\nstale.example\n"
        )
        now = time.time()
        p.atomic(e.state / "ddns.json", {
            "home.example": dict(time=now, answers=["45.141.233.7/32", "2606:4700:44::7/128"]),
            "stale.example": dict(time=now - 86401, answers=["45.141.233.9/32"]),
        })
        with patch.object(rt, "run") as command, patch.object(e, "protected", return_value=[]):
            blocks = list(map(p.ip.ip_network, e._active_manual_blocks(self.c)))
            command.assert_not_called()
        for addr in ("45.141.233.7", "45.141.233.66", "2606:4700:44::7"):
            self.assertFalse(rt.in_networks(p.ip.ip_address(addr), blocks), addr)
        # A strict manual /32 nested inside a whitelist remains an explicit
        # hard entry in @manual_block.
        self.assertTrue(rt.in_networks(p.ip.ip_address("45.141.234.42"), blocks))
        for addr in ("45.141.233.8", "45.141.233.9", "2606:4700:44::8"):
            self.assertTrue(rt.in_networks(p.ip.ip_address(addr), blocks), addr)
        with self.assertRaisesRegex(ValueError, "overlaps protected"):
            p.active_blacklist(
                p.blacklist("45.141.233.0/24"), now, ["45.141.233.7"], whitelist_nets=["45.141.233.7"]
            )
        with (
            patch.object(rt, "run", side_effect=RuntimeError("no host nftables")),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            e.diagnose("45.141.233.7")
        self.assertIn("[已由白名单优先豁免]", output.getvalue())
        self.assertIn("非 HTTP/畸形协议嗅探", rt.explain_log_event("fallback", "none", 400))

    def test_dual_track_blacklist_and_log_timezones(self):
        e = self.edge
        logs = e.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        (logs / "access.log").touch()
        (e.ops / "ports.env").write_text('TZ="Asia/Tokyo"\n')
        (e.ops / "source-whitelist.conf").write_text("45.141.233.4\n")
        (e.ops / "source-blacklist.conf").write_text("45.141.233.5\n")
        now = time.time()
        utc = datetime.datetime.fromtimestamp(now - 1800, datetime.timezone.utc)
        access_time = utc.isoformat(timespec="seconds")
        tokyo = utc.astimezone(rt.ZoneInfo("Asia/Tokyo"))
        error_time = tokyo.strftime("%Y/%m/%d %H:%M:%S")
        old_error_time = (tokyo - datetime.timedelta(hours=25)).strftime("%Y/%m/%d %H:%M:%S")
        with gzip.open(logs / "access.log.2.gz", "wt") as rotated:
            rotated.write(f"[{access_time}] peer=2606:4700:22::7 site=api method=GET reason=none status=302\n")
        (logs / "fallback_access.log").write_text(
            f"[{access_time}] peer=45.141.233.2 site=api method=GET reason=none status=200\n"
            f"[{access_time}] peer=45.141.233.3 site=api method=GET reason=none status=200\n"
            + f"[{access_time}] peer=45.141.233.7 site=fallback method=OTHER reason=none status=400\n" * 2
            + f"[{access_time}] peer=45.141.233.8 site=api method=GET reason=none status=451\n" * 12
        )
        (logs / "error.log").write_text(
            f'{error_time} [info] 9#9: *1 client sent invalid method while reading client request line, '
            'client: 45.141.233.7, server: _, request: "SSH-2.0-Go"\n'
            f"{old_error_time} [info] 9#9: *1 handshake rejected while SSL handshaking, client: 45.141.233.6, server: _:443\n"
        )
        f2b = e.root / "var/log/fail2ban.log"
        f2b.parent.mkdir(parents=True)
        f2b_time = datetime.datetime.fromtimestamp(now - 1800).strftime("%Y-%m-%d %H:%M:%S")
        f2b.write_text(f"{f2b_time},120 fail2ban.actions [3]: NOTICE [sshd] Restore Ban 2606:4700:44::1\n")

        def log_run(*args):
            if "--lines=+1" in args:
                return "1000000000.000000 host systemd[1]: boot"
            if "-k" in args:
                scans = ["45.141.233.1", "45.141.233.2", "45.141.233.2", "45.141.233.3",
                         "45.141.233.4", "45.141.233.5", "45.141.233.9", "100.64.0.7"]
                return "\n".join([
                    f"[UFW DOCKER BLOCK] IN=eth0 OUT=br0 SRC={addr} DST=8.8.8.8 PROTO=TCP SPT=53012 DPT=22"
                    for addr in scans
                ] + [
                    f"[UFW6 DOCKER BLOCK] IN=eth0 OUT=br0 SRC=2606:4700:{subnet}::{host} "
                    f"DST=2606:4700::1 PROTO=TCP SPT=53012 DPT=3389"
                    for subnet in ("22", "33") for host in (1, 2, 3, 4)
                ] + [
                    "[UFW BLOCK] IN=eth0 OUT= SRC=45.141.233.10 DST=8.8.8.8 PROTO=UDP SPT=53012 DPT=41641"
                ])
            if "sshd" in args:
                return (
                    "Accepted publickey for admin from 45.141.233.11 port 55000 ssh2\n"
                    "Invalid user root from 45.141.233.11 port 55000\n"
                    "pam_unix(sshd:auth): authentication failure; rhost=45.141.233.11 user=root\n"
                )
            if "CONTAINER_NAME=s-ui" in args:
                return "INFO - inbound/vless[r] inbound connection from [2606:4700:55::7]:50000\n"
            return ""

        with (
            patch.object(rt, "run", side_effect=log_run),
            patch.object(time, "time", return_value=now),
            patch.object(e, "protected", return_value=[]),
            patch.dict(rt.os.environ, {"SSH_CONNECTION": "45.141.233.9 44321 8.8.8.8 22222"}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            intel = e._collect_security_intel()
            self.assertIn(p.ip.ip_address("2606:4700:55::7"), intel["active_safe_ips"])
            self.assertNotIn(p.ip.ip_address("45.141.233.6"), intel["events"])
            self.assertNotIn(p.ip.ip_address("45.141.233.10"), intel["events"])
            self.assertEqual(intel["events"][p.ip.ip_address("45.141.233.7")]["tls"], 1)
            subnets = e.bl_suggest(quiet=True)
            self.assertEqual([r["cidr"] for r in subnets], ["2606:4700:33::/64"])
            self.assertEqual(subnets[0]["sources"], {"fw": 4})
            candidates = {r["ip"]: r["reason"] for r in e.bl_suggest_ips()}
            for addr, reason in (("45.141.233.1", "fw_trap"), ("45.141.233.7", "npm400"),
                                 ("2606:4700:44::1", "f2b")):
                self.assertEqual(candidates[addr], reason)
            for addr in ("45.141.233.2", "45.141.233.3", "45.141.233.4", "45.141.233.5",
                         "45.141.233.8", "45.141.233.9", "45.141.233.11", "100.64.0.7"):
                self.assertNotIn(addr, candidates)
            subnets_only = e.bl_auto(dry_run=True, include_ips=False)
            self.assertEqual(len(subnets_only), 1)
            both = e.bl_auto(dry_run=True, max_add=3)
            self.assertEqual(len(both), 4)
            self.assertTrue(all(not line.startswith("2606:4700:33::") for line in both[1:]))
            self.assertTrue(all("# auto-ip-24h(" in line for line in both[1:]))

        burst = [(f"2606:4700:66::{i}", "fw") for i in (1, 2, 3)] * 4
        self.assertEqual(p.suggest_blacklist_subnets(burst, min_ips=4), [])
        self.assertEqual(p.suggest_blacklist_subnets(burst, min_ips=4, min_burst_ips=3)[0]["hits"], 12)

    def test_auto_blacklist_preserves_success_across_access_log_cutover(self):
        edge = self.edge
        logs = edge.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        access = logs / "access.log"
        now = datetime.datetime(2026, 6, 5, 10, tzinfo=datetime.timezone.utc)
        legacy = (now - datetime.timedelta(hours=4)).strftime("%d/%b/%Y:%H:%M:%S %z")
        stale = (now - datetime.timedelta(hours=25)).strftime("%d/%b/%Y:%H:%M:%S %z")
        structured = now.isoformat()
        access.write_text(f"[{structured}] peer=45.141.230.42 site=api method=GET reason=none status=200\n"
                          f"[{structured}] peer=45.141.231.42 site=sub service=s-ui-sub method=GET reason=none status=302\n")
        with gzip.open(logs / "access.log.1.gz", "wt") as rotated:
            rotated.write(f'[{legacy}] example.org:443 45.141.232.42 0.002 "GET /private?key=token HTTP/2.0" '
                          f'200 211 382 - "UA"\n[{legacy}] example.org 45.141.233.42 0.003 "GET /private HTTP/2.0" '
                          f'- 0 0 - "UA"\n[{stale}] example.org 45.141.236.42 0.001 "GET /private HTTP/1.1" 200 8\n')
        (logs / "proxy-host-1_access.log").write_text(
            f'[{legacy}] - 200 302 - GET https example.org "/private" [Client 45.141.234.42] '
            f'[Length 1] [Gzip -] [Sent-to 172.22.0.20] "UA" "-"\n'
            f'45.141.235.42 - - [{legacy}] "GET /private HTTP/2.0" 204 0 "-" "UA"\n'
        )
        (logs / "fallback_access.log").write_text(
            f"[{structured}] peer=45.141.236.42 site=fallback method=GET reason=none status=429\n"
        )
        scans = "\n".join(
            f"[UFW BLOCK] IN=eth0 OUT= SRC=45.141.{subnet}.{host} DST=8.8.8.8 PROTO=TCP DPT=30585"
            for subnet in range(230, 237) for host in (1, 2, 3, 4)
        )
        with (patch.object(rt, "run", side_effect=lambda *args: scans if "-k" in args else
                           "1000000000.000000 host systemd[1]: boot" if "--lines=+1" in args else ""),
              patch.object(edge, "protected", return_value=[]), patch.object(time, "time", return_value=now.timestamp()),
              contextlib.redirect_stdout(io.StringIO()) as out):
            intel = edge._collect_security_intel(hours=1, require_access_logs=True)
            self.assertEqual({str(ip) for ip in intel["active_safe_ips"]},
                             {f"45.141.{subnet}.42" for subnet in (230, 231, 232, 234, 235)})
            self.assertIn(p.ip.ip_network("45.141.233.42"), intel["hard_safe_nets"])
            self.assertTrue(intel["access_window_complete"])
            self.assertEqual([row.split()[0] for row in edge.bl_auto(hours=1, dry_run=True)], ["45.141.236.0/24"])
            with access.open("a") as log:
                log.write(f"[{stale}] unknown old access line\n")
            self.assertEqual(len(edge.bl_auto(dry_run=True)), 1)
            with access.open("a") as log:
                log.write(f"[{legacy}] unknown current access line /private?key=token\n")
            self.assertEqual(edge.bl_auto(dry_run=True), [])
            self.assertNotIn("private", repr(intel) + out.getvalue())
            self.assertNotIn("token", repr(intel) + out.getvalue())

    def test_auto_blacklist_requires_main_log_and_checks_optional_fallback_if_present(self):
        edge = self.edge
        logs = edge.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        access = logs / "access.log"
        fallback = logs / "fallback_access.log"
        scans = "\n".join(f"[UFW BLOCK] IN=eth0 OUT= SRC=45.141.233.{host} DST=8.8.8.8 PROTO=TCP DPT=30585"
                          for host in range(1, 5))
        with (patch.object(rt, "run", side_effect=lambda *args: scans if "-k" in args else
                           "1000000000.000000 host systemd[1]: boot" if "--lines=+1" in args else ""),
              patch.object(edge, "protected", return_value=[]),
              contextlib.redirect_stdout(io.StringIO())):
            with self.assertRaisesRegex(ValueError, "cannot verify access logs"):
                edge.bl_auto(dry_run=True)
            access.touch()
            self.assertEqual([row.split()[0] for row in edge.bl_auto(dry_run=True)], ["45.141.233.0/24"])
            fallback.mkdir()
            with self.assertRaisesRegex(ValueError, "cannot verify access logs"):
                edge.bl_auto(dry_run=True)

    def test_per_host_npm_logs_share_redacted_parser_for_audit_and_intel(self):
        edge = self.edge
        logs = edge.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        (logs / "access.log").touch()
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        date = now.strftime("%d/%b/%Y:%H:%M:%S %z")
        peer = "45.141.234.42"
        token = "path-only-private-token"
        proxy_log = logs / "proxy-host-1_access.log"
        proxy_log.write_text(f'[{date}] - 200 302 - GET https sub.example "/sub/{token}" [Client {peer}]\n'
                             f'[{date}] sub.example 45.141.235.42 0.001 "GET /sub/{token} HTTP/2.0" 444 0\n'
                             f"[{now.isoformat()}] peer={peer} site=sub svc=s-ui-sub method=GET reason=none status=403\n")
        with (patch.object(rt, "run", side_effect=lambda *args: Path(args[-1]).read_text() if args[0] == "tail" else ""),
              contextlib.redirect_stdout(io.StringIO()) as out):
            intel = edge._collect_security_intel()
            self.assertIn(p.ip.ip_address(peer), intel["active_safe_ips"])
            self.assertNotIn(p.ip.ip_address("45.141.235.42"), intel["events"])
            self.assertTrue(intel["access_window_complete"])
            edge.diagnose()
            self.assertIn("45.141.235.42", out.getvalue())
            self.assertNotIn(token, out.getvalue())
            (logs / "proxy-host-2_access.log.2026-12-08").touch()
            self.assertFalse(edge._collect_security_intel()["access_window_complete"])

        proxy_log.write_text(f"[{now.isoformat()}] peer=172.22.0.1 site=sub svc=s-ui-sub method=GET reason=none status=200\n")
        nginx = ("log_format alog '[$time_iso8601] peer=$vpskit_peer site=$vpskit_site "
                 "method=$vpskit_method reason=$vpskit_reason status=$status';\n"
                 "access_log /data/nginx/logs/access.log alog;")
        def run(*args):
            return nginx if args[0] == "docker" else Path(args[-1]).read_text()
        with patch.object(rt, "run", side_effect=run), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "桥网关"):
                edge.check_logs(full_coverage=False)

    def test_auto_blacklist_fails_closed_and_protects_long_lived_ssh(self):
        edge = self.edge
        logs = edge.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        when = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        web, ssh, utmp, allowed, other = [f"45.141.233.{n}" for n in range(1, 6)]
        (logs / "access.log").write_text(f"[{when}] peer={web} site=api method=GET reason=none status=302\n")
        path = edge.ops / "source-whitelist.conf"
        path.write_text(allowed + "\n")
        scans = "\n".join(f"[UFW BLOCK] IN=eth0 OUT= SRC={addr} DST=8.8.8.8 PROTO=TCP DPT=3389"
                          for addr in [web, ssh, utmp, allowed, other] for _ in range(15))
        command_output = {
            ("ss", "-Htnp", "state", "established"): f'0 0 192.0.2.1:39000 [::ffff:{ssh}]:56000 users:(("sshd-session",pid=8,fd=3))\n',
            ("who",): f"fixture pts/0 2026-12-08 09:32 ({utmp})\n",
        }

        def run(*args):
            if "--lines=+1" in args:
                return "1000000000.000000 host systemd[1]: boot"
            return scans if "-k" in args else command_output.get(args, "")

        with (patch.object(rt, "run", side_effect=run), patch.dict(os.environ, {}, clear=True),
              patch.object(edge, "protected", return_value=[]), contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual([row.split()[0] for row in edge.bl_auto(dry_run=True)], [other])
            for invalid in (None, "this is invalid", "offline.example.net"):
                with self.subTest(invalid=invalid), patch.object(rt, "resolve", return_value=("temporary", [])):
                    if invalid is None:
                        path.unlink()
                    else:
                        path.write_text(invalid + "\n")
                    with self.assertRaisesRegex(ValueError, "cannot verify source whitelist"):
                        edge.bl_auto()
            self.assertNotIn(other, (edge.ops / "source-blacklist.conf").read_text())
            path.write_text(allowed + "\n")
            with patch.object(edge, "protected", side_effect=RuntimeError("ip query failed")):
                with self.assertRaisesRegex(ValueError, "cannot verify protected networks"):
                    edge.bl_auto()

    def test_unban_removes_automatic_parents_and_preserves_manual_ranges(self):
        e = self.edge
        path = e.ops / "source-blacklist.conf"
        path.write_text(
            "45.141.233.7\n45.141.233.0/24 # auto-24h(5ips,8hits)\n"
            "45.141.232.0/23 # manual\n2606:4700:77::/64 # auto-24h(5ips,10hits)\n"
            "45.141.234.0/24 expires=2000-01-01T00:00:00Z # expired\n"
        )
        (e.state / "enabled").touch()
        with (
            patch.object(rt, "run"),
            patch.object(e, "_ensure_manual_block_sets"),
            patch.object(e, "protected", return_value=[]),
            patch.object(e, "bans", return_value=[dict(kind="recidive", ip="45.141.233.7", expiry=-1)]),
            patch.object(rt, "nft") as nft,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            e.unban("45.141.233.7")
            self.assertIn("--bl del 45.141.232.0/23", out.getvalue())
            self.assertIn("45.141.233.0/24", out.getvalue())
            self.assertIn("flush set inet vpskit_edge manual_block_v4", nft.call_args_list[0].args[0])
            self.assertIn("destroy element inet vpskit_edge f2b_recidive_v4", nft.call_args.args[0])
            e.bl("del", "2606:4700:77::8")
            self.assertIn("2606:4700:77::/64", out.getvalue())
            with self.assertRaisesRegex(ValueError, "not in blacklist"):
                e.bl("del", "45.141.234.8")
        self.assertEqual(path.read_text().splitlines(), [
            "45.141.232.0/23 # manual", "45.141.234.0/24 expires=2000-01-01T00:00:00Z # expired",
        ])

    def test_repeat_bans_promote_safely_from_rotations_and_release_immediately(self):
        edge = self.edge
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        logs = edge.root / "srv/logs/npmplus"
        logs.mkdir(parents=True)
        v4, v6 = "45.141.233.18", "2606:4700:55::7"
        web, redirect, ssh, allowed, grace, online, local, two_bans = (
            "45.141.230.42", "45.141.231.42", "45.141.232.42", "45.141.234.42",
            "45.141.235.42", "45.141.236.42", "8.8.8.8", "45.141.237.42",
        )
        peers = (v4, v6, web, redirect, ssh, allowed, grace, online, local, "100.64.0.9", "172.22.0.8", "127.0.0.1")
        (logs / "access.log").touch()
        stamp = (now - datetime.timedelta(days=4)).isoformat()
        with gzip.open(logs / "access.log.1.gz", "wt") as old_access:
            for addr, status in ((web, 200), (redirect, 302), (v4, 429), (v4, 499), (v4, 451)):
                old_access.write(f"[{stamp}] peer={addr} site=api method=GET reason=none status={status}\n")
        (edge.ops / "source-whitelist.conf").write_text(allowed + "\n")
        p.atomic(edge.state / "auto-unbanned.json", {grace + "/32": now.timestamp() + 86400})
        blacklist = edge.ops / "source-blacklist.conf"
        blacklist.write_text(f"{v4} expires=2099-01-01T00:00:00Z # auto-ip-24h(1hits,f2b)\n")
        (edge.state / "enabled").touch()

        def ban(addr, days, action="Ban", jail="sshd"):
            date = (now - datetime.timedelta(days=days)).astimezone().strftime("%Y-%m-%d %H:%M:%S")
            return f"{date},000 fail2ban.actions [1]: NOTICE [{jail}] {action} {addr}\n"

        f2b = edge.root / "var/log/fail2ban.log"
        f2b.parent.mkdir(parents=True)
        f2b.write_text("".join(ban(addr, 2) for addr in (*peers, two_bans)))
        with gzip.open(f2b.with_name("fail2ban.log.1.gz"), "wt") as old_bans:
            old_bans.writelines(ban(addr, days) for addr in peers for days in (3, 6))
            old_bans.write(ban(two_bans, 3) * 2 + ban(two_bans, 4, "Restore Ban")
                           + ban(two_bans, 5, jail="vpskit-recidive") + ban(two_bans, 8))

        oldest = now - datetime.timedelta(days=8)

        def run(*args):
            if "--lines=+1" in args:
                return f"{oldest.timestamp():.6f} host systemd[1]: boot"
            if args[0] == "journalctl" and "sshd" in args and "168 hours ago" in args:
                return f"Accepted publickey for fixture from {ssh} port 1234 ssh2"
            if "established" in args:
                return f'0 0 192.0.2.1:22 {online}:1234 users:(("sshd",pid=8,fd=3))'
            return ""

        with (patch.object(rt, "run", side_effect=run) as commands, patch.object(rt, "nft") as nft,
              patch.object(edge, "_ensure_manual_block_sets"),
              patch.object(edge, "protected", return_value=[p.ip.ip_network(local)]),
              patch.object(edge, "bans", return_value=[dict(kind="ssh", ip=v4, expiry=-1)]),
              patch.object(time, "time", return_value=now.timestamp()), contextlib.redirect_stdout(io.StringIO())):
            oldest = now - datetime.timedelta(days=2)
            incomplete = edge._collect_security_intel(hours=24, require_access_logs=True, repeat_window=True)
            self.assertTrue(incomplete["ssh_window_complete"])
            self.assertFalse(incomplete["ssh_repeat_complete"])
            self.assertEqual(incomplete["evidence"]["ssh"], rt.guard.Evidence.INCOMPLETE)
            self.assertEqual(edge.bl_auto(), [])
            nft.assert_not_called()
            oldest = now - datetime.timedelta(days=8)
            for options in ({"repeat_bans": 0}, {"repeat_bans": 4}, {"include_ips": False}):
                self.assertEqual(edge.bl_auto(dry_run=True, **options), [])
            self.assertEqual(edge.bl_auto(dry_run=True, max_add=1), [f"{v4} # auto:repeat-ban(3)"])
            self.assertEqual(edge.bl_auto(), [f"{v4} # auto:repeat-ban(3)", f"{v6} # auto:repeat-ban(3)"])
            rows = p.blacklist(blacklist.read_text())
            self.assertEqual(rows, [
                {"source": f"{v4}/32", "expiry": None, "mode": "soft"},
                {"source": f"{v6}/128", "expiry": None, "mode": "soft"},
            ])
            self.assertIn(f"manual_block_v4 {{ {v4}/32 }}", nft.call_args.args[0])
            self.assertIn(f"manual_block_v6 {{ {v6}/128 }}", nft.call_args.args[0])
            self.assertEqual(edge.bl_auto(), [])
            edge.bl("del", v4)
            commands.assert_any_call("fail2ban-client", "unban", v4)
            self.assertIn(f"f2b_ssh_v4 {{ {v4} }}", nft.call_args.args[0])
            edge.unban(v6)
            self.assertEqual(p.blacklist(blacklist.read_text()), [])
            self.assertEqual(edge.bl_auto(dry_run=True), [])
            self.assertEqual(set(p.read_json(edge.state / "auto-unbanned.json")), {grace + "/32", v4 + "/32", v6 + "/128"})
            blacklist.write_text(f"{v4} # auto:repeat-ban(3)\n{v6} # manual\n")
            self.assertEqual(edge.bl_clear_auto(), 1)
            self.assertEqual(blacklist.read_text(), f"{v6} # manual\n")

    def test_strict_unban_retries_stale_static_policy_and_reports_sync_errors(self):
        edge = self.edge
        (edge.state / "enabled").touch()
        source = edge.ops / "source-blacklist.conf"
        source.write_text("45.141.233.18\n")
        with (patch.object(rt, "run"), patch.object(edge, "sync_blacklist") as sync,
              patch.object(edge, "bans", return_value=[]) as bans,
              contextlib.redirect_stdout(io.StringIO())):
            sync.side_effect = [RuntimeError("nft write failed"), []]
            with self.assertRaisesRegex(RuntimeError, "nft write failed"):
                edge.unban("45.141.233.18", strict=True)
            bans.assert_not_called()
            self.assertEqual(source.read_text(), "45.141.233.18\n")
            source.write_text("")
            sync.reset_mock(side_effect=True)
            edge.unban("45.141.233.18", strict=True)
            sync.assert_called_once_with()
            bans.assert_called_once_with(include_all_kernel=True)

    def test_manual_release_cools_both_auto_blacklist_tracks(self):
        e = self.edge
        access_log = e.root / "srv/logs/npmplus/access.log"
        access_log.parent.mkdir(parents=True)
        access_log.touch()
        grace = e.state / "auto-unbanned.json"
        now = 1750000000.5
        for op, target, subnet in (
            ("unban", "45.141.233.1", "45.141.233.0/24"),
            ("del", "45.141.233.7", "45.141.233.0/24"),
            ("unban", "2606:4700:77::1", "2606:4700:77::/64"),
        ):
            with self.subTest(op=op, target=target):
                grace.unlink(missing_ok=True)
                network = p.ip.ip_network(subnet)
                peers = {str(network.network_address + offset) for offset in (1, 2, 3, 7)}
                # Keep returning recent evidence after expiry to test the grace independently of log aging.
                journal = "\n".join(
                    f"[UFW BLOCK] IN=eth0 OUT= SRC={peer} DST=8.8.8.8 PROTO=TCP SPT=53012 DPT=22"
                    for peer in sorted(peers)
                )
                (e.ops / "source-blacklist.conf").write_text(f"{subnet} # auto-24h(4ips,4hits)\n")
                with (
                    patch.object(rt, "run", side_effect=lambda *args: journal if "-k" in args else
                                 "1000000000.000000 host systemd[1]: boot" if "--lines=+1" in args else ""),
                    patch.object(e, "protected", return_value=[]),
                    patch.object(e, "bans", return_value=[]),
                    patch.object(time, "time", return_value=now) as clock,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    expected_grace = {str(p.ip.ip_network(target)): now + 86400}
                    if op == "unban":
                        e.unban(target)
                        remaining_peers = peers - {target}
                    else:
                        e.bl("del", target)
                        expected_grace[subnet] = now + 86400
                        remaining_peers = set()
                    self.assertEqual(p.read_json(grace), expected_grace)
                    self.assertEqual(grace.stat().st_mode & 0o777, 0o600)

                    clock.return_value = now + 86400 - 1
                    self.assertEqual({row["ip"] for row in e.bl_suggest_ips()}, remaining_peers)
                    self.assertEqual(e.bl_suggest(quiet=True), [])
                    self.assertEqual({entry.split()[0] for entry in e.bl_auto(dry_run=True)}, remaining_peers)

                    clock.return_value = now + 86400 + 1
                    self.assertEqual({row["ip"] for row in e.bl_suggest_ips()}, peers)
                    self.assertEqual([row["cidr"] for row in e.bl_suggest(quiet=True)], [subnet])
                    self.assertEqual([entry.split()[0] for entry in e.bl_auto(dry_run=True)], [subnet])
                    self.assertEqual(
                        {entry.split()[0] for entry in e.bl_auto(dry_run=True, min_ips=5)}, peers
                    )

    def test_unban_creates_private_state_and_all_leaves_grace_entries(self):
        e = self.edge
        now = 1750000000.5
        shutil.rmtree(e.state)
        with (
            patch.object(rt, "run") as run,
            patch.object(rt, "nft") as nft,
            patch.object(e, "bans", return_value=[]),
            patch.object(time, "time", return_value=now),
        ):
            e.unban("45.141.233.1")
            self.assertEqual(e.state.stat().st_mode & 0o777, 0o700)
            e.unban("all")
            self.assertEqual([call.args for call in run.call_args_list], [
                ("fail2ban-client", "unban", "45.141.233.1"), ("fail2ban-client", "unban", "--all"),
            ])
            nft.assert_not_called()
        self.assertEqual(p.read_json(e.state / "auto-unbanned.json"), {"45.141.233.1/32": now + 86400})

    def test_manual_blacklist_add_clears_only_overlapping_grace(self):
        e = self.edge
        grace = e.state / "auto-unbanned.json"
        now = 1750000000.5
        remaining = {"45.141.233.200/32": now + 86400, "2606:4700:77::/64": now + 86400}
        p.atomic(grace, remaining | {"45.141.233.0/24": now + 86400, "45.141.233.7/32": now + 86400})
        with (
            patch.object(e, "protected", return_value=[]),
            patch.object(time, "time", return_value=now),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            e.bl("add", "45.141.233.0/25", sync=False)
            self.assertEqual(p.read_json(grace), remaining)
            self.assertEqual(e._active_manual_blocks(self.c), ["45.141.233.0/25"])

    def test_step1_fail2ban_filters_and_thresholds(self):
        for path in rt.FB.glob("filter-*.conf"):
            filt = configparser.ConfigParser(interpolation=None)
            filt.read(path)
            for line in filt["Definition"]["failregex"].splitlines():
                self.assertLessEqual(line.count("<ADDR>"), 1, path.name)

        def matches(name, line):
            filt = configparser.ConfigParser(interpolation=None)
            filt.read(rt.FB / f"filter-{name}.conf")
            definition = filt["Definition"]
            if definition.get("ignoreregex") and re.search(definition["ignoreregex"], line):
                return False
            return any(re.search(pat.replace("<ADDR>", r"(?P<addr>[\da-fA-F:.]+)"), line)
                       for pat in definition["failregex"].splitlines() if pat)

        scan = "[UFW6 DOCKER BLOCK] IN=eth0 OUT=br0 SRC=2606:4700::7 DST=2606:4700::1 PROTO={} SPT=53012 DPT={}"
        self.assertTrue(matches("ufw-trap-scan", scan.format("TCP", 22)))
        self.assertFalse(matches("ufw-trap-scan", scan.format("TCP", 2222)))
        self.assertTrue(matches("ufw-port-scan", scan.format("TCP", 2222)))
        self.assertFalse(matches("ufw-port-scan", scan.format("UDP", 2222)))
        self.assertTrue(matches("ufw-udp-scan", scan.format("UDP", 2222)))
        self.assertFalse(matches("ufw-udp-scan", scan.format("UDP", 41641)))
        self.assertTrue(matches("sshd-intrusion", "Invalid user root from 2606:4700::7 port 54321"))
        self.assertFalse(matches("sshd-intrusion", "Accepted publickey for admin from 2606:4700::7 port 54321"))
        guard = "peer=2606:4700::7 site=fallback method=OTHER reason=none status=400"
        tls = ('[info] 9#9: *1 client sent invalid method while reading client request line, '
               'client: 2606:4700::7, server: _, request: "SSH-2.0-Go"')
        self.assertTrue(matches("npmplus-guard", guard))
        self.assertTrue(matches("npmplus-tls-scan", tls))
        self.assertTrue(matches("npmplus-slow-scan", guard))
        self.assertTrue(matches("npmplus-slow-scan", tls))
        jails = configparser.ConfigParser(interpolation=None)
        jails.read(rt.FB / "jail-vpskit-edge.local")
        for jail, retries in {"sshd": 3, "sshd-intrusion": 1, "ufw-trap-scan": 3, "ufw-port-scan": 2,
                              "ufw-udp-scan": 4, "npmplus-guard": 3, "npmplus-tls-scan": 2,
                              "npmplus-slow-scan": 6, "vpskit-recidive": 2}.items():
            self.assertEqual(jails[jail].getint("maxretry"), retries)
        self.assertEqual(jails["vpskit-recidive"]["bantime"], "24h")


if __name__ == "__main__":
    unittest.main(verbosity=2)
