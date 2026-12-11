#!/usr/bin/env python3
"""8.38: Link/Location/Refresh headers, web-app manifests, atob/decodeURIComponent."""
import http.server
import json
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import next_action  # noqa: E402
import recon_pass  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


def _serve(handler):
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _assert_not_tourism(test, chosen):
    test.assertNotEqual(chosen.get("kind"), "idle-map")
    test.assertNotEqual(chosen.get("probe"), "jwt-probe")
    test.assertNotEqual(chosen.get("probe"), "protocol-probe")
    test.assertNotEqual(chosen.get("probe"), "race-probe")


class _HeaderH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b"<html>home</html>"
            self.send_response(200)
            self.send_header("Link", '</ledger/header-secret>; rel="alternate"')
            self.send_header("Refresh", "0; url=/ledger/header-secret")
        elif self.path.startswith("/ledger/header-secret"):
            body = b'{"ok":1}'
            self.send_response(200)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ManifestH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><link rel="manifest" href="/app.webmanifest"></html>'
            st = 200
        elif self.path == "/app.webmanifest":
            body = (
                b'{"name":"app","start_url":"/ledger/manifest-box",'
                b'"shortcuts":[{"url":"/ledger/manifest-box"}]}'
            )
            st = 200
        elif self.path.startswith("/ledger/manifest-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _EncH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>fetch(atob('L2xlZGdlci9hdG9iLWJveA=='));"
                b'fetch(decodeURIComponent("%2Fledger%2Fdec-box"));</script></html>'
            )
            st = 200
        elif self.path.startswith("/ledger/atob-box") or self.path.startswith("/ledger/dec-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal11(unittest.TestCase):
    def test_header_only_path_one_pass_next_action(self):
        home = "<html>home</html>"
        self.assertNotIn("/ledger/header-secret", home)
        httpd = _serve(_HeaderH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/header-secret", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("header-secret", hop.lower(), chosen)

    def test_manifest_one_pass_next_action(self):
        home = '<html><link rel="manifest" href="/app.webmanifest"></html>'
        self.assertNotIn("/ledger/manifest-box", home)
        httpd = _serve(_ManifestH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/manifest-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("manifest-box", hop.lower(), chosen)

    def test_atob_decode_one_pass_next_action(self):
        home = (
            "<html><script>fetch(atob('L2xlZGdlci9hdG9iLWJveA=='));"
            'fetch(decodeURIComponent("%2Fledger%2Fdec-box"));</script></html>'
        )
        self.assertNotIn("/ledger/atob-box", home)
        self.assertNotIn("/ledger/dec-box", home)
        httpd = _serve(_EncH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertTrue("/ledger/atob-box" in blob or "/ledger/dec-box" in blob, blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertTrue("atob-box" in hop.lower() or "dec-box" in hop.lower(), chosen)

    def test_cli_twice(self):
        httpd = _serve(_HeaderH)
        port = httpd.server_address[1]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        cmd = [
            sys.executable,
            str(SCRIPTS / "recon_pass.py"),
            "--base",
            f"http://127.0.0.1:{port}",
            "--engagement",
            str(eng),
            "--skip-ffuf",
        ]
        try:
            a = subprocess.run(cmd, check=True, capture_output=True, text=True)
            b = subprocess.run(cmd, check=True, capture_output=True, text=True)
        finally:
            httpd.shutdown()
        ja = json.loads(a.stdout)
        jb = json.loads(b.stdout)
        blob = json.dumps(ja) + json.dumps(jb)
        self.assertIn("/ledger/header-secret", blob)
        na = subprocess.run(
            [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(eng)],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)
        self.assertIn("header-secret", (chosen.get("route") or chosen.get("reason") or "").lower())


if __name__ == "__main__":
    unittest.main()
