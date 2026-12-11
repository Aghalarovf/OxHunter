#!/usr/bin/env python3
"""8.37: iframe documents, modulepreload chunks, JSON bootstrap blobs."""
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


class _IframeH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b"<html><iframe src=\"embed\"></iframe></html>"
            st = 200
        elif self.path == "/embed":
            body = b'<html><script>fetch("/api/v2/iframe-box")</script></html>'
            st = 200
        elif self.path.startswith("/api/v2/iframe-box"):
            body, st = b'{"items":[1]}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _PreloadH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><link rel="modulepreload" href="/chunks/ledger"></html>'
            st = 200
        elif self.path == "/chunks/ledger":
            body = b'fetch("/api/v2/preload-box")'
            st = 200
        elif self.path.startswith("/api/v2/preload-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _JsonH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b'<html><script id="__NEXT_DATA__" type="application/json">'
                b'{"runtimeConfig":{"api":"/ledger/boot-invoices"}}'
                b"</script></html>"
            )
            st = 200
        elif self.path == "/ledger/boot-invoices" or self.path.startswith("/ledger/boot-invoices/"):
            body, st = b'{"items":[]}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal10(unittest.TestCase):
    def test_iframe_document_one_pass_next_action(self):
        home = '<html><iframe src="embed"></iframe></html>'
        self.assertNotIn("/api/v2/iframe-box", home)
        self.assertNotIn("<script src", home)
        httpd = _serve(_IframeH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or []) + json.dumps(
            result.get("identity_maps") or {}
        )
        self.assertIn("/api/v2/iframe-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("iframe-box", hop.lower(), chosen)

    def test_preload_chunk_one_pass_next_action(self):
        home = '<html><link rel="modulepreload" href="/chunks/ledger"></html>'
        self.assertNotIn("<script src", home)
        self.assertNotIn("import(", home)
        self.assertNotIn("/api/v2/preload-box", home)
        httpd = _serve(_PreloadH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/api/v2/preload-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("preload-box", hop.lower(), chosen)

    def test_json_bootstrap_one_pass_next_action(self):
        home = (
            '<html><script id="__NEXT_DATA__" type="application/json">'
            '{"runtimeConfig":{"api":"/ledger/boot-invoices"}}'
            "</script></html>"
        )
        self.assertNotIn("fetch(", home)
        httpd = _serve(_JsonH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/boot-invoices", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertTrue("boot-invoices" in hop.lower() or "ledger" in hop.lower(), chosen)

    def test_cli_twice(self):
        httpd = _serve(_IframeH)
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
        self.assertIn("/api/v2/iframe-box", blob)
        na = subprocess.run(
            [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(eng)],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)
        self.assertIn("iframe-box", (chosen.get("route") or chosen.get("reason") or "").lower())


if __name__ == "__main__":
    unittest.main()
