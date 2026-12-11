#!/usr/bin/env python3
"""8.39: base-href relative links, importmap chunks, fromCharCode/hex-escape paths."""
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


class _BaseH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><base href="/ledger/"><a href="base-box">go</a></html>'
            st = 200
        elif self.path.startswith("/ledger/base-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ImapH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b'<html><script type="importmap">'
                b'{"imports":{"hidden":"/chunks/imap-hidden"}}'
                b"</script></html>"
            )
            st = 200
        elif self.path == "/chunks/imap-hidden":
            body = b'fetch("/ledger/imap-box")'
            st = 200
        elif self.path.startswith("/ledger/imap-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _EscH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>fetch(String.fromCharCode("
                b"47,108,101,100,103,101,114,47,99,104,97,114,45,98,111,120));"
                b'fetch("\\x2fledger\\x2fhex-box");</script></html>'
            )
            st = 200
        elif self.path.startswith("/ledger/char-box") or self.path.startswith("/ledger/hex-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal12(unittest.TestCase):
    def test_base_href_one_pass_next_action(self):
        home = '<html><base href="/ledger/"><a href="base-box">go</a></html>'
        self.assertNotIn("/ledger/base-box", home)
        httpd = _serve(_BaseH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/base-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("base-box", hop.lower(), chosen)

    def test_importmap_one_pass_next_action(self):
        home = '<html><script type="importmap">{"imports":{"hidden":"/chunks/imap-hidden"}}</script></html>'
        self.assertNotIn("<script src", home)
        self.assertNotIn("import(", home)
        self.assertNotIn("modulepreload", home)
        self.assertNotIn("/ledger/imap-box", home)
        httpd = _serve(_ImapH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/imap-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("imap-box", hop.lower(), chosen)

    def test_fromcharcode_hex_one_pass_next_action(self):
        home = (
            "<html><script>fetch(String.fromCharCode("
            "47,108,101,100,103,101,114,47,99,104,97,114,45,98,111,120));"
            r'fetch("\x2fledger\x2fhex-box");</script></html>'
        )
        self.assertNotIn("/ledger/char-box", home)
        self.assertNotIn("/ledger/hex-box", home)
        httpd = _serve(_EscH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertTrue("/ledger/char-box" in blob or "/ledger/hex-box" in blob, blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertTrue("char-box" in hop.lower() or "hex-box" in hop.lower(), chosen)

    def test_cli_twice(self):
        httpd = _serve(_BaseH)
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
        self.assertIn("/ledger/base-box", blob)
        na = subprocess.run(
            [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(eng)],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)
        self.assertIn("base-box", (chosen.get("route") or chosen.get("reason") or "").lower())


if __name__ == "__main__":
    unittest.main()
