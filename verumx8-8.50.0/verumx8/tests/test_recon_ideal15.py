#!/usr/bin/env python3
"""8.42: HTML-entity hrefs, template/srcdoc/object/embed, sendBeacon."""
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


class _EntH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><a href="&#x2f;ledger&#x2f;ent-box">x</a></html>'
            st = 200
        elif self.path.startswith("/ledger/ent-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SrcH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><iframe srcdoc=\"&lt;script&gt;fetch(&#39;&#x2f;ledger"
                b"&#x2f;srcdoc-box&#39;)&lt;/script&gt;\"></iframe>"
                b'<object data="/obj-doc"></object></html>'
            )
            st = 200
        elif self.path == "/obj-doc":
            body = b'<html><script>fetch("/ledger/obj-box")</script></html>'
            st = 200
        elif self.path.startswith("/ledger/srcdoc-box") or self.path.startswith("/ledger/obj-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _BeaconH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><script>navigator.sendBeacon("/ledger/beacon-box");</script></html>'
            st = 200
        elif self.path.startswith("/ledger/beacon-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal15(unittest.TestCase):
    def test_entity_href_one_pass_next_action(self):
        home = '<html><a href="&#x2f;ledger&#x2f;ent-box">x</a></html>'
        self.assertNotIn("/ledger/ent-box", home)
        httpd = _serve(_EntH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/ent-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("ent-box", hop.lower(), chosen)

    def test_srcdoc_object_one_pass_next_action(self):
        home = (
            "<html><iframe srcdoc=\"&lt;script&gt;fetch(&#39;&#x2f;ledger"
            "&#x2f;srcdoc-box&#39;)&lt;/script&gt;\"></iframe>"
            '<object data="/obj-doc"></object></html>'
        )
        self.assertNotIn("/ledger/srcdoc-box", home)
        self.assertNotIn("/ledger/obj-box", home)
        httpd = _serve(_SrcH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertTrue(
            "/ledger/srcdoc-box" in blob or "/ledger/obj-box" in blob,
            blob,
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertTrue("srcdoc-box" in hop.lower() or "obj-box" in hop.lower(), chosen)

    def test_send_beacon_one_pass_next_action(self):
        home = '<html><script>navigator.sendBeacon("/ledger/beacon-box");</script></html>'
        self.assertNotIn("fetch(", home)
        self.assertNotIn("new URL", home)
        self.assertNotIn("new Request", home)
        httpd = _serve(_BeaconH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/beacon-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("beacon-box", hop.lower(), chosen)

    def test_cli_twice(self):
        httpd = _serve(_EntH)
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
        self.assertIn("/ledger/ent-box", blob)
        na = subprocess.run(
            [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(eng)],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)
        self.assertIn("ent-box", (chosen.get("route") or chosen.get("reason") or "").lower())


if __name__ == "__main__":
    unittest.main()
