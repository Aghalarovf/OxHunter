#!/usr/bin/env python3
"""8.36: worker/SW bodies, two-arg XHR open, click/wizard location hops."""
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


class _WorkerH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b"<html><script>navigator.serviceWorker.register(\"/sw\")</script></html>"
            st = 200
        elif self.path == "/sw":
            body = b'fetch("/api/v2/worker-box");'
            st = 200
        elif self.path == "/api/v2/worker-box" or self.path.startswith("/api/v2/worker-box/"):
            body, st = b'{"items":[1]}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _XhrH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>var x=new XMLHttpRequest();"
                b'x.open("GET","/ledger/xhr-secret");x.send();</script></html>'
            )
            st = 200
        elif self.path == "/ledger/xhr-secret":
            body, st = b'{"secret":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _LocH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><button onclick=\"location.href='/wizard/pay'\">go</button>"
                b"<script>btn.addEventListener('click',function(){location.assign('/wizard/pay')})</script>"
                b"</html>"
            )
            st = 200
        elif self.path == "/wizard/pay":
            body, st = b"<div>pay</div>", 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal9(unittest.TestCase):
    def test_worker_body_one_pass_next_action(self):
        home = "<html><script>navigator.serviceWorker.register(\"/sw\")</script></html>"
        self.assertNotIn("/api/v2/worker-box", home)
        self.assertNotIn("<script src", home)
        httpd = _serve(_WorkerH)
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
        self.assertIn("/api/v2/worker-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("worker-box", hop.lower(), chosen)

    def test_xhr_open_two_arg_one_pass_next_action(self):
        html = (
            "<html><script>var x=new XMLHttpRequest();"
            'x.open("GET","/ledger/xhr-secret");x.send();</script></html>'
        )
        self.assertNotIn("fetch(", html)
        self.assertNotIn("href=", html)
        self.assertNotIn("data-url", html)
        httpd = _serve(_XhrH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or [])
        self.assertIn("/ledger/xhr-secret", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("xhr-secret", hop.lower(), chosen)

    def test_click_location_hop_one_pass_next_action(self):
        html = "<button onclick=\"location.href='/wizard/pay'\">go</button>"
        self.assertNotIn("#/", html)
        self.assertNotIn("pushState", html)
        self.assertNotIn("<a href", html)
        self.assertNotIn("data-url", html)
        httpd = _serve(_LocH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        routes = " ".join(result.get("router_paths") or []) + " " + " ".join(
            result.get("collection_routes") or []
        )
        self.assertIn("/wizard/pay", routes)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertTrue("wizard" in hop.lower() or "pay" in hop.lower(), chosen)

    def test_cli_twice(self):
        httpd = _serve(_WorkerH)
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
        self.assertIn("/api/v2/worker-box", blob)
        na = subprocess.run(
            [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(eng)],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)
        self.assertIn("worker-box", (chosen.get("route") or chosen.get("reason") or "").lower())


if __name__ == "__main__":
    unittest.main()
