#!/usr/bin/env python3
"""8.43: hash-view XHR merge, first WS/SSE frame, GET-dead PATCH/JSON."""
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
import discover_surface  # noqa: E402
import harvest_surface  # noqa: E402
import next_action  # noqa: E402
import recon_pass  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"
SCRATCH = Path("/tmp/grok-goal-b6e8ee404ce8/implementer")


def _serve(handler):
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _assert_not_tourism(test, chosen):
    test.assertNotEqual(chosen.get("kind"), "idle-map")
    test.assertNotEqual(chosen.get("probe"), "jwt-probe")
    test.assertNotEqual(chosen.get("probe"), "protocol-probe")
    test.assertNotEqual(chosen.get("probe"), "race-probe")


class _SseH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><script>new EventSource("/sse");</script></html>'
            st, ctype = 200, "text/html"
        elif self.path.startswith("/sse"):
            body = b'data: {"path":"/ledger/ws-frame-box","subscribe":"HiddenSub"}\n\n'
            st, ctype = 200, "text/event-stream"
        elif self.path.startswith("/ledger/ws-frame-box"):
            body, st, ctype = b'{"ok":1}', 200, "application/json"
        else:
            body, st, ctype = b"no", 404, "text/plain"
        self.send_response(st)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _PatchH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>fetch('/ledger/patch-box',"
                b"{method:'PATCH',body:JSON.stringify({x:1})});</script></html>"
            )
            st = 200
        elif self.path.startswith("/ledger/patch-box"):
            body, st = b"use PATCH", 405
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = b"no post"
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PATCH(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path.startswith("/ledger/patch-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _HashH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>window.addEventListener('hashchange',function(){"
                b"var p=['','ledger','hash-xhr-box'].join('/');fetch(p);"
                b"});</script></html>"
            )
            st = 200
        elif self.path.startswith("/ledger/hash-xhr-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal16(unittest.TestCase):
    def test_request_url_merge_is_shipped_harvest(self):
        urls = ["http://127.0.0.1:9/ledger/hash-xhr-box"]
        paths = harvest_surface.paths_from_request_urls(urls)
        self.assertIn("/ledger/hash-xhr-box", paths)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(
            eng,
            {
                "collection_routes": paths,
                "recon_pass_done": True,
                "playwright_hash": "TOOL-ABSENT:unit",
            },
        )
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("hash-xhr-box", hop.lower(), chosen)

    def test_playwright_hash_or_tool_absent(self):
        home = (
            "<html><script>window.addEventListener('hashchange',function(){"
            "var p=['','ledger','hash-xhr-box'].join('/');fetch(p);"
            "});</script></html>"
        )
        self.assertNotIn('fetch("/', home)
        self.assertNotIn("new URL", home)
        self.assertNotIn("router.push", home)
        self.assertNotIn("#/inbox", home)
        httpd = _serve(_HashH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        note = str(result.get("playwright_hash") or "")
        blob = " ".join(result.get("collection_routes") or []) + json.dumps(result)
        SCRATCH.mkdir(parents=True, exist_ok=True)
        (SCRATCH / "playwright-hash-status.txt").write_text(
            json.dumps({"recon_note": note, "collection": result.get("collection_routes")})
            + "\n",
            encoding="utf-8",
        )
        if "TOOL-ABSENT" in note:
            return
        self.assertIn("/ledger/hash-xhr-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("hash-xhr-box", hop.lower(), chosen)

    def test_sse_first_frame_one_pass_next_action(self):
        home = '<html><script>new EventSource("/sse");</script></html>'
        self.assertNotIn("/ledger/ws-frame-box", home)
        httpd = _serve(_SseH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("ws_frame_paths") or []) + " " + " ".join(
            result.get("collection_routes") or []
        )
        self.assertIn("/ledger/ws-frame-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "") + (chosen.get("id") or "")
        self.assertTrue("ws-frame-box" in hop.lower() or "HiddenSub" in hop, chosen)

    def test_patch_json_one_pass_next_action(self):
        home = (
            "<html><script>fetch('/ledger/patch-box',"
            "{method:'PATCH',body:JSON.stringify({x:1})});</script></html>"
        )
        self.assertNotIn("POST", home)
        specs = discover_surface.parse_js_fetch_methods(home)
        self.assertTrue(any(s.get("method") == "PATCH" for s in specs), specs)
        httpd = _serve(_PatchH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        methods = [
            str(h.get("method"))
            for h in (result.get("non_get_hits") or [])
            if isinstance(h, dict)
        ]
        self.assertIn("PATCH", methods)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (
            (chosen.get("route") or "")
            + (chosen.get("action") or "")
            + (chosen.get("reason") or "")
        )
        self.assertTrue("patch-box" in hop.lower() or chosen.get("action") == "PATCH", chosen)

    def test_cli_twice(self):
        httpd = _serve(_SseH)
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
        blob = a.stdout + b.stdout
        self.assertIn("/ledger/ws-frame-box", blob)
        na = subprocess.run(
            [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(eng)],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)


if __name__ == "__main__":
    unittest.main()
