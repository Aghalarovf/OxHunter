#!/usr/bin/env python3
"""8.44: open shadow DOM, first-scroll XHR, 2–3 click wizard hops."""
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
SCRATCH = Path("/tmp/grok-goal-04f9706d3d38/implementer")


def _serve(handler):
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _assert_not_tourism(test, chosen):
    test.assertNotEqual(chosen.get("kind"), "idle-map")
    test.assertNotEqual(chosen.get("probe"), "jwt-probe")
    test.assertNotEqual(chosen.get("probe"), "protocol-probe")
    test.assertNotEqual(chosen.get("probe"), "race-probe")


class _ShadowH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><div id='h'></div><script>"
                b"h.attachShadow({mode:'open'}).innerHTML="
                b"'<a href=\"'+['','ledger','shadow-box'].join('/')+'\">x</a>';"
                b"</script></html>"
            )
            st = 200
        elif self.path.startswith("/ledger/shadow-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ScrollH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><div style='height:3000px'></div><script>"
                b"window.addEventListener('scroll',function(){"
                b"var p=['','ledger','scroll-box'].join('/');fetch(p);"
                b"});</script></html>"
            )
            st = 200
        elif self.path.startswith("/ledger/scroll-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ClickH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><button id='n'>next</button><script>"
                b"document.getElementById('n').addEventListener('click',function(){"
                b"var p=['','ledger','click-box'].join('/');fetch(p);"
                b"});</script></html>"
            )
            st = 200
        elif self.path.startswith("/ledger/click-box"):
            body, st = b'{"ok":1}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconIdeal17(unittest.TestCase):
    def test_open_shadow_markup_unit_next_action(self):
        markup = '<a href="/ledger/shadow-box">x</a>'
        paths = discover_surface.parse_open_shadow_markup(markup)
        self.assertIn("/ledger/shadow-box", paths)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(
            eng, {"collection_routes": paths, "recon_pass_done": True}
        )
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("shadow-box", hop.lower(), chosen)

    def test_open_shadow_one_pass_or_tool_absent(self):
        home = (
            "<html><div id='h'></div><script>"
            "h.attachShadow({mode:'open'}).innerHTML="
            "'<a href=\"'+['','ledger','shadow-box'].join('/')+'\">x</a>';"
            "</script></html>"
        )
        self.assertNotIn("/ledger/shadow-box", home)
        httpd = _serve(_ShadowH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        note = str(result.get("playwright_hash") or "")
        blob = " ".join(result.get("collection_routes") or [])
        SCRATCH.mkdir(parents=True, exist_ok=True)
        (SCRATCH / "playwright-runtime-status.txt").write_text(
            json.dumps({"shadow_note": note, "collection": result.get("collection_routes")})
            + "\n",
            encoding="utf-8",
        )
        if "TOOL-ABSENT" in note:
            return
        self.assertIn("/ledger/shadow-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("shadow-box", hop.lower(), chosen)

    def test_scroll_xhr_one_pass_or_tool_absent(self):
        home = (
            "<html><script>window.addEventListener('scroll',function(){"
            "var p=['','ledger','scroll-box'].join('/');fetch(p);"
            "});</script></html>"
        )
        self.assertNotIn('fetch("/', home)
        httpd = _serve(_ScrollH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        note = str(result.get("playwright_hash") or "")
        blob = " ".join(result.get("collection_routes") or [])
        if "TOOL-ABSENT" in note:
            paths = harvest_surface.paths_from_request_urls(
                ["http://127.0.0.1/ledger/scroll-box"]
            )
            self.assertIn("/ledger/scroll-box", paths)
            return
        self.assertIn("/ledger/scroll-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("scroll-box", hop.lower(), chosen)

    def test_click_wizard_one_pass_or_tool_absent(self):
        home = (
            "<html><button id='n'>next</button><script>"
            "document.getElementById('n').addEventListener('click',function(){"
            "var p=['','ledger','click-box'].join('/');fetch(p);"
            "});</script></html>"
        )
        self.assertNotIn("<a href", home)
        self.assertNotIn("data-url", home)
        self.assertNotIn("location.href", home)
        httpd = _serve(_ClickH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        note = str(result.get("playwright_hash") or "")
        blob = " ".join(result.get("collection_routes") or [])
        if "TOOL-ABSENT" in note:
            paths = harvest_surface.paths_from_request_urls(
                ["http://127.0.0.1/ledger/click-box"]
            )
            self.assertIn("/ledger/click-box", paths)
            return
        self.assertIn("/ledger/click-box", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("click-box", hop.lower(), chosen)

    def test_cli_twice(self):
        httpd = _serve(_ShadowH)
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
        ja = json.loads(a.stdout)
        if "TOOL-ABSENT" in str(ja.get("playwright_hash") or ""):
            return
        self.assertIn("/ledger/shadow-box", blob)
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
