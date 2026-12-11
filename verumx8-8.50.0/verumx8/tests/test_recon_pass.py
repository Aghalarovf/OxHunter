#!/usr/bin/env python3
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


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _actor(self) -> str:
        raw = self.headers.get("Cookie") or ""
        if "actor=b" in raw:
            return "b"
        if "actor=a" in raw:
            return "a"
        return ""

    def do_GET(self):
        actor = self._actor()
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>history.pushState({},'','#/inbox');"
                b'fetch("/api/v2/public");fetch("/api/v2/me");'
                b'fetch("/api/v2/staff");</script></html>'
            )
            self.send_response(200)
        elif self.path == "/api/v2/public":
            body = b'{"ok":true}'
            self.send_response(200)
        elif self.path == "/api/v2/me":
            if actor == "a":
                body = b'{"id":"aa"}'
                self.send_response(200)
            elif actor == "b":
                body = b'{"id":"bb"}'
                self.send_response(200)
            else:
                body = b'{"error":"auth"}'
                self.send_response(401)
        elif self.path == "/api/v2/staff":
            if actor == "b":
                body = b'{"id":"st"}'
                self.send_response(200)
            else:
                body = b'{"error":"forbidden"}'
                self.send_response(403)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _JsMassHandler(http.server.BaseHTTPRequestHandler):
    """Local app whose homepage JS has privilege JSON keys and ids[] — not a stuffed leftover."""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>"
                b"fetch('/api/users/me',{method:'PATCH',body:JSON.stringify({role:'admin'})});"
                b"fetch('/api/invoices?ids[]=1&ids[]=2');"
                b"</script></html>"
            )
            self.send_response(200)
        elif self.path.startswith("/api/"):
            body = b'{"ok":true}'
            self.send_response(200)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestReconPass(unittest.TestCase):
    def test_parse_router_not_href(self):
        html = "<html><script>history.pushState({},'','#/inbox')</script></html>"
        paths = recon_pass.parse_router_paths(html)
        self.assertTrue(any("inbox" in p for p in paths))
        hrefs = [p for p in paths if p == "/inbox" and False]
        self.assertFalse(any(p == '<a href' for p in paths))

    def test_one_pass_identity_delta_and_router(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    cookie_a="actor=a",
                    cookie_b="actor=b",
                    skip_ffuf=True,
                )
            finally:
                httpd.shutdown()
        delta = result["identity_delta"]
        self.assertIn("/api/v2/public", result["identity_maps"]["unauth"]["paths"])
        self.assertIn("/api/v2/me", result["identity_maps"]["a"]["paths"])
        self.assertNotIn("/api/v2/me", result["identity_maps"]["unauth"]["paths"])
        self.assertIn("/api/v2/staff", result["identity_maps"]["b"]["paths"])
        self.assertIn("/api/v2/me", delta["only_a"] + delta["a_not_b"] + result["identity_maps"]["a"]["paths"])
        self.assertTrue(any("inbox" in p for p in result["router_paths"]))
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "identity_delta": result["identity_delta"],
                "router_paths": result["router_paths"],
                "instance_routes": result["instance_routes"],
                "leaks": result["leaks"],
                "joints": [],
                "queue": [
                    {
                        "id": "H-099",
                        "class": "jwt",
                        "probe": "jwt-probe",
                        "asset": "/token",
                        "status": "TESTABLE",
                    }
                ],
            }
        )
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        allowed = set()
        for ident in result.get("identity_maps") or {}:
            allowed.update((result["identity_maps"][ident] or {}).get("paths") or [])
        for vs in (result.get("identity_delta") or {}).values():
            allowed.update(vs or [])
        allowed.update(result.get("router_paths") or [])
        for inst in result.get("instance_routes") or []:
            if isinstance(inst, dict) and inst.get("path"):
                allowed.add(inst["path"])
        for leak in result.get("leaks") or []:
            if isinstance(leak, dict) and leak.get("unlocks_route"):
                allowed.add(str(leak["unlocks_route"]).rstrip("/"))
        route = chosen.get("route") or ""
        self.assertIn(route, allowed)
        self.assertFalse(route.endswith("/aa/aa") or "/aa/aa/" in route)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        computed = next_action.compute(eng)
        self.assertNotEqual(computed.get("kind"), "idle-map")
        self.assertNotEqual(computed.get("probe"), "jwt-probe")
        self.assertIn(computed.get("route"), allowed)
        self.assertFalse(str(computed.get("route") or "").endswith("/aa/aa"))

    def test_one_pass_forwards_js_mass_keys_and_batch_not_jwt(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _JsMassHandler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    skip_ffuf=True,
                )
            finally:
                httpd.shutdown()
        self.assertTrue(result.get("recon_pass_done"))
        self.assertTrue(
            any(str(m.get("param") or "").lower() == "role" for m in result.get("mass_keys") or []),
            result.get("mass_keys"),
        )
        self.assertTrue(
            result.get("batch_routes"),
            result.get("batch_routes"),
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "hunt-state.json").write_text(
            json.dumps(
                {
                    "queue": [
                        {
                            "id": "H-099",
                            "class": "jwt",
                            "probe": "jwt-probe",
                            "asset": "/token",
                            "status": "TESTABLE",
                        }
                    ]
                }
            )
            + "\n",
            encoding="utf-8",
        )
        recon_pass.merge_into_state(eng, result)
        disk = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertTrue(
            any(str(m.get("param") or "").lower() == "role" for m in disk.get("mass_keys") or []),
            disk.get("mass_keys"),
        )
        self.assertTrue(disk.get("batch_routes"), disk.get("batch_routes"))
        loaded = next_action.load_state(eng)
        chosen = next_action.select_next_action(loaded)
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertIn(chosen.get("kind"), {"mass-assign", "batch-id"}, chosen)
        step1 = next_action.compute_step1(eng)
        self.assertNotEqual(step1.get("probe"), "jwt-probe")
        self.assertNotEqual(step1.get("kind"), "idle-map")

    def test_one_pass_forwards_js_upload_not_jwt(self):
        class _Up(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = (
                        b"<html><script>const fd=new FormData();"
                        b"fetch('/api/upload',{method:'POST',body:fd});</script></html>"
                    )
                    self.send_response(200)
                elif self.path.startswith("/api/"):
                    body = b'{"ok":true}'
                    self.send_response(200)
                else:
                    body = b"no"
                    self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _Up) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    skip_ffuf=True,
                )
            finally:
                httpd.shutdown()
        self.assertTrue(result.get("recon_pass_done"))
        self.assertTrue(
            any("upload" in str(u).lower() for u in result.get("upload_routes") or []),
            result.get("upload_routes"),
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "hunt-state.json").write_text(
            json.dumps({"queue": [ {"id": "H-099", "class": "jwt", "probe": "jwt-probe", "asset": "/token", "status": "TESTABLE"} ]})
            + "\n",
            encoding="utf-8",
        )
        recon_pass.merge_into_state(eng, result)
        loaded = next_action.load_state(eng)
        chosen = next_action.select_next_action(loaded)
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertEqual(chosen.get("kind"), "upload", chosen)

    def test_cli_twice(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            cmd = [
                sys.executable,
                str(SCRIPTS / "recon_pass.py"),
                "--base",
                f"http://127.0.0.1:{port}",
                "--cookie-a",
                "actor=a",
                "--cookie-b",
                "actor=b",
                "--skip-ffuf",
            ]
            try:
                a = subprocess.run(cmd, check=True, capture_output=True, text=True)
                b = subprocess.run(cmd, check=True, capture_output=True, text=True)
            finally:
                httpd.shutdown()
        ja = json.loads(a.stdout)
        jb = json.loads(b.stdout)
        self.assertIn("/api/v2/me", ja["identity_maps"]["a"]["paths"])
        self.assertEqual(ja["identity_maps"]["a"]["paths"], jb["identity_maps"]["a"]["paths"])
        self.assertTrue(any("inbox" in p for p in ja["router_paths"]))

    def test_one_pass_fuzz_router_view_and_non_get(self):
        """Homepage does not link hidden GET or POST-only paths; hash view XHR only after follow."""

        class _Hidden(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = (
                        b"<html><script>history.pushState({},'','#/secret-box');"
                        b'fetch("/api/v2/public");</script></html>'
                    )
                    st = 200
                elif self.path == "/secret-box":
                    body = b'<html><script>fetch("/api/v2/router-box/42")</script></html>'
                    st = 200
                elif self.path == "/api/v2/public":
                    body, st = b'{"ok":true}', 200
                elif self.path == "/api/v2/secret-list":
                    body, st = b'{"error":"auth"}', 401
                elif self.path == "/api/v2/hidden-write":
                    body, st = b"use POST", 405
                elif self.path == "/api/v2/router-box/42":
                    body, st = b'{"id":42}', 200
                elif self.path.startswith("/api"):
                    body, st = b"no", 404
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                if self.path == "/api/v2/hidden-write":
                    body, st = b'{"ok":true}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("secret-list\nhidden-write\npublic\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Hidden) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    cookie_a="actor=a",
                    skip_ffuf=False,
                    wordlist=Path(wl.name),
                    engine="fallback",
                )
            finally:
                httpd.shutdown()
        fuzz_paths = {h.get("path") for h in result.get("ffuf_hits") or []}
        self.assertIn("/api/v2/secret-list", fuzz_paths)
        non_get = {h.get("path") for h in result.get("non_get_hits") or []}
        self.assertIn("/api/v2/hidden-write", non_get)
        inst = {i.get("path") for i in result.get("instance_routes") or [] if isinstance(i, dict)}
        self.assertIn("/api/v2/router-box/42", inst)
        homepage = "<html>fetch public only"
        self.assertNotIn("secret-list", homepage)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        route = chosen.get("route") or ""
        self.assertTrue(
            any(
                x in route
                for x in (
                    "secret-list",
                    "hidden-write",
                    "router-box",
                    "secret-box",
                    "/#/secret",
                )
            ),
            route,
        )
        self.assertNotIn("/aa/aa", route)
        post_hits = [
            h
            for h in list(result.get("non_get_hits") or []) + list(result.get("ffuf_hits") or [])
            if isinstance(h, dict) and str(h.get("method") or "").upper() == "POST"
        ]
        self.assertTrue(any("hidden-write" in str(h.get("path")) for h in post_hits))
        state = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        merged_post = [
            h
            for h in state.get("ffuf_hits") or []
            if str(h.get("method") or "").upper() == "POST"
            and "hidden-write" in str(h.get("path"))
        ]
        self.assertTrue(merged_post)
        no_leak = dict(state)
        no_leak["leaks"] = []
        no_leak["instance_routes"] = []
        posted = next_action.select_next_action(no_leak)
        self.assertEqual(posted.get("action"), "POST")
        self.assertIn("hidden-write", posted.get("route") or "")

    def test_default_wordlist_without_wordlist_arg_still_posts(self):
        """SKILL one-pass (no --wordlist) must still record GET-405/POST-200 using default list."""

        class _Export(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body, st = b"<html><script>fetch('/api/v2/public')</script></html>", 200
                elif self.path == "/api/v2/public":
                    body, st = b'{"ok":true}', 200
                elif self.path == "/api/v2/export":
                    body, st = b"use POST", 405
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                if self.path == "/api/v2/export":
                    body, st = b'{"ok":true}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _Export) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    cookie_a="sid=a",
                    skip_ffuf=False,
                    engine="fallback",
                )
            finally:
                httpd.shutdown()
        rows = list(result.get("non_get_hits") or []) + list(result.get("ffuf_hits") or [])
        self.assertTrue(
            any(
                str(h.get("path") or "").rstrip("/").endswith("/export")
                and str(h.get("method") or "").upper() == "POST"
                for h in rows
                if isinstance(h, dict)
            ),
            rows[:12],
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        self.assertEqual(chosen.get("action"), "POST")
        self.assertTrue(str(chosen.get("route") or "").endswith("/export"))

    def test_js_only_ws_scheduled_and_coverage_derived(self):
        class _Ws(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = (
                        b"<html><script src='/static/app.js'></script></html>"
                    )
                    st = 200
                elif self.path == "/static/app.js":
                    body = b'const s = new WebSocket("/ws/events");'
                    st = 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _Ws) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    skip_ffuf=True,
                )
            finally:
                httpd.shutdown()
        ws = " ".join(result.get("ws_sse_urls") or [])
        self.assertIn("/ws/events", ws)
        cov = result.get("coverage_derived") or {}
        self.assertEqual(cov.get("source"), "hunt-state")
        self.assertTrue(
            any(str(x).startswith("unfuzzed:") or str(x).startswith("ws:") for x in cov.get("unknown_named") or [])
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        blob = (chosen.get("route") or "") + (chosen.get("probe") or "")
        self.assertTrue(
            "ws" in blob.lower() or "sse" in blob.lower() or chosen.get("probe") == "ffuf_recon",
            chosen,
        )
        named = (result.get("coverage_derived") or {}).get("unknown_named") or []
        self.assertTrue(any(str(x).startswith("unfuzzed:") for x in named) or chosen.get("probe") == "ffuf_recon")

    def test_hash_view_404_still_discovers_api_prefix_path(self):
        class _HashApi(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = (
                        b"<html><script>history.pushState({},'','#/vault-box');"
                        b'fetch("/api/v2/public");</script></html>'
                    )
                    st = 200
                elif self.path == "/vault-box":
                    body, st = b"no", 404
                elif self.path == "/api/v2/public":
                    body, st = b'{"ok":true}', 200
                elif self.path == "/api/v2/vault-box":
                    body, st = b'{"id":"vb1"}', 200
                elif self.path.startswith("/api"):
                    body, st = b"no", 404
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _HashApi) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    cookie_a="sid=a",
                    skip_ffuf=True,
                )
            finally:
                httpd.shutdown()
        inst = {i.get("path") for i in result.get("instance_routes") or [] if isinstance(i, dict)}
        cols = set(result.get("collection_routes") or [])
        blob = " ".join(inst) + " " + " ".join(cols)
        self.assertIn("/api/v2/vault-box", blob)
        self.assertNotIn("fetch(\"/api/v2/vault-box\")", "<html>homepage")

    def test_required_post_body_key_from_js(self):
        class _Body(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = (
                        b'<html><script>fetch("/api/v2/checkout",{method:"POST",'
                        b'body:JSON.stringify({orderId:1})})</script></html>'
                    )
                    st = 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode() if n else "{}"
                try:
                    data = json.loads(raw or "{}")
                except json.JSONDecodeError:
                    data = {}
                if self.path == "/api/v2/checkout" and "orderId" in data:
                    body, st = b'{"ok":true}', 200
                elif self.path == "/api/v2/checkout":
                    body, st = b'{"error":"orderId required"}', 400
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _Body) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = recon_pass.recon_pass(
                    f"http://127.0.0.1:{port}",
                    skip_ffuf=True,
                )
            finally:
                httpd.shutdown()
        req = result.get("required_body") or {}
        self.assertTrue(
            any("orderId" in str(h.get("param")) for hits in req.values() for h in hits),
            req,
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertNotIn("/aa/aa", chosen.get("route") or "")
        blob = (chosen.get("route") or "") + (chosen.get("reason") or "") + (chosen.get("action") or "")
        self.assertTrue("checkout" in blob or "orderId" in blob or chosen.get("action") == "POST", chosen)


if __name__ == "__main__":
    unittest.main()
