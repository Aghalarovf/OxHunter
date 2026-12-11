#!/usr/bin/env python3
import http.server
import json
import socketserver
import sys
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import param_mine  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        if self.path.startswith("/search"):
            val = q.get("q", [""])[0]
            body = f"results {val}".encode()
            self.send_response(200)
        else:
            body = b"ok"
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestParamMine(unittest.TestCase):
    def test_detects_reflected_query_param(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = param_mine.recon(
                    f"http://127.0.0.1:{port}",
                    ["/search"],
                    extra_params=["q"],
                )
            finally:
                httpd.shutdown()
        hits = result["params_by_route"].get("/search") or []
        names = {h["param"] for h in hits}
        self.assertIn("q", names)
        self.assertTrue(any(h.get("reflected") for h in hits if h["param"] == "q"))

    def test_post_json_param_get_query_misses(self):
        class _JsonHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode() or "{}"
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    data = {}
                if data.get("debug") == param_mine.CANARY:
                    body = json.dumps({"ok": True, "echo": param_mine.CANARY}).encode()
                else:
                    body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _JsonHandler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{port}/notes"
                get_hits = param_mine.mine_route(url, ["debug"])
                post_hits = param_mine.mine_json_route(url, ["debug"])
            finally:
                httpd.shutdown()
        self.assertFalse(any(h.get("reflected") for h in get_hits))
        self.assertTrue(any(h.get("method") == "POST" and h.get("reflected") for h in post_hits))

    def test_put_urlencoded_and_header_missed_by_get_and_json(self):
        class _ChanH(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                dbg = self.headers.get("X-Debug") or ""
                if dbg == param_mine.CANARY:
                    body = json.dumps({"hdr": param_mine.CANARY}).encode()
                else:
                    body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode() if n else ""
                q = parse_qs(raw)
                if (q.get("token") or [""])[0] == param_mine.CANARY:
                    body = json.dumps({"echo": param_mine.CANARY}).encode()
                else:
                    body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _ChanH) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{port}/gate"
                get_hits = param_mine.mine_route(url, ["token", "debug"])
                json_hits = param_mine.mine_json_route(url, ["token", "debug"])
                put_hits = param_mine.mine_urlencoded_route(url, ["token"], method="PUT")
                hdr_hits = param_mine.mine_header_route(url, ["X-Debug"])
            finally:
                httpd.shutdown()
        self.assertFalse(any(h.get("reflected") and h.get("param") == "token" for h in get_hits))
        self.assertFalse(any(h.get("reflected") and h.get("param") == "token" for h in json_hits))
        self.assertTrue(any(h.get("method") == "PUT" and h.get("reflected") for h in put_hits))
        self.assertTrue(any(h.get("channel") == "header" and h.get("reflected") for h in hdr_hits))

    def test_required_json_key_empty_object_not_live(self):
        class _Req(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode() if n else "{}"
                try:
                    data = json.loads(raw or "{}")
                except json.JSONDecodeError:
                    data = {}
                if "orderId" in data:
                    body, st = b'{"ok":true}', 200
                else:
                    body, st = b'{"error":"missing"}', 400
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _Req) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{port}/api/v2/checkout"
                hits = param_mine.mine_required_json_keys(url, ["orderId", "nope"])
            finally:
                httpd.shutdown()
        names = {h["param"] for h in hits}
        self.assertIn("orderId", names)
        self.assertNotIn("nope", names)
        self.assertTrue(all(h.get("required_body_key") for h in hits))


if __name__ == "__main__":
    unittest.main()
