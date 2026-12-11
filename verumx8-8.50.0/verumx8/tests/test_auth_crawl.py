#!/usr/bin/env python3
import http.server
import json
import socketserver
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import auth_crawl  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><a href="/app">app</a><script>fetch("/api/v2/items/24")</script></html>'
            self.send_response(200)
        elif self.path == "/app":
            body = b"<html>app</html>"
            self.send_response(200)
        elif self.path == "/api/v2/items/24":
            body = b'{"id":24,"basketId":6}'
            self.send_response(200)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _FormHandler(http.server.BaseHTTPRequestHandler):
    """Homepage has a form only — API path appears after POST, not as <a href>."""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><form action=\"/boot\" method=\"POST\">"
                b"<input name=\"go\" value=\"1\"></form></html>"
            )
            self.send_response(200)
        elif self.path == "/api/v2/hidden-box/77":
            body = b'{"id":77,"owner":"a"}'
            self.send_response(200)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/boot":
            body = b'<html><script>fetch("/api/v2/hidden-box/77")</script></html>'
            self.send_response(200)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestAuthCrawl(unittest.TestCase):
    def test_follow_fetch_and_harvest_instance_id(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = auth_crawl.crawl(f"http://127.0.0.1:{port}", seeds=["/"])
            finally:
                httpd.shutdown()
        paths = {r["path"] for r in result["instance_routes"]}
        self.assertIn("/api/v2/items/24", paths)
        owned = [v for vs in result["owned_ids"].values() for v in vs]
        self.assertIn("24", owned)

    def test_form_post_reveals_xhr_only_instance(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _FormHandler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = auth_crawl.crawl(f"http://127.0.0.1:{port}", seeds=["/"])
            finally:
                httpd.shutdown()
        paths = {r["path"] for r in result["instance_routes"]}
        self.assertIn("/api/v2/hidden-box/77", paths)
        owned = [v for vs in result["owned_ids"].values() for v in vs]
        self.assertIn("77", owned)

    def test_click_data_url_not_homepage_href(self):
        html = (
            '<html><button data-url="/api/v2/click-only/55">go</button>'
            "<a href=\"/about\">about</a></html>"
        )
        clicks = auth_crawl.parse_click_targets(html)
        hrefs = auth_crawl.extract_paths(html, "http://127.0.0.1")
        self.assertIn("/api/v2/click-only/55", clicks)
        self.assertNotIn("/api/v2/click-only/55", hrefs)

        class _ClickH(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = html.encode()
                elif self.path == "/api/v2/click-only/55":
                    body = b'{"id":55}'
                else:
                    body = b"no"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _ClickH) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = auth_crawl.crawl(f"http://127.0.0.1:{port}", seeds=["/"])
            finally:
                httpd.shutdown()
        paths = {r["path"] for r in result["instance_routes"]}
        self.assertIn("/api/v2/click-only/55", paths)
        owned = [v for vs in result["owned_ids"].values() for v in vs]
        self.assertIn("55", owned)

    def test_xhr_open_two_arg_and_location_hop(self):
        js = 'xhr.open("POST", "/ledger/xhr-secret");'
        self.assertNotIn("fetch(", js)
        self.assertIn("/ledger/xhr-secret", auth_crawl.extract_paths(js, "http://127.0.0.1"))
        html = '<button onclick="location.assign(\'/wizard/pay\')">n</button>'
        self.assertNotIn("<a href", html)
        self.assertIn("/wizard/pay", auth_crawl.parse_click_targets(html))
        self.assertIn("/wizard/pay", auth_crawl.extract_paths(html, "http://127.0.0.1"))

    def test_iframe_preload_and_json_bootstrap_extract(self):
        html = (
            '<iframe src="embed"></iframe>'
            '<link rel="preload" href="/chunks/ledger">'
            '<script type="application/json" id="__NEXT_DATA__">'
            '{"api":"/ledger/boot-invoices"}</script>'
        )
        paths = auth_crawl.extract_paths(html, "http://127.0.0.1")
        self.assertIn("/embed", paths)
        self.assertIn("/chunks/ledger", paths)
        self.assertIn("/ledger/boot-invoices", paths)

    def test_base_href_and_importmap_extract(self):
        html = (
            '<base href="/ledger/"><a href="base-box">go</a>'
            '<script type="importmap">{"imports":{"h":"/chunks/imap-hidden"}}</script>'
        )
        paths = auth_crawl.extract_paths(html, "http://127.0.0.1")
        self.assertIn("/ledger/base-box", paths)
        self.assertIn("/chunks/imap-hidden", paths)


if __name__ == "__main__":
    unittest.main()
