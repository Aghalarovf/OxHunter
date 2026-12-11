#!/usr/bin/env python3
"""discover_surface.py treats 401 as live surface on any target."""
import http.server
import json
import socketserver
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import discover_surface  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><script src="/static/app.js"></script></html>'
            self.send_response(200)
        elif self.path == "/robots.txt":
            body = b"Disallow: /api/v1/\nDisallow: /admin/review/\nDisallow: /ops/\n"
            self.send_response(200)
        elif self.path == "/sitemap.xml":
            body = b"<urlset><loc>http://x/continue</loc><loc>/help/search</loc></urlset>"
            self.send_response(200)
        elif self.path == "/api/v1":
            body = b'{"error":"auth"}'
            self.send_response(401)
        elif self.path == "/graphql":
            body = b'{"data":null}'
            self.send_response(200)
        elif self.path == "/static/app.js":
            body = b'fetch("/api/v1/orders/"+id); new WebSocket("/ws");\n//# sourceMappingURL=app.js.map\n'
            self.send_response(200)
        elif self.path == "/static/app.js.map":
            body = json.dumps(
                {
                    "version": 3,
                    "sources": ["src/hidden.ts"],
                    "sourcesContent": [
                        'export const api = "/api/v2/internal-ledger"; fetch("/api/v2/internal-ledger")'
                    ],
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestDiscoverSurface(unittest.TestCase):
    def test_401_and_js_hints_are_live_not_absent(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        self.assertIn("/api/v1", result["live_prefixes"])
        self.assertIn("/graphql", result["live_prefixes"])
        hinted = " ".join(result["hinted_paths"])
        self.assertTrue("/api/v1/orders" in hinted or "/api/v1" in result["live_prefixes"])
        docs = {d["path"]: d["status"] for d in result["docs"]}
        self.assertEqual(docs.get("/api/v1"), 401)
        hinted = " ".join(result["hinted_paths"]) + " " + " ".join(result["live_prefixes"])
        self.assertIn("/ops", hinted)
        self.assertTrue("/admin/review" in hinted or "/admin" in hinted)
        self.assertTrue("/continue" in hinted or "/help/search" in hinted)
        self.assertIn("/api/v2/internal-ledger", " ".join(result["hinted_paths"]))

    def test_lazy_chunk_path_not_in_parent_bundle(self):
        class _ChunkH(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = b'<html><script src="/static/app.js"></script></html>'
                elif self.path == "/static/app.js":
                    body = b'import("./chunks/inbox.js");'
                elif self.path == "/static/chunks/inbox.js":
                    body = b'fetch("/api/v2/lazy-inbox/12")'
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

        with socketserver.TCPServer(("127.0.0.1", 0), _ChunkH) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        hinted = " ".join(result["hinted_paths"])
        self.assertIn("/api/v2/lazy-inbox", hinted)
        parent_js = " ".join(result.get("js_urls") or [])
        self.assertTrue("inbox.js" in parent_js or "lazy-inbox" in hinted)

    def test_paths_from_sourcemap_content(self):
        blob = json.dumps(
            {
                "version": 3,
                "sourcesContent": ['const x = "/api/v3/chunk-only/items"'],
            }
        )
        paths = discover_surface.paths_from_sourcemap(blob)
        self.assertTrue(any("chunk-only" in p for p in paths))

    def test_parse_robots_any_path(self):
        paths = discover_surface.parse_robots("User-agent: *\nDisallow: /ops/\nAllow: /help/search\n")
        joined = " ".join(paths)
        self.assertIn("/ops", joined)
        self.assertIn("/help/search", joined)

    def test_join_concat_urls_no_quoted_full_path(self):
        js = 'const API="/api"; fetch(API+"/invoices/"+id);'
        self.assertNotIn('"/api/invoices"', js)
        joined = discover_surface.join_concat_urls(js)
        self.assertTrue(any(p.rstrip("/") == "/api/invoices" for p in joined), joined)
        lit = discover_surface.join_concat_urls('fetch("/api"+"/users/"+id)')
        self.assertTrue(any(p.rstrip("/") == "/api/users" for p in lit), lit)

    def test_spa_path_config_not_hash(self):
        js = "const routes=[{ path: 'invoices/:id', component: Invoice }];"
        self.assertNotIn("#/", js)
        self.assertNotIn("pushState", js)
        self.assertNotIn("href", js)
        paths = discover_surface.parse_spa_path_configs(js)
        blob = " ".join(paths)
        self.assertTrue("invoices" in blob and (":id" in blob or "{id}" in blob), paths)

    def test_parse_gql_documents_named_ops(self):
        js = "const q = gql`query HiddenInvoice { invoice { id } }`; mutation UpdateSecret { ok }"
        ops = {o["name"] for o in discover_surface.parse_gql_documents(js)}
        self.assertIn("HiddenInvoice", ops)
        self.assertIn("UpdateSecret", ops)

    def test_concat_http_fixture_hinted(self):
        class _Concat(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = b'<html><script src="/static/app.js"></script></html>'
                    st = 200
                elif self.path == "/static/app.js":
                    body = b'const API="/api"; fetch(API+"/invoices/"+id);'
                    st = 200
                elif self.path == "/api/invoices":
                    body, st = b'{"items":[]}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _Concat) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        hinted = " ".join(result["hinted_paths"])
        self.assertIn("/api/invoices", hinted)
        self.assertNotIn('"/api/invoices"', 'const API="/api"; fetch(API+"/invoices/"+id);')

    def test_worker_url_without_js_suffix(self):
        html = 'navigator.serviceWorker.register("/sw"); new Worker("/worker"); importScripts("/helper")'
        urls = discover_surface.parse_worker_urls(html)
        self.assertIn("/sw", urls)
        self.assertIn("/worker", urls)
        self.assertIn("/helper", urls)

    def test_xhr_open_two_arg_not_fetch(self):
        js = 'var x=new XMLHttpRequest(); x.open("GET", "/ledger/xhr-secret"); x.send();'
        self.assertNotIn("fetch(", js)
        paths = discover_surface.parse_xhr_open(js)
        self.assertIn("/ledger/xhr-secret", paths)

    def test_location_hop_not_hash(self):
        html = '<button onclick="location.href=\'/wizard/pay\'">go</button>'
        self.assertNotIn("#/", html)
        self.assertNotIn("pushState", html)
        self.assertNotIn("href=", html.replace("location.href", ""))
        paths = discover_surface.parse_location_hops(html)
        self.assertIn("/wizard/pay", paths)

    def test_worker_body_http_not_on_homepage(self):
        class _W(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = b"<html><script>navigator.serviceWorker.register(\"/sw\")</script></html>"
                    st = 200
                elif self.path == "/sw":
                    body = b'fetch("/api/v2/worker-box")'
                    st = 200
                elif self.path == "/api/v2/worker-box":
                    body, st = b'{"ok":1}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _W) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        self.assertIn("/api/v2/worker-box", " ".join(result["hinted_paths"]))
        home_js = "<html><script>navigator.serviceWorker.register(\"/sw\")</script></html>"
        self.assertNotIn("/api/v2/worker-box", home_js)

    def test_iframe_src_relative_not_homepage_quote(self):
        html = '<html><iframe src="embed"></iframe></html>'
        self.assertNotIn("/api/v2/iframe-box", html)
        self.assertIn("embed", discover_surface.parse_iframe_srcs(html))

        class _I(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body, st = html.encode(), 200
                elif self.path == "/embed":
                    body, st = b'<html><script>fetch("/api/v2/iframe-box")</script></html>', 200
                elif self.path == "/api/v2/iframe-box":
                    body, st = b'{"ok":1}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _I) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        self.assertIn("/api/v2/iframe-box", " ".join(result["hinted_paths"]))

    def test_preload_href_without_js_suffix(self):
        html = '<html><link rel="modulepreload" href="/chunks/ledger"></html>'
        self.assertNotIn("<script src", html)
        self.assertNotIn("import(", html)
        hrefs = discover_surface.parse_preload_hrefs(html)
        self.assertTrue(any("ledger" in h for h in hrefs), hrefs)

        class _P(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body, st = html.encode(), 200
                elif self.path == "/chunks/ledger":
                    body, st = b'fetch("/api/v2/preload-box")', 200
                elif self.path == "/api/v2/preload-box":
                    body, st = b'{"ok":1}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _P) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        self.assertIn("/api/v2/preload-box", " ".join(result["hinted_paths"]))

    def test_json_bootstrap_not_fetch_string(self):
        html = (
            '<html><script id="__NEXT_DATA__" type="application/json">'
            '{"runtimeConfig":{"api":"/ledger/boot-invoices"}}'
            "</script></html>"
        )
        self.assertNotIn("fetch(", html)
        paths = discover_surface.parse_json_bootstrap(html)
        self.assertIn("/ledger/boot-invoices", paths)

    def test_header_link_not_in_body(self):
        hdrs = {"Link": '</ledger/header-secret>; rel="alternate"', "Refresh": "0; url=/ledger/header-secret"}
        paths = discover_surface.parse_header_paths(hdrs)
        self.assertIn("/ledger/header-secret", paths)

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body = b"<html>home</html>"
                    self.send_response(200)
                    self.send_header("Link", '</ledger/header-secret>; rel="alternate"')
                elif self.path == "/ledger/header-secret":
                    body = b'{"ok":1}'
                    self.send_response(200)
                else:
                    body = b"no"
                    self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        self.assertIn("/ledger/header-secret", " ".join(result["hinted_paths"]))
        self.assertNotIn("/ledger/header-secret", "<html>home</html>")

    def test_manifest_and_encoded_paths_pure(self):
        html = '<link rel="manifest" href="/app.webmanifest">'
        self.assertIn("/app.webmanifest", discover_surface.parse_manifest_hrefs(html))
        mf = '{"start_url":"/ledger/manifest-box","shortcuts":[{"url":"/ledger/manifest-box"}]}'
        self.assertIn("/ledger/manifest-box", discover_surface.parse_manifest_paths(mf))
        js = 'fetch(atob("L2xlZGdlci9hdG9iLWJveA==")); fetch(decodeURIComponent("%2Fledger%2Fdec-box"))'
        self.assertNotIn("/ledger/atob-box", js)
        self.assertNotIn("/ledger/dec-box", js)
        enc = discover_surface.parse_encoded_paths(js)
        self.assertIn("/ledger/atob-box", enc)
        self.assertIn("/ledger/dec-box", enc)

    def test_base_href_relative_not_absolute_quote(self):
        html = '<html><base href="/ledger/"><a href="base-box">go</a></html>'
        self.assertNotIn("/ledger/base-box", html)
        paths = discover_surface.resolve_base_relative(html)
        self.assertIn("/ledger/base-box", paths)

        class _B(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    body, st = html.encode(), 200
                elif self.path.startswith("/ledger/base-box"):
                    body, st = b'{"ok":1}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socketserver.TCPServer(("127.0.0.1", 0), _B) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = discover_surface.discover(f"http://127.0.0.1:{port}")
            finally:
                httpd.shutdown()
        self.assertIn("/ledger/base-box", " ".join(result["hinted_paths"]))

    def test_importmap_and_js_escapes_pure(self):
        html = '<script type="importmap">{"imports":{"hidden":"/chunks/imap-hidden"}}</script>'
        self.assertNotIn("<script src", html)
        self.assertNotIn("import(", html)
        self.assertNotIn("modulepreload", html)
        urls = discover_surface.parse_importmap_urls(html)
        self.assertTrue(any("imap-hidden" in u for u in urls), urls)
        js = (
            "fetch(String.fromCharCode(47,108,101,100,103,101,114,47,99,104,97,114,45,98,111,120));"
            r'fetch("\x2fledger\x2fhex-box");'
        )
        self.assertNotIn("/ledger/char-box", js)
        self.assertNotIn("/ledger/hex-box", js)
        paths = discover_surface.parse_js_escape_paths(js)
        self.assertIn("/ledger/char-box", paths)
        self.assertIn("/ledger/hex-box", paths)

    def test_new_url_meta_refresh_css_pure(self):
        js = 'const u = new URL("/ledger/url-box"); const r = new URL("rel-box", "/ledger/");'
        self.assertNotIn("fetch(", js)
        paths = discover_surface.parse_new_url_paths(js)
        self.assertIn("/ledger/url-box", paths)
        self.assertIn("/ledger/rel-box", paths)
        html = '<meta http-equiv="refresh" content="0; url=/ledger/meta-box">'
        self.assertNotIn("<a href", html)
        self.assertIn("/ledger/meta-box", discover_surface.parse_meta_refresh_paths(html))
        css = '@import "/ledger/css-box"; .x{background:url("/ledger/css-box")}'
        self.assertIn("/ledger/css-box", discover_surface.parse_css_paths(css))

    def test_template_request_router_pure(self):
        js = "fetch(`/ledger/tpl-box`); const p = `/ledger/${id}`;"
        self.assertNotIn('"/ledger/tpl-box"', js)
        self.assertNotIn("'/ledger/tpl-box'", js)
        tpls = discover_surface.parse_template_literal_paths(js)
        self.assertIn("/ledger/tpl-box", tpls)
        self.assertTrue(any("ledger" in p and "{" in p for p in tpls), tpls)
        req = 'const r = new Request("/ledger/req-box");'
        self.assertNotIn("new URL", req)
        self.assertNotIn("fetch(", req)
        self.assertIn("/ledger/req-box", discover_surface.parse_new_request_paths(req))
        nav = 'router.push("/ledger/nav-box"); navigate("/ledger/nav-box");'
        self.assertNotIn("pushState", nav)
        self.assertNotIn("path:", nav)
        self.assertNotIn("location.href", nav)
        hops = discover_surface.parse_router_nav_paths(nav)
        self.assertIn("/ledger/nav-box", hops)

    def test_entity_href_srcdoc_beacon_pure(self):
        html = '<a href="&#x2f;ledger&#x2f;ent-box">x</a>'
        self.assertNotIn("/ledger/ent-box", html)
        self.assertIn("/ledger/ent-box", discover_surface.parse_entity_hrefs(html))
        srcdoc = (
            '<iframe srcdoc="&lt;script&gt;fetch(&#39;&#x2f;ledger&#x2f;srcdoc-box&#39;)'
            '&lt;/script&gt;"></iframe>'
        )
        self.assertNotIn("/ledger/srcdoc-box", srcdoc)
        docs = discover_surface.parse_srcdoc_docs(srcdoc)
        self.assertTrue(any("srcdoc-box" in d for d in docs), docs)
        obj = '<object data="/obj-doc"></object><embed src="/embed-doc">'
        urls = discover_surface.parse_object_embed_urls(obj)
        self.assertTrue(any("obj-doc" in u or "embed-doc" in u for u in urls), urls)
        js = 'navigator.sendBeacon("/ledger/beacon-box");'
        self.assertNotIn("fetch(", js)
        self.assertIn("/ledger/beacon-box", discover_surface.parse_send_beacon_paths(js))


if __name__ == "__main__":
    unittest.main()
