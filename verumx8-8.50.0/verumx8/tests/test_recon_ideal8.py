#!/usr/bin/env python3
"""8.35: concat JS URLs, client gql without introspection, SPA path: configs."""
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
import graphql_recon  # noqa: E402
import next_action  # noqa: E402
import recon_pass  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


def _serve(handler):
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class _ConcatH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><script src="/static/app.js"></script></html>'
            st = 200
        elif self.path == "/static/app.js":
            body = b'const API="/api"; function load(id){ return fetch(API+"/invoices/"+id); }'
            st = 200
        elif self.path == "/api/invoices" or self.path.startswith("/api/invoices/"):
            body, st = b'{"items":[{"id":1}]}', 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SpaH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (
                b"<html><script>const routes=[{ path: 'invoices/:id', "
                b"component: 'InvoiceView' }];</script></html>"
            )
            st = 200
        elif self.path in ("/invoices", "/invoices/{id}", "/invoices/:id"):
            body, st = b"<div>invoice</div>", 200
        else:
            body, st = b"no", 404
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _GqlH(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = b'<html><script src="/app.js"></script></html>'
            st = 200
        elif self.path == "/app.js":
            body = (
                b"const q = gql`query HiddenInvoice { invoice { id amount } }`;\n"
                b"mutation UpdateSecret { updateSecret(id: 1) { ok } }\n"
            )
            st = 200
        elif self.path == "/graphql":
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
        raw = {"errors": [{"message": "introspection disabled"}], "data": None}
        data = json.dumps(raw).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _assert_not_tourism(test, chosen):
    test.assertNotEqual(chosen.get("kind"), "idle-map")
    test.assertNotEqual(chosen.get("probe"), "jwt-probe")
    test.assertNotEqual(chosen.get("probe"), "protocol-probe")
    test.assertNotEqual(chosen.get("probe"), "race-probe")


class TestReconIdeal8(unittest.TestCase):
    def test_concat_js_one_pass_next_action(self):
        js = 'const API="/api"; function load(id){ return fetch(API+"/invoices/"+id); }'
        self.assertNotIn('"/api/invoices"', js)
        httpd = _serve(_ConcatH)
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{httpd.server_address[1]}",
                skip_ffuf=True,
            )
        finally:
            httpd.shutdown()
        blob = " ".join(result.get("collection_routes") or []) + " " + json.dumps(
            result.get("identity_maps") or {}
        )
        self.assertIn("/api/invoices", blob)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("invoice", hop.lower(), chosen)

    def test_spa_path_config_one_pass_next_action(self):
        html = "const routes=[{ path: 'invoices/:id', component: 'InvoiceView' }];"
        self.assertNotIn("#/", html)
        self.assertNotIn("pushState", html)
        self.assertNotIn("<a href", html)
        httpd = _serve(_SpaH)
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
        self.assertTrue("invoice" in routes.lower(), routes)
        self.assertTrue(":id" in routes or "{id}" in routes, routes)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        hop = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertIn("invoice", hop.lower(), chosen)

    def test_gql_js_without_introspection_one_pass(self):
        httpd = _serve(_GqlH)
        port = httpd.server_address[1]
        try:
            result = recon_pass.recon_pass(
                f"http://127.0.0.1:{port}",
                skip_ffuf=True,
            )
            gql = graphql_recon.recon(f"http://127.0.0.1:{port}/graphql")
        finally:
            httpd.shutdown()
        names = {o.get("name") for o in (result.get("graphql_ops") or []) if isinstance(o, dict)}
        self.assertTrue("HiddenInvoice" in names or "UpdateSecret" in names, result.get("graphql_ops"))
        gql_names = {o.get("name") for o in gql.get("operations") or []}
        self.assertIn("HiddenInvoice", gql_names)
        self.assertFalse(gql.get("introspection_ok"))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        recon_pass.merge_into_state(eng, result)
        chosen = next_action.compute(eng)
        _assert_not_tourism(self, chosen)
        blob = (chosen.get("reason") or "") + (chosen.get("route") or "") + (chosen.get("id") or "")
        self.assertTrue("HiddenInvoice" in blob or "UpdateSecret" in blob, chosen)

    def test_cli_twice(self):
        httpd = _serve(_ConcatH)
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
        self.assertIn("/api/invoices", blob)
        na = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "next_action.py"),
                "--engagement",
                str(eng),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        chosen = json.loads(na.stdout)
        _assert_not_tourism(self, chosen)
        self.assertIn("invoice", (chosen.get("route") or chosen.get("reason") or "").lower())


if __name__ == "__main__":
    unittest.main()
