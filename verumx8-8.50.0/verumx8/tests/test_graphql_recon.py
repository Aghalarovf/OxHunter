#!/usr/bin/env python3
import http.server
import json
import socketserver
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import graphql_recon  # noqa: E402
import next_action  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n).decode() or "{}")
        q = body.get("query") or ""
        if "__schema" in q:
            raw = {
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "mutationType": None,
                        "types": [
                            {
                                "name": "Query",
                                "kind": "OBJECT",
                                "fields": [{"name": "me"}, {"name": "invoice"}],
                            }
                        ],
                    }
                }
            }
        elif "nonexistent" in q or "_nonexistent" in q:
            raw = {
                "errors": [
                    {"message": 'Cannot query field "x". Did you mean "users" or "user"?'}
                ]
            }
        else:
            raw = {"data": None, "errors": []}
        data = json.dumps(raw).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestGraphqlRecon(unittest.TestCase):
    def test_introspection_and_suggestions(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = graphql_recon.recon(f"http://127.0.0.1:{port}/graphql")
            finally:
                httpd.shutdown()
        names = {o["name"] for o in result["operations"]}
        self.assertIn("me", names)
        self.assertIn("invoice", names)
        self.assertTrue("users" in names or "user" in names)

    def test_next_action_schedules_graphql_recon(self):
        chosen = next_action.select_next_action(
            {
                "leaks": [],
                "live_prefixes": ["/graphql"],
                "ffuf_done_prefixes": ["/graphql"],
                "auth_crawl_done": True,
                "graphql_done": False,
                "joints": [],
                "queue": [],
                "recon_pass_done": True,
            }
        )
        self.assertEqual(chosen.get("probe"), "graphql_recon")

    def test_nested_input_fields_recorded_and_scheduled(self):
        class _Nested(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode() or "{}")
                q = body.get("query") or ""
                if "__schema" in q:
                    raw = {
                        "data": {
                            "__schema": {
                                "queryType": {"name": "Query"},
                                "mutationType": {"name": "Mutation"},
                                "types": [
                                    {
                                        "name": "Query",
                                        "kind": "OBJECT",
                                        "fields": [{"name": "me", "args": []}],
                                    },
                                    {
                                        "name": "Mutation",
                                        "kind": "OBJECT",
                                        "fields": [
                                            {
                                                "name": "createOrder",
                                                "args": [
                                                    {
                                                        "name": "input",
                                                        "type": {
                                                            "name": "CreateOrderInput",
                                                            "kind": "INPUT_OBJECT",
                                                            "ofType": None,
                                                        },
                                                    }
                                                ],
                                            }
                                        ],
                                    },
                                    {
                                        "name": "CreateOrderInput",
                                        "kind": "INPUT_OBJECT",
                                        "fields": [],
                                        "inputFields": [
                                            {
                                                "name": "sku",
                                                "type": {"name": "String", "kind": "SCALAR"},
                                            },
                                            {
                                                "name": "customer",
                                                "type": {
                                                    "name": "CustomerInput",
                                                    "kind": "INPUT_OBJECT",
                                                },
                                            },
                                        ],
                                    },
                                    {
                                        "name": "CustomerInput",
                                        "kind": "INPUT_OBJECT",
                                        "fields": [],
                                        "inputFields": [
                                            {
                                                "name": "taxId",
                                                "type": {"name": "String", "kind": "SCALAR"},
                                            },
                                            {
                                                "name": "email",
                                                "type": {"name": "String", "kind": "SCALAR"},
                                            },
                                        ],
                                    },
                                ],
                            }
                        }
                    }
                else:
                    raw = {"data": None, "errors": []}
                data = json.dumps(raw).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with socketserver.TCPServer(("127.0.0.1", 0), _Nested) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = graphql_recon.recon(f"http://127.0.0.1:{port}/graphql")
            finally:
                httpd.shutdown()
        ops = {o["name"]: o for o in result["operations"]}
        self.assertIn("createOrder", ops)
        nested = ops["createOrder"].get("nested_fields") or []
        self.assertIn("taxId", nested)
        self.assertIn("sku", nested)
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "graphql_done": True,
                "graphql_ops": result["operations"],
                "leaks": [],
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
        blob = (chosen.get("reason") or "") + (chosen.get("route") or "")
        self.assertTrue(
            "createOrder" in blob or "taxId" in blob or "sku" in blob,
            chosen,
        )

    def test_js_documents_when_introspection_off(self):
        class _NoIntro(http.server.BaseHTTPRequestHandler):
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
                    body, st = b"no GET", 405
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

        with socketserver.TCPServer(("127.0.0.1", 0), _NoIntro) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = graphql_recon.recon(f"http://127.0.0.1:{port}/graphql")
            finally:
                httpd.shutdown()
        self.assertFalse(result.get("introspection_ok"))
        names = {o["name"] for o in result["operations"]}
        self.assertIn("HiddenInvoice", names)
        self.assertIn("UpdateSecret", names)
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "graphql_done": True,
                "graphql_ops": result["operations"],
                "leaks": [],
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
        blob = (chosen.get("reason") or "") + (chosen.get("route") or "") + (chosen.get("id") or "")
        self.assertTrue("HiddenInvoice" in blob or "UpdateSecret" in blob, chosen)


if __name__ == "__main__":
    unittest.main()
