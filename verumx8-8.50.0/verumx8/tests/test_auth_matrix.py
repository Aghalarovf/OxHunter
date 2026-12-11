#!/usr/bin/env python3
"""Comprehensive test suite for VerumX8 Dual-Role Authorization Matrix & Horizontal IDOR Orchestrator.
Tests RouteItem unpacking, body parsing, dynamic ID substitution, Anti-CSRF handling,
and end-to-end Write-IDOR / Read-IDOR detection across Actor A and Actor B.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

auth_matrix = load("auth_matrix", "auth-matrix.py")
RouteItem = auth_matrix.RouteItem
parse_route_line = auth_matrix.parse_route_line
extract_routes_from_text = auth_matrix.extract_routes_from_text
substitute_id = auth_matrix.substitute_id
substitute_id_in_body = auth_matrix.substitute_id_in_body
test_endpoint = auth_matrix.test_endpoint
generate_matrix_md = auth_matrix.generate_matrix_md


class TestRouteItemAndParsing(unittest.TestCase):
    def test_route_item_attributes_and_unpacking(self):
        """Verify RouteItem behaves like a tuple (m, u = route) while holding body and headers."""
        route = RouteItem("POST", "https://api.test/items", body='{"name": "test"}', headers={"Content-Type": "application/json"})
        
        # Tuple unpacking
        m, u = route
        self.assertEqual(m, "POST")
        self.assertEqual(u, "https://api.test/items")

        # Attribute access
        self.assertEqual(route.body, '{"name": "test"}')
        self.assertEqual(route.headers, {"Content-Type": "application/json"})

        # Index access
        self.assertEqual(route[0], "POST")
        self.assertEqual(route[1], "https://api.test/items")
        self.assertEqual(route[2], '{"name": "test"}')
        self.assertEqual(route[3], {"Content-Type": "application/json"})

        # Set deduplication
        route2 = RouteItem("POST", "https://api.test/items", body='{"name": "test"}')
        route_set = {route, route2}
        self.assertEqual(len(route_set), 1)

    def test_parse_route_line_plain_text(self):
        # 1. Plain method and URL
        r1 = parse_route_line("GET /api/v1/users/101", base_url="https://api.example.com")
        self.assertIsNotNone(r1)
        self.assertEqual(r1.method, "GET")
        self.assertEqual(r1.url, "https://api.example.com/api/v1/users/101")
        self.assertIsNone(r1.body)

        # 2. Method, URL, and body
        r2 = parse_route_line('POST /api/workspaces/101/members {"role": "admin"}', base_url="https://api.example.com")
        self.assertIsNotNone(r2)
        self.assertEqual(r2.method, "POST")
        self.assertEqual(r2.url, "https://api.example.com/api/workspaces/101/members")
        self.assertEqual(r2.body, '{"role": "admin"}')

    def test_parse_route_line_json(self):
        json_line = json.dumps({
            "method": "PATCH",
            "url": "https://api.example.com/api/projects/101",
            "post_data": '{"title": "Updated"}',
            "headers": {"Content-Type": "application/json"}
        })
        r = parse_route_line(json_line)
        self.assertIsNotNone(r)
        self.assertEqual(r.method, "PATCH")
        self.assertEqual(r.url, "https://api.example.com/api/projects/101")
        self.assertEqual(r.body, '{"title": "Updated"}')
        self.assertEqual(r.headers.get("Content-Type"), "application/json")

    def test_extract_routes_from_browser_sensor_export(self):
        browser_export = {
            "ok": True,
            "captured_count": 2,
            "requests": [
                {
                    "method": "GET",
                    "url": "https://target.local/api/users/101",
                    "clean_url": "https://target.local/api/users/{id}",
                    "type": "xhr"
                },
                {
                    "method": "POST",
                    "url": "https://target.local/api/workspaces/101/settings",
                    "post_data": '{"theme": "dark", "workspace_id": "101"}',
                    "headers": {"Content-Type": "application/json"},
                    "type": "fetch"
                }
            ]
        }
        routes = extract_routes_from_text(json.dumps(browser_export))
        self.assertEqual(len(routes), 2)
        self.assertEqual(routes[0].method, "GET")
        self.assertEqual(routes[0].url, "https://target.local/api/users/101")
        self.assertEqual(routes[1].method, "POST")
        self.assertEqual(routes[1].body, '{"theme": "dark", "workspace_id": "101"}')
        self.assertEqual(routes[1].headers.get("Content-Type"), "application/json")


class TestIDSubstitution(unittest.TestCase):
    def test_substitute_id_in_url(self):
        url = "https://target.local/api/workspaces/{id}/members/{user_id}"
        self.assertEqual(substitute_id(url, "101"), "https://target.local/api/workspaces/101/members/101")

    def test_substitute_id_in_body_template(self):
        body = '{"workspace_id": "{id}", "name": "Team"}'
        res = substitute_id_in_body(body, "101")
        self.assertEqual(json.loads(res)["workspace_id"], "101")

    def test_substitute_id_in_body_old_to_new(self):
        # Testing Actor B own baseline where Actor A's ID "101" is replaced with "102"
        body = '{"workspace_id": "101", "name": "Team", "count": 101}'
        res = substitute_id_in_body(body, new_id="102", old_id="101")
        data = json.loads(res)
        self.assertEqual(data["workspace_id"], "102")
        self.assertEqual(data["count"], 102)


class MockMatrixServer(http.server.BaseHTTPRequestHandler):
    """Simulates a real API with:
    1. POST /api/workspaces/{id}/settings -> Requires valid JSON body. Vulnerable to Write-IDOR!
    2. POST /api/documents/{id}/archive -> Secure mutating endpoint. Properly isolated!
    3. GET /api/users/{id} -> Vulnerable to Read-IDOR!
    """
    db_workspaces = {
        "101": {"owner": "alice", "theme": "light"},
        "102": {"owner": "bob", "theme": "dark"},
    }
    db_users = {
        "101": {"id": "101", "name": "Alice", "role": "admin"},
        "102": {"id": "102", "name": "Bob", "role": "member"},
    }

    def log_message(self, format, *args):
        pass

    def _get_actor(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if "tok_alice" in auth or "Bearer a" in auth:
            return "alice"
        if "tok_bob" in auth or "Bearer b" in auth:
            return "bob"
        cookie = self.headers.get("Cookie", "")
        if "alice" in cookie:
            return "alice"
        if "bob" in cookie:
            return "bob"
        return None

    def do_GET(self):
        actor = self._get_actor()
        if not actor:
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "Unauthorized"}')
            return

        # GET /api/users/101
        m = re.match(r"^/api/users/([^/?]+)", self.path)
        if m:
            uid = m.group(1)
            # Vulnerable to Read-IDOR: both alice and bob can read user 101!
            user_data = self.db_users.get(uid)
            if user_data:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(user_data).encode())
                return
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        actor = self._get_actor()
        if not actor:
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "Unauthorized"}')
            return

        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

        # Endpoint 1: POST /api/workspaces/{id}/settings
        # STRICT REQUIREMENT: Requires valid non-empty JSON body! If body is empty -> 400 Bad Request!
        m_ws = re.match(r"^/api/workspaces/([^/?]+)/settings", self.path)
        if m_ws:
            ws_id = m_ws.group(1)
            if not raw_body or not raw_body.strip().startswith("{"):
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Empty or invalid JSON body"}')
                return

            try:
                payload = json.loads(raw_body)
            except Exception:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Invalid JSON"}')
                return

            # VULNERABILITY (Write-IDOR): Server fails to verify if actor owns ws_id!
            # Bob is permitted to mutate Alice's workspace (ws_id 101)!
            if ws_id in self.db_workspaces:
                self.db_workspaces[ws_id].update(payload)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "updated", "workspace": self.db_workspaces[ws_id]}).encode())
                return
            self.send_response(404)
            self.end_headers()
            return

        # Endpoint 2: POST /api/documents/{id}/archive
        # SECURE ENDPOINT: Only alice can archive document 101. Bob is denied with 403!
        m_doc = re.match(r"^/api/documents/([^/?]+)/archive", self.path)
        if m_doc:
            doc_id = m_doc.group(1)
            if doc_id == "101" and actor == "bob":
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Forbidden: Tenant mismatch"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "archived"}')
            return

        self.send_response(404)
        self.end_headers()


class TestAuthMatrixLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockMatrixServer)
        cls.port = cls.server.server_address[1]
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_write_idor_with_request_body(self):
        """Verify that testing POST /api/workspaces/101/settings with body confirms WRITE_IDOR_CONFIRMED."""
        url = f"http://127.0.0.1:{self.port}/api/workspaces/101/settings"
        res = test_endpoint(
            method="POST",
            raw_url=url,
            body='{"theme": "cyberpunk", "custom_css": "enabled"}',
            cookie_a=None,
            bearer_a="tok_alice",
            cookie_b=None,
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertEqual(res["verdict"], "WRITE_IDOR_CONFIRMED")
        self.assertEqual(res["severity"], "HIGH")
        self.assertEqual(res["actor_a"]["status"], 200)
        self.assertEqual(res["actor_b"]["status"], 200)
        self.assertEqual(res["unauth"]["status"], 401)

    def test_secure_mutation_expected_deny(self):
        """Verify that testing POST /api/documents/101/archive results in EXPECTED_DENY."""
        url = f"http://127.0.0.1:{self.port}/api/documents/101/archive"
        res = test_endpoint(
            method="POST",
            raw_url=url,
            body='{"reason": "cleanup"}',
            cookie_a=None,
            bearer_a="tok_alice",
            cookie_b=None,
            bearer_b="tok_bob",
            id_a="101",
            id_b="102",
        )
        self.assertEqual(res["verdict"], "EXPECTED_DENY")
        self.assertEqual(res["actor_a"]["status"], 200)
        self.assertEqual(res["actor_b"]["status"], 403)

    def test_auth_matrix_cli_with_browser_sensor_routes(self):
        """End-to-end CLI integration test: pass browser-sensor JSON export with mutating and read routes."""
        sensor_export = {
            "ok": True,
            "requests": [
                {
                    "method": "POST",
                    "url": f"http://127.0.0.1:{self.port}/api/workspaces/{{id}}/settings",
                    "post_data": '{"theme": "neon", "workspace_id": "{id}"}',
                    "headers": {"Content-Type": "application/json"}
                },
                {
                    "method": "POST",
                    "url": f"http://127.0.0.1:{self.port}/api/documents/{{id}}/archive",
                    "post_data": '{"confirm": true}',
                    "headers": {"Content-Type": "application/json"}
                },
                {
                    "method": "GET",
                    "url": f"http://127.0.0.1:{self.port}/api/users/{{id}}",
                }
            ]
        }
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tmp_routes:
            tmp_routes.write(json.dumps(sensor_export))
            routes_path = tmp_routes.name

        out_json = tempfile.mktemp(suffix=".json")
        out_matrix = tempfile.mktemp(suffix=".md")

        try:
            cmd = [
                sys.executable, "scripts/auth-matrix.py",
                "--routes", routes_path,
                "--id-a", "101",
                "--id-b", "102",
                "--bearer-a", "tok_alice",
                "--bearer-b", "tok_bob",
                "--mutate",  # allow mutating testing
                "--output-json", out_json,
                "--output-matrix", out_matrix,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            self.assertIn(proc.returncode, (0, 2), f"auth-matrix failed: {proc.stderr}\n{proc.stdout}")

            with open(out_json, "r") as f:
                results = json.load(f)

            self.assertEqual(len(results), 3)
            ws_res = next(r for r in results if "workspaces" in r["tested_url"])
            doc_res = next(r for r in results if "documents" in r["tested_url"])
            user_res = next(r for r in results if "users" in r["tested_url"])

            # Verify POST /api/workspaces/101/settings was tested WITH body and confirmed Write-IDOR
            self.assertEqual(ws_res["verdict"], "WRITE_IDOR_CONFIRMED")
            self.assertEqual(ws_res["severity"], "HIGH")

            # Verify POST /api/documents/101/archive was tested WITH body and denied
            self.assertEqual(doc_res["verdict"], "EXPECTED_DENY")

            # Verify GET /api/users/101 was confirmed Read-IDOR
            self.assertEqual(user_res["verdict"], "UNEXPECTED_READ")

            # Check MATRIX.md contents
            with open(out_matrix, "r") as f:
                md_content = f.read()
            self.assertIn("WRITE-IDOR", md_content)
            self.assertIn("UNEXPECTED-READ", md_content)
            self.assertIn("expected-deny", md_content)

        finally:
            if os.path.isfile(routes_path): os.remove(routes_path)
            if os.path.isfile(out_json): os.remove(out_json)
            if os.path.isfile(out_matrix): os.remove(out_matrix)


if __name__ == "__main__":
    unittest.main()
