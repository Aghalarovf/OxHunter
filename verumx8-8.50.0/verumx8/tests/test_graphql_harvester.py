#!/usr/bin/env python3
"""Comprehensive test suite for VerumX8 GraphQL Schema Recovery & Field Suggestion Harvester.
Tests error message parsing, client JS query extraction, and end-to-end authorization testing
when GraphQL introspection is completely disabled.
"""
import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import tempfile
import shutil
import threading
import time
import unittest
import urllib.request
from pathlib import Path

# Add scripts directory to sys.path
_scripts_dir = str(Path(__file__).parent.parent / "scripts")
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

from graphql_harvester import (
    extract_suggestions_from_error,
    extract_operations_from_js,
    harvest_field_suggestions,
    merge_operations,
)


class TestGraphQLSuggestionParser(unittest.TestCase):
    def test_extract_apollo_server_suggestions(self):
        err = 'Cannot query field "usr" on type "Query". Did you mean "user", "users", or "account"?'
        sugs = extract_suggestions_from_error(err)
        self.assertIn("user", sugs)
        self.assertIn("users", sugs)
        self.assertIn("account", sugs)

    def test_extract_graphql_java_suggestions(self):
        err = "Field 'adm' in type 'Query' is undefined. Did you mean 'admin', 'audit'?"
        sugs = extract_suggestions_from_error(err)
        self.assertIn("admin", sugs)
        self.assertIn("audit", sugs)

    def test_extract_hasura_ruby_suggestions(self):
        err = "Field 'proj' doesn't exist on type 'Query' (Did you mean 'project'?)"
        sugs = extract_suggestions_from_error(err)
        self.assertIn("project", sugs)

    def test_extract_argument_suggestions(self):
        err = 'Unknown argument "user_identifier" on field "Query.user". Did you mean "id" or "userId"?'
        sugs = extract_suggestions_from_error(err)
        self.assertIn("id", sugs)
        self.assertIn("userId", sugs)

    def test_no_suggestions_returns_empty(self):
        err = "Syntax Error: Expected Name, found '}'."
        sugs = extract_suggestions_from_error(err)
        self.assertEqual(sugs, [])


class TestGraphQLJSExtractor(unittest.TestCase):
    def test_extract_from_gql_tagged_templates(self):
        js_code = """
        import { gql } from '@apollo/client';

        const GET_USER = gql`
          query GetUser($id: ID!) {
            user(id: $id) {
              id
              name
              email
              role
            }
          }
        `;

        const UPDATE_PROFILE = gql`
          mutation UpdateProfile($userId: ID!, $bio: String!) {
            updateProfile(userId: $userId, bio: $bio) {
              id
              bio
            }
          }
        `;
        """
        ops = extract_operations_from_js(js_code)
        op_names = [o["name"] for o in ops]
        self.assertIn("user", op_names)
        self.assertIn("updateProfile", op_names)

        user_op = next(o for o in ops if o["name"] == "user")
        self.assertIn("id", user_op["id_args"])
        self.assertIn("role", user_op["subfields"])
        self.assertTrue(user_op["has_sensitive_fields"])

    def test_extract_from_operation_name_properties(self):
        js_code = """
        fetch('/graphql', {
          method: 'POST',
          body: JSON.stringify({
            operationName: 'FetchTenantDocuments',
            variables: { orgId: '123' }
          })
        });
        """
        ops = extract_operations_from_js(js_code)
        op_names = [o["name"] for o in ops]
        self.assertIn("FetchTenantDocuments", op_names)

    def test_merge_operations(self):
        ops1 = [{"name": "user", "args": ["id"], "id_args": ["id"], "subfields": ["id", "name"]}]
        ops2 = [{"name": "user", "args": ["id", "email"], "id_args": ["id"], "subfields": ["id", "role"], "has_sensitive_fields": True}]
        ops3 = [{"name": "order", "args": ["id"], "id_args": ["id"], "subfields": ["id"]}]

        merged = merge_operations(ops1, ops2)
        merged = merge_operations(merged, ops3)
        self.assertEqual(len(merged), 2)
        user = next(o for o in merged if o["name"] == "user")
        self.assertIn("email", user["args"])
        self.assertIn("role", user["subfields"])
        self.assertTrue(user["has_sensitive_fields"])


class MockDisabledIntrospectionServer(http.server.BaseHTTPRequestHandler):
    """Simulates production GraphQL endpoint where __schema introspection is blocked,
    but field suggestions ("Did you mean ...?") leak valid queries and schema layout.
    """
    db_users = {
        "101": {"id": "101", "name": "Alice", "email": "alice@test.local", "role": "admin"},
        "102": {"id": "102", "name": "Bob", "email": "bob@test.local", "role": "member"},
    }

    def log_message(self, format, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        try:
            payload = json.loads(raw)
        except Exception:
            payload = {}

        query = payload.get("query", "")

        # 1. Block Introspection Queries completely
        if "__schema" in query or "__type" in query:
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            err_resp = {
                "errors": [
                    {
                        "message": "GraphQL introspection is not allowed by Apollo Server.",
                        "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"}
                    }
                ]
            }
            self.wfile.write(json.dumps(err_resp).encode())
            return

        # 2. Field suggestion for unknown root fields (e.g. seed probes)
        if "user_nonexistent_probe" in query or "chk_user" in query:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            err_resp = {
                "errors": [
                    {
                        "message": 'Cannot query field "user_nonexistent_probe" on type "Query". Did you mean "user" or "users"?'
                    }
                ]
            }
            self.wfile.write(json.dumps(err_resp).encode())
            return

        # 3. Subfield suggestion probe: query { user { __nonexistent_subfield_probe } }
        if "__nonexistent_subfield_probe" in query:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            err_resp = {
                "errors": [
                    {
                        "message": 'Cannot query field "__nonexistent_subfield_probe" on type "User". Did you mean "id", "name", "email", or "role"?'
                    }
                ]
            }
            self.wfile.write(json.dumps(err_resp).encode())
            return

        # 4. Argument suggestion probe: query { user(__probe_invalid_arg: 1) { id } }
        if "__probe_invalid_arg" in query:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            err_resp = {
                "errors": [
                    {
                        "message": 'Unknown argument "__probe_invalid_arg" on field "Query.user". Did you mean "id"?'
                    }
                ]
            }
            self.wfile.write(json.dumps(err_resp).encode())
            return

        # 5. Missing subfields selection: query { user }
        if query.strip().startswith("query { user }") or query.strip() == "{ user }":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            err_resp = {
                "errors": [
                    {
                        "message": 'Field "user" of type "User" must have a selection of subfields. Did you mean "user { ... }"?'
                    }
                ]
            }
            self.wfile.write(json.dumps(err_resp).encode())
            return

        # 6. Legitimate query: query { user(id: "...") { ... } }
        # Requires authentication, but fails authorization (Actor B can read Actor A's ID -> BOLA/IDOR)
        id_match = re.search(r'user\s*\(\s*id\s*:\s*["\']?([^"\'\)\s]+)["\']?\s*\)', query)
        if id_match:
            auth = self.headers.get("Authorization", "")
            if not auth:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                err_resp = {"errors": [{"message": "Authentication required", "extensions": {"code": "UNAUTHENTICATED"}}]}
                self.wfile.write(json.dumps(err_resp).encode())
                return

            req_id = id_match.group(1)
            target_user = self.db_users.get(req_id)
            if target_user:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {"data": {"user": target_user}}
                self.wfile.write(json.dumps(resp).encode())
                return

        # Fallback empty query
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"data": null}')


class TestGraphQLProbeIntrospectionDisabled(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockDisabledIntrospectionServer)
        cls.port = cls.server.server_address[1]
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.proof_dir = tempfile.mkdtemp(prefix="vx8-proof-")

    def tearDown(self):
        shutil.rmtree(getattr(self, "proof_dir", ""), ignore_errors=True)

    def test_field_suggestion_harvesting_against_live_server(self):
        target_url = f"http://127.0.0.1:{self.port}/graphql"

        def _sender(u, q):
            req = urllib.request.Request(
                u,
                data=json.dumps({"query": q}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode())
                return {"gql_errors": data.get("errors", [])}

        ops = harvest_field_suggestions(target_url, _sender, seeds=["user"])
        op_names = [o["name"] for o in ops]
        self.assertIn("user", op_names)

        user_op = next(o for o in ops if o["name"] == "user")
        self.assertIn("id", user_op["id_args"])
        self.assertIn("role", user_op["subfields"])
        self.assertTrue(user_op["has_sensitive_fields"])

    def test_graphql_probe_e2e_with_disabled_introspection(self):
        """End-to-end test: verify graphql-probe.py runs against a locked server,
        reconstructs the 'user' operation via error suggestions, tests Actor B vs Actor A,
        and confirms GraphQL IDOR (UNEXPECTED_READ) without introspection!
        """
        target_url = f"http://127.0.0.1:{self.port}/graphql"
        output_file = os.path.join(self.proof_dir, "PROOF-GRAPHQL-NO-INTROSPECTION.json")

        cmd = [
            sys.executable, "scripts/graphql-probe.py",
            "--url", target_url,
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "tok_alice",
            "--bearer-b", "tok_bob",
            "--output-json", output_file,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertIn(res.returncode, (0, 2), f"graphql-probe failed: {res.stderr}\n{res.stdout}")

        with open(output_file, "r") as f:
            data = json.load(f)

        self.assertGreater(data.get("operations_tested", 0), 0)
        results = data.get("results", [])
        user_result = next((r for r in results if r["operation"] == "user"), None)
        self.assertIsNotNone(user_result, "Expected 'user' operation to be tested")
        self.assertEqual(user_result["verdict"], "UNEXPECTED_READ")
        self.assertEqual(user_result["severity"], "HIGH")

    def test_graphql_probe_with_client_js_bundle(self):
        """Verify that passing --js-file allows graphql-probe.py to immediately recover
        operations from client bundles and test them.
        """
        target_url = f"http://127.0.0.1:{self.port}/graphql"
        output_file = os.path.join(self.proof_dir, "PROOF-GRAPHQL-JS-BUNDLE.json")

        with tempfile.NamedTemporaryFile(suffix=".js", delete=False, mode="w") as tmp_js:
            tmp_js.write("""
            const GET_PROFILE = gql`
              query GetUserProfile($id: ID!) {
                user(id: $id) {
                  id
                  name
                  role
                }
              }
            `;
            """)
            js_path = tmp_js.name

        try:
            cmd = [
                sys.executable, "scripts/graphql-probe.py",
                "--url", target_url,
                "--js-file", js_path,
                "--no-suggestions",  # rely strictly on JS bundle
                "--id-a", "101",
                "--id-b", "102",
                "--bearer-a", "tok_alice",
                "--bearer-b", "tok_bob",
                "--output-json", output_file,
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertIn(res.returncode, (0, 2), f"graphql-probe failed: {res.stderr}\n{res.stdout}")

            with open(output_file, "r") as f:
                data = json.load(f)

            self.assertGreater(data.get("operations_tested", 0), 0)
            results = data.get("results", [])
            user_result = next((r for r in results if r["operation"] == "user"), None)
            self.assertIsNotNone(user_result)
            self.assertEqual(user_result["verdict"], "UNEXPECTED_READ")
        finally:
            if os.path.isfile(js_path):
                os.remove(js_path)


if __name__ == "__main__":
    unittest.main()
