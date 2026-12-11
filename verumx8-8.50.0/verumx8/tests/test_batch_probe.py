#!/usr/bin/env python3
"""Comprehensive test suite for Critic Rule 33 Batch & Array IDOR Probe.
Validates Path, Query, and JSON Body permutations, as well as Anti-CSRF handling.
"""
import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

# Add scripts directory to path
_repo_dir = Path(__file__).parent.parent.resolve()
sys.path.insert(0, str(_repo_dir / "scripts"))

from batch_probe import (
    generate_batch_permutations,
    search_witness_in_data,
    test_batch_bypass,
)


class MockBatchServerHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        auth_header = self.headers.get("Authorization", "")
        is_alice = "alice" in auth_header or "Bearer a" in auth_header
        is_bob = "bob" in auth_header or "Bearer b" in auth_header

        # Alice baseline data
        alice_data = {"id": 101, "owner": "alice", "secret": "alpha_classified_data"}

        # Route 1: Single ID route (/api/docs/101)
        if self.path == "/api/docs/101":
            if is_alice:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(alice_data).encode("utf-8"))
            elif is_bob:
                # Bob is denied on single ID!
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Access Denied"}')
            else:
                self.send_response(401)
                self.end_headers()

        # Route 2: Batch route with array bracket (/api/docs?ids[]=101)
        # Buggy backend fails to filter tenant when array parameter is passed!
        elif "/api/docs?ids[]=101" in self.path or "/api/docs?ids=101,102" in self.path:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps([alice_data]).encode("utf-8"))

        # Route 3: Secure endpoint where both single and batch are properly gated
        elif "/api/secure/101" in self.path:
            if is_alice:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(alice_data).encode("utf-8"))
            else:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"error": "Denied"}')
        elif "/api/secure" in self.path:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"error": "Batch Denied"}')

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        auth_header = self.headers.get("Authorization", "")
        csrf_header = self.headers.get("X-CSRF-Token", "")
        is_alice = "alice" in auth_header or "Bearer a" in auth_header
        is_bob = "bob" in auth_header or "Bearer b" in auth_header

        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            body = json.loads(raw_body)
        except Exception:
            body = {}

        alice_data = {"id": 101, "owner": "alice", "secret": "alpha_classified_data"}

        # Route 4: POST JSON Body Batch Endpoint (/api/docs/retrieve)
        if self.path == "/api/docs/retrieve":
            # Check for single ID in body: {"doc_id": 101}
            doc_id = body.get("doc_id")
            doc_ids = body.get("doc_ids")

            if doc_id == 101 or doc_id == "101":
                if is_alice:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(alice_data).encode("utf-8"))
                elif is_bob:
                    # Single ID is denied to Bob!
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "Access Denied: doc_id not owned by user"}')
                else:
                    self.send_response(401)
                    self.end_headers()
                return

            # Check for batch permutation: {"doc_ids": [101]} or {"doc_id": [101]}
            if (isinstance(doc_ids, list) and (101 in doc_ids or "101" in doc_ids)) or \
               (isinstance(doc_id, list) and (101 in doc_id or "101" in doc_id)):
                if is_bob:
                    # Vulnerable: backend checks tenant only on single doc_id, but forgets tenant check on array!
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps([alice_data]).encode("utf-8"))
                    return

            self.send_response(404)
            self.end_headers()
            return

        # Route 5: Anti-CSRF Protected Mutating Batch Endpoint (/api/docs/mutate)
        if self.path == "/api/docs/mutate":
            if not csrf_header or csrf_header != "valid_csrf_token_xyz":
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "CSRF verification failed: invalid token"}')
                return

            # If CSRF is valid, check single ID vs batch
            doc_id = body.get("doc_id")
            doc_ids = body.get("doc_ids")

            if doc_id == 101 or doc_id == "101":
                if is_alice:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(alice_data).encode("utf-8"))
                elif is_bob:
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "Access Denied: Single item not accessible"}')
                else:
                    self.send_response(401)
                    self.end_headers()
                return

            if (isinstance(doc_ids, list) and (101 in doc_ids or "101" in doc_ids)) or \
               (isinstance(doc_id, list) and (101 in doc_id or "101" in doc_id)):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps([alice_data]).encode("utf-8"))
                return

            self.send_response(404)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()


class TestBatchProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = socketserver.TCPServer(("127.0.0.1", 0), MockBatchServerHandler)
        cls.port = cls.httpd.server_address[1]
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_generate_batch_permutations_path(self):
        url = "https://example.com/api/v1/documents/101"
        perms = generate_batch_permutations(url, id_a="101", id_b="102")
        self.assertTrue(len(perms) >= 5)
        urls = [p["url"] for p in perms]
        self.assertTrue(any("101,102" in u for u in urls))
        self.assertTrue(any("ids[]=101" in u for u in urls))

    def test_generate_batch_permutations_query(self):
        url = "https://example.com/api/orders?order_id=500"
        perms = generate_batch_permutations(url, id_a="500", id_b="501")
        self.assertTrue(len(perms) >= 4)
        urls = [p["url"] for p in perms]
        self.assertTrue(any("order_id[]=500" in u for u in urls))
        self.assertTrue(any("order_ids[]=500" in u for u in urls))

    def test_generate_batch_permutations_json_body(self):
        """Critic Rule 33: Verify JSON body permutations are properly generated."""
        url = "https://example.com/api/v1/documents/retrieve"
        body = {"doc_id": 101, "format": "pdf"}
        perms = generate_batch_permutations(url, id_a="101", id_b="102", base_body=body)
        self.assertTrue(len(perms) >= 6)

        bodies = [p.get("body") for p in perms if p.get("body")]
        # Key array: {"doc_id": [101]}
        self.assertTrue(any(isinstance(b, dict) and b.get("doc_id") == [101] for b in bodies))
        # Plural key array: {"doc_ids": [101]}
        self.assertTrue(any(isinstance(b, dict) and b.get("doc_ids") == [101] for b in bodies))
        # Root array: [{"doc_id": 101, "format": "pdf"}]
        self.assertTrue(any(isinstance(b, list) and b[0].get("doc_id") == 101 for b in bodies))

    def test_search_witness_in_data(self):
        complex_data = {
            "status": "success",
            "results": [
                {"item_id": 99, "name": "other"},
                {"item_id": 101, "name": "alice_secret"},
            ]
        }
        self.assertTrue(search_witness_in_data(complex_data, 101))
        self.assertTrue(search_witness_in_data(complex_data, "101"))
        self.assertFalse(search_witness_in_data(complex_data, "999"))

    def test_batch_bypass_genuine_vulnerability(self):
        base_url = f"http://127.0.0.1:{self.port}/api/docs/101"
        res = test_batch_bypass(
            base_url=base_url,
            id_a="101",
            id_b="102",
            bearer_a="alice",
            bearer_b="bob",
            timeout=5,
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "BATCH_IDOR_CONFIRMED")
        self.assertIn("ids[]", res["winning_permutation"]["url"])
        self.assertTrue(res["tested_permutations_count"] >= 1)

    def test_batch_bypass_post_json_body_vulnerability(self):
        """Critic Rule 33: Verify POST batch IDOR is confirmed using JSON body permutations."""
        base_url = f"http://127.0.0.1:{self.port}/api/docs/retrieve"
        body = {"doc_id": 101}
        res = test_batch_bypass(
            base_url=base_url,
            id_a="101",
            id_b="102",
            bearer_a="alice",
            bearer_b="bob",
            method="POST",
            body=body,
            timeout=5,
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "BATCH_IDOR_CONFIRMED")
        self.assertIn("alpha_classified_data", res["leaked_data_snippet"])

    def test_batch_bypass_with_anti_csrf(self):
        """Verify mutating batch request passes Anti-CSRF token and detects vulnerability."""
        base_url = f"http://127.0.0.1:{self.port}/api/docs/mutate"
        body = {"doc_id": 101}
        res = test_batch_bypass(
            base_url=base_url,
            id_a="101",
            id_b="102",
            bearer_a="alice",
            bearer_b="bob",
            method="POST",
            body=body,
            csrf_token_a="valid_csrf_token_xyz",
            csrf_token_b="valid_csrf_token_xyz",
            timeout=5,
        )
        self.assertTrue(res["survives"])
        self.assertEqual(res["verdict"], "BATCH_IDOR_CONFIRMED")

    def test_batch_bypass_csrf_blocked_error(self):
        """When CSRF is missing on protected endpoint, flags BLOCKED_CSRF_REJECTED."""
        base_url = f"http://127.0.0.1:{self.port}/api/docs/mutate"
        body = {"doc_id": 101}
        res = test_batch_bypass(
            base_url=base_url,
            id_a="101",
            id_b="102",
            bearer_a="alice",
            bearer_b="bob",
            method="POST",
            body=body,
            csrf_token_a=None,
            csrf_token_b=None,
            timeout=5,
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "BLOCKED_CSRF_REJECTED")

    def test_batch_bypass_secure_endpoint(self):
        base_url = f"http://127.0.0.1:{self.port}/api/secure/101"
        res = test_batch_bypass(
            base_url=base_url,
            id_a="101",
            id_b="102",
            bearer_a="alice",
            bearer_b="bob",
            timeout=5,
        )
        self.assertFalse(res["survives"])
        self.assertEqual(res["verdict"], "EXPECTED_DENY_CRITIC_33_VERIFIED")

    def test_cli_body_and_output(self):
        """Verify CLI execution with --body and --output arguments."""
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as of:
            out_path = of.name

        try:
            cmd = [
                sys.executable,
                str(_repo_dir / "scripts" / "batch_probe.py"),
                "--url", f"http://127.0.0.1:{self.port}/api/docs/retrieve",
                "--id-a", "101",
                "--id-b", "102",
                "--method", "POST",
                "--body", '{"doc_id": 101}',
                "--bearer-a", "alice",
                "--bearer-b", "bob",
                "--output", out_path,
                "--no-throttle",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            # Returns 100 on vulnerability confirmed
            self.assertEqual(proc.returncode, 100)
            self.assertTrue(os.path.exists(out_path))

            with open(out_path, "r") as f:
                data = json.load(f)
            self.assertTrue(data["survives"])
            self.assertEqual(data["verdict"], "BATCH_IDOR_CONFIRMED")
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


if __name__ == "__main__":
    unittest.main()
