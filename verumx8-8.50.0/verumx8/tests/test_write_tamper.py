#!/usr/bin/env python3
"""Comprehensive unittest suite for scripts/write-tamper.py and integration with scripts/report-gen.py."""
import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import shutil
import threading
import time
import unittest
from pathlib import Path

# Workspace directory
_repo_dir = Path(__file__).parent.parent.resolve()
sys.path.insert(0, str(_repo_dir / "scripts"))

class MockHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        auth = self.headers.get("Authorization", "")

        if self.path == "/api/user/me":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["user_me"]).encode())
            return

        if self.path == "/api/echo_me":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["echo_me"]).encode())
            return

        if self.path == "/api/nested_user/me":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"data": {"user": self.server.db["nested_user"]}}).encode())
            return

        if self.path == "/api/documents/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["doc_101"]).encode())
            return

        if self.path == "/api/documents/102":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["doc_102"]).encode())
            return

        if self.path == "/api/noop/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["noop_101"]).encode())
            return

        if self.path == "/api/noop/102":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": "102"}).encode())
            return

        if self.path == "/api/nested_docs/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"data": {"document": self.server.db["nested_doc_101"]}}).encode())
            return

        if self.path == "/api/nested_docs/102":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"data": {"document": {"id": "102"}}}).encode())
            return

        if self.path == "/api/strict_schema/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["strict_101"]).encode())
            return

        if self.path == "/api/strict_schema/102":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": "102", "custom_key": "custom_val"}).encode())
            return

        if self.path == "/api/dead_session_b/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": "101", "name": "alice"}).encode())
            return

        self.send_response(404)
        self.end_headers()

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode()) if length else {}

        if self.path == "/api/user/me":
            self.server.db["user_me"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["user_me"]).encode())
            return

        if self.path == "/api/echo_me":
            resp = dict(self.server.db["echo_me"])
            resp.update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode())
            return

        if self.path == "/api/nested_user/me":
            self.server.db["nested_user"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"data": {"user": self.server.db["nested_user"]}}).encode())
            return

        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        cookie = self.headers.get("Cookie", "")
        auth = self.headers.get("Authorization", "")
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode()) if length else {}

        if self.path == "/api/documents/101":
            if not cookie and not auth:
                self.send_response(401)
                self.end_headers()
                return
            self.server.db["doc_101"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["doc_101"]).encode())
            return

        if self.path == "/api/documents/102":
            if not cookie and not auth:
                self.send_response(401)
                self.end_headers()
                return
            self.server.db["doc_102"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["doc_102"]).encode())
            return

        if self.path == "/api/noop/101":
            if not cookie and not auth:
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "accepted_but_noop"}).encode())
            return

        if self.path == "/api/noop/102":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok"}).encode())
            return

        if self.path == "/api/nested_docs/101":
            if not cookie and not auth:
                self.send_response(401)
                self.end_headers()
                return
            self.server.db["nested_doc_101"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"data": {"document": self.server.db["nested_doc_101"]}}).encode())
            return

        if self.path == "/api/nested_docs/102":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok"}).encode())
            return

        if self.path == "/api/strict_schema/101":
            if not cookie and not auth:
                self.send_response(401)
                self.end_headers()
                return
            if body.get("custom_key") != "custom_val":
                self.send_response(422)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Schema requires custom_key: custom_val"}).encode())
                return
            self.server.db["strict_101"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.server.db["strict_101"]).encode())
            return

        if self.path == "/api/strict_schema/102":
            if body.get("custom_key") != "custom_val":
                self.send_response(422)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok"}).encode())
            return

        if self.path == "/api/dead_session_b/102":
            self.send_response(401)
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()


class TestWriteTamper(unittest.TestCase):
    def setUp(self):
        self.server.db = {
            "user_me": {"user_id": "101", "name": "Alice", "role": "member", "plan": "free"},
            "echo_me": {"user_id": "101", "name": "Bob", "role": "member"},
            "nested_user": {"user_id": "101", "name": "Alice", "role": "member"},
            "doc_101": {"id": "101", "owner": "alice", "title": "Original Doc", "secret": "alice_secret"},
            "doc_102": {"id": "102", "owner": "bob", "title": "Bob Doc", "secret": "bob_secret"},
            "noop_101": {"id": "101", "owner": "alice", "title": "Immutable Doc"},
            "nested_doc_101": {"id": "101", "owner": "alice", "title": "Original Nested Doc"},
            "strict_101": {"id": "101", "custom_key": "custom_val", "status": "pending"},
        }
        self.proof_dir = self._proof_dir

    @classmethod
    def setUpClass(cls):
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockHandler)
        cls.port = cls.server.server_address[1]
        cls.server_thread = threading.Thread(target=cls.server.serve_forever)
        cls.server_thread.daemon = True
        cls.server_thread.start()
        time.sleep(0.1)
        cls._proof_dir = tempfile.mkdtemp(prefix="vx8-proof-")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(getattr(cls, "_proof_dir", ""), ignore_errors=True)

    def test_01_mass_assignment_persisted(self):
        """Scenario A: Persisted Mass Assignment detected and verified."""
        proof_path = os.path.join(self.proof_dir, "PROOF-MASS-ASSIGNMENT-PERSISTED.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "mass-assignment",
            "--url", f"http://127.0.0.1:{self.port}/api/user/me",
            "--method", "PATCH",
            "--bearer-a", "token_alice",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        ma_res = data["mass_assignment"]
        self.assertEqual(ma_res["verdict"], "MASS_ASSIGNMENT_PERSISTED")
        self.assertGreater(ma_res["persisted_count"], 0)

    def test_02_mass_assignment_echo_refuted(self):
        """Scenario B: Echo-Only Mass Assignment refuted per Critic Rule 17."""
        proof_path = os.path.join(self.proof_dir, "PROOF-MASS-ASSIGNMENT-ECHO.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "mass-assignment",
            "--url", f"http://127.0.0.1:{self.port}/api/echo_me",
            "--method", "PATCH",
            "--bearer-a", "token_bob",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        ma_res = data["mass_assignment"]
        self.assertEqual(ma_res["verdict"], "CLEAN_OR_REFUTED")
        echoed_refuted = [f for f in ma_res["findings"] if f["verdict"] == "ECHO_ONLY_REFUTED"]
        self.assertGreater(len(echoed_refuted), 0)

    def test_03_mass_assignment_nested_json(self):
        """Mass Assignment with nested JSON response correctly verified via find_key_in_nested."""
        proof_path = os.path.join(self.proof_dir, "PROOF-MASS-ASSIGNMENT-NESTED.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "mass-assignment",
            "--url", f"http://127.0.0.1:{self.port}/api/nested_user/me",
            "--method", "PATCH",
            "--bearer-a", "token_alice",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        ma_res = data["mass_assignment"]
        self.assertEqual(ma_res["verdict"], "MASS_ASSIGNMENT_PERSISTED")
        self.assertGreater(ma_res["persisted_count"], 0)

    def test_04_write_idor_survives(self):
        """Scenario C: Genuine Write-IDOR confirmed with Actor B self-baseline and A-B-A readback."""
        proof_path = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-SURVIVES.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/documents/{{id}}",
            "--method", "PUT",
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        wi_res = data["write_idor"]
        self.assertEqual(wi_res["verdict"], "WRITE_IDOR_CONFIRMED")
        self.assertTrue(wi_res["survives"])

    def test_05_write_idor_status_only_refuted(self):
        """Scenario D: Status-Only 200 without state mutation refuted per Critic Rules 13 & 16."""
        proof_path = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-STATUS-ONLY.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/noop/{{id}}",
            "--method", "PUT",
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        wi_res = data["write_idor"]
        self.assertEqual(wi_res["verdict"], "STATUS_ONLY_REJECTED")
        self.assertFalse(wi_res["survives"])

    def test_06_write_idor_with_custom_body(self):
        """CLI --body passed into Write-IDOR preserves strict JSON schema and confirms IDOR."""
        proof_path = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-BODY.json")
        custom_body = json.dumps({"custom_key": "custom_val", "status": "tampered"})
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/strict_schema/{{id}}",
            "--method", "PUT",
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--body", custom_body,
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        wi_res = data["write_idor"]
        self.assertEqual(wi_res["verdict"], "WRITE_IDOR_CONFIRMED")
        self.assertTrue(wi_res["survives"])

    def test_07_write_idor_nested_json_readback(self):
        """Write-IDOR readback correctly detects alteration in nested JSON structure."""
        proof_path = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-NESTED.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/nested_docs/{{id}}",
            "--method", "PUT",
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        wi_res = data["write_idor"]
        self.assertEqual(wi_res["verdict"], "WRITE_IDOR_CONFIRMED")
        self.assertTrue(wi_res["survives"])

    def test_08_write_idor_user_id_url_template(self):
        """URL templates using {user_id} are properly substituted."""
        proof_path = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-TEMPLATE.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/documents/{{user_id}}",
            "--method", "PUT",
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        wi_res = data["write_idor"]
        self.assertEqual(wi_res["verdict"], "WRITE_IDOR_CONFIRMED")

    def test_09_write_idor_dead_session_actor_b(self):
        """Critic Rules 2 & 35: Actor B receives 401 on own object -> REFUTED_DEAD_SESSION."""
        proof_path = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-DEAD-SESSION.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/dead_session_b/{{id}}",
            "--method", "PUT",
            "--id-a", "101",
            "--id-b", "102",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--output", proof_path,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}\n{res.stdout}")
        with open(proof_path, "r") as f:
            data = json.load(f)
        wi_res = data["write_idor"]
        self.assertEqual(wi_res["verdict"], "REFUTED_DEAD_SESSION")
        self.assertFalse(wi_res["survives"])

    def test_10_report_gen_integration(self):
        """Integration with scripts/report-gen.py from Write-Tamper evidence."""
        proof_ma = os.path.join(self.proof_dir, "PROOF-MASS-ASSIGNMENT-PERSISTED.json")
        proof_wi = os.path.join(self.proof_dir, "PROOF-WRITE-IDOR-SURVIVES.json")
        cmd_ma = [
            sys.executable, "scripts/report-gen.py",
            "--from-json", proof_ma,
            "--output-dir", self.proof_dir,
        ]
        res_ma = subprocess.run(cmd_ma, capture_output=True, text=True)
        self.assertEqual(res_ma.returncode, 0, f"Report gen MA failed: {res_ma.stderr}")

        cmd_wi = [
            sys.executable, "scripts/report-gen.py",
            "--from-json", proof_wi,
            "--output-dir", self.proof_dir,
        ]
        res_wi = subprocess.run(cmd_wi, capture_output=True, text=True)
        self.assertEqual(res_wi.returncode, 0, f"Report gen WI failed: {res_wi.stderr}")


if __name__ == "__main__":
    unittest.main()

