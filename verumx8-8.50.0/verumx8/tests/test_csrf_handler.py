#!/usr/bin/env python3
"""Comprehensive test suite for VerumX8 Anti-CSRF Harvester & Nonce Drift Handler.
Tests extraction, error signature classification, pre-flight harvesting, and end-to-end integration
with scripts/write-tamper.py and scripts/auth-watchdog.py.
"""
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
import urllib.request
from pathlib import Path

# Add scripts directory to sys.path
_scripts_dir = str(Path(__file__).parent.parent / "scripts")
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

from csrf_handler import (
    is_csrf_error,
    extract_csrf_from_html,
    extract_csrf_from_cookies,
    extract_csrf_from_headers,
    harvest_csrf_token,
    inject_csrf_tokens,
)
import importlib.util
watchdog_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "auth-watchdog.py"))
spec_wd = importlib.util.spec_from_file_location("auth_watchdog", watchdog_path)
auth_watchdog = importlib.util.module_from_spec(spec_wd)
spec_wd.loader.exec_module(auth_watchdog)


class TestCSRFExtractionAndSignatures(unittest.TestCase):
    def test_extract_csrf_from_html_meta(self):
        html1 = '<!DOCTYPE html><html><head><meta name="csrf-token" content="tok_meta_abc123"></head><body></body></html>'
        res1 = extract_csrf_from_html(html1)
        self.assertIsNotNone(res1)
        self.assertEqual(res1["token"], "tok_meta_abc123")
        self.assertEqual(res1["source"], "html_meta")

        # Reversed attribute order
        html2 = '<meta content="tok_meta_reversed" name="csrf-token">'
        res2 = extract_csrf_from_html(html2)
        self.assertIsNotNone(res2)
        self.assertEqual(res2["token"], "tok_meta_reversed")

        # Spring _csrf meta tag
        html3 = '<meta name="_csrf" content="spring_token_999">'
        res3 = extract_csrf_from_html(html3)
        self.assertIsNotNone(res3)
        self.assertEqual(res3["token"], "spring_token_999")

    def test_extract_csrf_from_html_hidden_inputs(self):
        # Django
        html_django = '<form><input type="hidden" name="csrfmiddlewaretoken" value="django_secret_val"></form>'
        res_django = extract_csrf_from_html(html_django)
        self.assertIsNotNone(res_django)
        self.assertEqual(res_django["token"], "django_secret_val")
        self.assertEqual(res_django["source"], "html_input")

        # Laravel
        html_laravel = '<form><input type="hidden" name="_token" value="laravel_secret_val"></form>'
        res_laravel = extract_csrf_from_html(html_laravel)
        self.assertIsNotNone(res_laravel)
        self.assertEqual(res_laravel["token"], "laravel_secret_val")

        # ASP.NET
        html_asp = '<input type="hidden" name="__RequestVerificationToken" value="aspnet_verification_val">'
        res_asp = extract_csrf_from_html(html_asp)
        self.assertIsNotNone(res_asp)
        self.assertEqual(res_asp["token"], "aspnet_verification_val")

    def test_extract_csrf_from_cookies(self):
        cookie_str = "session=user_session_abc; csrftoken=django_csrf_cookie_val; path=/"
        res = extract_csrf_from_cookies(cookie_str)
        self.assertIsNotNone(res)
        self.assertEqual(res["token"], "django_csrf_cookie_val")
        self.assertEqual(res["header"], "X-CSRF-Token")

        cookie_xsrf = "XSRF-TOKEN=angular_xsrf_token%3D; other=val"
        res_xsrf = extract_csrf_from_cookies(cookie_xsrf)
        self.assertIsNotNone(res_xsrf)
        self.assertEqual(res_xsrf["token"], "angular_xsrf_token=")
        self.assertEqual(res_xsrf["header"], "X-XSRF-Token")

    def test_extract_csrf_from_comma_folded_cookies(self):
        folded_sc = "session=user_session_abc; Path=/, XSRF-TOKEN=folded_token_123; Path=/; SameSite=Lax"
        res = extract_csrf_from_cookies(folded_sc)
        self.assertIsNotNone(res)
        self.assertEqual(res["token"], "folded_token_123")
        self.assertEqual(res["header"], "X-XSRF-Token")

        # Flag preceding comma
        flag_sc = "session=user_session_abc; Path=/; HttpOnly, _csrf=csrf_secret_999; Secure"
        res2 = extract_csrf_from_cookies(flag_sc)
        self.assertIsNotNone(res2)
        self.assertEqual(res2["token"], "csrf_secret_999")

    def test_extract_csrf_from_headers(self):
        headers = {
            "Content-Type": "application/json",
            "X-CSRF-Token": "header_csrf_token_xyz",
        }
        res = extract_csrf_from_headers(headers)
        self.assertIsNotNone(res)
        self.assertEqual(res["token"], "header_csrf_token_xyz")

        # From Set-Cookie header
        headers_sc = {
            "Set-Cookie": "csrftoken=harvested_from_set_cookie; Path=/; HttpOnly",
        }
        res_sc = extract_csrf_from_headers(headers_sc)
        self.assertIsNotNone(res_sc)
        self.assertEqual(res_sc["token"], "harvested_from_set_cookie")

    def test_is_csrf_error_classification(self):
        # Laravel 419 Page Expired
        self.assertTrue(is_csrf_error(419, "Page Expired"))
        self.assertTrue(is_csrf_error(419, {"message": "CSRF token mismatch"}))

        # Django 403
        self.assertTrue(is_csrf_error(403, "Forbidden: CSRF verification failed. Request aborted."))
        self.assertTrue(is_csrf_error(403, "Forbidden (CSRF cookie not set.)"))

        # Rails 403 / 422
        self.assertTrue(is_csrf_error(422, "ActionController::InvalidAuthenticityToken"))
        self.assertTrue(is_csrf_error(403, "Invalid Authenticity Token"))

        # Spring Security 403
        self.assertTrue(is_csrf_error(403, {"error": "Invalid CSRF Token"}))

        # Express csurf 403
        self.assertTrue(is_csrf_error(403, "EBADCSRFTOKEN: invalid csrf token"))

        # Legitimate Authorization Denial (NOT CSRF)
        self.assertFalse(is_csrf_error(403, "Forbidden: Actor does not have permission to view tenant resource"))
        self.assertFalse(is_csrf_error(403, {"error": "Access Denied: Admin role required"}))
        self.assertFalse(is_csrf_error(401, "Unauthorized"))
        self.assertFalse(is_csrf_error(404, "Not Found"))
        self.assertFalse(is_csrf_error(200, "OK"))

    def test_inject_csrf_tokens(self):
        base_headers = {"Accept": "application/json"}
        base_body = {"name": "Alice", "role": "member"}

        hdrs, body = inject_csrf_tokens(base_headers, base_body, "my_fresh_token")
        self.assertEqual(hdrs["X-CSRF-Token"], "my_fresh_token")
        self.assertEqual(hdrs["X-XSRF-Token"], "my_fresh_token")
        self.assertEqual(body["_token"], "my_fresh_token")
        self.assertEqual(body["name"], "Alice")


class TestCSRFWatchdogSync(unittest.TestCase):
    def test_watchdog_stores_and_exports_csrf(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            storage_file = tmp.name

        try:
            store = auth_watchdog.SessionStore(filepath=storage_file)
            store.update_actor("a", token="tok_a", cookie="ck_a", csrf="csrf_token_alice_123")
            store.update_actor("b", token="tok_b", cookie="ck_b", csrf="csrf_token_bob_456")

            a = store.get_actor("a")
            b = store.get_actor("b")
            self.assertEqual(a["csrf"], "csrf_token_alice_123")
            self.assertEqual(b["csrf"], "csrf_token_bob_456")

            # Start local watchdog server to test /sync and /session endpoints
            socketserver.TCPServer.allow_reuse_address = True
            server = socketserver.TCPServer(("127.0.0.1", 0), auth_watchdog.make_watchdog_handler(store, {}))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            time.sleep(0.1)

            # Test /sync with CSRF
            sync_payload = {
                "actor": "a",
                "bearer": "tok_a_refreshed",
                "cookies": "ck_a_refreshed",
                "csrf": "csrf_a_synced_from_ext",
                "domain": "test.local"
            }
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/sync",
                data=json.dumps(sync_payload).encode(),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                data = json.loads(resp.read().decode())
                self.assertTrue(data.get("ok"))

            # Test /session retrieval
            req_sess = urllib.request.Request(f"http://127.0.0.1:{port}/session?actor=a")
            with urllib.request.urlopen(req_sess, timeout=2.0) as resp:
                sess = json.loads(resp.read().decode())
                self.assertEqual(sess["csrf"], "csrf_a_synced_from_ext")

            # Test /env export text
            req_env = urllib.request.Request(f"http://127.0.0.1:{port}/env")
            with urllib.request.urlopen(req_env, timeout=2.0) as resp:
                env_txt = resp.read().decode()
                self.assertIn('export CSRF_A="csrf_a_synced_from_ext"', env_txt)
                self.assertIn('export CSRF_B="csrf_token_bob_456"', env_txt)

            server.shutdown()
            server.server_close()
        finally:
            if os.path.isfile(storage_file):
                os.remove(storage_file)


class MockFrameworkServer(http.server.BaseHTTPRequestHandler):
    """Simulates a modern framework (Django/Laravel) with strict CSRF protection."""
    EXPECTED_CSRF = "secret_csrf_token_live_999"
    db = {
        "user_101": {"id": "101", "name": "Alice", "role": "member", "plan": "basic"},
        "doc_101": {"id": "101", "owner": "alice", "title": "Secret Document"},
    }

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        # Provide pre-flight CSRF in HTML and Set-Cookie
        if self.path in {"/preflight", "/login", "/"}:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", f"csrftoken={self.EXPECTED_CSRF}; Path=/")
            self.end_headers()
            html = f'<html><head><meta name="csrf-token" content="{self.EXPECTED_CSRF}"></head><body>Ready</body></html>'
            self.wfile.write(html.encode())
            return

        if self.path == "/api/user/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"csrftoken={self.EXPECTED_CSRF}; Path=/")
            self.end_headers()
            self.wfile.write(json.dumps(self.db["user_101"]).encode())
            return

        if self.path == "/api/docs/101":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"csrftoken={self.EXPECTED_CSRF}; Path=/")
            self.end_headers()
            self.wfile.write(json.dumps(self.db["doc_101"]).encode())
            return

        self.send_response(404)
        self.end_headers()

    def _check_csrf(self) -> bool:
        csrf_hdr = (
            self.headers.get("X-CSRF-Token")
            or self.headers.get("X-XSRF-Token")
            or self.headers.get("X-CSRFToken")
        )
        if csrf_hdr == self.EXPECTED_CSRF:
            return True

        # Check body _token if JSON
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 0:
                body = json.loads(self.rfile.read(length).decode())
                # put back stream is not trivial, but we can verify if token in body
                if body.get("_token") == self.EXPECTED_CSRF:
                    self._cached_body = body
                    return True
                self._cached_body = body
        except Exception:
            pass
        return False

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode() if length > 0 else "{}"
        try:
            body = json.loads(raw)
        except Exception:
            body = {}

        csrf_hdr = self.headers.get("X-CSRF-Token") or self.headers.get("X-XSRF-Token")
        if csrf_hdr != self.EXPECTED_CSRF and body.get("_token") != self.EXPECTED_CSRF:
            # Rejection from CSRF middleware (Laravel 419 or Django 403)
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "CSRF verification failed. Request aborted."}')
            return

        if self.path == "/api/user/101":
            # Vulnerable to Mass Assignment when CSRF check passes
            self.db["user_101"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.db["user_101"]).encode())
            return

        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode() if length > 0 else "{}"
        try:
            body = json.loads(raw)
        except Exception:
            body = {}

        csrf_hdr = self.headers.get("X-CSRF-Token") or self.headers.get("X-XSRF-Token")
        if csrf_hdr != self.EXPECTED_CSRF and body.get("_token") != self.EXPECTED_CSRF:
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "CSRF verification failed. Request aborted."}')
            return

        if self.path == "/api/docs/101":
            # Vulnerable Write-IDOR when CSRF check passes
            self.db["doc_101"].update(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(self.db["doc_101"]).encode())
            return

        self.send_response(404)
        self.end_headers()


class TestWriteTamperCSRFIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockFrameworkServer)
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

    def test_harvest_csrf_token_live(self):
        target_url = f"http://127.0.0.1:{self.port}/api/user/101"
        res = harvest_csrf_token(target_url=target_url)
        self.assertEqual(res.get("token"), MockFrameworkServer.EXPECTED_CSRF)

    def test_write_tamper_mass_assignment_with_auto_csrf(self):
        """Tests that write-tamper.py automatically harvests CSRF token, avoids 403 CSRF false negative,
        and cleanly detects genuine Mass Assignment with Critic Rule 17 state readback!
        """
        output_file = os.path.join(self.proof_dir, "PROOF-MA-CSRF-AUTO.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "mass-assignment",
            "--url", f"http://127.0.0.1:{self.port}/api/user/101",
            "--method", "PATCH",
            "--bearer-a", "token_alice",
            "--output", output_file,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"write-tamper failed: {res.stderr}\n{res.stdout}")

        with open(output_file, "r") as f:
            data = json.load(f)

        ma = data["mass_assignment"]
        self.assertEqual(ma["verdict"], "MASS_ASSIGNMENT_PERSISTED")
        self.assertTrue(ma["survives"])
        self.assertGreater(ma["persisted_count"], 0)

    def test_write_tamper_blocked_csrf_classification(self):
        """Tests that when CSRF harvest is disabled, write-tamper flags the mutation as BLOCKED_CSRF_REJECTED
        instead of FALSE NEGATIVE 'PROPERLY_DENIED'.
        """
        output_file = os.path.join(self.proof_dir, "PROOF-MA-CSRF-BLOCKED.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "mass-assignment",
            "--url", f"http://127.0.0.1:{self.port}/api/user/101",
            "--method", "PATCH",
            "--bearer-a", "token_alice",
            "--no-csrf-harvest",
            "--output", output_file,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"write-tamper failed: {res.stderr}\n{res.stdout}")

        with open(output_file, "r") as f:
            data = json.load(f)

        ma = data["mass_assignment"]
        csrf_blocks = [f for f in ma["findings"] if f["verdict"] == "BLOCKED_CSRF_REJECTED"]
        self.assertGreater(len(csrf_blocks), 0, "Expected findings marked as BLOCKED_CSRF_REJECTED")

    def test_write_tamper_write_idor_with_auto_csrf(self):
        """Tests that Actor B cross-tenant mutation with auto-harvested CSRF succeeds and confirms Write-IDOR."""
        output_file = os.path.join(self.proof_dir, "PROOF-WI-CSRF-AUTO.json")
        cmd = [
            sys.executable, "scripts/write-tamper.py",
            "--mode", "write-idor",
            "--url", f"http://127.0.0.1:{self.port}/api/docs/{{id}}",
            "--id-a", "101",
            "--id-b", "102",
            "--method", "PUT",
            "--bearer-a", "token_alice",
            "--bearer-b", "token_bob",
            "--output", output_file,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"write-tamper failed: {res.stderr}\n{res.stdout}")

        with open(output_file, "r") as f:
            data = json.load(f)

        wi = data["write_idor"]
        self.assertEqual(wi["verdict"], "WRITE_IDOR_CONFIRMED")
        self.assertTrue(wi["survives"])


if __name__ == "__main__":
    unittest.main()
