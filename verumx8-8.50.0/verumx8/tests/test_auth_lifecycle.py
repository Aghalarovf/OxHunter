#!/usr/bin/env python3
"""Comprehensive unit test suite for scripts/auth-lifecycle.py.
Validates defenses against HTTP redirect traps, SPA fallback soft-200s,
OAuth 2.0 RFC 6749 refresh token replay detection, and BFLA state verification.
"""
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from pathlib import Path

_repo_dir = Path(__file__).parent.parent.resolve()
sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

auth_lifecycle = load("auth_lifecycle", "auth-lifecycle.py")
test_stale_session = auth_lifecycle.test_stale_session
test_refresh_token_replay = auth_lifecycle.test_refresh_token_replay
test_member_promotion = auth_lifecycle.test_member_promotion
test_feature_flags = auth_lifecycle.test_feature_flags


class MockAuthServerHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        auth_hdr = self.headers.get("Authorization", "")
        cookie_hdr = self.headers.get("Cookie", "")

        # 1. Stale session redirect defense: Secure server redirects expired session to /login
        if path == "/api/stale_redirect":
            if "sid-revoked" in cookie_hdr or "sid-revoked" in auth_hdr:
                self.send_response(302)
                self.send_header("Location", "/auth/login?reason=session_expired")
                self.end_headers()
            else:
                self.send_response(401)
                self.end_headers()
            return

        # 2. Stale session 401/403 rejection
        if path == "/api/stale_reject":
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "Unauthorized", "message": "Token expired"}')
            return

        # 3. Stale session soft-200 application error
        if path == "/api/stale_soft_200_error":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"success": false, "error": "session_expired", "status": "unauthorized"}')
            return

        # 4. Stale session SPA HTML fallback shell (returns index.html to all requests)
        if path == "/api/stale_spa_html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'<!DOCTYPE html><html><head><title>App Shell</title></head><body><div id="root"></div></body></html>')
            return

        # 5. Genuine Stale Session Accepted: Server accepts expired token and leaks private user profile!
        if path == "/api/stale_vuln":
            if not auth_hdr and not cookie_hdr:
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"id": "usr_alice", "name": "Alice Admin", "email": "alice@corp.test", "role": "admin"}')
            return

        # 6. Readback URL for Member Promotion
        if path == "/api/workspaces/1/members/bob":
            role = getattr(self.server, "bob_role", "member")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": "bob", "role": role}).encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        # Refresh Replay Baseline Failure
        if path == "/oauth/refresh_fail":
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "invalid_grant", "error_description": "Unknown refresh token"}')
            return

        # Refresh Replay Expected Rotation (Attempt 1 succeeds, Attempt 2 fails)
        if path == "/oauth/refresh_rotated":
            times_used = getattr(self.server, "refresh_rotated_count", 0)
            times_used += 1
            self.server.refresh_rotated_count = times_used
            if times_used == 1:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"access_token": "atk_fresh_123", "token_type": "bearer", "expires_in": 3600}')
            else:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "invalid_grant", "error_description": "Refresh token already consumed"}')
            return

        # Refresh Replay Vulnerable: Allows token reuse without rotation!
        if path == "/oauth/refresh_replay_vuln":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"access_token": "atk_replayed_token", "token_type": "bearer", "expires_in": 3600}')
            return

        self.send_response(404)
        self.end_headers()

    def do_PATCH(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        # Member Promotion BFLA Confirmed with Readback
        if path == "/api/workspaces/1/members/bob":
            try:
                data = json.loads(body)
            except Exception:
                data = {}
            new_role = data.get("role", "member")
            self.server.bob_role = new_role
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": "bob", "role": new_role, "status": "updated"}).encode("utf-8"))
            return

        # Member Promotion Denied
        if path == "/api/workspaces/1/members/denied":
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "Forbidden", "message": "Only workspace owners can alter roles"}')
            return

        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        # Feature Flags BFLA
        if path == "/api/admin/feature-flags":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"beta_features": true, "enabled": true, "success": true}')
            return

        self.send_response(404)
        self.end_headers()


class TestAuthLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockAuthServerHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.bob_role = "member"
        self.server.refresh_rotated_count = 0

    def test_01_stale_session_redirect_defense(self):
        """Critic Rules 13 & 16: HTTP 302 redirect to login page MUST NOT be marked vulnerable!"""
        url = f"{self.base_url}/api/stale_redirect"
        res = test_stale_session(url, stale_token="sid-revoked-token")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "EXPECTED_DENY_REDIRECT_TO_LOGIN")
        self.assertEqual(res["status"], 302)
        self.assertIn("/auth/login", res["location"])

    def test_02_stale_session_401_rejected(self):
        """Proper 401 Unauthorized status is classified as EXPECTED_DENY_STATUS_REJECTED."""
        url = f"{self.base_url}/api/stale_reject"
        res = test_stale_session(url, stale_token="sid-revoked-token")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "EXPECTED_DENY_STATUS_REJECTED")
        self.assertEqual(res["status"], 401)

    def test_03_stale_session_soft_200_app_error(self):
        """Soft-200 containing JSON error is refuted via check_app_error."""
        url = f"{self.base_url}/api/stale_soft_200_error"
        res = test_stale_session(url, stale_token="sid-revoked-token")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "REFUTED_APP_ERROR")

    def test_04_stale_session_spa_html_defense(self):
        """Critic Rule 31: SPA HTML shell returning 200 on unauthenticated baseline is refuted."""
        url = f"{self.base_url}/api/stale_spa_html"
        res = test_stale_session(url, stale_token="sid-revoked-token")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "REFUTED_PUBLIC_OR_SPA_FALLBACK")

    def test_05_stale_session_confirmed_vulnerability(self):
        """Genuine Stale Session Accepted: Server leaks active user data to revoked token."""
        url = f"{self.base_url}/api/stale_vuln"
        res = test_stale_session(url, stale_token="sid-revoked-token")
        self.assertTrue(res["vulnerable"])
        self.assertEqual(res["verdict"], "STALE_SESSION_ACCEPTED_CONFIRMED")
        self.assertIn("usr_alice", res["body_snippet"])

    def test_06_stale_session_bearer_support(self):
        """Ensure Authorization: Bearer token is properly passed and confirmed."""
        url = f"{self.base_url}/api/stale_vuln"
        res = test_stale_session(url, bearer="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.dummy")
        self.assertTrue(res["vulnerable"])
        self.assertEqual(res["verdict"], "STALE_SESSION_ACCEPTED_CONFIRMED")

    def test_07_refresh_token_replay_baseline_failed(self):
        """If baseline refresh attempt 1 fails, replay cannot be verified."""
        url = f"{self.base_url}/oauth/refresh_fail"
        res = test_refresh_token_replay(url, refresh_token="invalid_rt_token")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "BASELINE_REFRESH_FAILED")
        self.assertEqual(res["attempt_1_status"], 400)

    def test_08_refresh_token_replay_expected_rotation(self):
        """Proper OAuth 2.0 RFC 6749 rotation: Attempt 1 succeeds, Attempt 2 is denied."""
        url = f"{self.base_url}/oauth/refresh_rotated"
        res = test_refresh_token_replay(url, refresh_token="valid_rt_token")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "EXPECTED_ROTATION_ENFORCED")
        self.assertEqual(res["attempt_1_status"], 200)
        self.assertEqual(res["attempt_2_status"], 400)

    def test_09_refresh_token_replay_confirmed_vulnerability(self):
        """RFC 6749 Rotation Failure: Attempt 1 AND Attempt 2 both succeed with access_token."""
        url = f"{self.base_url}/oauth/refresh_replay_vuln"
        res = test_refresh_token_replay(url, refresh_token="valid_rt_token")
        self.assertTrue(res["vulnerable"])
        self.assertEqual(res["verdict"], "REFRESH_TOKEN_REPLAY_CONFIRMED")
        self.assertEqual(res["attempt_1_status"], 200)
        self.assertEqual(res["attempt_2_status"], 200)

    def test_10_member_promotion_bfla_confirmed_readback(self):
        """BFLA Member Promotion confirmed with A-B-A readback differential verification."""
        mutate_url = f"{self.base_url}/api/workspaces/1/members/bob"
        readback_url = mutate_url
        res = test_member_promotion(
            member_url=mutate_url,
            cookie="session=member_alice",
            target_role="owner",
            readback_url=readback_url,
        )
        self.assertTrue(res["vulnerable"])
        self.assertEqual(res["verdict"], "BFLA_PROMOTION_CONFIRMED")
        self.assertTrue(res["readback_verified"])

    def test_11_member_promotion_bfla_expected_deny(self):
        """Server returns 403 Forbidden on unauthorized role escalation."""
        mutate_url = f"{self.base_url}/api/workspaces/1/members/denied"
        res = test_member_promotion(
            member_url=mutate_url,
            cookie="session=member_alice",
            target_role="owner",
        )
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["verdict"], "EXPECTED_DENY_ENFORCED")

    def test_12_feature_flags_bfla_confirmed(self):
        """BFLA Feature Flags confirmed when low-privileged role alters settings."""
        url = f"{self.base_url}/api/admin/feature-flags"
        res = test_feature_flags(
            flags_url=url,
            cookie="session=member_alice",
        )
        self.assertTrue(res["vulnerable"])
        self.assertEqual(res["verdict"], "FEATURE_FLAGS_BFLA_CONFIRMED")

    def test_13_cli_execution_and_output(self):
        """CLI execution running all tests generates structured JSON output file."""
        out_file = "/tmp/test_auth_lifecycle_out.json"
        if os.path.exists(out_file):
            os.remove(out_file)

        cmd = [
            sys.executable,
            str(_repo_dir / "scripts" / "auth-lifecycle.py"),
            "--test", "all",
            "--url", f"{self.base_url}/api/stale_redirect",
            "--token", "sid-revoked",
            "--cookie", "sid-revoked",
            "--output", out_file,
            "--no-throttle",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"CLI stderr: {proc.stderr}")
        self.assertTrue(os.path.exists(out_file))

        with open(out_file, "r") as f:
            data = json.load(f)
        self.assertIsInstance(data, list)
        self.assertGreaterEqual(len(data), 1)
        stale_res = next((r for r in data if r.get("test") == "stale_session_accepted"), None)
        self.assertIsNotNone(stale_res)
        self.assertEqual(stale_res["verdict"], "EXPECTED_DENY_REDIRECT_TO_LOGIN")


if __name__ == "__main__":
    unittest.main()
