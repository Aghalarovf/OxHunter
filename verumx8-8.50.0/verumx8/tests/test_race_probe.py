#!/usr/bin/env python3
"""Comprehensive test suite for scripts/race-probe.py."""

import http.server
import json
import socketserver
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

race_probe = load("race_probe", "race-probe.py")


class MockRaceServer(http.server.BaseHTTPRequestHandler):
    coupon_lock = threading.Lock()
    coupon_redemption_count = 0
    account_balance = 100.0
    csrf_token = "valid_race_csrf_token_xyz"
    arrival_timestamps = []

    @classmethod
    def reset_state(cls):
        cls.coupon_redemption_count = 0
        cls.account_balance = 100.0
        cls.arrival_timestamps = []

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/api/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "balance": MockRaceServer.account_balance,
                "redemptions": MockRaceServer.coupon_redemption_count,
            }).encode("utf-8"))

        elif self.path == "/api/csrf":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-CSRF-Token", MockRaceServer.csrf_token)
            self.end_headers()
            self.wfile.write(json.dumps({"csrf_token": MockRaceServer.csrf_token}).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        MockRaceServer.arrival_timestamps.append(time.time())
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else ""

        if self.path == "/api/redirect-trap":
            self.send_response(302)
            self.send_header("Location", "/api/status")
            self.end_headers()
            self.wfile.write(b'Redirecting to status')
            return

        if self.path == "/api/search-repeatable":
            # Idempotent repeatable search endpoint
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"results": ["item1", "item2"]}')

        elif self.path == "/api/secure-locked-coupon":
            # Secure endpoint: strict mutex prevents race condition
            with MockRaceServer.coupon_lock:
                if MockRaceServer.coupon_redemption_count == 0:
                    MockRaceServer.coupon_redemption_count += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"status": "redeemed", "bonus": 25}')
                else:
                    self.send_response(409)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "Coupon already redeemed"}')

        elif self.path == "/api/vulnerable-leaky-race":
            # Vulnerable endpoint with simulated microsecond race window
            # Checks count, sleeps briefly (simulating DB read/write delay), then increments
            current_count = MockRaceServer.coupon_redemption_count
            if current_count < 2:  # Leaks up to 2 redemptions under concurrency
                time.sleep(0.01)  # Microsecond window
                MockRaceServer.coupon_redemption_count += 1
                MockRaceServer.account_balance += 25.0
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status": "redeemed", "bonus": 25}')
            else:
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Coupon already redeemed"}')

        elif self.path == "/api/csrf-protected-coupon":
            # Mutating action that strictly checks CSRF header
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if csrf_hdr != MockRaceServer.csrf_token:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "CSRF token invalid or missing"}')
                return

            with MockRaceServer.coupon_lock:
                if MockRaceServer.coupon_redemption_count == 0:
                    MockRaceServer.coupon_redemption_count += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"status": "redeemed", "bonus": 25}')
                else:
                    self.send_response(409)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "Already used"}')

        else:
            self.send_response(404)
            self.end_headers()


class TestRaceProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = socketserver.TCPServer(("127.0.0.1", 0), MockRaceServer)
        cls.port = cls.httpd.server_address[1]
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        MockRaceServer.reset_state()

    def test_repeatable_endpoint_not_falsely_reported_as_vulnerable(self):
        """Critic Rule 23: Idempotent/repeatable endpoints returning 200 with 0 conflicts MUST NOT be flagged as vulnerable."""
        url = f"http://127.0.0.1:{self.port}/api/search-repeatable"
        cmd = [
            sys.executable,
            "scripts/race-probe.py",
            "--url", url,
            "--method", "POST",
            "--body", '{"query": "antigravity"}',
            "--concurrency", "6",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertFalse(data["vulnerable"])
        self.assertEqual(data["verdict"], "INCONCLUSIVE_REPEATABLE_ENDPOINT")
        self.assertEqual(data["successful_requests"], 6)
        self.assertEqual(data["conflict_requests"], 0)

    def test_properly_locked_endpoint_returns_expected_defense_locked(self):
        """Critic Rule 23: When exactly 1 succeeds and others conflict, classify as EXPECTED_DEFENSE_LOCKED."""
        url = f"http://127.0.0.1:{self.port}/api/secure-locked-coupon"
        cmd = [
            sys.executable,
            "scripts/race-probe.py",
            "--url", url,
            "--method", "POST",
            "--body", '{"coupon": "ONCE25"}',
            "--concurrency", "6",
            "--max-success", "1",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertFalse(data["vulnerable"])
        self.assertEqual(data["verdict"], "EXPECTED_DEFENSE_LOCKED")
        self.assertEqual(data["successful_requests"], 1)
        self.assertEqual(data["conflict_requests"], 5)

    def test_vulnerable_race_window_detected_via_concurrent_successes_and_conflicts(self):
        """Critic Rule 23: When multiple successes land concurrently while conflicts also occur, classify as CONFIRMED_RACE_CONDITION."""
        url = f"http://127.0.0.1:{self.port}/api/vulnerable-leaky-race"
        cmd = [
            sys.executable,
            "scripts/race-probe.py",
            "--url", url,
            "--method", "POST",
            "--body", '{"coupon": "ONCE25"}',
            "--concurrency", "6",
            "--sync-mode", "last-byte",
            "--max-success", "1",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertTrue(data["vulnerable"])
        self.assertEqual(data["verdict"], "CONFIRMED_RACE_CONDITION")
        self.assertGreater(data["successful_requests"], 1)
        self.assertGreater(data["conflict_requests"], 0)

    def test_state_readback_differential_confirms_race_condition(self):
        """Verify pre-race and post-race status differential detects balance overrun."""
        url = f"http://127.0.0.1:{self.port}/api/vulnerable-leaky-race"
        status_url = f"http://127.0.0.1:{self.port}/api/status"
        cmd = [
            sys.executable,
            "scripts/race-probe.py",
            "--url", url,
            "--method", "POST",
            "--body", '{"coupon": "ONCE25"}',
            "--concurrency", "6",
            "--status-url", status_url,
            "--status-field", "redemptions",
            "--max-success", "1",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertTrue(data["vulnerable"])
        self.assertEqual(data["verdict"], "CONFIRMED_RACE_CONDITION")
        self.assertIn("state_delta", data)
        self.assertEqual(data["state_delta"]["before"], 0)
        self.assertGreater(data["state_delta"]["after"], 1)

    def test_csrf_token_passed_and_accepted(self):
        """Verify explicit CSRF token is injected and prevents 403 Forbidden."""
        url = f"http://127.0.0.1:{self.port}/api/csrf-protected-coupon"
        cmd = [
            sys.executable,
            "scripts/race-probe.py",
            "--url", url,
            "--method", "POST",
            "--body", '{"coupon": "ONCE25"}',
            "--csrf", MockRaceServer.csrf_token,
            "--concurrency", "4",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        # At least one request should succeed because valid CSRF was supplied
        self.assertGreater(data["successful_requests"], 0)

    def test_redirect_not_treated_as_success(self):
        """Verify 301/302 redirects are not followed and not reported as HTTP 200 successes."""
        url = f"http://127.0.0.1:{self.port}/api/redirect-trap"
        cmd = [
            sys.executable,
            "scripts/race-probe.py",
            "--url", url,
            "--method", "POST",
            "--concurrency", "4",
            "--sync-mode", "barrier",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertFalse(data["vulnerable"])
        self.assertEqual(data["successful_requests"], 0)


if __name__ == "__main__":
    unittest.main()
