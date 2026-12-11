#!/usr/bin/env python3
"""Test diff-test.py under rate-limiting and WAF blocking conditions."""

import http.server
import json
import socketserver
import subprocess
import sys
import threading
import time
import unittest


class MockWAFHandler(http.server.BaseHTTPRequestHandler):
    request_count = 0

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        MockWAFHandler.request_count += 1
        if self.path == "/rate-limit-then-ok":
            if MockWAFHandler.request_count == 1:
                # First attempt: 429
                self.send_response(429)
                self.send_header("Retry-After", "0.2")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Too Many Requests"}')
            else:
                # Second attempt: 200 OK
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"user": "alice", "id": 101}')

        elif self.path == "/cloudflare-block":
            # Persistent Cloudflare 403 WAF block
            self.send_response(403)
            self.send_header("Server", "cloudflare")
            self.send_header("CF-Ray", "123456789")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><head><title>Attention Required! | Cloudflare</title></head><body>error code: 1015 You are being rate limited</body></html>")
        else:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')


class TestDiffThrottle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = socketserver.TCPServer(("127.0.0.1", 0), MockWAFHandler)
        cls.port = cls.httpd.server_address[1]
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_diff_retries_and_succeeds_on_429(self):
        MockWAFHandler.request_count = 0
        url = f"http://127.0.0.1:{self.port}/rate-limit-then-ok"
        cmd = [
            sys.executable,
            "scripts/diff-test.py",
            "--url", url,
            "--cookie-a", "token_a",
            "--cookie-b", "token_b",
            "--no-proxy",
            "--min-delay", "0.01",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}")
        data = json.loads(res.stdout)
        # Should have successfully retried and got 200
        self.assertEqual(data["rows"]["A"]["status"], 200)
        self.assertFalse(data["rows"]["A"]["is_rate_limited"])

    def test_diff_critic_rule_9_waf_flag(self):
        MockWAFHandler.request_count = 0
        url = f"http://127.0.0.1:{self.port}/cloudflare-block"
        cmd = [
            sys.executable,
            "scripts/diff-test.py",
            "--url", url,
            "--cookie-a", "token_a",
            "--cookie-b", "token_b",
            "--no-proxy",
            "--max-retries", "1",
            "--min-delay", "0.01",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}")
        data = json.loads(res.stdout)
        # Critic Rule 9: WAF block MUST NOT be treated as access-control oracle!
        self.assertEqual(data["semantic_verdict"], "BLOCKED_WAF_OR_RATE_LIMIT")
        self.assertTrue(data["rows"]["A"]["is_waf_block"])
        self.assertIn("Critic Rule 9", " ".join(data["notes"]))


if __name__ == "__main__":
    unittest.main()
