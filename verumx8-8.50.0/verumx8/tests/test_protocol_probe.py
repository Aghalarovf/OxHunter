#!/usr/bin/env python3
"""Comprehensive unit test suite for scripts/protocol-probe.py."""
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
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

protocol_probe = load("protocol_probe", "protocol-probe.py")
test_cors = protocol_probe.test_cors
test_open_redirect = protocol_probe.test_open_redirect
test_xxe = protocol_probe.test_xxe
test_host_header_poisoning = protocol_probe.test_host_header_poisoning
is_open_redirect = protocol_probe.is_open_redirect


class MockProtocolHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/cors_vuln":
            origin = self.headers.get("Origin", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b'{"secret": "user_profile_data"}')
            return

        if path == "/api/cors_safe":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "https://trusted-partner.com")
            self.end_headers()
            self.wfile.write(b'{"public": "catalog_data"}')
            return

        if path == "/api/redirect_vuln":
            # Genuine Open Redirect
            target = qs.get("next", [""])[0] or qs.get("url", [""])[0] or "https://example.com"
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return

        if path == "/api/redirect_fp_same_host":
            # False Positive scenario: Destination is on the same host, but contains "example.com" in path/query!
            target = qs.get("next", [""])[0]
            # Redirects to local path /search?q=example.com
            host = self.headers.get("Host", f"127.0.0.1:{self.server.server_address[1]}")
            self.send_response(302)
            self.send_header("Location", f"http://{host}/search?q={urllib.parse.quote(target)}")
            self.end_headers()
            return

        if path == "/api/redirect_fp_relative":
            # False Positive scenario: Local relative path /example.com/about
            self.send_response(302)
            self.send_header("Location", "/example.com/login")
            self.end_headers()
            return

        if path == "/api/mailbox":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(self.server.mailbox.encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/xxe_vuln":
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            # If request references /etc/passwd or canary
            if "passwd" in body or "&xxe;" in body:
                self.wfile.write(b"<response>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</response>")
            else:
                self.wfile.write(b"<response><data>OK</data></response>")
            return

        if path == "/api/xxe_safe":
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(b"<response><data>Entity resolution disabled</data></response>")
            return

        if path == "/api/reset_normal":
            # Normal password reset: returns 200 OK, but does NOT reflect host or deliver to mailbox
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"message": "If this email exists, a password reset link has been dispatched."}')
            return

        if path == "/api/reset_poison_mailbox":
            # Vulnerable to Host Header Poisoning via Mailbox
            xfh = self.headers.get("X-Forwarded-Host") or self.headers.get("X-Host") or "default-site.test"
            self.server.mailbox = f"<html><body>Reset link: https://{xfh}/auth/reset-password?token=secret12345</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"message": "Password reset email sent."}')
            return

        if path == "/api/reset_poison_reflect":
            # Vulnerable to Host Header Poisoning via Direct Response Reflection
            xfh = self.headers.get("X-Forwarded-Host") or self.headers.get("X-Host") or "default-site.test"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(f'{{"message": "Confirmation link: https://{xfh}/confirm?token=abc"}}'.encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()


class TestProtocolProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockProtocolHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server.mailbox = ""
        cls.server_thread = threading.Thread(target=cls.server.serve_forever)
        cls.server_thread.daemon = True
        cls.server_thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.mailbox = ""
        self.proof_dir = tempfile.mkdtemp(prefix="vx8-proof-")

    def tearDown(self):
        shutil.rmtree(getattr(self, "proof_dir", ""), ignore_errors=True)

    def test_01_cors_vulnerable_origin_reflection_with_credentials(self):
        """test_cors correctly flags origin reflection with Access-Control-Allow-Credentials: true."""
        res = test_cors(f"{self.base_url}/api/cors_vuln")
        self.assertTrue(res["vulnerable"])
        self.assertGreater(res["confirmed_critical_high_count"], 0)
        confirmed = [f for f in res["findings"] if f["flaw"] == "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS"]
        self.assertGreater(len(confirmed), 0)

    def test_02_cors_safe_endpoint(self):
        """test_cors correctly returns vulnerable: False on safe static ACAO."""
        res = test_cors(f"{self.base_url}/api/cors_safe")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["confirmed_critical_high_count"], 0)

    def test_03_open_redirect_genuine(self):
        """test_open_redirect flags genuine external redirect."""
        res = test_open_redirect(f"{self.base_url}/api/redirect_vuln", external_host="example.com")
        self.assertTrue(res["vulnerable"])
        self.assertGreater(res["findings_count"], 0)

    def test_04_open_redirect_false_positive_defense(self):
        """test_open_redirect refuses to flag same-host redirects or local paths containing 'example.com'."""
        # 1. Same-host URL with example.com in query: /search?q=https://example.com
        res_same_host = test_open_redirect(f"{self.base_url}/api/redirect_fp_same_host", external_host="example.com")
        self.assertFalse(res_same_host["vulnerable"])
        self.assertEqual(res_same_host["findings_count"], 0)

        # 2. Local relative path: /example.com/login
        res_relative = test_open_redirect(f"{self.base_url}/api/redirect_fp_relative", external_host="example.com")
        self.assertFalse(res_relative["vulnerable"])
        self.assertEqual(res_relative["findings_count"], 0)

    def test_05_is_open_redirect_helper(self):
        """Direct unit test for is_open_redirect parsing edge cases."""
        # Genuine escapes
        escaped, _ = is_open_redirect("https://example.com/path", target_host="my-target.com", external_host="example.com")
        self.assertTrue(escaped)

        escaped, _ = is_open_redirect("//example.com/path", target_host="my-target.com", external_host="example.com")
        self.assertTrue(escaped)

        escaped, _ = is_open_redirect("/\\example.com/path", target_host="my-target.com", external_host="example.com")
        self.assertTrue(escaped)

        # False positive traps that MUST NOT escape
        escaped, reason = is_open_redirect("https://my-target.com/search?q=example.com", target_host="my-target.com", external_host="example.com")
        self.assertFalse(escaped)
        self.assertIn("target domain hierarchy", reason)

        escaped, reason = is_open_redirect("/example.com/login", target_host="my-target.com", external_host="example.com")
        self.assertFalse(escaped)
        self.assertIn("Relative local path", reason)

        escaped, reason = is_open_redirect("https://sub.my-target.com/page", target_host="my-target.com", external_host="example.com")
        self.assertFalse(escaped)

    def test_06_xxe_vulnerable_confirmed_witness(self):
        """test_xxe confirms vulnerability when OS file witness root:.*:0:0: is reflected."""
        res = test_xxe(f"{self.base_url}/api/xxe_vuln")
        self.assertTrue(res["vulnerable"])
        self.assertGreater(res["findings_count"], 0)
        self.assertEqual(res["findings"][0]["verdict"], "XXE_CONFIRMED")

    def test_07_xxe_safe_endpoint(self):
        """test_xxe correctly returns vulnerable: False when entity resolution is disabled."""
        res = test_xxe(f"{self.base_url}/api/xxe_safe")
        self.assertFalse(res["vulnerable"])
        self.assertEqual(res["findings_count"], 0)

    def test_08_host_header_poisoning_false_positive_elimination(self):
        """Critic Rules 13 & 16: Normal 200 OK reset without mailbox or reflection MUST NOT be marked vulnerable!"""
        res = test_host_header_poisoning(
            reset_url=f"{self.base_url}/api/reset_normal",
            mailbox_url=None,
            email="victim@example.com",
            poisoned_host="evil-phishing.test",
        )
        self.assertFalse(res["vulnerable"], "False positive trap triggered! 200 OK without reflection marked as vulnerable!")
        self.assertEqual(res["verdict"], "PROBE_ACCEPTED_UNCONFIRMED")

    def test_09_host_header_poisoning_mailbox_confirmed(self):
        """Host Header Poisoning confirmed when poisoned host is retrieved from mailbox evidence."""
        res = test_host_header_poisoning(
            reset_url=f"{self.base_url}/api/reset_poison_mailbox",
            mailbox_url=f"{self.base_url}/api/mailbox",
            email="alice@northstar.test",
            poisoned_host="evil-phishing.test",
        )
        self.assertTrue(res["vulnerable"])
        self.assertTrue(res["delivery_confirmed"])
        self.assertEqual(res["verdict"], "HOST_HEADER_POISONING_CONFIRMED")
        self.assertIn("evil-phishing.test", res["evidence_snippet"])

    def test_10_host_header_poisoning_direct_reflection(self):
        """Host Header Poisoning confirmed when server reflects poisoned host directly in reset response body."""
        res = test_host_header_poisoning(
            reset_url=f"{self.base_url}/api/reset_poison_reflect",
            mailbox_url=None,
            email="alice@northstar.test",
            poisoned_host="evil-phishing.test",
        )
        self.assertTrue(res["vulnerable"])
        self.assertTrue(res["reflected_in_response"])
        self.assertEqual(res["verdict"], "HOST_HEADER_POISONING_CONFIRMED")
        self.assertIn("evil-phishing.test", res["evidence_snippet"])

    def test_11_cli_runner_all(self):
        """CLI execution running all protocol tests generates structured evidence and exit code 0."""
        output_file = os.path.join(self.proof_dir, "PROOF-PROTOCOL-CLI.json")
        cmd = [
            sys.executable, "scripts/protocol-probe.py",
            "--test", "all",
            "--url", f"{self.base_url}/api/cors_vuln",
            "--output", output_file,
            "--no-throttle",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"CLI execution failed: {res.stderr}\n{res.stdout}")
        self.assertTrue(os.path.isfile(output_file))
        with open(output_file, "r") as f:
            data = json.load(f)
        self.assertIn("cors", data)
        self.assertIn("open_redirect", data)
        self.assertIn("xxe", data)
        self.assertIn("host_header", data)


if __name__ == "__main__":
    unittest.main()
