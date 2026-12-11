#!/usr/bin/env python3
"""Comprehensive test suite for scripts/jwt-probe.py."""

import base64
import hashlib
import hmac
import http.server
import json
import socketserver
import subprocess
import sys
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import jwt
from jwt.algorithms import RSAAlgorithm

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

jwt_probe = load("jwt_probe", "jwt-probe.py")


class MockJWTRuntimeServer(http.server.BaseHTTPRequestHandler):
    rsa_private_key = None
    rsa_public_pem = None
    rsa_jwk = None

    @classmethod
    def setup_crypto(cls):
        if cls.rsa_private_key is None:
            cls.rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pub = cls.rsa_private_key.public_key()
            cls.rsa_public_pem = pub.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode("utf-8")
            cls.rsa_jwk = json.loads(RSAAlgorithm.to_jwk(pub))

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        auth = self.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "").strip() if auth.startswith("Bearer ") else ""

        if self.path == "/api/redirect-login":
            # Protected endpoint that redirects to /login on invalid auth
            if token == "valid_secret_token_123":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"user": "admin"}')
            else:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                self.wfile.write(b"Redirecting to login")

        elif self.path == "/api/public-shell":
            # Public SPA shell returning 200 to all requests
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>App Shell</body></html>")

        elif self.path == "/api/vuln-alg-none":
            if not token:
                self.send_response(401)
                self.end_headers()
                return
            try:
                h, p, s = jwt_probe.parse_jwt(token)
                if h.get("alg") in ("none", "None", "NONE", "nOnE") and p.get("role") == "platform_admin":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"authorized": true, "access": "platform_admin"}')
                    return
            except Exception:
                pass
            self.send_response(401)
            self.end_headers()

        elif self.path == "/api/vuln-key-confusion":
            if not token:
                self.send_response(401)
                self.end_headers()
                return
            try:
                # Simulates backend verifying HS256 with public key bytes
                parts = token.split(".")
                h = json.loads(jwt_probe.b64url_decode(parts[0]))
                p = json.loads(jwt_probe.b64url_decode(parts[1]))
                sig = jwt_probe.b64url_decode(parts[2])
                signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
                expected_sig = hmac.new(self.rsa_public_pem.encode("utf-8"), signing_input, hashlib.sha256).digest()
                if hmac.compare_digest(sig, expected_sig) and p.get("role") == "platform_admin":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"authorized": true, "confusion_passed": true}')
                    return
            except Exception:
                pass
            self.send_response(401)
            self.end_headers()

        elif self.path == "/api/vuln-embedded-jwk":
            if not token:
                self.send_response(401)
                self.end_headers()
                return
            try:
                h = jwt.get_unverified_header(token)
                jwk_data = h.get("jwk")
                if jwk_data:
                    key = RSAAlgorithm.from_jwk(json.dumps(jwk_data))
                    decoded = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
                    if decoded.get("role") == "platform_admin":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"authorized": true, "embedded_jwk_accepted": true}')
                        return
            except Exception:
                pass
            self.send_response(401)
            self.end_headers()

        elif self.path == "/api/vuln-kid-dev-null":
            if not token:
                self.send_response(401)
                self.end_headers()
                return
            try:
                parts = token.split(".")
                h = json.loads(jwt_probe.b64url_decode(parts[0]))
                p = json.loads(jwt_probe.b64url_decode(parts[1]))
                sig = jwt_probe.b64url_decode(parts[2])
                kid = h.get("kid", "")
                if kid in ("/dev/null", "../../../../../../../../dev/null"):
                    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
                    expected_sig = hmac.new(b"", signing_input, hashlib.sha256).digest()
                    if hmac.compare_digest(sig, expected_sig):
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"authorized": true, "kid_dev_null": true}')
                        return
            except Exception:
                pass
            self.send_response(401)
            self.end_headers()

        elif self.path == "/api/post-endpoint":
            if not token:
                self.send_response(401)
                self.end_headers()
                return
            try:
                parts = token.split(".")
                p = json.loads(jwt_probe.b64url_decode(parts[1]))
                sig = jwt_probe.b64url_decode(parts[2])
                signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
                expected_sig = hmac.new(b"secret123", signing_input, hashlib.sha256).digest()
                if hmac.compare_digest(sig, expected_sig):
                    content_len = int(self.headers.get("Content-Length", 0))
                    req_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else ""
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"authorized": True, "received_body": req_body}).encode("utf-8"))
                    return
            except Exception:
                pass
            self.send_response(401)
            self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()


class TestJWTProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        MockJWTRuntimeServer.setup_crypto()
        cls.httpd = socketserver.TCPServer(("127.0.0.1", 0), MockJWTRuntimeServer)
        cls.port = cls.httpd.server_address[1]
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_redirect_not_falsely_reported_as_vulnerable(self):
        """Verify HTTP 302 redirect to /login is NOT falsely marked as accepted/vulnerable."""
        url = f"http://127.0.0.1:{self.port}/api/redirect-login"
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
            "--skip-baseline",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        # Should NOT be vulnerable
        vulnerable_findings = [r for r in results if r.get("vulnerable")]
        self.assertEqual(len(vulnerable_findings), 0, f"False positive on redirect: {results}")

    def test_public_endpoint_refuted_by_negative_baseline(self):
        """Verify public SPA shell returning 200 to all requests is refuted by baseline."""
        url = f"http://127.0.0.1:{self.port}/api/public-shell"
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].get("status"), "REFUTED_PUBLIC_OR_UNPROTECTED")
        self.assertFalse(results[0].get("vulnerable"))

    def test_alg_none_vulnerability_confirmed(self):
        """Verify alg: none token is detected when endpoint accepts unsigned tokens."""
        url = f"http://127.0.0.1:{self.port}/api/vuln-alg-none"
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
            "--role", "platform_admin",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        alg_none_findings = [r for r in results if r.get("test") == "jwt_alg_none" and r.get("vulnerable")]
        self.assertTrue(len(alg_none_findings) > 0, f"Failed to detect alg: none: {results}")

    def test_key_confusion_vulnerability_confirmed(self):
        """Verify RS256 -> HS256 Key Confusion is detected with public key."""
        url = f"http://127.0.0.1:{self.port}/api/vuln-key-confusion"
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
            "--public-key", MockJWTRuntimeServer.rsa_public_pem,
            "--role", "platform_admin",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        confusion_findings = [r for r in results if r.get("test") == "jwt_key_confusion" and r.get("vulnerable")]
        self.assertTrue(len(confusion_findings) > 0, f"Failed to detect key confusion: {results}")

    def test_embedded_jwk_injection_confirmed(self):
        """Verify Embedded JWK header injection is detected when endpoint trusts header JWK."""
        url = f"http://127.0.0.1:{self.port}/api/vuln-embedded-jwk"
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
            "--role", "platform_admin",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        jwk_findings = [r for r in results if r.get("test") == "jwt_embedded_jwk_injection" and r.get("vulnerable")]
        self.assertTrue(len(jwk_findings) > 0, f"Failed to detect embedded JWK: {results}")

    def test_kid_dev_null_traversal_confirmed(self):
        """Verify Key ID traversal to /dev/null is detected."""
        url = f"http://127.0.0.1:{self.port}/api/vuln-kid-dev-null"
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        kid_findings = [r for r in results if "jwt_kid_dev_null" in r.get("test", "") and r.get("vulnerable")]
        self.assertTrue(len(kid_findings) > 0, f"Failed to detect kid dev null: {results}")

    def test_weak_hmac_secret_cracked_and_forged(self):
        """Verify token signed with weak secret 'secret123' is cracked and verified."""
        url = f"http://127.0.0.1:{self.port}/api/post-endpoint"
        sample_token = jwt.encode({"sub": "bob", "role": "user"}, "secret123", algorithm="HS256")
        cmd = [
            sys.executable,
            "scripts/jwt-probe.py",
            "--url", url,
            "--method", "POST",
            "--body", '{"action":"test"}',
            "--sample-token", sample_token,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        results = json.loads(res.stdout)
        cracked = [r for r in results if r.get("test") == "jwt_weak_hmac_secret_cracked"]
        self.assertEqual(len(cracked), 1)
        self.assertEqual(cracked[0].get("cracked_secret"), "secret123")
        self.assertTrue(cracked[0].get("verified_acceptance"))


if __name__ == "__main__":
    unittest.main()
