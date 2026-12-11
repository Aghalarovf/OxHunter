#!/usr/bin/env python3
"""Unit tests for scripts/endpoint-probe.py.
Validates redirect trap interception (NoRedirect), Soft-404/SPA baseline filtering,
structured JSON output, and custom wordlists.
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
import urllib.parse
from pathlib import Path

_repo_dir = Path(__file__).parent.parent.resolve()
sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

endpoint_probe = load("endpoint_probe", "endpoint-probe.py")
test_url = endpoint_probe.test_url
probe_routes = endpoint_probe.probe_routes
get_baseline = endpoint_probe.get_baseline


class MockEndpointServerHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        auth_hdr = self.headers.get("Authorization", "")
        cookie_hdr = self.headers.get("Cookie", "")

        # 1. Genuine API routes
        if path in {"/health", "/api/v1/health"}:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "healthy", "uptime": 12345}')
            return

        if path == "/api/v1/auth/me":
            if "Bearer test-token" in auth_hdr or "session=valid" in cookie_hdr:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id": "usr_1", "role": "admin"}')
            else:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Unauthorized"}')
            return

        # 2. Redirect Trap: Server redirects auth-protected routes to login page
        if path in {"/admin/feature-flags", "/api/v1/admin/feature-flags"}:
            self.send_response(302)
            self.send_header("Location", "/auth/login?next=/admin/feature-flags")
            self.end_headers()
            return

        # 3. Custom wordlist target
        if path == "/api/v1/custom/endpoint/northstar":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"custom": true}')
            return

        # 4. Soft-404 SPA fallback behavior (if enabled on server)
        if getattr(self.server, "spa_mode", False):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'<!DOCTYPE html><html><head><title>App Shell</title></head><body>SPA Root</body></html>')
            return

        # Default 404
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error": "Not Found"}')


class TestEndpointProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockEndpointServerHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.spa_mode = False

    def test_01_redirect_trap_intercepted(self):
        """Ensure HTTP 302 redirects to login are captured as 302 and tagged auth_required, not 200 OK."""
        res = test_url(f"{self.base_url}/admin/feature-flags", headers={}, follow_redirects=False)
        self.assertIsNotNone(res)
        self.assertEqual(res["status"], 302)
        self.assertEqual(res["location"], "/auth/login?next=/admin/feature-flags")

        routes = ["/admin/feature-flags", "/nonexistent_route_123"]
        discovered, baseline = probe_routes(self.base_url, routes, headers={}, concurrency=2)
        self.assertEqual(len(discovered), 1)
        self.assertEqual(discovered[0]["status"], 302)
        self.assertTrue(discovered[0]["is_redirect"])
        self.assertTrue(discovered[0]["auth_required"])

    def test_02_soft_404_spa_baseline_filtering(self):
        """Wildcard SPA returning 200 HTML on arbitrary routes is detected and filtered out."""
        self.server.spa_mode = True

        baseline = get_baseline(self.base_url, headers={}, timeout=4.0)
        self.assertIsNotNone(baseline)
        self.assertEqual(baseline["status"], 200)

        # Probing arbitrary routes should be filtered by the SPA baseline filter
        candidate_routes = ["/health", "/ghost_one", "/ghost_two", "/ghost_three"]
        discovered, _ = probe_routes(self.base_url, candidate_routes, headers={}, concurrency=2)

        # Real /health returns JSON, so it survives the HTML shell soft-404 filter!
        # Ghost routes return HTML identical to baseline, so they get filtered out.
        paths = [d["path"] for d in discovered]
        self.assertIn("/health", paths)
        self.assertNotIn("/ghost_one", paths)
        self.assertNotIn("/ghost_two", paths)
        self.assertNotIn("/ghost_three", paths)

    def test_03_genuine_endpoint_discovery(self):
        """Genuine endpoints returning 200 or 401 are discovered while true 404s are excluded."""
        candidate_routes = [
            "/api/v1/health",
            "/api/v1/auth/me",
            "/definitely_does_not_exist_404",
        ]
        discovered, _ = probe_routes(self.base_url, candidate_routes, headers={}, concurrency=2)
        discovered_paths = {d["path"]: d["status"] for d in discovered}

        self.assertIn("/api/v1/health", discovered_paths)
        self.assertEqual(discovered_paths["/api/v1/health"], 200)

        self.assertIn("/api/v1/auth/me", discovered_paths)
        self.assertEqual(discovered_paths["/api/v1/auth/me"], 401)

        self.assertNotIn("/definitely_does_not_exist_404", discovered_paths)

    def test_04_custom_wordlist_and_substitutions(self):
        """Verify custom wordlist paths with parameter substitution ({tenant}) are probed."""
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as wf:
            wf.write("custom/endpoint/{tenant}\n")
            wf_path = wf.name

        try:
            cmd = [
                sys.executable,
                str(_repo_dir / "scripts" / "endpoint-probe.py"),
                "--base", self.base_url,
                "--prefixes", "/api/v1",
                "--tenant", "northstar",
                "--wordlist", wf_path,
                "--json",
                "--no-throttle",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"CLI stderr: {proc.stderr}")
            payload = json.loads(proc.stdout)

            paths = [ep["path"] for ep in payload.get("endpoints", [])]
            self.assertIn("/api/v1/custom/endpoint/northstar", paths)
        finally:
            if os.path.exists(wf_path):
                os.remove(wf_path)

    def test_05_cli_json_and_output_file(self):
        """CLI --output writes structured JSON and --json outputs to stdout."""
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as of:
            out_path = of.name

        try:
            cmd = [
                sys.executable,
                str(_repo_dir / "scripts" / "endpoint-probe.py"),
                "--base", self.base_url,
                "--prefixes", "/api/v1",
                "--output", out_path,
                "--json",
                "--no-throttle",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"CLI stderr: {proc.stderr}")

            # Verify stdout is valid JSON
            stdout_json = json.loads(proc.stdout)
            self.assertIn("discovered_count", stdout_json)
            self.assertIn("endpoints", stdout_json)

            # Verify file content
            with open(out_path, "r") as f:
                file_json = json.load(f)
            self.assertEqual(stdout_json["discovered_count"], file_json["discovered_count"])
            self.assertGreaterEqual(file_json["discovered_count"], 1)
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)

    def test_06_authenticated_probing(self):
        """Verify --bearer token allows discovering authenticated endpoints returning 200."""
        cmd = [
            sys.executable,
            str(_repo_dir / "scripts" / "endpoint-probe.py"),
            "--base", self.base_url,
            "--prefixes", "/api/v1",
            "--bearer", "test-token",
            "--json",
            "--no-throttle",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)

        auth_me_ep = next((ep for ep in payload.get("endpoints", []) if ep["path"] == "/api/v1/auth/me"), None)
        self.assertIsNotNone(auth_me_ep)
        self.assertEqual(auth_me_ep["status"], 200)


if __name__ == "__main__":
    unittest.main()
