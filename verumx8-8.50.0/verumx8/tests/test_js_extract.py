#!/usr/bin/env python3
"""Unit tests for scripts/js-extract.py."""
import http.server
import json
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

js_extract = load("js_extract", "js-extract.py")


class TestJSExtract(unittest.TestCase):
    def test_api_prefix_variations_clean(self):
        """Ensure all valid API prefix families are preserved and not dropped."""
        test_cases = [
            "/apigateway/v1/users",
            "/apiv1/accounts",
            "/apiv2/billing/invoices",
            "/api_v1/orders/123",
            "/api_internal/debug",
            "/apidocs/swagger.json",
            "/apis/v1/workspaces",
            "/api/v1/me",
            "/api-internal/status",
        ]
        for path in test_cases:
            cleaned = js_extract.clean(path)
            self.assertIsNotNone(cleaned, f"Path {path} should not be dropped by clean()")
            self.assertEqual(cleaned, path)

    def test_static_asset_filtering(self):
        """Ensure static files (.js, .css, .jpg, .woff2) are filtered out."""
        static_paths = [
            "/assets/app.js",
            "/styles/theme.css",
            "/images/logo.png",
            "/fonts/inter.woff2",
            "/bundle.js.map",
        ]
        for path in static_paths:
            self.assertIsNone(js_extract.clean(path), f"Static asset {path} should be filtered out")

    def test_template_literal_normalization(self):
        """Verify template literal variables like ${id} are replaced with {param}."""
        js_code = "const url = `/api/v1/users/${userId}/tokens/${tokenId}`;"
        res = js_extract.scan_text(js_code)
        self.assertIn("/api/v1/users/{param}/tokens/{param}", res["routes"])

    def test_fetch_and_client_regex(self):
        """Test extraction from fetch, axios, and http client calls."""
        js_code = """
        fetch("/apigateway/v2/payments");
        axios.get("/apis/v1/namespaces");
        http.post("/api_internal/feature-flags");
        xhr.open("GET", "/rest/v1/catalog");
        """
        res = js_extract.scan_text(js_code)
        self.assertIn("/apigateway/v2/payments", res["routes"])
        self.assertIn("/apis/v1/namespaces", res["routes"])
        self.assertIn("/api_internal/feature-flags", res["routes"])
        self.assertIn("/rest/v1/catalog", res["routes"])

    def test_graphql_and_websocket_extraction(self):
        """Verify GraphQL operations and WebSocket endpoints are captured."""
        content = """
        query GetCurrentUser { user { id email } }
        mutation UpdateProfile { updateProfile(name: "Alice") { status } }
        const ws = new WebSocket("wss://realtime.target.com/socket");
        const internal_ws = "/v1/ws/notifications";
        """
        res = js_extract.scan_text(content)
        self.assertIn("GetCurrentUser", res["graphql_ops"])
        self.assertIn("UpdateProfile", res["graphql_ops"])
        self.assertIn("wss://realtime.target.com/socket", res["websocket"])
        self.assertIn("/v1/ws/notifications", res["websocket"])

    def test_sourcemap_and_openapi_support(self):
        """Verify sourcesContent in sourcemaps and paths in OpenAPI specs are parsed."""
        sourcemap_json = json.dumps({
            "version": 3,
            "sourcesContent": [
                'fetch("/apiv1/secret/key");',
                'axios.post("/api_v2/export");',
            ]
        })
        res, _ = js_extract.scan_content(sourcemap_json)
        self.assertIn("/apiv1/secret/key", res["routes"])
        self.assertIn("/api_v2/export", res["routes"])

        openapi_json = json.dumps({
            "openapi": "3.0.0",
            "paths": {
                "/api/v3/reports": {"get": {}},
                "/apigateway/status": {"get": {}},
            }
        })
        res2, _ = js_extract.scan_content(openapi_json)
        self.assertIn("/api/v3/reports", res2["routes"])
        self.assertIn("/apigateway/status", res2["routes"])

    def test_cli_stdin_plain_and_json(self):
        """Test CLI execution reading from stdin with --plain and --json."""
        script = str(Path(__file__).parent.parent / "scripts" / "js-extract.py")
        sample_input = 'fetch("/apigateway/v1/records"); axios.get("/apiv2/health");'

        # Test --plain
        proc_plain = subprocess.run(
            [sys.executable, script, "--plain"],
            input=sample_input,
            text=True,
            capture_output=True,
            check=True,
        )
        lines = [line.strip() for line in proc_plain.stdout.splitlines() if line.strip()]
        self.assertIn("/apigateway/v1/records", lines)
        self.assertIn("/apiv2/health", lines)

        # Test --json
        proc_json = subprocess.run(
            [sys.executable, script, "--json"],
            input=sample_input,
            text=True,
            capture_output=True,
            check=True,
        )
        data = json.loads(proc_json.stdout)
        self.assertIn("/apigateway/v1/records", data["routes"])
        self.assertIn("/apiv2/health", data["routes"])

    def test_cli_base_url_resolution(self):
        """Test --base-url flag correctly resolves routes."""
        script = str(Path(__file__).parent.parent / "scripts" / "js-extract.py")
        sample_input = 'fetch("/api/v1/user");'

        proc = subprocess.run(
            [sys.executable, script, "--plain", "--base-url", "https://api.example.com"],
            input=sample_input,
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "https://api.example.com/api/v1/user")

    def test_remote_url_scan(self):
        """Test scanning remote URL via mock HTTP server."""
        class MockHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(b'fetch("/apigateway/v1/remote-test");')
            def log_message(self, format, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_port
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/bundle.js"
            res, _ = js_extract.scan_url(url)
            self.assertIn("/apigateway/v1/remote-test", res["routes"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
