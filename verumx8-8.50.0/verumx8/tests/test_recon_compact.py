#!/usr/bin/env python3
"""Unit tests for scripts/recon-compact.py."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

recon_compact = load("recon_compact", "recon-compact.py")


class TestReconCompact(unittest.TestCase):
    def test_relative_route_without_base_url(self):
        """Relative routes should not be dropped, defaulting to scheme=* and host=*."""
        s = recon_compact.shape("/api/v1/users/123?active=true")
        self.assertIsNotNone(s)
        method, scheme, host, path, params, selectors = s
        self.assertEqual(method, "*")
        self.assertEqual(scheme, "*")
        self.assertEqual(host, "*")
        self.assertEqual(path, "/api/v1/users/{id}")
        self.assertEqual(params, "active")

    def test_relative_route_with_base_url(self):
        """Relative routes should resolve to base_url scheme and host."""
        s = recon_compact.shape("/apigateway/v1/payments", base_url="https://api.example.com")
        self.assertIsNotNone(s)
        method, scheme, host, path, params, selectors = s
        self.assertEqual(method, "*")
        self.assertEqual(scheme, "https")
        self.assertEqual(host, "api.example.com")
        self.assertEqual(path, "/apigateway/v1/payments")

    def test_absolute_url_shaping(self):
        """Absolute URLs preserve their scheme and host."""
        s = recon_compact.shape("https://target.com/api/v2/items/999")
        self.assertIsNotNone(s)
        method, scheme, host, path, params, selectors = s
        self.assertEqual(scheme, "https")
        self.assertEqual(host, "target.com")
        self.assertEqual(path, "/api/v2/items/{id}")

    def test_http_method_extraction(self):
        """HTTP methods at start of line are parsed and preserved."""
        s = recon_compact.shape("POST /api/v1/auth/login")
        self.assertIsNotNone(s)
        method, scheme, host, path, params, selectors = s
        self.assertEqual(method, "POST")
        self.assertEqual(path, "/api/v1/auth/login")

    def test_norm_seg_variations(self):
        """Test normalization of numbers, UUIDs, tokens, and prefixed IDs."""
        self.assertEqual(recon_compact.norm_seg("12345"), "{id}")
        self.assertEqual(recon_compact.norm_seg("c73bcdcc-2669-4bf6-81d3-e4ae73fb11fd"), "{uuid}")
        self.assertEqual(recon_compact.norm_seg("507f1f77bcf86cd799439011"), "{token}")
        self.assertEqual(recon_compact.norm_seg("usr_9988"), "{id}")
        self.assertEqual(recon_compact.norm_seg("order-1234"), "{id}")
        self.assertEqual(recon_compact.norm_seg("{param}"), "{param}")
        self.assertEqual(recon_compact.norm_seg("dashboard"), "dashboard")

    def test_static_asset_dropping(self):
        """Static files must return None and be dropped."""
        self.assertIsNone(recon_compact.shape("/static/bundle.css"))
        self.assertIsNone(recon_compact.shape("https://target.com/img/avatar.jpg"))
        self.assertIsNone(recon_compact.shape("/fonts/inter.woff2"))

    def test_non_route_junk_dropping(self):
        """Lines that are not routes or URLs must return None."""
        self.assertIsNone(recon_compact.shape("truncated_input: false"))
        self.assertIsNone(recon_compact.shape("# this is a comment"))
        self.assertIsNone(recon_compact.shape(""))

    def test_operation_selectors(self):
        """Operation and action selectors in queries are separated."""
        s = recon_compact.shape("/api/do?op=delete&id=55&type=user")
        self.assertIsNotNone(s)
        _, _, _, _, params, selectors = s
        self.assertEqual(params, "id,op,type")
        self.assertIn("op=delete", selectors)
        self.assertIn("type=user", selectors)

    def test_cli_json_and_plain_output(self):
        """Test CLI with stdin in standard JSON and --plain modes."""
        script = str(Path(__file__).parent.parent / "scripts" / "recon-compact.py")
        input_data = "/api/v1/users/101\n/api/v1/users/102\n/apiv2/billing\n/static/style.css\n"

        # Standard JSON mode
        proc_json = subprocess.run(
            [sys.executable, script],
            input=input_data,
            text=True,
            capture_output=True,
            check=True,
        )
        data = json.loads(proc_json.stdout)
        self.assertEqual(data["unique_shapes"], 2)
        self.assertEqual(data["emitted"], 2)
        self.assertEqual(data["dropped_static"], 1)

        # Plain mode with base-url
        proc_plain = subprocess.run(
            [sys.executable, script, "--plain", "--base-url", "https://api.target.com"],
            input=input_data,
            text=True,
            capture_output=True,
            check=True,
        )
        lines = [line.strip() for line in proc_plain.stdout.splitlines() if line.strip()]
        self.assertIn("https://api.target.com/api/v1/users/{id}", lines)
        self.assertIn("https://api.target.com/apiv2/billing", lines)

    def test_auto_json_unwrap(self):
        """When input is JSON (e.g. from js-extract --json), routes are automatically unpacked."""
        script = str(Path(__file__).parent.parent / "scripts" / "recon-compact.py")
        json_input = json.dumps({
            "routes": [
                "/apigateway/v1/status",
                "/apiv1/records/1",
                "/apiv1/records/2",
            ],
            "routes_with_query": [],
        })
        proc = subprocess.run(
            [sys.executable, script],
            input=json_input,
            text=True,
            capture_output=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["unique_shapes"], 2)
        paths = {r["path"] for r in data["routes"]}
        self.assertEqual(paths, {"/apigateway/v1/status", "/apiv1/records/{id}"})

    def test_e2e_pipeline_js_extract_to_recon_compact(self):
        """Test full pipeline: piping js-extract into recon-compact."""
        js_script = str(Path(__file__).parent.parent / "scripts" / "js-extract.py")
        recon_script = str(Path(__file__).parent.parent / "scripts" / "recon-compact.py")
        sample_js = """
        fetch("/apigateway/v1/users/55");
        fetch("/apigateway/v1/users/77");
        axios.get("/apiv2/billing/invoices/99");
        """

        # 1. Pipeline via standard markdown output
        p1 = subprocess.Popen([sys.executable, js_script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        p2 = subprocess.Popen([sys.executable, recon_script, "--base-url", "https://api.target.com"], stdin=p1.stdout, stdout=subprocess.PIPE, text=True)
        p1.stdin.write(sample_js)
        p1.stdin.close()
        out, _ = p2.communicate()
        p1.stdout.close()
        p1.wait()
        data = json.loads(out)
        self.assertEqual(data["unique_shapes"], 2)

        # 2. Pipeline via --plain output
        p1 = subprocess.Popen([sys.executable, js_script, "--plain"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        p2 = subprocess.Popen([sys.executable, recon_script, "--base-url", "https://api.target.com", "--plain"], stdin=p1.stdout, stdout=subprocess.PIPE, text=True)
        p1.stdin.write(sample_js)
        p1.stdin.close()
        out_plain, _ = p2.communicate()
        p1.stdout.close()
        p1.wait()
        lines = [l.strip() for l in out_plain.splitlines() if l.strip()]
        self.assertIn("https://api.target.com/apigateway/v1/users/{id}", lines)
        self.assertIn("https://api.target.com/apiv2/billing/invoices/{id}", lines)


if __name__ == "__main__":
    unittest.main()
