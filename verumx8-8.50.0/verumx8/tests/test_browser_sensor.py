#!/usr/bin/env python3
"""Unit tests for scripts/browser-sensor.py.
Validates clean_url sanitization, WAF challenge detection signatures,
proxy resolution, cookie handling, and CLI invocation.
"""
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path

_repo_dir = Path(__file__).parent.parent.resolve()
_sensor_path = _repo_dir / "scripts" / "browser-sensor.py"

spec = importlib.util.spec_from_file_location("browser_sensor", str(_sensor_path))
browser_sensor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(browser_sensor)


class TestBrowserSensor(unittest.TestCase):
    def test_clean_url_normalizes_templates_and_drops_query(self):
        url = "https://api.example.com/v1/users/101/profile?_t=12345678#section"
        cleaned = browser_sensor.clean_url(url)
        self.assertEqual(cleaned, "https://api.example.com/v1/users/{id}/profile")

    def test_clean_url_uuid_and_oid_normalization(self):
        url_uuid = "https://api.example.com/v1/teams/12345678-1234-1234-1234-123456789abc/members"
        self.assertEqual(browser_sensor.clean_url(url_uuid), "https://api.example.com/v1/teams/{uuid}/members")

        url_oid = "https://api.example.com/v1/docs/507f1f77bcf86cd799439011"
        self.assertEqual(browser_sensor.clean_url(url_oid), "https://api.example.com/v1/docs/{oid}")

    def test_detect_waf_challenge_signatures(self):
        cf_html = "<html><body>cf-turnstile challenge-platform</body></html>"
        is_waf, brand = browser_sensor.detect_waf_challenge(cf_html, "Just a moment...")
        self.assertTrue(is_waf)
        self.assertIn("Cloudflare", brand)

        datadome_html = "<script src='https://js.datadome.co/captcha/'></script>"
        is_waf, brand = browser_sensor.detect_waf_challenge(datadome_html, "Title")
        self.assertTrue(is_waf)
        self.assertEqual(brand, "DataDome")

        px_html = "<div>perimeterx px-captcha px-block</div>"
        is_waf, brand = browser_sensor.detect_waf_challenge(px_html, "Title")
        self.assertTrue(is_waf)
        self.assertIn("PerimeterX", brand)

        clean_html = "<html><body><h1>Dashboard</h1><p>Welcome back</p></body></html>"
        is_waf, brand = browser_sensor.detect_waf_challenge(clean_html, "Dashboard")
        self.assertFalse(is_waf)
        self.assertIsNone(brand)

    def test_run_sensor_no_nameerror_on_target_host(self):
        # Even if playwright is not installed or url cannot be reached,
        # run_sensor should not crash with NameError: name 'target_url' is not defined.
        res = browser_sensor.run_sensor(
            "http://127.0.0.1:59999/test",
            proxy="http://127.0.0.1:8080",
            cookie_str="session=abc123; user_id=42",
        )
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)
        if not res.get("ok"):
            self.assertTrue(
                "TOOL-ABSENT" in res.get("error", "")
                or "error" in res
                or res.get("note") is not None
            )

    def test_cli_help(self):
        proc = subprocess.run(
            [sys.executable, str(_sensor_path), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--url", proc.stdout)
        self.assertIn("--cookie", proc.stdout)
        self.assertIn("--no-proxy", proc.stdout)


if __name__ == "__main__":
    unittest.main()
