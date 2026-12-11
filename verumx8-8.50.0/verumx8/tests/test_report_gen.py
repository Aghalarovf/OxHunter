#!/usr/bin/env python3
"""
Unit tests for scripts/report-gen.py.
Verifies multi-platform vulnerability reporting, taxonomy coverage,
JSON ingestion from various security probes, and safe file/slug handling.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "report-gen.py"


def load_report_gen_module():
    spec = importlib.util.spec_from_file_location("report_gen", str(SCRIPT_PATH))
    if not spec or not spec.loader:
        raise ImportError(f"Cannot load {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestReportGen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_report_gen_module()

    def test_taxonomies_present(self):
        """All expected vulnerability classes must be defined in PLATFORM_TAXONOMIES."""
        expected_types = [
            "IDOR",
            "WRITE_IDOR",
            "BFLA",
            "MISSING_AUTH",
            "RACE",
            "CORS",
            "MASS_ASSIGNMENT",
            "JWT_BYPASS",
            "BATCH_IDOR",
            "HOST_HEADER_POISONING",
            "OPEN_REDIRECT",
            "STALE_SESSION",
        ]
        taxonomies = self.mod.PLATFORM_TAXONOMIES
        for t in expected_types:
            self.assertIn(t, taxonomies, f"Missing taxonomy: {t}")
            spec = taxonomies[t]
            self.assertIn("cwe_id", spec)
            self.assertIn("cwe_name", spec)
            self.assertIn("owasp", spec)
            self.assertIn("h1", spec)
            self.assertIn("bugcrowd", spec)
            self.assertIn("intigriti", spec)
            self.assertIn("yeswehack", spec)
            self.assertIn("weakness", spec["h1"])
            self.assertIn("severity", spec["h1"])
            self.assertIn("vrt_category", spec["bugcrowd"])
            self.assertIn("priority", spec["bugcrowd"])
            self.assertIn("category", spec["intigriti"])
            self.assertIn("subcategory", spec["intigriti"])
            self.assertIn("vuln_type", spec["yeswehack"])

    def test_schemeless_url_handling(self):
        """Target URLs without a scheme must not result in "://" asset URLs."""
        rep = self.mod.generate_platform_reports(
            finding_type="IDOR",
            target_url="api.example.com/v1/users/101",
            id_a="101",
            id_b="102",
        )
        self.assertNotIn("`://`", rep["hackerone"])
        self.assertIn("https://api.example.com", rep["hackerone"])
        self.assertIn("https://api.example.com", rep["bugcrowd"])
        self.assertIn("https://api.example.com", rep["poc_sh"])

    def test_all_finding_types_generate_reports(self):
        """Every supported vulnerability type must cleanly generate reports for all platforms."""
        taxonomies = self.mod.PLATFORM_TAXONOMIES
        for vuln_type in taxonomies.keys():
            rep = self.mod.generate_platform_reports(
                finding_type=vuln_type,
                target_url="https://api.target.com/api/v1/test",
                method="POST" if vuln_type in {"WRITE_IDOR", "MASS_ASSIGNMENT", "HOST_HEADER_POISONING"} else "GET",
                id_a="101",
                id_b="102",
            )
            for platform in ["hackerone", "bugcrowd", "intigriti", "yeswehack", "poc_sh"]:
                self.assertIn(platform, rep)
                content = rep[platform]
                self.assertTrue(len(content) > 50, f"Report for {vuln_type} on {platform} is too short")

    def test_poc_token_preambles(self):
        """PoC script should only require tokens that are actually relevant for the finding type."""
        for t in ["IDOR", "WRITE_IDOR", "BFLA", "BATCH_IDOR"]:
            rep = self.mod.generate_platform_reports(finding_type=t, target_url="https://api.target.com/test")
            self.assertIn('TOKEN_A="${TOKEN_A:-}"', rep["poc_sh"])
            self.assertIn('TOKEN_B="${TOKEN_B:-}"', rep["poc_sh"])
            self.assertIn("Please export TOKEN_A and TOKEN_B", rep["poc_sh"])

        for t in ["MASS_ASSIGNMENT", "STALE_SESSION"]:
            rep = self.mod.generate_platform_reports(finding_type=t, target_url="https://api.target.com/test")
            self.assertIn('TOKEN_A="${TOKEN_A:-}"', rep["poc_sh"])
            self.assertIn("Please export TOKEN_A", rep["poc_sh"])
            self.assertNotIn("Please export TOKEN_A and TOKEN_B", rep["poc_sh"])

        for t in ["OPEN_REDIRECT", "HOST_HEADER_POISONING", "JWT_BYPASS"]:
            rep = self.mod.generate_platform_reports(finding_type=t, target_url="https://api.target.com/test")
            self.assertNotIn("Please export TOKEN_A", rep["poc_sh"])

    def test_cli_single_generation(self):
        """CLI invocation for a single URL should create files in output directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = [
                sys.executable,
                str(SCRIPT_PATH),
                "--type", "JWT_BYPASS",
                "--url", "https://auth.target.com/oauth/verify",
                "--output-dir", tmpdir,
                "--platform", "all",
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"CLI error: {res.stderr}")

            files = os.listdir(tmpdir)
            self.assertTrue(any(f.endswith("HACKERONE-oauth_verify.md") for f in files))
            self.assertTrue(any(f.endswith("BUGCROWD-oauth_verify.md") for f in files))
            self.assertTrue(any(f.endswith("INTIGRITI-oauth_verify.md") for f in files))
            self.assertTrue(any(f.endswith("YESWEHACK-oauth_verify.md") for f in files))
            self.assertTrue(any(f.endswith("oauth_verify.sh") for f in files))

    def test_cli_from_json_batch_probe(self):
        """CLI ingestion of batch_probe.py JSON output."""
        batch_output = {
            "survives": True,
            "verdict": "BATCH_IDOR_CONFIRMED",
            "critic_rule": "Critic Rule 33: Single-ID deny bypassed via batch/array syntax",
            "winning_permutation": {
                "permutation": {
                    "kind": "query_array_bracket",
                    "url": "https://api.target.com/items?ids[]=101",
                    "method": "GET",
                },
                "response": {"status": 200, "body_snippet": "leaked Alice record"},
            },
            "id_a": "101",
            "id_b": "102",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            json_file = Path(tmpdir) / "batch_result.json"
            out_dir = Path(tmpdir) / "reports"
            json_file.write_text(json.dumps(batch_output), encoding="utf-8")

            cmd = [
                sys.executable,
                str(SCRIPT_PATH),
                "--from-json", str(json_file),
                "--output-dir", str(out_dir),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"CLI error: {res.stderr}")

            out_files = list(out_dir.glob("*.md"))
            self.assertTrue(len(out_files) >= 4)
            content = out_files[0].read_text(encoding="utf-8")
            self.assertIn("Batch IDOR", content)

    def test_cli_from_json_protocol_probe(self):
        """CLI ingestion of protocol-probe.py JSON output containing host_header and open_redirect."""
        proto_output = {
            "host_header": {
                "vulnerable": True,
                "url": "https://target.com/password-reset",
                "evidence_snippet": "Received email with evil.attacker.com link",
            },
            "open_redirect": {
                "vulnerable": True,
                "url": "https://target.com/login",
                "findings": [
                    {
                        "url": "https://target.com/login?redirect=https://evil.attacker.com",
                        "location": "https://evil.attacker.com",
                    }
                ],
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            json_file = Path(tmpdir) / "proto_result.json"
            out_dir = Path(tmpdir) / "reports"
            json_file.write_text(json.dumps(proto_output), encoding="utf-8")

            cmd = [
                sys.executable,
                str(SCRIPT_PATH),
                "--from-json", str(json_file),
                "--output-dir", str(out_dir),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"CLI error: {res.stderr}")

            out_files = list(out_dir.glob("*.md"))
            self.assertEqual(len(out_files), 8)

    def test_cli_from_json_jwt_and_stale_session_list(self):
        """CLI ingestion of list format from jwt-probe and auth-lifecycle."""
        probe_list = [
            {
                "test": "jwt_alg_none",
                "vulnerable": True,
                "status": 200,
                "url": "https://api.target.com/api/v1/profile",
            },
            {
                "test": "stale_session_accepted",
                "vulnerable": True,
                "status": 200,
                "url": "https://api.target.com/api/v1/me",
            },
            {
                "test": "jwt_normal_deny",
                "vulnerable": False,
                "status": 401,
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            json_file = Path(tmpdir) / "list_result.json"
            out_dir = Path(tmpdir) / "reports"
            json_file.write_text(json.dumps(probe_list), encoding="utf-8")

            cmd = [
                sys.executable,
                str(SCRIPT_PATH),
                "--from-json", str(json_file),
                "--output-dir", str(out_dir),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"CLI error: {res.stderr}")

            out_files = list(out_dir.glob("*.md"))
            self.assertEqual(len(out_files), 8)


if __name__ == "__main__":
    unittest.main()
