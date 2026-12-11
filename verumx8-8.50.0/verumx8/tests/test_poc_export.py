#!/usr/bin/env python3
"""Unit tests for scripts/poc-export.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loadmod import load

poc_export = load("poc_export", "poc-export.py")


class TestPoCExport(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.script_path = str(Path(__file__).parent.parent / "scripts" / "poc-export.py")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_secret_redaction_in_comments_and_curls(self):
        """Ensure live secrets are never hardcoded and are properly redacted or parameterized."""
        line = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret123"
        redacted = poc_export.redact(line)
        self.assertIn("Authorization=REDACTED", redacted)
        self.assertNotIn("secret123", redacted)

        curl_cmd = 'curl -sS -i "https://target.com/api" -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.live_secret_456"'
        parameterized = poc_export.redact_curl_tokens(curl_cmd)
        self.assertIn('Authorization: Bearer $TOKEN_B', parameterized)
        self.assertNotIn('live_secret_456', parameterized)

    def test_markdown_with_curl_blocks(self):
        """Test extracting and parameterizing curl blocks from Markdown reports."""
        md_content = """# [IDOR] Sensitive Record Disclosure on GET /api/v1/users/42
## 3. Steps to Reproduce
1. Query as User A (Owner):
```bash
curl -sS -i "https://api.target.com/api/v1/users/42" -H "Authorization: Bearer token_alice_123"
```
2. Query as User B (Attacker):
```bash
curl -sS -i "https://api.target.com/api/v1/users/42" -H "Authorization: Bearer token_bob_456"
```
"""
        out_file = Path(self.temp_dir.name) / "poc_md.sh"
        poc_export.export_poc(md_content, str(out_file), fmt="bash")
        self.assertTrue(out_file.exists())
        self.assertTrue(os.access(out_file, os.X_OK))

        content = out_file.read_text(encoding="utf-8")
        self.assertIn('BASE="${BASE:-https://api.target.com}"', content)
        self.assertIn('curl -sS -i "$BASE/api/v1/users/42" -H "Authorization: Bearer $TOKEN_B"', content)
        self.assertNotIn("token_alice_123", content)
        self.assertNotIn("token_bob_456", content)

        # Validate bash syntax
        res = subprocess.run(["bash", "-n", str(out_file)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Generated script has bash syntax errors: {res.stderr}")

    def test_markdown_without_code_blocks(self):
        """Test generating structured reproduction steps from high-level markdown descriptions."""
        md_content = """# Broken Object Authorization
Target: https://api.target.com/api/v1/invoices/inv_9988
Method: GET
Actor A: usr_alice
Actor B: usr_bob
"""
        out_file = Path(self.temp_dir.name) / "poc_generic.sh"
        poc_export.export_poc(md_content, str(out_file), fmt="bash")
        content = out_file.read_text(encoding="utf-8")

        self.assertIn('BASE="${BASE:-https://api.target.com}"', content)
        self.assertIn('Step 1: Baseline request', content)
        self.assertIn('Step 2: Negative control', content)
        self.assertIn('Step 3: Cross-tenant unauthorized access', content)
        self.assertIn('"$BASE/api/v1/invoices/inv_9988"', content)
        self.assertIn('Authorization: Bearer $TOKEN_B', content)

        res = subprocess.run(["bash", "-n", str(out_file)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

    def test_json_finding_write_idor(self):
        """Test generating 3-step Write-IDOR verification PoC from scanner JSON."""
        finding_json = {
            "write_idor": {
                "survives": True,
                "target_url": "https://api.target.com/api/v1/documents/doc_77",
                "method": "PATCH",
                "id_a": "doc_77",
                "id_b": "doc_88",
                "body": {"title": "tampered_title", "status": "approved"},
                "witness": "approved"
            }
        }
        out_file = Path(self.temp_dir.name) / "poc_write.sh"
        poc_export.export_poc(json.dumps(finding_json), str(out_file), fmt="bash")
        content = out_file.read_text(encoding="utf-8")

        self.assertIn('BASE="${BASE:-https://api.target.com}"', content)
        self.assertIn("Step 1: Baseline read of User A's resource", content)
        self.assertIn("Step 2: Executing unauthorized mutation as User B", content)
        self.assertIn("Step 3: Independent readback verification as User A", content)
        self.assertIn('-X PATCH', content)
        self.assertIn('{"title": "tampered_title", "status": "approved"}', content)

        res = subprocess.run(["bash", "-n", str(out_file)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

    def test_json_finding_batch_probe(self):
        """Test generating PoC from Critic Rule 33 batch bypass findings."""
        finding_json = {
            "findings": [
                {
                    "tested_url": "https://api.target.com/api/v1/items/bulk",
                    "method": "POST",
                    "body": "{\"item_ids\": [101]}",
                    "verdict": "BATCH_WRAP_BYPASS",
                    "witness": "Item 101 Name"
                }
            ]
        }
        out_file = Path(self.temp_dir.name) / "poc_batch.sh"
        poc_export.export_poc(json.dumps(finding_json), str(out_file), fmt="bash")
        content = out_file.read_text(encoding="utf-8")

        self.assertIn('BASE="${BASE:-https://api.target.com}"', content)
        self.assertIn('item_ids', content)
        res = subprocess.run(["bash", "-n", str(out_file)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

    def test_raw_http_format_export(self):
        """Test generating raw HTTP/1.1 request text for Burp Suite and Caido."""
        finding_json = {
            "write_idor": {
                "survives": True,
                "target_url": "https://api.target.com/api/v1/users/admin",
                "method": "POST",
                "body": {"role": "superadmin"},
            }
        }
        out_file = Path(self.temp_dir.name) / "poc.http"
        poc_export.export_poc(json.dumps(finding_json), str(out_file), fmt="raw-http")
        content = out_file.read_text(encoding="utf-8")

        self.assertTrue(content.startswith("POST /api/v1/users/admin HTTP/1.1"))
        self.assertIn("Host: api.target.com", content)
        self.assertIn("Authorization: Bearer <TOKEN_B>", content)
        self.assertIn("Content-Length: ", content)
        self.assertIn('{"role": "superadmin"}', content)

    def test_curl_only_format_export(self):
        """Test generating standalone cURL command output."""
        finding_json = {
            "write_idor": {
                "survives": True,
                "target_url": "https://api.target.com/api/v1/users/admin",
                "method": "PUT",
                "body": {"role": "admin"},
            }
        }
        out_file = Path(self.temp_dir.name) / "poc.txt"
        poc_export.export_poc(json.dumps(finding_json), str(out_file), fmt="curl")
        content = out_file.read_text(encoding="utf-8")

        self.assertIn("curl -sS -i", content)
        self.assertIn("-X PUT", content)
        self.assertIn('"https://api.target.com/api/v1/users/admin"', content)
        self.assertIn('Authorization: Bearer $TOKEN_B', content)
        self.assertIn('-d \'{"role": "admin"}\'', content)

    def test_cli_execution(self):
        """Test CLI execution using both file and stdin."""
        in_file = Path(self.temp_dir.name) / "finding.md"
        in_file.write_text("# [BFLA] Admin Endpoint Access\nURL: https://target.com/api/admin/metrics\nMethod: GET\n", encoding="utf-8")
        out_file = Path(self.temp_dir.name) / "cli_poc.sh"

        proc = subprocess.run(
            [sys.executable, self.script_path, str(in_file), "-o", str(out_file), "--base-url", "https://custom.target.com"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), str(out_file))
        self.assertTrue(out_file.exists())
        content = out_file.read_text(encoding="utf-8")
        self.assertIn('BASE="${BASE:-https://custom.target.com}"', content)


if __name__ == "__main__":
    unittest.main()
