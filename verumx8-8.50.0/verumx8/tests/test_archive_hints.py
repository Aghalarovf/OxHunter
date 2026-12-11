#!/usr/bin/env python3
"""Optional archive hints: missing binary is TOOL-ABSENT; fake binary hints paths."""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import archive_hints  # noqa: E402
import guardian_scope  # noqa: E402


class TestArchiveHints(unittest.TestCase):
    def test_missing_binary_is_tool_absent(self):
        env_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = "/nonexistent"
            out = archive_hints.collect("https://app.example.com")
        finally:
            os.environ["PATH"] = env_path
        self.assertEqual(out["reason"], "TOOL-ABSENT")
        self.assertFalse(out["ok"])
        self.assertEqual(out["paths"], [])

    def test_fake_binary_stdout_hinted(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fake = Path(tmp.name) / "gau"
        fake.write_text(
            "#!/bin/sh\necho 'https://app.example.com/old/export'\necho '/legacy/invoices'\n",
            encoding="utf-8",
        )
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        out = archive_hints.collect("https://app.example.com", binary=str(fake))
        self.assertTrue(out["ok"], out)
        self.assertIn("/old/export", out["paths"])
        self.assertIn("/legacy/invoices", out["paths"])


class TestGuardianGate(unittest.TestCase):
    def test_deny_reason_none_without_engagement(self):
        self.assertIsNone(guardian_scope.deny_reason("https://evil.other.com/x"))

    def test_using_engagement_blocks_out_of_scope(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "SCOPE.in.md").write_text("https://app.example.com/\n", encoding="utf-8")
        (eng / "SCOPE.out.md").write_text("https://evil.other.com/\n", encoding="utf-8")
        with guardian_scope.using_engagement(eng):
            self.assertIsNone(guardian_scope.deny_reason("https://app.example.com/api/x"))
            self.assertTrue(guardian_scope.deny_reason("https://evil.other.com/steal"))


if __name__ == "__main__":
    unittest.main()
