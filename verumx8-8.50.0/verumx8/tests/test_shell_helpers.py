#!/usr/bin/env python3
"""
Tests for shell helper utilities and proxy leak resilience:
- scripts/oob-helper.sh
- scripts/caido-helper.sh
- scripts/check-tools.sh
- scripts/launch-browsers.sh
- is_local_proxy_up (no network egress)
"""
from __future__ import annotations

import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"


class TestShellHelpers(unittest.TestCase):
    def test_oob_helper_help(self):
        """scripts/oob-helper.sh help should succeed without requiring environment variables."""
        env = os.environ.copy()
        env.pop("VERUMX8_OOB_DIR", None)
        env.pop("VERUMX8_ENGAGEMENT", None)
        res = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "oob-helper.sh"), "help"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("usage:", res.stdout)

    def test_oob_helper_missing_env(self):
        """scripts/oob-helper.sh stop without env vars should exit 2."""
        env = os.environ.copy()
        env.pop("VERUMX8_OOB_DIR", None)
        env.pop("VERUMX8_ENGAGEMENT", None)
        res = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "oob-helper.sh"), "stop"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("set VERUMX8_OOB_DIR or VERUMX8_ENGAGEMENT", res.stderr)

    def test_oob_helper_check_events(self):
        """scripts/oob-helper.sh check TOKEN should correctly detect HIT and MISS."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env = os.environ.copy()
            env["VERUMX8_OOB_DIR"] = tmpdir

            # 1. No events file
            res = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "oob-helper.sh"), "check", "canary123"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 3)
            self.assertIn("NO-EVENTS", res.stdout)

            # 2. Write events file with token
            events_file = Path(tmpdir) / "events.jsonl"
            events_file.write_text('{"protocol":"dns","full_id":"canary123.oast.me"}\n', encoding="utf-8")

            # Check matching token
            res = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "oob-helper.sh"), "check", "canary123"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("HIT", res.stdout)

            # Check non-matching token
            res = subprocess.run(
                ["bash", str(SCRIPTS_DIR / "oob-helper.sh"), "check", "absent_token"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 4)
            self.assertIn("MISS", res.stdout)

    def test_caido_helper_status_and_stop(self):
        """scripts/caido-helper.sh should report status and stop cleanly."""
        res = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "caido-helper.sh"), "status"],
            capture_output=True,
            text=True,
        )
        self.assertIn(res.returncode, [0, 1])

        res = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "caido-helper.sh"), "stop"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("STOPPED", res.stdout)

    def test_launch_browsers_help(self):
        """scripts/launch-browsers.sh --help should exit 0 and print options."""
        res = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "launch-browsers.sh"), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("Usage:", res.stdout)
        self.assertIn("--actor-a", res.stdout)
        self.assertIn("--actor-b", res.stdout)

    def test_check_tools_runs(self):
        """scripts/check-tools.sh should check core toolchain without crashing."""
        res = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "check-tools.sh")],
            capture_output=True,
            text=True,
        )
        self.assertIn("=== required ===", res.stdout)

    def test_proxy_check_no_egress(self):
        """is_local_proxy_up must not reach out to external servers like httpbin."""
        for script_name in ["diff-test.py", "browser-sensor.py", "protocol-probe.py"]:
            file_path = SCRIPTS_DIR / script_name
            content = file_path.read_text(encoding="utf-8")
            self.assertNotIn("httpbin.org", content, f"Found external egress in {script_name}")
            self.assertIn("connect_ex", content, f"Expected socket connect in {script_name}")


if __name__ == "__main__":
    unittest.main()
