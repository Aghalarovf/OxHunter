#!/usr/bin/env python3
"""Workspace and Grok SKILL.md must carry the same hunt-kernel skip gates."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GROK = Path("/root/verum/versiya8/verumx8grok/SKILL.md")
NEEDLES = (
    "replay-validate",
    "oracle-sink",
    "coordinate_wave",
    "findings_gate",
    "identity-four",
    "guardian_scope",
    "promote.py",
    "mass-assign",
    "gql-field",
    "batch-id",
    "session-health",
    "wave-required",
    "oob-sink",
    "stored-xss",
    "intercept_history",
    "REPLAY_MODEL",
    "sqlmap",
    "alloy",
    "retire",
)


class TestKernelContract(unittest.TestCase):
    def test_workspace_skill_kernel(self):
        text = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertLess(len(text.splitlines()), 500)
        for needle in NEEDLES:
            self.assertIn(needle, text, needle)

    def test_grok_skill_kernel_and_runtime(self):
        if not GROK.is_file():
            self.skipTest("grok tree SKILL.md not present")
        text = GROK.read_text(encoding="utf-8")
        self.assertLess(len(text.splitlines()), 500)
        for needle in NEEDLES:
            self.assertIn(needle, text, needle)
        self.assertIn("spawn_subagent", text)
        self.assertIn("SKILL_DIR", text)


if __name__ == "__main__":
    unittest.main()
