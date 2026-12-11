#!/usr/bin/env python3
"""findings_gate: CONFIRMED rows need promote journal hunt+replay ids."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import findings_gate  # noqa: E402
import observe  # noqa: E402
import promote  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


def _idor_pair(eng: Path):
    hunt = observe.write_observation(
        eng,
        {
            "tool": "diff-test",
            "role": "hunt",
            "request": {"method": "GET", "url": "/rest/basket/6"},
            "response": {"status": 200},
            "class_witness": {
                "owner_witness": "owner=a on B",
                "differential": "DIFFERENTIAL_OBSERVED",
            },
        },
    )
    replay = observe.write_observation(
        eng,
        {
            "tool": "replay-validator",
            "role": "replay",
            "request": {"method": "GET", "url": "/rest/basket/6"},
            "response": {"status": 200},
            "class_witness": {
                "owner_witness": "owner=a on B",
                "differential": "DIFFERENTIAL_OBSERVED",
            },
        },
    )
    return hunt, replay


class TestFindingsGate(unittest.TestCase):
    def test_hand_written_confirmed_denied(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "FINDINGS.md").write_text(
            "## F-001 CONFIRMED\n\nActor B reads A's basket. observation_id: OBS-001\n",
            encoding="utf-8",
        )
        out = findings_gate.check(eng)
        self.assertFalse(out["ok"])
        self.assertEqual(out["reason"], "ungated-confirmed")

    def test_promote_pair_then_findings_pass(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        hunt, replay = _idor_pair(eng)
        result = promote.promote(
            eng,
            {
                "class": "idor",
                "observation_id": hunt["id"],
                "replay_observation_id": replay["id"],
                "claim": "B reads A's basket 6",
            },
        )
        self.assertEqual(result["verdict"], "SURVIVES")
        journal = (eng / "evidence" / "promotions.jsonl").read_text(encoding="utf-8")
        self.assertIn(hunt["id"], journal)
        self.assertIn(replay["id"], journal)
        (eng / "FINDINGS.md").write_text(
            f"## F-001 CONFIRMED\n\nobservation_id: {hunt['id']}\n"
            f"replay_observation_id: {replay['id']}\n",
            encoding="utf-8",
        )
        out = findings_gate.check(eng)
        self.assertTrue(out["ok"], out)

    def test_two_hunt_obs_promote_denied(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        a = observe.write_observation(
            eng,
            {
                "tool": "diff-test",
                "role": "hunt",
                "request": {"url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {
                    "owner_witness": "x",
                    "differential": "DIFFERENTIAL_OBSERVED",
                },
            },
        )
        b = observe.write_observation(
            eng,
            {
                "tool": "diff-test",
                "role": "hunt",
                "request": {"url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {
                    "owner_witness": "x",
                    "differential": "DIFFERENTIAL_OBSERVED",
                },
            },
        )
        result = promote.promote(
            eng,
            {
                "class": "idor",
                "observation_id": a["id"],
                "replay_observation_id": b["id"],
                "claim": "B reads A",
            },
        )
        self.assertEqual(result["verdict"], "DENIED")
        self.assertFalse((eng / "evidence" / "promotions.jsonl").is_file())

    def test_report_gen_refuses_ungated_findings(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "FINDINGS.md").write_text("## F-001 CONFIRMED\nOBS-001 OBS-002\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text("{}", encoding="utf-8")
        out_dir = eng / "REPORTS"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "report-gen.py"),
                "--engagement",
                str(eng),
                "--url",
                "https://app.example.com/api/x",
                "--output-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(out_dir.exists() and any(out_dir.iterdir()))


if __name__ == "__main__":
    unittest.main()
