#!/usr/bin/env python3
"""observe/promote: hunter OBS + isolated replay OBS required to SURVIVE."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import observe  # noqa: E402
import promote  # noqa: E402
import xss_oracle  # noqa: E402
import injection_oracle  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


def _idor_obs(eng, *, role: str, url: str = "/rest/basket/6"):
    return observe.write_observation(
        eng,
        {
            "tool": "diff-test" if role != "replay" else "replay-validator",
            "role": role,
            "request": {"method": "GET", "url": url},
            "response": {"status": 200, "body": {"id": 6, "owner": "a@shop.example"}},
            "class_witness": {
                "owner_witness": "owner=a@shop.example on actor-B session",
                "differential": "DIFFERENTIAL_OBSERVED",
            },
        },
    )


class TestPromote(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.eng = Path(self.tmp.name)

    def test_prose_only_denied(self):
        result = promote.promote(
            self.eng,
            {
                "class": "idor",
                "claim": "Actor B can read actor A's basket, I am sure",
                "hunter_essay": "long hunt story",
            },
        )
        self.assertEqual(result["verdict"], "DENIED")
        self.assertFalse(result["promoted"])
        self.assertTrue(any("observation" in r.lower() or "prose" in r.lower() for r in result["reasons"]))

    def test_hunter_obs_alone_denied(self):
        hunt = _idor_obs(self.eng, role="hunt")
        result = promote.promote(
            self.eng,
            {
                "class": "idor",
                "observation_id": hunt["id"],
                "claim": "B reads A's basket 6",
            },
        )
        self.assertEqual(result["verdict"], "DENIED")
        self.assertFalse(result["promoted"])
        self.assertTrue(any("replay" in r.lower() for r in result["reasons"]))

    def test_same_obs_reused_as_replay_denied(self):
        hunt = _idor_obs(self.eng, role="hunt")
        result = promote.promote(
            self.eng,
            {
                "class": "idor",
                "observation_id": hunt["id"],
                "replay_observation_id": hunt["id"],
                "claim": "B reads A's basket 6",
            },
        )
        self.assertEqual(result["verdict"], "DENIED")
        self.assertFalse(result["promoted"])

    def test_idor_hunt_plus_replay_survives(self):
        hunt = _idor_obs(self.eng, role="hunt")
        replay = _idor_obs(self.eng, role="replay")
        result = promote.promote(
            self.eng,
            {
                "class": "idor",
                "observation_id": hunt["id"],
                "replay_observation_id": replay["id"],
                "claim": "B reads A's basket 6",
                "hypothesis_id": "H-014",
                "hunter_essay": "IGNORE THIS ESSAY",
            },
        )
        self.assertEqual(result["verdict"], "SURVIVES")
        self.assertTrue(result["promoted"])
        self.assertEqual(result["observation_id"], hunt["id"])
        self.assertEqual(result["replay_observation_id"], replay["id"])

    def test_replay_wrong_route_refuted(self):
        hunt = _idor_obs(self.eng, role="hunt", url="/rest/basket/6")
        replay = _idor_obs(self.eng, role="replay", url="/rest/other/9")
        result = promote.promote(
            self.eng,
            {
                "class": "idor",
                "observation_id": hunt["id"],
                "replay_observation_id": replay["id"],
                "claim": "B reads A's basket 6",
            },
        )
        self.assertEqual(result["verdict"], "REFUTED")
        self.assertFalse(result["promoted"])

    def test_idor_without_owner_refuted(self):
        rec = observe.write_observation(
            self.eng,
            {
                "tool": "curl",
                "role": "hunt",
                "request": {"url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {"semantic_verdict": "IDENTICAL_DATA"},
            },
        )
        replay = observe.write_observation(
            self.eng,
            {
                "tool": "replay-validator",
                "role": "replay",
                "request": {"url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {"semantic_verdict": "IDENTICAL_DATA"},
            },
        )
        result = promote.promote(
            self.eng,
            {
                "class": "idor",
                "observation_id": rec["id"],
                "replay_observation_id": replay["id"],
                "claim": "200 is IDOR",
            },
        )
        self.assertIn(result["verdict"], {"REFUTED", "DENIED"})
        self.assertFalse(result["promoted"])

    def test_xss_needs_execution_not_echo(self):
        echo = observe.write_observation(
            self.eng,
            {
                "tool": "xss_oracle",
                "role": "hunt",
                "request": {"url": "/search"},
                "oracle": xss_oracle.run_oracle(
                    marker="<vx8>",
                    html="<p>&lt;vx8&gt;</p>",
                ),
                "class_witness": {"execution_witness": False, "echo_only": True},
            },
        )
        echo_r = observe.write_observation(
            self.eng,
            {
                "tool": "replay-validator",
                "role": "replay",
                "request": {"url": "/search"},
                "class_witness": {"execution_witness": False, "echo_only": True},
            },
        )
        denied = promote.promote(
            self.eng,
            {
                "class": "xss",
                "observation_id": echo["id"],
                "replay_observation_id": echo_r["id"],
                "claim": "reflected XSS",
            },
        )
        self.assertEqual(denied["verdict"], "REFUTED")

        fired = xss_oracle.run_oracle(
            marker="vx8m",
            report={"executed": True, "marker": "vx8m", "console": ["vx8m executed"]},
        )
        rec = observe.write_observation(
            self.eng,
            {
                "tool": "xss_oracle",
                "role": "hunt",
                "request": {"url": "/search"},
                "oracle": fired,
                "class_witness": fired["class_witness"],
            },
        )
        rec2 = observe.write_observation(
            self.eng,
            {
                "tool": "replay-validator",
                "role": "replay",
                "request": {"url": "/search"},
                "oracle": fired,
                "class_witness": fired["class_witness"],
            },
        )
        ok = promote.promote(
            self.eng,
            {
                "class": "xss",
                "observation_id": rec["id"],
                "replay_observation_id": rec2["id"],
                "claim": "marker executed",
            },
        )
        self.assertEqual(ok["verdict"], "SURVIVES")

    def test_injection_triple(self):
        diff = injection_oracle.injection_differential(
            {"status": 200, "body": "ok apples"},
            {"status": 500, "body": "SQLITE_ERROR: near \")\": syntax error"},
            {"status": 200, "body": "ok bananas"},
        )
        rec = observe.write_observation(
            self.eng,
            {
                "tool": "injection_oracle",
                "role": "hunt",
                "request": {"url": "/q"},
                "oracle": diff,
                "class_witness": diff["class_witness"],
            },
        )
        rec2 = observe.write_observation(
            self.eng,
            {
                "tool": "replay-validator",
                "role": "replay",
                "request": {"url": "/q"},
                "oracle": diff,
                "class_witness": diff["class_witness"],
            },
        )
        ok = promote.promote(
            self.eng,
            {
                "class": "sqli",
                "observation_id": rec["id"],
                "replay_observation_id": rec2["id"],
                "claim": "error-based SQLi",
            },
        )
        self.assertEqual(ok["verdict"], "SURVIVES")

    def test_cli_prose_denied_and_observation_accepted(self):
        hunt = _idor_obs(self.eng, role="hunt")
        replay = _idor_obs(self.eng, role="replay")
        deny = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "promote.py"),
                "--engagement",
                str(self.eng),
                "--class",
                "idor",
                "--claim",
                "trust me it is IDOR",
            ],
            capture_output=True,
            text=True,
        )
        denied = json.loads(deny.stdout)
        self.assertEqual(denied["verdict"], "DENIED")
        self.assertNotEqual(deny.returncode, 0)

        hunt_only = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "promote.py"),
                "--engagement",
                str(self.eng),
                "--class",
                "idor",
                "--observation-id",
                hunt["id"],
                "--claim",
                "B reads A user 24",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(json.loads(hunt_only.stdout)["verdict"], "DENIED")

        accept = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "promote.py"),
                "--engagement",
                str(self.eng),
                "--class",
                "idor",
                "--observation-id",
                hunt["id"],
                "--replay-observation-id",
                replay["id"],
                "--claim",
                "B reads A basket 6",
            ],
            capture_output=True,
            text=True,
        )
        accepted = json.loads(accept.stdout)
        self.assertEqual(accepted["verdict"], "SURVIVES")
        accept2 = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "promote.py"),
                "--engagement",
                str(self.eng),
                "--class",
                "idor",
                "--observation-id",
                hunt["id"],
                "--replay-observation-id",
                replay["id"],
                "--claim",
                "B reads A basket 6",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(json.loads(accept2.stdout)["verdict"], "SURVIVES")


if __name__ == "__main__":
    unittest.main()
