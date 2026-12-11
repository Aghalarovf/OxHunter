#!/usr/bin/env python3
"""Wave debrief merge — duplicate route fail-closed."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import debrief_wave  # noqa: E402
import guardian_scope  # noqa: E402


class TestDebriefWave(unittest.TestCase):
    def test_merge_touched_and_park_429(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        wid = "w-0001"
        res = eng / "waves" / wid / "results"
        (eng / "waves" / wid / "jobs").mkdir(parents=True)
        res.mkdir(parents=True)
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "deep_routes": [], "coverage": []}) + "\n",
            encoding="utf-8",
        )
        (res / "j00.json").write_text(
            json.dumps(
                {
                    "job_id": "j00",
                    "route": "/ledger/a-box",
                    "status": "touched",
                    "hypothesis_excerpt": "B may read A invoice",
                }
            ),
            encoding="utf-8",
        )
        (res / "j01.json").write_text(
            json.dumps({"job_id": "j01", "route": "/ledger/b-box", "status": "parked_429"}),
            encoding="utf-8",
        )
        out = debrief_wave.debrief(eng, wid)
        self.assertTrue(out["ok"], out)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertIn("/ledger/b-box", hs["worldview"]["parked_429"])
        self.assertNotIn("/ledger/b-box", hs.get("deep_routes") or [])
        touched = hs["worldview"]["touched_by"]
        self.assertTrue(
            any(k.startswith("/ledger/a-box") and v == "j00" for k, v in touched.items()),
            touched,
        )
        hyp = (eng / "HYPOTHESES.md").read_text(encoding="utf-8")
        self.assertIn("invoice", hyp.lower())
        cov = (eng / "COVERAGE.md").read_text(encoding="utf-8")
        self.assertIn("a-box", cov)
        self.assertIn("parked_429", cov)
        self.assertIn("/ledger/a-box", hs["worldview"].get("second_look_pending") or [])

    def test_duplicate_route_fail_closed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        wid = "w-0001"
        res = eng / "waves" / wid / "results"
        (eng / "waves" / wid / "jobs").mkdir(parents=True)
        res.mkdir(parents=True)
        (eng / "hunt-state.json").write_text(json.dumps({"deep_routes": []}) + "\n", encoding="utf-8")
        for name in ("j00.json", "j01.json"):
            (res / name).write_text(
                json.dumps({"job_id": name, "route": "/ledger/same-box", "status": "deep"}),
                encoding="utf-8",
            )
        out = debrief_wave.debrief(eng, wid)
        self.assertFalse(out["ok"])
        self.assertIn("same-box", " ".join(out.get("conflicts") or []))
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        deep = hs.get("deep_routes") or []
        self.assertLessEqual(deep.count("/ledger/same-box"), 1)


class TestGuardianScope(unittest.TestCase):
    def test_blocks_out_of_scope_host(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "SCOPE.in.md").write_text("https://app.example.com/\n", encoding="utf-8")
        (eng / "SCOPE.out.md").write_text("https://evil.other.com/\n", encoding="utf-8")
        ok = guardian_scope.allowed(eng, "https://app.example.com/api/x")
        self.assertTrue(ok["allowed"], ok)
        bad = guardian_scope.allowed(eng, "https://evil.other.com/steal")
        self.assertFalse(bad["allowed"], bad)
        rel = guardian_scope.allowed(eng, "/ledger/local")
        self.assertTrue(rel["allowed"], rel)
        gone = guardian_scope.allowed(eng, "/users", method="DELETE")
        self.assertFalse(gone["allowed"], gone)


class TestDebriefRefuseFalseDeep(unittest.TestCase):
    def test_replay_job_deep_without_replay_obs_stays_touched(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        wid = "w-0001"
        jobs = eng / "waves" / wid / "jobs"
        res = eng / "waves" / wid / "results"
        jobs.mkdir(parents=True)
        res.mkdir(parents=True)
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "deep_routes": [], "coverage": []}) + "\n",
            encoding="utf-8",
        )
        (jobs / "j00.json").write_text(
            json.dumps(
                {
                    "job_id": "j00",
                    "route": "/rest/basket/6",
                    "kind": "replay-validate",
                }
            ),
            encoding="utf-8",
        )
        (res / "j00.json").write_text(
            json.dumps(
                {
                    "job_id": "j00",
                    "route": "/rest/basket/6",
                    "status": "deep",
                    "observation_ids": [],
                }
            ),
            encoding="utf-8",
        )
        out = debrief_wave.debrief(eng, wid)
        self.assertTrue(out["ok"], out)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertNotIn("/rest/basket/6", hs.get("deep_routes") or [])

    def test_result_route_mismatch_is_ignored(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        wid = "w-0001"
        jobs = eng / "waves" / wid / "jobs"
        res = eng / "waves" / wid / "results"
        jobs.mkdir(parents=True)
        res.mkdir(parents=True)
        (eng / "hunt-state.json").write_text(
            json.dumps({"deep_routes": [], "coverage": []}) + "\n", encoding="utf-8"
        )
        (jobs / "j00.json").write_text(
            json.dumps({"job_id": "j00", "route": "/api/invoices/9", "kind": "harvest-instance"}),
            encoding="utf-8",
        )
        (res / "j00.json").write_text(
            json.dumps({"job_id": "j00", "route": "/", "status": "deep"}),
            encoding="utf-8",
        )
        out = debrief_wave.debrief(eng, wid)
        self.assertTrue(out["ok"], out)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertNotIn("/", hs.get("deep_routes") or [])
        self.assertNotIn("/api/invoices/9", hs.get("deep_routes") or [])

    def test_under_min_attempts_without_obs_stays_touched(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        wid = "w-0001"
        jobs = eng / "waves" / wid / "jobs"
        res = eng / "waves" / wid / "results"
        jobs.mkdir(parents=True)
        res.mkdir(parents=True)
        (eng / "hunt-state.json").write_text(
            json.dumps({"deep_routes": [], "coverage": []}) + "\n", encoding="utf-8"
        )
        (jobs / "j00.json").write_text(
            json.dumps(
                {
                    "job_id": "j00",
                    "route": "/api/invoices/9",
                    "kind": "harvest-instance",
                    "solver_min": 8,
                }
            ),
            encoding="utf-8",
        )
        (res / "j00.json").write_text(
            json.dumps(
                {
                    "job_id": "j00",
                    "route": "/api/invoices/9",
                    "status": "deep",
                    "attempts": 1,
                    "observation_ids": [],
                }
            ),
            encoding="utf-8",
        )
        out = debrief_wave.debrief(eng, wid)
        self.assertTrue(out["ok"], out)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertNotIn("/api/invoices/9", hs.get("deep_routes") or [])
        self.assertEqual((hs.get("worldview") or {}).get("solver_attempts", {}).get("/api/invoices/9"), 1)


if __name__ == "__main__":
    unittest.main()
