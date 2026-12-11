#!/usr/bin/env python3
"""Disjoint wave jobs — coordinator does not hunt."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import coordinate_wave  # noqa: E402
import next_action  # noqa: E402


class TestCoordinateWave(unittest.TestCase):
    def test_six_collection_leftovers_six_disjoint_jobs(self):
        state = {
            "recon_pass_done": True,
            "collection_routes": [
                "/ledger/inv-a",
                "/ledger/inv-b",
                "/ledger/export-box",
                "/ledger/users-box",
                "/ledger/orders-box",
                "/ledger/webhooks-box",
            ],
            "deep_routes": [],
            "leaks": [],
            "joints": [],
            "queue": [],
        }
        result = coordinate_wave.partition_jobs(state, cap=32)
        self.assertEqual(result["kind"], "wave")
        routes = [j["route"] for j in result["jobs"]]
        self.assertEqual(len(routes), len(set(routes)))
        self.assertGreaterEqual(len(routes), 6)
        for r in state["collection_routes"]:
            self.assertIn(r, routes)
        probes = {j.get("probe") for j in result["jobs"]}
        self.assertFalse(probes & {"jwt-probe", "protocol-probe", "race-probe"})

    def test_cap_cuts_jobs(self):
        routes = [f"/ledger/item-{i}" for i in range(40)]
        state = {"recon_pass_done": True, "collection_routes": routes, "deep_routes": []}
        result = coordinate_wave.partition_jobs(state, cap=8)
        self.assertEqual(result["kind"], "wave")
        self.assertEqual(len(result["jobs"]), 8)
        self.assertEqual(len({j["route"] for j in result["jobs"]}), 8)

    def test_unbounded_emits_all_leftovers(self):
        routes = [f"/ledger/item-{i}" for i in range(40)]
        state = {
            "recon_pass_done": True,
            "auth_crawl_done": True,
            "param_mine_done": True,
            "collection_routes": routes,
            "deep_routes": [],
        }
        result = coordinate_wave.partition_jobs(state)
        self.assertEqual(result["kind"], "wave")
        job_routes = {j["route"] for j in result["jobs"]}
        for r in routes:
            self.assertIn(r, job_routes)
        self.assertGreaterEqual(len(result["jobs"]), 40)

    def test_unfinished_recon_is_map_gap_not_wave(self):
        result = coordinate_wave.partition_jobs({"recon_pass_done": False}, cap=10)
        self.assertEqual(result["kind"], "map-gap")
        self.assertEqual(result["jobs"][0].get("probe"), "recon_pass")

    def test_write_wave_and_next_action_still_single_hop(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        state = {
            "recon_pass_done": True,
            "auth_crawl_done": True,
            "param_mine_done": True,
            "collection_routes": ["/ledger/a-box", "/ledger/b-box"],
            "deep_routes": [],
        }
        (eng / "hunt-state.json").write_text(json.dumps(state) + "\n", encoding="utf-8")
        part = coordinate_wave.partition_jobs(state, cap=32)
        out = coordinate_wave.write_wave(eng, part)
        self.assertEqual(out["kind"], "wave")
        self.assertTrue((eng / "waves" / out["wave_id"] / "jobs" / "j00.json").is_file())
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertEqual(len(hs["worldview"]["assignments"]), 2)
        routes = [a["route"] for a in hs["worldview"]["assignments"]]
        self.assertEqual(len(routes), len(set(routes)))
        one = next_action.compute(eng)
        self.assertNotEqual(one.get("kind"), "idle-map")


if __name__ == "__main__":
    unittest.main()
