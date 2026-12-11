#!/usr/bin/env python3
"""harvest_surface.py records instance URLs and owned ids, not only collection roots."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import harvest_surface  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "spa-traffic.har"
SCRIPTS = Path(__file__).parent.parent / "scripts"


class TestHarvestSurface(unittest.TestCase):
    def test_har_emits_instance_routes_and_owned_ids(self):
        result = harvest_surface.harvest(FIXTURE)
        paths = {r["path"] for r in result["instance_routes"]}
        self.assertIn("/api/Users/24", paths)
        self.assertIn("/rest/basket/6", paths)
        collections = set(result["collection_routes"])
        self.assertIn("/api/Users", collections)
        self.assertIn("/rest/basket", collections)
        # collection roots must not be the only thing recorded
        self.assertTrue(paths - collections)
        owned_flat = [v for vs in result["owned_ids"].values() for v in vs]
        self.assertIn("24", owned_flat)
        self.assertIn("6", owned_flat)
        unlocks = {leak["unlocks_route"] for leak in result["leaks"]}
        self.assertIn("/api/Users/24", unlocks)
        self.assertIn("/rest/basket/6", unlocks)
        self.assertNotIn("/rest/user/whoami/6", unlocks)

    def test_xhr_array_equivalent(self):
        xhr = [
            {"method": "GET", "url": "https://shop.example/api/Users"},
            {"method": "GET", "url": "https://shop.example/api/Users/24", "response_body": '{"id":24}'},
            {"method": "GET", "url": "https://shop.example/rest/basket/6"},
        ]
        result = harvest_surface.harvest(xhr)
        paths = {r["path"] for r in result["instance_routes"]}
        self.assertIn("/api/Users/24", paths)
        self.assertIn("/rest/basket/6", paths)

    def test_merge_into_engagement_state(self):
        tmp = tempfile.TemporaryDirectory()
        eng = Path(tmp.name)
        harvested = harvest_surface.harvest(FIXTURE)
        state = harvest_surface.merge_into_state(eng, harvested)
        disk = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        paths = {r["path"] for r in disk["instance_routes"]}
        self.assertIn("/api/Users/24", paths)
        self.assertIn("/rest/basket/6", paths)
        self.assertEqual(state["instance_routes"], disk["instance_routes"])

    def test_cli_twice(self):
        tmp = tempfile.TemporaryDirectory()
        eng = Path(tmp.name)
        cmd = [
            sys.executable,
            str(SCRIPTS / "harvest_surface.py"),
            str(FIXTURE),
            "--engagement",
            str(eng),
        ]
        first = subprocess.run(cmd, check=True, capture_output=True, text=True)
        second = subprocess.run(cmd, check=True, capture_output=True, text=True)
        a = json.loads(first.stdout)
        b = json.loads(second.stdout)
        paths = {r["path"] for r in a["instance_routes"]}
        self.assertIn("/api/Users/24", paths)
        self.assertIn("/rest/basket/6", paths)
        self.assertEqual({r["path"] for r in b["instance_routes"]}, paths)


if __name__ == "__main__":
    unittest.main()
