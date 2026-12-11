#!/usr/bin/env python3
"""Grounded sinks from JS/HAR and identity-four leftover."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import harvest_surface  # noqa: E402
import next_action  # noqa: E402
import observe  # noqa: E402
import sinks  # noqa: E402


class TestSinks(unittest.TestCase):
    def test_js_fetch_query_is_xss_sink(self):
        rows = sinks.from_text("fetch('/search?q='+x)")
        self.assertTrue(any(r["param"] == "q" and r["route"] == "/search" for r in rows))
        self.assertEqual(rows[0]["oracle"], "xss")

    def test_har_order_param_is_injection_sink(self):
        rows = sinks.from_url("https://app.example.com/export?order=id")
        self.assertEqual(rows[0]["oracle"], "injection")
        self.assertEqual(rows[0]["route"], "/export")
        harvested = harvest_surface.harvest(
            [{"method": "GET", "url": "https://app.example.com/export?order=id"}]
        )
        self.assertTrue(any(s["param"] == "order" for s in harvested.get("sinks") or []))

    def test_sinks_force_oracle_sink_not_jwt(self):
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "sinks": [{"route": "/search", "param": "q", "oracle": "xss"}],
                "queue": [
                    {
                        "id": "H-099",
                        "class": "jwt",
                        "probe": "jwt-probe",
                        "asset": "/token",
                        "status": "TESTABLE",
                    }
                ],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "oracle-sink")
        self.assertEqual(chosen.get("probe"), "xss_oracle")

    def test_discover_js_body_records_sinks(self):
        rows = sinks.from_text("const u = '/help/search?q=' + q")
        self.assertTrue(any(r["route"] == "/help/search" for r in rows))


class TestIdentityFour(unittest.TestCase):
    def test_two_actors_instance_forces_identity_four(self):
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "actors": 2,
                "instance_routes": [
                    {"method": "GET", "path": "/api/invoices/9", "id": "9"}
                ],
                "queue": [
                    {
                        "id": "H-099",
                        "class": "jwt",
                        "probe": "jwt-probe",
                        "asset": "/token",
                        "status": "TESTABLE",
                    }
                ],
                "joints": [],
                "deep_routes": ["/api/invoices/9"],
            }
        )
        self.assertEqual(chosen.get("kind"), "identity-four")
        self.assertIn("invoices/9", chosen.get("route") or "")

    def test_one_actor_no_identity_four(self):
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "actors": 1,
                "instance_routes": [
                    {"method": "GET", "path": "/api/invoices/9", "id": "9"}
                ],
                "deep_routes": [],
            }
        )
        self.assertNotEqual(chosen.get("kind"), "identity-four")

    def test_write_method_on_mutating_instance(self):
        hops = next_action.identity_four_leftovers(
            {
                "actors": 2,
                "instance_routes": [
                    {"method": "PATCH", "path": "/api/invoices/9", "id": "9"}
                ],
            }
        )
        self.assertEqual(hops[0]["action"], "PATCH")

    def test_owner_witness_clears_identity_four(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        observe.write_observation(
            eng,
            {
                "tool": "diff-test",
                "role": "hunt",
                "request": {"url": "/api/invoices/9"},
                "response": {"status": 200},
                "class_witness": {"owner_witness": "A on B"},
            },
        )
        hops = next_action.identity_four_leftovers(
            {
                "actors": 2,
                "_engagement": str(eng),
                "instance_routes": [{"method": "GET", "path": "/api/invoices/9"}],
            }
        )
        self.assertEqual(hops, [])


if __name__ == "__main__":
    unittest.main()
