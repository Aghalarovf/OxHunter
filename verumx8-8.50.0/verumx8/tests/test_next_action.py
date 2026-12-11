#!/usr/bin/env python3
"""next_action.py prefers leak/instance hops over jwt/protocol/race tourism."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import next_action  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


def _eng(test: unittest.TestCase, files: dict[str, str]) -> Path:
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    hs = root / "hunt-state.json"
    if hs.is_file():
        try:
            data = json.loads(hs.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("recon_pass_done", True)
                hs.write_text(json.dumps(data) + "\n", encoding="utf-8")
        except json.JSONDecodeError:
            pass
    return root


def _sel(state: dict) -> dict:
    s = dict(state)
    s.setdefault("recon_pass_done", True)
    return next_action.select_next_action(s)


class TestNextAction(unittest.TestCase):
    def test_unfinished_recon_cannot_idle_or_tourism(self):
        chosen = next_action.select_next_action(
            {
                "leaks": [],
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
            }
        )
        self.assertEqual(chosen.get("probe"), "recon_pass")
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")

    def test_prefers_instance_leak_over_jwt_probe(self):
        state = {
            "leaks": [
                {
                    "field": "basket_id",
                    "id": "6",
                    "source": "GET /rest/user/whoami",
                    "unlocks_route": "/rest/basket/6",
                    "hypothesis_id": "H-014",
                }
            ],
            "instance_routes": [
                {"method": "GET", "path": "/api/Users/24", "id": "24", "family": "/api/Users/{id}"},
                {"method": "GET", "path": "/rest/basket/6", "id": "6", "family": "/rest/basket/{id}"},
            ],
            "collection_routes": ["/api/Users", "/rest/basket"],
            "joints": [],
            "seen_tokens": [],
            "queue": [
                {
                    "id": "H-099",
                    "class": "jwt",
                    "probe": "jwt-probe",
                    "asset": "/auth/token",
                    "status": "TESTABLE",
                    "ev": "9.9",
                }
            ],
            "hypotheses": [
                {
                    "id": "H-014",
                    "class": "idor",
                    "asset": "/rest/basket/6",
                    "status": "GROUNDED",
                    "evidence_span": "leaked basket_id=6 from GET /rest/user/whoami",
                }
            ],
            "actors": 2,
        }
        chosen = _sel(state)
        self.assertNotIn(str(chosen.get("probe") or ""), next_action.TOURISM_PROBES)
        self.assertNotEqual(chosen.get("id"), "H-099")
        self.assertIn("/rest/basket/6", chosen.get("route") or "")
        self.assertIn(chosen.get("kind"), {"intensify-instance", "harvest-instance", "sibling"})

    def test_skips_race_and_protocol_without_joint(self):
        state = {
            "leaks": [],
            "instance_routes": [{"method": "GET", "path": "/api/Users/24", "id": "24"}],
            "joints": [],
            "queue": [
                {"id": "H-R", "class": "race", "probe": "race-probe", "asset": "/coupon", "status": "TESTABLE"},
                {"id": "H-P", "class": "protocol", "probe": "protocol-probe", "asset": "/", "status": "TESTABLE"},
            ],
        }
        chosen = _sel(state)
        self.assertEqual(chosen["kind"], "harvest-instance")
        self.assertEqual(chosen["route"], "/api/Users/24")

    def test_jwt_allowed_when_jwt_joint_present(self):
        state = {
            "leaks": [],
            "instance_routes": [],
            "joints": ["jwt", "jwks"],
            "queue": [
                {"id": "H-JWT", "class": "jwt", "probe": "jwt-probe", "asset": "/auth/token", "status": "TESTABLE"}
            ],
        }
        chosen = _sel(state)
        self.assertEqual(chosen["id"], "H-JWT")
        self.assertEqual(chosen.get("probe"), "jwt-probe")

    def test_compute_from_engagement_files(self):
        root = _eng(
            self,
            {
                "hunt-state.json": json.dumps(
                    {
                        "leaks": [
                            {
                                "field": "user_id",
                                "id": "24",
                                "source": "/api/me",
                                "unlocks_route": "/api/Users/24",
                            }
                        ],
                        "instance_routes": [
                            {"method": "GET", "path": "/api/Users/24", "id": "24"}
                        ],
                        "joints": [],
                    }
                ),
                "QUEUE.md": "id: H-099\nclass: jwt\nprobe: jwt-probe\nasset: /token\nstatus: TESTABLE\nev: 9\n",
                "HYPOTHESES.md": "id: H-001\nclass: idor\nasset: /api/Users/24\nstatus: GROUNDED\nevidence_span: leaked user_id=24\n",
                "PRODUCT.md": "objects: user, basket\n",
            }
        )
        chosen = next_action.compute(root)
        self.assertIn("/api/Users/24", chosen["route"])
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")

    def test_harvested_instance_is_selectable_next_action(self):
        sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
        import harvest_surface

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        har = Path(__file__).parent / "fixtures" / "spa-traffic.har"
        harvested = harvest_surface.harvest(har)
        harvest_surface.merge_into_state(eng, harvested)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        hs["recon_pass_done"] = True
        (eng / "hunt-state.json").write_text(json.dumps(hs) + "\n", encoding="utf-8")
        (eng / "QUEUE.md").write_text(
            "id: H-099\nclass: jwt\nprobe: jwt-probe\nasset: /token\nstatus: TESTABLE\n",
            encoding="utf-8",
        )
        chosen = next_action.compute(eng)
        self.assertIn(chosen["route"], {"/api/Users/24", "/rest/basket/6"})
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertNotIn("jwt", (chosen.get("kind") or "").lower())

    def test_harvested_job_id_without_route_is_next_not_idle(self):
        """LedgerLab miss: job id leaked, export download never scheduled."""
        state = {
            "leaks": [],
            "instance_routes": [],
            "deep_routes": [
                "/api/v2/projects/prj_south/invoices/inv_south",
            ],
            "harvested_ids": {"jobs": ["job_53fb8487-086c-44ab-b217-exportnorth"]},
            "coverage": [
                {
                    "id": "C-017",
                    "node": "job export job_53fb8487-086c-44ab-b217-exportnorth",
                    "status": "unknown",
                }
            ],
            "joints": [],
            "queue": [
                {
                    "id": "H-099",
                    "class": "jwt",
                    "probe": "jwt-probe",
                    "asset": "/token",
                    "status": "TESTABLE",
                }
            ],
        }
        chosen = _sel(state)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertIn("job_53fb8487-086c-44ab-b217-exportnorth", chosen.get("route") or "")
        self.assertTrue(
            "export" in (chosen.get("route") or "") or "jobs" in (chosen.get("route") or "")
        )

    def test_prose_coverage_gap_is_map_gap_not_idle(self):
        """Unknown coverage without a URL must keep mapping any target — not idle-map."""
        state = {
            "leaks": [],
            "instance_routes": [],
            "collection_routes": ["/api/v1/items"],
            "deep_routes": ["/api/v1/items"],
            "coverage": [
                {"id": "C-099", "node": "invite / webhook joints", "status": "unknown"}
            ],
            "queue": [],
            "joints": [],
        }
        chosen = _sel(state)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertEqual(chosen["kind"], "map-gap")
        self.assertIn(chosen.get("probe"), {"ffuf_recon", "auth_crawl", "graphql_recon", "param_mine", "discover_surface"})

    def test_leaked_id_uses_observed_prefix_not_one_product(self):
        state = {
            "leaks": [],
            "instance_routes": [],
            "collection_routes": ["/rest/v3/items"],
            "harvested_ids": {"users": ["usr_abc"]},
            "deep_routes": [],
            "joints": [],
            "queue": [],
        }
        chosen = _sel(state)
        self.assertIn("usr_abc", chosen.get("route") or "")
        self.assertTrue(
            (chosen.get("route") or "").startswith("/rest/v3/")
            or (chosen.get("route") or "").startswith("/api")
        )

    def test_open_coverage_beats_empty_high_ev_queue(self):
        state = {
            "leaks": [],
            "instance_routes": [],
            "deep_routes": ["/api/v2/me"],
            "coverage": [
                {"id": "C-016", "node": "POST /graphql Subscription billingEvents", "status": "unknown"}
            ],
            "queue": [],
            "joints": [],
        }
        chosen = _sel(state)
        self.assertEqual(chosen["kind"], "coverage-gap")
        self.assertEqual(chosen["id"], "C-016")
        self.assertIn("graphql", (chosen.get("route") or chosen.get("reason") or "").lower())

    def test_unlock_route_does_not_double_slug_id(self):
        leak = {
            "field": "id",
            "id": "aa",
            "unlocks_route": "/api/v2/me/aa",
            "source": "GET /api/v2/me",
        }
        route = next_action._unlock_route(leak, {"instance_routes": []})
        self.assertEqual(route, "/api/v2/me/aa")
        chosen = _sel(
            {"leaks": [leak], "instance_routes": [], "joints": [], "queue": []}
        )
        self.assertEqual(chosen.get("route"), "/api/v2/me/aa")
        self.assertNotIn("/aa/aa", chosen.get("route") or "")

    def test_click_chunk_and_header_param_not_idle(self):
        state = {
            "leaks": [],
            "instance_routes": [
                {"method": "GET", "path": "/api/v2/click-only/55", "id": "55"}
            ],
            "collection_routes": ["/api/v2/lazy-inbox/12"],
            "params_by_route": {
                "/gate": [
                    {"param": "X-Debug", "method": "GET", "channel": "header", "reflected": True}
                ]
            },
            "auth_crawl_done": True,
            "param_mine_done": True,
            "joints": [],
            "queue": [
                {
                    "id": "H-099",
                    "class": "jwt",
                    "probe": "jwt-probe",
                    "asset": "/token",
                    "status": "TESTABLE",
                }
            ],
        }
        chosen = _sel(state)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        blob = (chosen.get("route") or "") + (chosen.get("reason") or "")
        self.assertTrue(
            "click-only" in blob or "lazy-inbox" in blob or "gate" in blob or "X-Debug" in blob
        )

    def test_crawl_and_post_param_are_not_idle_or_tourism(self):
        state = {
            "leaks": [],
            "instance_routes": [
                {"method": "GET", "path": "/api/v2/hidden-box/77", "id": "77"}
            ],
            "params_by_route": {
                "/notes": [{"param": "debug", "method": "POST", "reflected": True}]
            },
            "auth_crawl_done": True,
            "param_mine_done": True,
            "joints": [],
            "queue": [
                {
                    "id": "H-099",
                    "class": "jwt",
                    "probe": "jwt-probe",
                    "asset": "/token",
                    "status": "TESTABLE",
                }
            ],
        }
        chosen = _sel(state)
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertTrue(
            "hidden-box" in (chosen.get("route") or "")
            or chosen.get("route") == "/notes"
            or chosen.get("action") == "POST"
        )

    def test_cli_twice(self):
        root = _eng(
            self,
            {
                "hunt-state.json": json.dumps(
                    {
                        "leaks": [
                            {
                                "field": "basket_id",
                                "id": "6",
                                "unlocks_route": "/rest/basket/6",
                                "hypothesis_id": "H-014",
                            }
                        ],
                        "instance_routes": [{"path": "/rest/basket/6", "id": "6", "method": "GET"}],
                        "joints": [],
                    }
                )
            }
        )
        cmd = [sys.executable, str(SCRIPTS / "next_action.py"), "--engagement", str(root), "--json"]
        first = subprocess.run(cmd, check=True, capture_output=True, text=True)
        second = subprocess.run(cmd, check=True, capture_output=True, text=True)
        a = json.loads(first.stdout)
        b = json.loads(second.stdout)
        self.assertEqual(a.get("kind"), b.get("kind"))
        self.assertNotEqual(a.get("kind"), "idle-map")
        self.assertNotEqual(a.get("probe"), "jwt-probe")
        if a.get("kind") == "wave-required":
            waved = subprocess.run(
                cmd + ["--wave"],
                check=True,
                capture_output=True,
                text=True,
            )
            w = json.loads(waved.stdout)
            self.assertEqual(w.get("kind"), "wave")
            self.assertTrue(any("basket/6" in str(j.get("route")) for j in w.get("jobs") or []))
        else:
            self.assertEqual(a["route"], "/rest/basket/6")
        self.assertEqual(len([a["id"], a.get("route"), a["reason"]]), 3)

    def test_second_look_and_parked_and_ws_frame_beat_jwt(self):
        chosen = _sel(
            {
                "recon_pass_done": True,
                "worldview": {
                    "second_look_pending": ["/ledger/invoices"],
                    "second_look_done": [],
                    "parked_429": ["/ledger/export-box"],
                    "parked_at": {"/ledger/export-box": "1"},
                },
                "ws_frame_paths": ["/ledger/ws-frame-box"],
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
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        blob = (chosen.get("kind") or "") + (chosen.get("route") or "") + (chosen.get("id") or "")
        self.assertTrue(
            "second-look" in blob.lower()
            or "invoices" in blob
            or "ws-frame" in blob
            or "export-box" in blob,
            chosen,
        )

    def test_grounded_xss_sink_beats_jwt_tourism(self):
        chosen = _sel(
            {
                "recon_pass_done": True,
                "params_by_route": {
                    "/search": [{"param": "q", "method": "GET"}],
                },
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
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertIn("q=", chosen.get("route") or "")

    def test_hunt_obs_forces_replay_agent_not_idle_or_tourism(self):
        import observe

        root = _eng(
            self,
            {
                "hunt-state.json": json.dumps(
                    {
                        "recon_pass_done": True,
                        "collection_routes": ["/ledger/other-box"],
                        "deep_routes": [],
                        "queue": [
                            {
                                "id": "H-099",
                                "class": "jwt",
                                "probe": "jwt-probe",
                                "asset": "/token",
                                "status": "TESTABLE",
                            }
                        ],
                    }
                )
            },
        )
        observe.write_observation(
            root,
            {
                "tool": "diff-test",
                "role": "hunt",
                "request": {"method": "GET", "url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {"owner_witness": "A on B session"},
            },
        )
        chosen = next_action.compute(root)
        self.assertEqual(chosen.get("kind"), "replay-validate")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertIn("basket/6", chosen.get("route") or "")
        observe.write_observation(
            root,
            {
                "tool": "replay-validator",
                "role": "replay",
                "request": {"method": "GET", "url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {"owner_witness": "A on B session"},
            },
        )
        after = next_action.compute(root)
        self.assertNotEqual(after.get("kind"), "replay-validate")

    def test_empty_role_with_class_witness_defaults_hunt_and_forces_replay(self):
        import observe

        root = _eng(
            self,
            {
                "hunt-state.json": json.dumps(
                    {"recon_pass_done": True, "collection_routes": ["/ledger/other-box"]}
                )
            },
        )
        rec = observe.write_observation(
            root,
            {
                "tool": "diff-test",
                "request": {"method": "GET", "url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {"owner_witness": "A on B session"},
            },
        )
        self.assertEqual(rec.get("role"), "hunt")
        chosen = next_action.compute(root)
        self.assertEqual(chosen.get("kind"), "replay-validate")


if __name__ == "__main__":
    unittest.main()
