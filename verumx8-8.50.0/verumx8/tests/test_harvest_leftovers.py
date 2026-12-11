#!/usr/bin/env python3
"""Harvest JS/HAR/AUTH → leftover hops (not pre-stuffed leftover arrays)."""
from __future__ import annotations

import http.server
import json
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import coordinate_wave  # noqa: E402
import discover_surface  # noqa: E402
import harvest_surface  # noqa: E402
import next_action  # noqa: E402
import recon_pass  # noqa: E402
import sinks  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"
JWT = {
    "id": "H-099",
    "class": "jwt",
    "probe": "jwt-probe",
    "asset": "/token",
    "status": "TESTABLE",
}

JS = """
fetch('/api/users/me', {method: 'PATCH', body: JSON.stringify({role: 'admin', price: 0})});
fetch('/api/invoices?ids[]=1&ids[]=2');
query User($id: ID!) { user(id: $id) { email balance } }
fetch('/invite/accept?token=abc');
el.innerHTML = q;
"""


def _state_from_harvest() -> dict:
    xhr = [
        {
            "method": "PATCH",
            "url": "https://app.example.com/api/users/me",
            "body": '{"role":"admin","price":0}',
        },
        {"method": "GET", "url": "https://app.example.com/api/invoices?ids[]=1&ids[]=2"},
        {"method": "GET", "url": "https://app.example.com/api/orgs/1/invoices/9"},
        {"method": "GET", "url": "https://app.example.com/api/orgs/2/invoices/9"},
    ]
    harvested = harvest_surface.harvest(xhr)
    mass = list(harvested.get("mass_keys") or []) + sinks.mass_from_text(JS)
    batch = list(harvested.get("batch_routes") or []) + sinks.batch_from_text(JS)
    ops = discover_surface.parse_gql_documents(JS)
    sink_rows = list(harvested.get("sinks") or []) + sinks.from_text(JS)
    joints = ["invite"] if "invite" in JS.lower() else []
    return {
        "recon_pass_done": True,
        "actors": 2,
        "instance_routes": harvested.get("instance_routes") or [],
        "mass_keys": mass,
        "batch_routes": batch,
        "graphql_ops": ops,
        "sinks": sink_rows,
        "joints": joints,
        "collection_routes": harvested.get("collection_routes") or [],
        "queue": [JWT],
        "joints": joints,
        "deep_routes": [],
    }


class TestHarvestToLeftover(unittest.TestCase):
    def test_mass_assign_from_har_json_not_stuffed_array(self):
        harvested = harvest_surface.harvest(
            [
                {
                    "method": "PATCH",
                    "url": "https://app.example.com/api/users/me",
                    "body": '{"role":"admin"}',
                }
            ]
        )
        self.assertTrue(any(m.get("param") == "role" for m in harvested.get("mass_keys") or []))
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "mass_keys": harvested["mass_keys"],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "mass-assign")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")

    def test_gql_field_from_js_document(self):
        ops = discover_surface.parse_gql_documents(
            "query User($id: ID!) { user(id: $id) { email balance } }"
        )
        self.assertTrue(ops)
        self.assertIn("id", ops[0].get("id_args") or [])
        self.assertTrue(set(ops[0].get("nested_fields") or []) & {"email", "balance"})
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "graphql_ops": ops,
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "gql-field")

    def test_batch_id_from_js_and_har(self):
        harvested = harvest_surface.harvest(
            [{"method": "GET", "url": "https://app.example.com/api/invoices?ids[]=1&ids[]=2"}]
        )
        extra = sinks.batch_from_text("fetch('/export?ids[]=1')")
        routes = list(harvested.get("batch_routes") or []) + extra
        self.assertTrue(routes)
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "batch_routes": routes,
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "batch-id")

    def test_invite_from_product_md(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "PRODUCT.md").write_text("joints: invite users via magic-link\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        chosen = next_action.compute(eng)
        self.assertEqual(chosen.get("kind"), "invite-token")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")

    def test_tenant_from_har_org_paths(self):
        harvested = harvest_surface.harvest(
            [
                {"method": "GET", "url": "https://app.example.com/api/orgs/1/invoices/9"},
                {"method": "GET", "url": "https://app.example.com/api/orgs/2/invoices/9"},
            ]
        )
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "instance_routes": harvested["instance_routes"],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "tenant-escape")

    def test_session_health_from_auth_md(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "AUTH.md").write_text("liveness: /api/me\n- id: a\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        chosen = next_action.compute(eng)
        self.assertEqual(chosen.get("kind"), "session-health")

    def test_dom_sink_from_js_is_oracle_sink(self):
        rows = sinks.from_text("el.innerHTML = q; fetch('/notes')")
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "sinks": rows,
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "oracle-sink")

    def test_step1_harvested_not_idle_or_jwt_and_wave_two_kinds(self):
        state = _state_from_harvest()
        hop = next_action.select_next_action(state)
        self.assertNotEqual(hop.get("kind"), "idle-map")
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        self.assertNotEqual(hop.get("kind"), "hypothesis")
        wave = coordinate_wave.partition_jobs(dict(state))
        self.assertEqual(wave.get("kind"), "wave")
        kinds = {j["kind"] for j in wave.get("jobs") or []}
        self.assertTrue({"oracle-sink", "identity-four"} <= kinds or len(kinds) >= 2, kinds)
        inv = [j for j in wave["jobs"] if "invoices/9" in str(j.get("route"))]
        if inv:
            self.assertGreaterEqual(len({j["kind"] for j in inv}), 2)

    def test_playwright_default_on_without_signals_is_tool_absent_or_ok(self):
        with mock.patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
            cap = recon_pass.capture_runtime_surface("http://127.0.0.1:9")
        self.assertFalse(cap.get("ok"))
        self.assertIn("TOOL-ABSENT", str(cap.get("reason") or ""))
        self.assertNotEqual(cap.get("reason"), "no-runtime-actions")

    def test_diff_test_engagement_writes_obs(self):
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                b = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "SCOPE.in.md").write_text("http://127.0.0.1/\n", encoding="utf-8")
        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS / "diff-test.py"),
                        "--url",
                        f"http://127.0.0.1:{port}/me",
                        "--cookie-a",
                        "a=1",
                        "--cookie-b",
                        "b=1",
                        "--no-proxy",
                        "--allow-host",
                        "127.0.0.1",
                        "--engagement",
                        str(eng),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
            finally:
                httpd.shutdown()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:500])
        data = json.loads(proc.stdout)
        self.assertTrue(data.get("observation_id"))
        blob = (eng / "evidence" / "observations.jsonl").read_text(encoding="utf-8")
        self.assertIn("diff-test", blob)
        self.assertIn("OBS-", blob)


if __name__ == "__main__":
    unittest.main()
