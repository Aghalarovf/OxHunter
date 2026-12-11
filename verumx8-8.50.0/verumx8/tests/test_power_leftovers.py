#!/usr/bin/env python3
"""8.50 leftovers: same-path kinds, grounded hops, DOM sinks, HAR, HTTP OBS."""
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


def _sel(state: dict) -> dict:
    s = dict(state)
    s.setdefault("recon_pass_done", True)
    return next_action.select_next_action(s)


class TestSamePathKinds(unittest.TestCase):
    def test_wave_emits_identity_four_and_oracle_sink_same_path(self):
        state = {
            "recon_pass_done": True,
            "actors": 2,
            "instance_routes": [{"method": "GET", "path": "/api/invoices/9", "id": "9"}],
            "sinks": [{"route": "/api/invoices/9", "param": "q", "oracle": "xss"}],
            "deep_routes": [],
            "queue": [JWT],
            "joints": [],
        }
        one = _sel(state)
        self.assertNotEqual(one.get("kind"), "idle-map")
        self.assertNotEqual(one.get("probe"), "jwt-probe")
        result = coordinate_wave.partition_jobs(state)
        self.assertEqual(result["kind"], "wave")
        kinds = {j["kind"] for j in result["jobs"]}
        self.assertIn("identity-four", kinds)
        self.assertIn("oracle-sink", kinds)
        inv = [j for j in result["jobs"] if "/api/invoices/9" in str(j.get("route"))]
        inv_kinds = {j["kind"] for j in inv}
        self.assertIn("identity-four", inv_kinds)
        self.assertIn("oracle-sink", inv_kinds)


class TestGroundedLeftovers(unittest.TestCase):
    def test_mass_assign_beats_jwt(self):
        chosen = _sel(
            {
                "mass_keys": [{"route": "/api/users/me", "param": "role"}],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "mass-assign")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")

    def test_gql_field_beats_jwt(self):
        chosen = _sel(
            {
                "graphql_ops": [
                    {
                        "name": "user",
                        "id_args": ["id"],
                        "nested_fields": ["email", "balance"],
                    }
                ],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "gql-field")
        self.assertEqual(chosen.get("route"), "/graphql")

    def test_batch_id_beats_jwt(self):
        chosen = _sel(
            {
                "batch_routes": ["/api/invoices"],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "batch-id")

    def test_invite_token_beats_jwt(self):
        chosen = _sel(
            {
                "joints": ["invite"],
                "collection_routes": ["/invite/accept"],
                "queue": [JWT],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "invite-token")
        self.assertIn("invite", chosen.get("route") or "")

    def test_tenant_escape_beats_jwt(self):
        chosen = _sel(
            {
                "instance_routes": [
                    {"path": "/api/orgs/1/invoices/9", "id": "9"},
                    {"path": "/api/orgs/2/invoices/9", "id": "9"},
                ],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "tenant-escape")

    def test_session_health_from_auth(self):
        chosen = _sel(
            {
                "liveness_url": "/api/me",
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "session-health")
        self.assertEqual(chosen.get("route"), "/api/me")

    def test_leftover_cannot_idle(self):
        chosen = _sel(
            {
                "sinks": [{"route": "/search", "param": "q", "oracle": "xss"}],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertNotEqual(chosen.get("kind"), "idle-map")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")


class TestDomHarPlaywright(unittest.TestCase):
    def test_innerhtml_assignment_is_oracle_sink(self):
        rows = sinks.from_text("el.innerHTML = q; fetch('/notes')")
        self.assertTrue(any(r.get("oracle") == "xss" and r.get("param") == "q" for r in rows))
        chosen = _sel(
            {
                "sinks": rows,
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "oracle-sink")
        self.assertEqual(chosen.get("probe"), "xss_oracle")

    def test_document_write_postmessage_location(self):
        blob = "document.write(html); window.postMessage(message); location = search"
        rows = sinks.from_dom(blob)
        params = {r["param"] for r in rows}
        self.assertTrue({"html", "message", "search"} & params)

    def test_har_ingest_adds_instance_without_recon(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        xhr = [
            {
                "method": "GET",
                "url": "https://app.example.com/api/Users/24",
                "response_body": '{"id":24,"role":"admin"}',
            }
        ]
        state = harvest_surface.ingest_har(eng, xhr)
        paths = {r["path"] for r in state.get("instance_routes") or []}
        self.assertIn("/api/Users/24", paths)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertIn("/api/Users/24", {r["path"] for r in hs["instance_routes"]})
        self.assertTrue(any(m.get("param") == "role" for m in hs.get("mass_keys") or []))

    def test_playwright_absent_is_tool_absent_recon_still_done(self):
        with mock.patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
            cap = recon_pass.capture_runtime_surface(
                "http://127.0.0.1:9", hash_routes=["#/inbox"]
            )
        self.assertFalse(cap.get("ok"))
        self.assertIn("TOOL-ABSENT", str(cap.get("reason") or ""))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        merged = recon_pass.merge_into_state(
            eng,
            {
                "base": "http://127.0.0.1:9",
                "recon_pass_done": True,
                "playwright_hash": cap.get("reason"),
                "collection_routes": [],
                "instance_routes": [],
                "leaks": [],
                "identity_delta": {},
            },
        )
        self.assertTrue(merged.get("recon_pass_done"))
        self.assertIn("TOOL-ABSENT", str(merged.get("playwright_hash") or ""))


class TestHttpObserve(unittest.TestCase):
    def test_param_mine_engagement_writes_observation(self):
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "SCOPE.in.md").write_text("http://127.0.0.1/\n", encoding="utf-8")
        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{port}/search"
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS / "param_mine.py"),
                        "--base",
                        f"http://127.0.0.1:{port}",
                        "--routes",
                        "/search",
                        "--engagement",
                        str(eng),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
            finally:
                httpd.shutdown()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        obs = eng / "evidence" / "observations.jsonl"
        self.assertTrue(obs.is_file(), "expected HTTP helper observation")
        blob = obs.read_text(encoding="utf-8")
        self.assertIn("param_mine", blob)
        self.assertIn("OBS-", blob)


if __name__ == "__main__":
    unittest.main()
