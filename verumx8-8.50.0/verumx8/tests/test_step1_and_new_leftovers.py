#!/usr/bin/env python3
"""Step-1 always-wave, helper OBS, OOB/upload/CSRF/stored/chain leftovers, debrief cards."""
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

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import coordinate_wave  # noqa: E402
import debrief_wave  # noqa: E402
import harvest_surface  # noqa: E402
import next_action  # noqa: E402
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


class TestStep1AlwaysWave(unittest.TestCase):
    def test_compute_with_two_leftover_kinds_is_wave_required(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        state = {
            "recon_pass_done": True,
            "actors": 2,
            "instance_routes": [{"method": "GET", "path": "/api/invoices/9", "id": "9"}],
            "sinks": [{"route": "/api/invoices/9", "param": "q", "oracle": "xss"}],
            "deep_routes": [],
            "queue": [JWT],
            "joints": [],
        }
        (eng / "hunt-state.json").write_text(json.dumps(state) + "\n", encoding="utf-8")
        hop = next_action.compute_step1(eng)
        self.assertEqual(hop.get("kind"), "wave-required")
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        wave = coordinate_wave.partition_jobs(dict(state))
        self.assertEqual(wave.get("kind"), "wave")
        kinds = {j["kind"] for j in wave.get("jobs") or []}
        self.assertGreaterEqual(len(kinds), 2)
        self.assertIn("identity-four", kinds)
        self.assertIn("oracle-sink", kinds)

    def test_replay_validate_still_wins_compute(self):
        import observe

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "deep_routes": [], "queue": [JWT]}) + "\n",
            encoding="utf-8",
        )
        observe.write_observation(
            eng,
            {
                "tool": "diff-test",
                "role": "hunt",
                "request": {"url": "/rest/basket/6"},
                "response": {"status": 200},
                "class_witness": {"owner_witness": "A on B"},
            },
        )
        hop = next_action.compute(eng)
        self.assertEqual(hop.get("kind"), "replay-validate")


class TestNewLeftovers(unittest.TestCase):
    def test_oob_from_oob_md_and_har_query_not_stuffed(self):
        rows = sinks.oob_from_text("fetch('/api/hook?url='+x)")
        self.assertTrue(any(r.get("route") == "/api/hook" and r.get("param") == "url" for r in rows), rows)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "OOB.md").write_text("url: https://o.example/cb\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        harvested = harvest_surface.harvest(
            [{"method": "GET", "url": "https://app.example.com/api/hook?url=https://evil.example/"}]
        )
        harvest_surface.merge_into_state(eng, harvested)
        hop = next_action.compute(eng)
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        self.assertEqual(hop.get("kind"), "oob-sink", hop)
        self.assertIn("/api/hook", hop.get("route") or "")

    def test_upload_from_har_path(self):
        harvested = harvest_surface.harvest(
            [{"method": "POST", "url": "https://app.example.com/api/upload"}]
        )
        self.assertIn("/api/upload", harvested.get("upload_routes") or [])
        hop = _sel(
            {
                "upload_routes": harvested["upload_routes"],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(hop.get("kind"), "upload")

    def test_csrf_from_auth_md_and_har_post_not_stuffed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "AUTH.md").write_text("session: cookie\n- id: a\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        harvested = harvest_surface.harvest(
            [{"method": "POST", "url": "https://app.example.com/api/invoices/9", "body": "{}"}]
        )
        harvest_surface.merge_into_state(eng, harvested)
        hop = next_action.compute(eng)
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        st = next_action.load_state(eng)
        st.setdefault("recon_pass_done", True)
        wave = coordinate_wave.partition_jobs(st)
        kinds = {j.get("kind") for j in wave.get("jobs") or []}
        self.assertIn("csrf", kinds, wave)

    def test_stored_xss_from_har_post_and_dom_js_not_stuffed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        harvested = harvest_surface.harvest(
            [
                {
                    "method": "POST",
                    "url": "https://app.example.com/notes",
                    "body": '{"comment":"hi"}',
                }
            ]
        )
        harvest_surface.merge_into_state(eng, harvested)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        import sinks as sinks_mod

        sinks_mod.merge_into(hs, sinks_mod.from_text("el.innerHTML = comment; fetch('/notes')"))
        (eng / "hunt-state.json").write_text(json.dumps(hs) + "\n", encoding="utf-8")
        hop = next_action.compute(eng)
        self.assertEqual(hop.get("kind"), "stored-xss", hop)
        self.assertEqual(hop.get("probe"), "xss_oracle")

    def test_chain_from_graph_md(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "GRAPH.md").write_text("invoice -> /api/export/jobs/9\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        hop = next_action.compute(eng)
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        self.assertIn(hop.get("kind"), {"chain", "wave-required"})


class TestDebriefHypothesisCard(unittest.TestCase):
    def test_excerpt_becomes_grounded_card_selector_emits(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        wid = "w-0001"
        jobs = eng / "waves" / wid / "jobs"
        res = eng / "waves" / wid / "results"
        jobs.mkdir(parents=True)
        res.mkdir(parents=True)
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "deep_routes": ["/ledger/a-box"], "coverage": []})
            + "\n",
            encoding="utf-8",
        )
        (jobs / "j00.json").write_text(
            json.dumps({"job_id": "j00", "route": "/ledger/a-box", "kind": "harvest-instance"}),
            encoding="utf-8",
        )
        (res / "j00.json").write_text(
            json.dumps(
                {
                    "job_id": "j00",
                    "route": "/ledger/a-box",
                    "status": "touched",
                    "hypothesis_excerpt": "B may read A invoice via export",
                }
            ),
            encoding="utf-8",
        )
        out = debrief_wave.debrief(eng, wid)
        self.assertTrue(out["ok"], out)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        cards = hs.get("hypotheses") or []
        self.assertTrue(any("invoice" in str(c.get("evidence_span") or "").lower() for c in cards), cards)
        hyp = (eng / "HYPOTHESES.md").read_text(encoding="utf-8")
        self.assertIn("id: H-w-0001-j00", hyp)
        st = next_action.load_state(eng)
        hops = [c for c in (st.get("hypotheses") or []) if c.get("status") == "GROUNDED"]
        self.assertTrue(hops)
        chosen = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "hypotheses": st["hypotheses"],
                "deep_routes": ["/ledger/a-box"],
                "queue": [JWT],
                "joints": [],
            }
        )
        self.assertEqual(chosen.get("kind"), "hypothesis")
        self.assertNotEqual(chosen.get("probe"), "jwt-probe")


class TestHelperObs(unittest.TestCase):
    def test_jwt_probe_engagement_writes_obs(self):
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
        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS / "jwt-probe.py"),
                        "--url",
                        f"http://127.0.0.1:{port}/jwt",
                        "--skip-baseline",
                        "--engagement",
                        str(eng),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=25,
                )
            finally:
                httpd.shutdown()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:400])
        blob = (eng / "evidence" / "observations.jsonl").read_text(encoding="utf-8")
        self.assertIn("jwt-probe", blob)
        self.assertIn("OBS-", blob)

    def test_graphql_recon_engagement_writes_obs(self):
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                b = b'{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        with socketserver.TCPServer(("127.0.0.1", 0), _H) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS / "graphql_recon.py"),
                        "--url",
                        f"http://127.0.0.1:{port}/graphql",
                        "--engagement",
                        str(eng),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=25,
                )
            finally:
                httpd.shutdown()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:400])
        blob = (eng / "evidence" / "observations.jsonl").read_text(encoding="utf-8")
        self.assertIn("graphql_recon", blob)


if __name__ == "__main__":
    unittest.main()
