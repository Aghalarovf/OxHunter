#!/usr/bin/env python3
"""Solver-loop kernel, proxy choke, grounded sqlmap-on-param, intercept Step-1."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import http_choke  # noqa: E402
import intercept_history  # noqa: E402
import next_action  # noqa: E402
import urllib.request

JWT = {
    "id": "H-099",
    "class": "jwt",
    "probe": "jwt-probe",
    "asset": "/token",
    "status": "TESTABLE",
}
FIXTURE = Path(__file__).parent / "fixtures" / "spa-traffic.har"
ROOT = Path(__file__).resolve().parent.parent


class TestRealHelperChoke(unittest.TestCase):
    def test_graphql_post_gets_proxy_handler_when_port_open(self):
        import graphql_recon

        captured: list = []
        real = http_choke.build_opener

        def wrap(*args, **kwargs):
            opener = real(*args, **kwargs)
            captured.append(opener)
            return opener

        with mock.patch.object(http_choke, "port_open", return_value=True):
            with mock.patch.object(http_choke, "build_opener", side_effect=wrap):
                graphql_recon.gql_post(
                    "https://app.example.com/graphql",
                    "{__typename}",
                    {},
                    timeout=0.05,
                )
        self.assertTrue(captured, "gql_post must call http_choke.build_opener")
        self.assertTrue(
            any(
                isinstance(h, urllib.request.ProxyHandler)
                for h in captured[0].handlers
            ),
            captured[0].handlers,
        )

    def test_ffuf_cmd_adds_proxy_x_for_remote_target(self):
        import ffuf_recon

        with mock.patch.object(http_choke, "port_open", return_value=True):
            cmd = ffuf_recon._ffuf_cmd(
                target="https://app.example.com/FUZZ",
                wordlist=Path("/tmp/wl.txt"),
                headers=[],
                out_json=Path("/tmp/out.json"),
                threads=1,
                rate=1,
                timeout=1,
            )
        self.assertIn("-x", cmd)
        self.assertIn("http://127.0.0.1:8080", cmd)


class TestProxyChoke(unittest.TestCase):
    def test_port_down_opener_has_no_proxy_handler(self):
        with mock.patch.object(http_choke, "port_open", return_value=False):
            opener = http_choke.build_opener()
        kinds = {type(h).__name__ for h in opener.handlers}
        self.assertNotIn("ProxyHandler", kinds)

    def test_port_up_opener_has_proxy_handler(self):
        with mock.patch.object(http_choke, "configured_listen", return_value=("127.0.0.1", 8081)):
            with mock.patch.object(http_choke, "port_open", return_value=True):
                opener = http_choke.build_opener(url="https://app.example.com/api")
                url = http_choke.proxy_url()
        self.assertTrue(
            any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers)
        )
        self.assertEqual(url, "http://127.0.0.1:8081")

    def test_burp_proxy_env_sets_listen(self):
        with mock.patch.dict(os.environ, {"BURP_PROXY": "http://127.0.0.1:8081"}):
            listen = http_choke.configured_listen()
        self.assertEqual(listen, ("127.0.0.1", 8081))

    def test_loopback_url_never_proxied(self):
        with mock.patch.object(http_choke, "configured_listen", return_value=("127.0.0.1", 8081)):
            with mock.patch.object(http_choke, "port_open", return_value=True):
                opener = http_choke.build_opener(url="http://127.0.0.1:9/x")
        self.assertFalse(
            any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers)
        )

    def test_proxy_down_probe_is_tool_absent(self):
        with mock.patch.object(intercept_history, "_port_open", return_value=False):
            with mock.patch("intercept_history.shutil.which", return_value=None):
                st = intercept_history.proxy_status()
        self.assertEqual(st.get("reason"), "TOOL-ABSENT")
        self.assertFalse(st.get("ok"))


class TestSolverContinue(unittest.TestCase):
    def test_under_min_attempts_is_solver_continue_not_jwt(self):
        hop = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "worldview": {
                    "touched_by": {"/api/invoices/9|harvest-instance": "j00"},
                    "solver_attempts": {"/api/invoices/9": 2},
                },
                "deep_routes": [],
                "queue": [JWT],
                "joints": [],
            }
        )
        self.assertEqual(hop.get("kind"), "solver-continue")
        self.assertNotEqual(hop.get("probe"), "jwt-probe")

    def test_repeater_loop_stops_on_tool_absent(self):
        with mock.patch.object(
            intercept_history,
            "send_http1",
            return_value={"ok": False, "reason": "TOOL-ABSENT"},
        ):
            hit = intercept_history.repeater_loop("https://shop.example/x", n=8)
        self.assertFalse(hit.get("ok"))
        self.assertEqual(hit.get("reason"), "TOOL-ABSENT")
        self.assertEqual(len(hit.get("shots") or []), 1)


class TestGroundedSqlmap(unittest.TestCase):
    def test_xss_sink_beats_jwt_no_sqlmap(self):
        hop = next_action.select_next_action(
            {
                "recon_pass_done": True,
                "sinks": [{"route": "/search", "param": "q", "oracle": "xss"}],
                "queue": [JWT],
                "joints": [],
                "deep_routes": [],
            }
        )
        self.assertEqual(hop.get("kind"), "oracle-sink")
        self.assertEqual(hop.get("probe"), "xss_oracle")
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        self.assertFalse(hop.get("sqlmap"))

    def test_injection_sink_sqlmap_only_that_param_when_on_path(self):
        with mock.patch.object(next_action.shutil, "which", return_value="/usr/bin/sqlmap"):
            hop = next_action.select_next_action(
                {
                    "recon_pass_done": True,
                    "sinks": [{"route": "/export", "param": "order", "oracle": "injection"}],
                    "queue": [JWT],
                    "joints": [],
                    "deep_routes": [],
                }
            )
        self.assertEqual(hop.get("kind"), "oracle-sink")
        self.assertEqual(hop.get("probe"), "injection_oracle")
        self.assertTrue(hop.get("sqlmap"))
        self.assertEqual(hop.get("sqlmap_param"), "order")
        self.assertIn("not host-wide", hop.get("sqlmap_note") or hop.get("reason") or "")

    def test_injection_no_sqlmap_binary(self):
        with mock.patch.object(next_action.shutil, "which", return_value=None):
            hop = next_action.select_next_action(
                {
                    "recon_pass_done": True,
                    "sinks": [{"route": "/export", "param": "order", "oracle": "injection"}],
                    "queue": [JWT],
                    "joints": [],
                    "deep_routes": [],
                }
            )
        self.assertEqual(hop.get("kind"), "oracle-sink")
        self.assertFalse(hop.get("sqlmap"))


class TestKernelSolverAndReplay(unittest.TestCase):
    def test_skill_and_cards(self):
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertLess(len(skill.splitlines()), 500)
        for needle in (
            "retire",
            "REPLAY_MODEL",
            "alloy",
            "sqlmap",
            "8080",
            "wave-hunter-card",
        ):
            self.assertIn(needle, skill, needle)
        hunter = (ROOT / "assets" / "wave-hunter-card.md").read_text(encoding="utf-8")
        self.assertIn("retire", hunter.lower())
        self.assertIn("multiple tool-backed", hunter.lower())
        replay = (ROOT / "assets" / "replay-validator-card.md").read_text(encoding="utf-8")
        self.assertIn("must", replay.lower())
        self.assertIn("REPLAY_MODEL", replay)


class TestInterceptStep1(unittest.TestCase):
    def test_har_ingest_wave_two_kinds(self):
        import coordinate_wave

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "AUTH.md").write_text("- id: a\n- id: b\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"queue": [JWT], "deep_routes": []}) + "\n", encoding="utf-8"
        )
        intercept_history.ingest(eng, FIXTURE)
        hop = next_action.compute_step1(eng)
        self.assertNotEqual(hop.get("kind"), "idle-map")
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        st = next_action.load_state(eng)
        wave = coordinate_wave.partition_jobs(st)
        kinds = {j.get("kind") for j in wave.get("jobs") or []}
        self.assertGreaterEqual(len(kinds), 2, kinds)


if __name__ == "__main__":
    unittest.main()
