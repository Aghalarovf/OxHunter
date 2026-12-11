#!/usr/bin/env python3
"""Intercept history as eyes: HAR/Caido/Burp dump → leftover wave; missing proxy TOOL-ABSENT."""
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
import intercept_history  # noqa: E402
import next_action  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"
FIXTURE = Path(__file__).parent / "fixtures" / "spa-traffic.har"
JWT = {
    "id": "H-099",
    "class": "jwt",
    "probe": "jwt-probe",
    "asset": "/token",
    "status": "TESTABLE",
}


class TestInterceptHistory(unittest.TestCase):
    def test_missing_proxy_is_tool_absent_hunt_continues(self):
        with mock.patch.object(intercept_history, "_port_open", return_value=False):
            with mock.patch("intercept_history.shutil.which", return_value=None):
                st = intercept_history.proxy_status()
        self.assertFalse(st.get("ok"))
        self.assertEqual(st.get("reason"), "TOOL-ABSENT")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "hunt-state.json").write_text(
            json.dumps({"recon_pass_done": True, "queue": [JWT]}) + "\n",
            encoding="utf-8",
        )
        with mock.patch.object(intercept_history, "_port_open", return_value=False):
            with mock.patch("intercept_history.shutil.which", return_value=None):
                out = intercept_history.ingest(eng, source=None)
        self.assertEqual(out.get("reason"), "TOOL-ABSENT")
        self.assertFalse(out.get("ingested"))
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertEqual(hs.get("intercept_eyes"), "TOOL-ABSENT")
        self.assertTrue(hs.get("recon_pass_done"))

    def test_har_ingest_without_recon_pass_merges_instance(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "hunt-state.json").write_text(json.dumps({"queue": [JWT]}) + "\n", encoding="utf-8")
        out = intercept_history.ingest(eng, FIXTURE)
        self.assertTrue(out.get("ok"), out)
        self.assertEqual(out.get("reason"), "ingested")
        paths = {r.get("path") for r in out.get("instance_routes") or [] if isinstance(r, dict)}
        self.assertIn("/api/Users/24", paths)
        hs = json.loads((eng / "hunt-state.json").read_text(encoding="utf-8"))
        self.assertTrue(hs.get("recon_pass_done"))
        disk_paths = {r.get("path") for r in hs.get("instance_routes") or [] if isinstance(r, dict)}
        self.assertIn("/api/Users/24", disk_paths)
        self.assertNotIn("recon_pass", json.dumps(out))

    def test_caido_requests_shape_harvests(self):
        dump = {
            "requests": [
                {"method": "GET", "url": "https://shop.example/api/Users/24", "body": '{"id":24}'},
                {"method": "GET", "url": "https://shop.example/search?q=x"},
            ]
        }
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = Path(tmp.name) / "caido.json"
        src.write_text(json.dumps(dump), encoding="utf-8")
        eng = Path(tmp.name) / "eng"
        out = intercept_history.ingest(eng, src)
        paths = {r.get("path") for r in out.get("instance_routes") or [] if isinstance(r, dict)}
        self.assertIn("/api/Users/24", paths)

    def test_step1_after_ingest_is_wave_with_two_kinds(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        (eng / "AUTH.md").write_text("- id: a\n- id: b\n", encoding="utf-8")
        (eng / "hunt-state.json").write_text(
            json.dumps({"queue": [JWT], "deep_routes": []}) + "\n",
            encoding="utf-8",
        )
        intercept_history.ingest(eng, FIXTURE)
        hop = next_action.compute_step1(eng)
        self.assertNotEqual(hop.get("kind"), "idle-map")
        self.assertNotEqual(hop.get("probe"), "jwt-probe")
        self.assertIn(hop.get("kind"), {"wave-required", "wave"})
        st = next_action.load_state(eng)
        wave = coordinate_wave.partition_jobs(st)
        self.assertEqual(wave.get("kind"), "wave")
        kinds = {j.get("kind") for j in wave.get("jobs") or []}
        self.assertGreaterEqual(len(kinds), 2, kinds)
        self.assertNotIn("jwt-probe", {j.get("probe") for j in wave.get("jobs") or []})
        routes = [str(j.get("route") or "") for j in wave.get("jobs") or []]
        self.assertTrue(any("Users/24" in r or "basket/6" in r for r in routes), routes)


class TestBurpRepeater(unittest.TestCase):
    def test_build_raw_http(self):
        raw, host, port, https = intercept_history.build_raw_http(
            "https://shop.example/api/Users/24", method="GET"
        )
        self.assertEqual(host, "shop.example")
        self.assertEqual(port, 443)
        self.assertTrue(https)
        self.assertIn("GET /api/Users/24 HTTP/1.1", raw)
        self.assertIn("Host: shop.example", raw)

    def test_send_http1_uses_mcp_tool(self):
        fake = {
            "ok": True,
            "message": {
                "id": 2,
                "jsonrpc": "2.0",
                "result": {
                    "content": [{"type": "text", "text": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"}],
                    "isError": False,
                },
            },
        }
        with mock.patch.object(intercept_history, "_port_open", return_value=True):
            with mock.patch.object(
                intercept_history, "_mcp_sse_call", return_value=fake
            ) as mcp:
                hit = intercept_history.send_http1("https://shop.example/api/Users/24")
        self.assertTrue(hit.get("ok"), hit)
        self.assertEqual(hit.get("status"), 200)
        self.assertEqual(hit.get("source"), "burp-mcp")
        args = mcp.call_args.kwargs
        self.assertEqual(args["tool"], "send_http1_request")
        self.assertEqual(args["arguments"]["targetHostname"], "shop.example")
        self.assertTrue(args["arguments"]["usesHttps"])


class TestBurpMcpHistory(unittest.TestCase):
    def test_parse_raw_http_and_mcp_json_item(self):
        raw = (
            "GET /api/Users/24 HTTP/1.1\r\n"
            "Host: shop.example\r\n"
            "\r\n"
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 2\r\n\r\n{}"
        )
        parsed = intercept_history.parse_raw_http_request(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["method"], "GET")
        self.assertIn("/api/Users/24", parsed["url"])
        self.assertEqual(parsed["status"], 200)
        rows = intercept_history.entries_from_mcp_history(
            {
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "url": "https://shop.example/rest/basket/6",
                                    "method": "GET",
                                    "status": 200,
                                }
                            ),
                        }
                    ]
                }
            }
        )
        self.assertEqual(rows[0]["url"], "https://shop.example/rest/basket/6")
        empty = intercept_history.entries_from_mcp_history(
            {"result": {"content": [{"type": "text", "text": "Reached end of items"}]}}
        )
        self.assertEqual(empty, [])

    def test_pull_burp_mcp_empty_or_live(self):
        hit = intercept_history.pull_burp_mcp(count=5, timeout=8)
        if not hit.get("ok") and hit.get("reason") == "TOOL-ABSENT":
            self.skipTest("Burp MCP 9876 not listening")
        self.assertTrue(hit.get("ok"), hit)
        self.assertEqual(hit.get("source"), "burp-mcp")
        self.assertIn(hit.get("reason"), {"pulled", "empty-history"})
        self.assertIsInstance(hit.get("entries"), list)


class TestLiveApiPull(unittest.TestCase):
    def test_caido_graphql_fixture_to_entries_and_ingest(self):
        blob = {
            "data": {
                "requests": {
                    "edges": [
                        {
                            "node": {
                                "host": "shop.example",
                                "method": "GET",
                                "path": "/api/Users/24",
                                "query": "",
                                "port": 443,
                                "isTls": True,
                                "response": {"statusCode": 200},
                            }
                        }
                    ]
                }
            }
        }
        rows = intercept_history.entries_from_caido_graphql(blob)
        self.assertEqual(rows[0]["url"], "https://shop.example/api/Users/24")
        self.assertEqual(rows[0]["method"], "GET")

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                body = json.dumps(blob).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = socketserver.TCPServer(("127.0.0.1", 0), _H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            hit = intercept_history.pull_caido(
                base=f"http://127.0.0.1:{port}",
                token="test-token",
                first=10,
            )
        finally:
            httpd.shutdown()
        self.assertTrue(hit.get("ok"), hit)
        self.assertEqual(hit.get("source"), "caido")
        self.assertIn("/api/Users/24", hit["entries"][0]["url"])

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        harvested = __import__("harvest_surface").harvest(hit["entries"])
        __import__("harvest_surface").merge_into_state(eng, harvested)
        paths = {
            r.get("path")
            for r in json.loads((eng / "hunt-state.json").read_text())["instance_routes"]
        }
        self.assertIn("/api/Users/24", paths)

    def test_caido_invalid_token_is_auth_required_not_crash(self):
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                body = json.dumps(
                    {
                        "data": None,
                        "errors": [
                            {
                                "message": "Operation error",
                                "extensions": {"CAIDO": {"reason": "INVALID_TOKEN", "code": "AUTHORIZATION"}},
                            }
                        ],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = socketserver.TCPServer(("127.0.0.1", 0), _H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            hit = intercept_history.pull_caido(base=f"http://127.0.0.1:{port}", token="bad")
        finally:
            httpd.shutdown()
        self.assertFalse(hit.get("ok"))
        self.assertEqual(hit.get("reason"), "auth-required")
        self.assertEqual(hit.get("entries"), [])

    def test_burp_history_json_ingest(self):
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                body = json.dumps(
                    {
                        "data": [
                            {
                                "method": "GET",
                                "url": "https://shop.example/rest/basket/6",
                                "status": 200,
                            }
                        ]
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = socketserver.TCPServer(("127.0.0.1", 0), _H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(intercept_history, "_port_open", return_value=True):
                hit = intercept_history.pull_burp(base=f"http://127.0.0.1:{port}", api_key="k")
        finally:
            httpd.shutdown()
        self.assertTrue(hit.get("ok"), hit)
        self.assertEqual(hit.get("source"), "burp")
        self.assertIn("basket/6", hit["entries"][0]["url"])


class TestSecondModelKernel(unittest.TestCase):
    def test_skill_and_replay_card_name_second_model(self):
        root = Path(__file__).resolve().parent.parent
        skill = (root / "SKILL.md").read_text(encoding="utf-8")
        self.assertLess(len(skill.splitlines()), 500)
        self.assertIn("intercept", skill.lower())
        self.assertIn("REPLAY_MODEL", skill)
        self.assertIn("intercept_history", skill)
        card = (root / "assets" / "replay-validator-card.md").read_text(encoding="utf-8")
        self.assertIn("model", card.lower())


if __name__ == "__main__":
    unittest.main()
