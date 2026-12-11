#!/usr/bin/env python3
"""ffuf_recon: live 401/200 hits, 404 ignored; hunt-state + next_action consume hits."""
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
import ffuf_recon  # noqa: E402
import next_action  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"
WORDLIST = Path(__file__).parent.parent / "assets" / "wordlists" / "api-recon.txt"


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        live = {
            "/api/v2/users": (401, b'{"error":"auth"}'),
            "/api/v2/export": (200, b'{"jobs":[]}'),
            "/api/v2/export/jobs": (200, b'{"id":"job-1"}'),
            "/api/v2/graphql": (200, b'{"data":null}'),
        }
        if self.path in live:
            st, body = live[self.path]
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"not found"
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestFfufRecon(unittest.TestCase):
    def test_identical_401_wall_is_not_n_hits(self):
        miss = {"status": 401, "body": '{"err":"auth"}', "length": 15}
        hits = [
            {"path": "/api/v2/foo", "status": 401, "body": '{"err":"auth"}', "length": 15},
            {"path": "/api/v2/bar", "status": 401, "body": '{"err":"auth"}', "length": 15},
            {"path": "/api/v2/baz", "status": 401, "body": '{"err":"auth"}', "length": 15},
            {"path": "/api/v2/users", "status": 200, "body": '{"id":1}', "length": 8},
        ]
        unique, nwall = ffuf_recon.filter_wall_hits(hits, miss)
        paths = {h["path"] for h in unique}
        self.assertIn("/api/v2/users", paths)
        self.assertNotIn("/api/v2/foo", paths)
        self.assertNotIn("/api/v2/bar", paths)
        self.assertGreaterEqual(nwall, 3)

        parsed = ffuf_recon.parse_ffuf_json(
            {
                "results": [
                    {
                        "url": "http://t/api/v2/foo",
                        "status": 401,
                        "length": 15,
                        "body": '{"err":"auth"}',
                        "input": {"FUZZ": "foo"},
                    }
                ]
            }
        )
        self.assertTrue(parsed)
        self.assertTrue(ffuf_recon.matches_baseline(parsed[0], miss))
        ffuf_only_len = {
            "path": "/api/v2/foo",
            "status": 401,
            "length": 15,
            "body": "",
            "word": "foo",
        }
        miss_body = {"status": 401, "body": '{"err":"auth"}', "length": 15}
        self.assertTrue(ffuf_recon.matches_baseline(ffuf_only_len, miss_body))

    def test_parse_ffuf_json_no_body_filters_against_status_length_miss(self):
        """ffuf JSON has length, no body; baseline has body+length — same (status, length) drops walls."""
        parsed = ffuf_recon.parse_ffuf_json(
            {
                "results": [
                    {
                        "url": "http://t/api/v2/foo",
                        "status": 401,
                        "length": 15,
                        "input": {"FUZZ": "foo"},
                    },
                    {
                        "url": "http://t/api/v2/bar",
                        "status": 401,
                        "length": 15,
                        "input": {"FUZZ": "bar"},
                    },
                    {
                        "url": "http://t/api/v2/users",
                        "status": 200,
                        "length": 8,
                        "input": {"FUZZ": "users"},
                    },
                ]
            }
        )
        self.assertTrue(all(not (h.get("body") or "") for h in parsed))
        miss_401 = {"status": 401, "body": "x" * 15, "length": 15}
        unique_401, n401 = ffuf_recon.filter_wall_hits(parsed, miss_401)
        paths_401 = {h["path"] for h in unique_401}
        self.assertIn("/api/v2/users", paths_401)
        self.assertNotIn("/api/v2/foo", paths_401)
        self.assertNotIn("/api/v2/bar", paths_401)
        self.assertGreaterEqual(n401, 2)
        self.assertEqual(ffuf_recon.hit_signature(parsed[0]), ffuf_recon.hit_signature(miss_401))
        miss_200 = {"status": 200, "body": "", "length": 8}
        unique_200, n200 = ffuf_recon.filter_wall_hits(parsed, miss_200)
        paths_200 = {h["path"] for h in unique_200}
        self.assertIn("/api/v2/foo", paths_200)
        self.assertNotIn("/api/v2/users", paths_200)
        self.assertGreaterEqual(n200, 1)

    def test_identical_401_wall_http_fixture(self):
        class _Wall(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path.rstrip("/").endswith("/users"):
                    body, st = b'{"id":1}', 200
                else:
                    body, st = b'{"err":"auth"}', 401
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("foo\nbar\nbaz\nusers\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Wall) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = ffuf_recon.recon(
                    f"http://127.0.0.1:{port}",
                    ["/api/v2"],
                    engine="fallback",
                    wordlist=Path(wl.name),
                    recurse=False,
                )
            finally:
                httpd.shutdown()
        live = {h["path"] for h in result["hits"]}
        self.assertIn("/api/v2/users", live)
        self.assertNotIn("/api/v2/foo", live)
        self.assertNotIn("/api/v2/bar", live)
        self.assertNotIn("/api/v2/baz", live)

    def test_404_miss_keeps_three_live_401s_and_200(self):
        """Unknown=404; three same-body 401s are live, not a wall."""

        class _Live401(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                name = self.path.rstrip("/").split("/")[-1]
                if name in {"foo", "bar", "baz"}:
                    body, st = b'{"error":"auth"}', 401
                elif name == "users":
                    body, st = b'{"id":1}', 200
                else:
                    body, st = b"no", 404
                self.send_response(st)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("foo\nbar\nbaz\nusers\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Live401) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = ffuf_recon.recon(
                    f"http://127.0.0.1:{port}",
                    ["/api/v2"],
                    engine="fallback",
                    wordlist=Path(wl.name),
                    recurse=False,
                )
            finally:
                httpd.shutdown()
        live = {h["path"] for h in result["hits"]}
        self.assertIn("/api/v2/foo", live)
        self.assertIn("/api/v2/bar", live)
        self.assertIn("/api/v2/baz", live)
        self.assertIn("/api/v2/users", live)

    def test_parse_ffuf_json_keeps_live_drops_404(self):
        hits = ffuf_recon.parse_ffuf_json(
            {
                "results": [
                    {"url": "http://t/api/v2/users", "status": 401, "length": 10, "input": {"FUZZ": "users"}},
                    {"url": "http://t/api/v2/nope", "status": 404, "length": 9, "input": {"FUZZ": "nope"}},
                    {"url": "http://t/api/v2/export", "status": 200, "length": 12, "input": {"FUZZ": "export"}},
                ]
            }
        )
        paths = {h["path"] for h in hits}
        self.assertIn("/api/v2/users", paths)
        self.assertIn("/api/v2/export", paths)
        self.assertNotIn("/api/v2/nope", paths)

    def test_fallback_finds_live_paths_and_next_action_hunts_them(self):
        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("users\nexport\nnope\ngraphql\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = ffuf_recon.recon(
                    f"http://127.0.0.1:{port}",
                    ["/api/v2"],
                    engine="fallback",
                    wordlist=Path(wl.name),
                )
            finally:
                httpd.shutdown()
        paths = {h["path"] for h in result["hits"]}
        self.assertIn("/api/v2/users", paths)
        self.assertIn("/api/v2/export", paths)
        self.assertNotIn("/api/v2/nope", paths)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        ffuf_recon.merge_into_state(eng, result)
        state = json.loads((eng / "hunt-state.json").read_text())
        state["recon_pass_done"] = True
        (eng / "hunt-state.json").write_text(json.dumps(state) + "\n")
        self.assertIn("/api/v2", state["ffuf_done_prefixes"])
        chosen = next_action.compute(eng)
        self.assertEqual(chosen["kind"], "recon-hit")
        self.assertIn(chosen["route"], paths)

    def test_recursion_finds_nested_live_path(self):
        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("users\nexport\njobs\nnope\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = ffuf_recon.recon(
                    f"http://127.0.0.1:{port}",
                    ["/api/v2"],
                    engine="fallback",
                    wordlist=Path(wl.name),
                    recurse=True,
                    max_depth=2,
                )
            finally:
                httpd.shutdown()
        paths = {h["path"] for h in result["hits"]}
        self.assertIn("/api/v2/export", paths)
        self.assertIn("/api/v2/export/jobs", paths)

    def test_unfuzzed_live_prefix_is_map_gap_ffuf(self):
        chosen = next_action.select_next_action(
            {
                "leaks": [],
                "instance_routes": [],
                "live_prefixes": ["/api/v2"],
                "ffuf_done_prefixes": [],
                "ffuf_hits": [],
                "joints": [],
                "queue": [],
                "recon_pass_done": True,
            }
        )
        self.assertEqual(chosen["kind"], "map-gap")
        self.assertEqual(chosen.get("probe"), "ffuf_recon")
        self.assertEqual(chosen["route"], "/api/v2")

    def test_ffuf_engine_if_present(self):
        if not __import__("shutil").which("ffuf"):
            self.skipTest("ffuf not on PATH")
        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("users\nexport\nnope\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                result = ffuf_recon.recon(
                    f"http://127.0.0.1:{port}",
                    ["/api/v2"],
                    engine="ffuf",
                    wordlist=Path(wl.name),
                    threads=5,
                    rate=0,
                    auto_calibrate=False,
                )
            finally:
                httpd.shutdown()
        self.assertEqual(result["engine"], "ffuf")
        paths = {h["path"] for h in result["hits"]}
        self.assertTrue("/api/v2/users" in paths or "/api/v2/export" in paths)

    def test_cli_twice(self):
        wl = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        wl.write("users\n")
        wl.close()
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            try:
                cmd = [
                    sys.executable,
                    str(SCRIPTS / "ffuf_recon.py"),
                    "--base",
                    f"http://127.0.0.1:{port}",
                    "--prefixes",
                    "/api/v2",
                    "--engine",
                    "fallback",
                    "--wordlist",
                    wl.name,
                    "--engagement",
                    tmp.name,
                ]
                a = subprocess.run(cmd, check=True, capture_output=True, text=True)
                b = subprocess.run(cmd, check=True, capture_output=True, text=True)
            finally:
                httpd.shutdown()
        ha = json.loads(a.stdout)
        hb = json.loads(b.stdout)
        self.assertIn("/api/v2/users", {h["path"] for h in ha["hits"]})
        self.assertIn("/api/v2/users", {h["path"] for h in hb["hits"]})


if __name__ == "__main__":
    unittest.main()
