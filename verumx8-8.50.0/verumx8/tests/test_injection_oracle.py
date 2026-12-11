#!/usr/bin/env python3
"""injection_oracle.py baseline/anomalous/control differential."""
import http.server
import json
import socketserver
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import injection_oracle  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        if "'" in q or ")" in q and "brk" in q:
            body = 'SQLITE_ERROR: near &quot;)&quot;: syntax error'
            status = 500
        else:
            body = f"results for {q}"
            status = 200
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestInjectionOracle(unittest.TestCase):
    def test_offline_triple_confirms(self):
        result = injection_oracle.injection_differential(
            {"status": 200, "body": "ok apple"},
            {"status": 500, "body": "SQLITE_ERROR: near \")\": syntax error"},
            {"status": 200, "body": "ok banana"},
        )
        self.assertTrue(result["confirmed"])
        self.assertTrue(result["class_witness"]["differential"])

    def test_offline_triple_refutes_when_all_same(self):
        result = injection_oracle.injection_differential(
            {"status": 200, "body": "ok"},
            {"status": 200, "body": "ok"},
            {"status": 200, "body": "ok"},
        )
        self.assertFalse(result["confirmed"])

    def test_cli_against_fixture_twice(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{port}/search"
                cmd = [
                    sys.executable,
                    str(SCRIPTS / "injection_oracle.py"),
                    "--url",
                    url,
                    "--param",
                    "q",
                    "--baseline",
                    "apple",
                    "--payload",
                    "brk'",
                    "--control",
                    "banana",
                ]
                first = subprocess.run(cmd, capture_output=True, text=True)
                second = subprocess.run(cmd, capture_output=True, text=True)
                a = json.loads(first.stdout)
                b = json.loads(second.stdout)
                self.assertTrue(a["confirmed"], first.stdout)
                self.assertTrue(b["confirmed"], second.stdout)
            finally:
                httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
