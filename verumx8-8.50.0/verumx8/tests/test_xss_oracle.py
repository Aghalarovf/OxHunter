#!/usr/bin/env python3
"""xss_oracle.py: execution witness vs escaped echo."""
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
import xss_oracle  # noqa: E402

SCRIPTS = Path(__file__).parent.parent / "scripts"


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/exec"):
            body = '<html><script>var x="vx8m"</script></html>'
        elif self.path.startswith("/echo"):
            body = "<html><p>&lt;vx8&gt;</p></html>"
        else:
            body = "<html></html>"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestXssOracle(unittest.TestCase):
    def test_escaped_echo_is_not_execution(self):
        result = xss_oracle.run_oracle(marker="<vx8>", html="<div>&lt;vx8&gt;</div>")
        self.assertFalse(result["executed"])
        self.assertFalse(result["class_witness"]["execution_witness"])

    def test_script_context_is_execution(self):
        result = xss_oracle.run_oracle(marker="vx8m", html='<script>alert("vx8m")</script>')
        self.assertTrue(result["executed"])

    def test_browser_report_flag(self):
        result = xss_oracle.run_oracle(
            marker="vx8m",
            report={"executed": True, "console": ["vx8m"], "marker": "vx8m"},
        )
        self.assertTrue(result["execution_witness"])

    def test_cli_and_http_fixture(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{port}/exec"
                cmd = [sys.executable, str(SCRIPTS / "xss_oracle.py"), "--marker", "vx8m", "--url", url]
                first = subprocess.run(cmd, capture_output=True, text=True)
                second = subprocess.run(cmd, capture_output=True, text=True)
                a = json.loads(first.stdout)
                b = json.loads(second.stdout)
                self.assertTrue(a["executed"])
                self.assertTrue(b["executed"])
                echo = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPTS / "xss_oracle.py"),
                        "--marker",
                        "<vx8>",
                        "--url",
                        f"http://127.0.0.1:{port}/echo",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertFalse(json.loads(echo.stdout)["executed"])
            finally:
                httpd.shutdown()

    def test_engagement_writes_observation(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        eng = Path(tmp.name)
        html = eng / "p.html"
        html.write_text('<script>alert("vx8m")</script>', encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "xss_oracle.py"),
                "--marker",
                "vx8m",
                "--html-file",
                str(html),
                "--engagement",
                str(eng),
            ],
            capture_output=True,
            text=True,
        )
        data = json.loads(proc.stdout)
        self.assertTrue(data.get("executed"))
        self.assertTrue(data.get("observation_id"))
        blob = (eng / "evidence" / "observations.jsonl").read_text(encoding="utf-8")
        self.assertIn("xss_oracle", blob)
        self.assertIn('"role":"hunt"', blob.replace(" ", ""))


if __name__ == "__main__":
    unittest.main()
