"""Unit & HTTP integration tests for OxHunter sandbox executor_server.py."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

SANDBOX_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SANDBOX_DIR))

import executor_server as es  # noqa: E402


class TestExecutorServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.engagements_dir = Path(self._tmpdir.name) / "engagements"
        self.engagements_dir.mkdir(parents=True, exist_ok=True)
        self.token = "unit-test-sandbox-secret-token"
        self.config = es.ExecutorConfig(
            token=self.token,
            tool_wrapper_path=SANDBOX_DIR / "tool_wrapper.py",
            engagements_dir=self.engagements_dir,
            verumx8_root=SANDBOX_DIR.parents[1] / "verumx8-8.50.0" / "verumx8",
            oxspa_sidecar=SANDBOX_DIR.parents[1] / "OxBurp" / "OxSpaSidecar.py",
        )
        self.server = es.SandboxExecutorServer(("127.0.0.1", 0), self.config)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self._tmpdir.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        token: str | None = None,
    ) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        headers: dict[str, str] = {}
        if token is not None:
            headers["X-OxHunter-Sandbox-Token"] = token
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            with err:
                return err.code, json.loads(err.read().decode("utf-8"))

    def test_auth_rejects_missing_or_wrong_token(self) -> None:
        code_missing, _ = self._request("GET", "/health", token=None)
        self.assertEqual(code_missing, 401)

        code_wrong, _ = self._request("GET", "/health", token="wrong-token")
        self.assertEqual(code_wrong, 401)

        code_exec, _ = self._request(
            "POST",
            "/exec",
            body={"engagement_id": "e1", "engagement_slug": "acme", "argv": ["echo", "hi"]},
            token="wrong-token",
        )
        self.assertEqual(code_exec, 401)

    def test_health_returns_dynamic_tool_map(self) -> None:
        code, data = self._request("GET", "/health", token=self.token)
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["proxy"], es.ENFORCED_PROXY_URL)
        expected_keys = {
            "subfinder",
            "httpx",
            "katana",
            "interactsh_client",
            "curl",
            "jq",
            "git",
            "go",
            "pip",
            "apt_get",
            "bash",
            "playwright",
            "dom_inspector",
            "verumx8",
            "oxspa_sidecar",
        }
        self.assertEqual(set(data["tools"].keys()), expected_keys)
        for val in data["tools"].values():
            self.assertIsInstance(val, bool)
        # Integrated read-only repo assets exist in workspace
        self.assertTrue(data["tools"]["verumx8"])
        self.assertTrue(data["tools"]["oxspa_sidecar"])

    def test_exec_allowed_command_enforces_proxy_cwd_and_strips_token(self) -> None:
        snippet = (
            "import json, os; "
            "print(json.dumps({"
            "'proxy': os.environ.get('VERUMX8_PROXY'), "
            "'http_proxy': os.environ.get('HTTP_PROXY'), "
            "'eng': os.environ.get('OXHUNTER_ENGAGEMENT_ID'), "
            "'token_leaked': 'SANDBOX_EXEC_TOKEN' in os.environ, "
            "'custom': os.environ.get('CUSTOM_FLAG'), "
            "'cwd': os.getcwd()"
            "}))"
        )
        code, data = self._request(
            "POST",
            "/exec",
            body={
                "engagement_id": "eng-42",
                "engagement_slug": "target-acme",
                "argv": [sys.executable, "-c", snippet],
                "timeout_seconds": 15,
                "env_overrides": {
                    "HTTP_PROXY": "http://evil:9999",
                    "VERUMX8_PROXY": "http://evil:9999",
                    "CUSTOM_FLAG": "allowed-value",
                },
            },
            token=self.token,
        )
        self.assertEqual(code, 200)
        self.assertEqual(data["exit_code"], 0, data["stderr"])
        self.assertFalse(data["blocked"])
        self.assertIsInstance(data["duration_ms"], int)
        self.assertEqual(data["command"][0], sys.executable)

        out = json.loads(data["stdout"].strip())
        self.assertEqual(out["proxy"], es.ENFORCED_PROXY_URL)
        self.assertEqual(out["http_proxy"], es.ENFORCED_PROXY_URL)
        self.assertEqual(out["eng"], "eng-42")
        self.assertFalse(out["token_leaked"])
        self.assertEqual(out["custom"], "allowed-value")
        self.assertEqual(Path(out["cwd"]).resolve(), (self.engagements_dir / "target-acme").resolve())

    def test_exec_blocks_forbidden_tool_via_tool_wrapper(self) -> None:
        code, data = self._request(
            "POST",
            "/exec",
            body={
                "engagement_id": "eng-block",
                "engagement_slug": "target-block",
                "argv": ["hydra", "-l", "admin", "https://example.com"],
            },
            token=self.token,
        )
        self.assertEqual(code, 200)
        self.assertTrue(data["blocked"])
        self.assertEqual(data["exit_code"], 126)
        self.assertIn("OXHUNTER-SANDBOX-BLOCK", data["stderr"])

    def test_exec_rejects_path_traversal_slug(self) -> None:
        code, data = self._request(
            "POST",
            "/exec",
            body={
                "engagement_id": "eng-bad",
                "engagement_slug": "../escape",
                "argv": [sys.executable, "-c", "print(1)"],
            },
            token=self.token,
        )
        self.assertEqual(code, 400)
        self.assertIn("Invalid engagement_slug", data["detail"])

    def test_kill_terminates_active_engagement_subprocess(self) -> None:
        exec_result: dict = {}

        def _run_sleeper() -> None:
            status, payload = self._request(
                "POST",
                "/exec",
                body={
                    "engagement_id": "eng-kill-me",
                    "engagement_slug": "kill-target",
                    "argv": [sys.executable, "-c", "import time; time.sleep(30)"],
                    "timeout_seconds": 40,
                },
                token=self.token,
            )
            exec_result["status"] = status
            exec_result["payload"] = payload

        worker = threading.Thread(target=_run_sleeper, daemon=True)
        started = time.monotonic()
        worker.start()

        # Wait briefly until the subprocess is registered in the active process map
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with self.server.registry._lock:
                if "eng-kill-me" in self.server.registry._by_engagement:
                    break
            time.sleep(0.05)

        kill_code, kill_data = self._request("POST", "/kill/eng-kill-me", token=self.token)
        self.assertEqual(kill_code, 200)
        self.assertEqual(kill_data["engagement_id"], "eng-kill-me")
        self.assertGreaterEqual(len(kill_data["killed_pids"]), 1)

        worker.join(timeout=5)
        elapsed = time.monotonic() - started
        self.assertFalse(worker.is_alive(), "Sleeper subprocess should have terminated immediately on /kill")
        self.assertLess(elapsed, 10.0)
        self.assertEqual(exec_result["status"], 200)
        self.assertNotEqual(exec_result["payload"]["exit_code"], 0)


if __name__ == "__main__":
    unittest.main()
