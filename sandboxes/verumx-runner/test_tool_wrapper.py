"""Unit tests for OxHunter sandbox tool_wrapper.py."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

WRAPPER_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(WRAPPER_DIR))

import tool_wrapper as tw  # noqa: E402


class TestToolWrapper(unittest.TestCase):
    def test_enforces_proxy_env_even_if_overridden(self) -> None:
        dirty_env = {
            "HTTP_PROXY": "http://evil-proxy:9999",
            "HTTPS_PROXY": "",
            "VERUMX8_PROXY": "http://127.0.0.1:8080",
            "NO_PROXY": "*",
        }
        prepared = tw.sanitize_command(["curl", "https://example.com"], base_env=dirty_env)
        self.assertEqual(prepared.env["VERUMX8_PROXY"], tw.ENFORCED_PROXY_URL)
        self.assertEqual(prepared.env["HTTP_PROXY"], tw.ENFORCED_PROXY_URL)
        self.assertEqual(prepared.env["HTTPS_PROXY"], tw.ENFORCED_PROXY_URL)
        self.assertEqual(prepared.env["NO_PROXY"], "")

    def test_blocks_forbidden_bruteforce_and_dos_binaries(self) -> None:
        for bad in ("hydra", "/usr/bin/medusa", "slowloris", "hping3", "wrk", "ab", "masscan"):
            with self.assertRaises(tw.PolicyViolationError) as ctx:
                tw.sanitize_command([bad, "https://target.example"])
            self.assertEqual(ctx.exception.code, "forbidden-binary")

    def test_blocks_forbidden_tool_inside_bash_c(self) -> None:
        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["bash", "-c", "echo ok && hydra -L users.txt target"])
        self.assertEqual(ctx.exception.code, "forbidden-binary")

    def test_blocks_excessive_threads_and_rate_limit(self) -> None:
        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["httpx", "-t", "50", "-u", "https://example.com"])
        self.assertEqual(ctx.exception.code, "excessive-threads")

        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["katana", "-rl", "100", "-u", "https://example.com"])
        self.assertEqual(ctx.exception.code, "excessive-rate-limit")

    def test_blocks_flood_flags(self) -> None:
        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["ping", "-f", "example.com"])
        self.assertEqual(ctx.exception.code, "forbidden-flag")

        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["httpx", "--flood", "-u", "https://example.com"])
        self.assertEqual(ctx.exception.code, "forbidden-flag")

    def test_blocks_proxy_bypass_and_custom_proxy(self) -> None:
        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["python3", "/opt/oxburp/OxSpaSidecar.py", "--url", "https://example.com", "--no-proxy"])
        self.assertEqual(ctx.exception.code, "proxy-bypass-blocked")

        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["curl", "--proxy", "http://1.2.3.4:8080", "https://example.com"])
        self.assertEqual(ctx.exception.code, "proxy-override-blocked")

    def test_injects_enforced_proxy_for_oxspa_httpx_and_katana(self) -> None:
        spa = tw.sanitize_command(["python3", "/opt/oxburp/OxSpaSidecar.py", "--url", "https://example.com"])
        self.assertIn("--proxy", spa.argv)
        self.assertIn(tw.ENFORCED_PROXY_URL, spa.argv)

        hx = tw.sanitize_command(["httpx", "-t", "5", "-rl", "8", "-u", "https://example.com"])
        self.assertIn("-http-proxy", hx.argv)
        self.assertIn(tw.ENFORCED_PROXY_URL, hx.argv)

        kt = tw.sanitize_command(["katana", "-c", "5", "-rl", "8", "-u", "https://example.com"])
        self.assertIn("-proxy", kt.argv)
        self.assertNotIn("-http-proxy", kt.argv)
        self.assertIn(tw.ENFORCED_PROXY_URL, kt.argv)

    def test_blocks_metadata_ssrf_and_collection_delete(self) -> None:
        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["curl", "http://169.254.169.254/latest/meta-data/"])
        self.assertEqual(ctx.exception.code, "metadata-ssrf-blocked")

        for delete_argv in (
            ["curl", "-X", "DELETE", "https://example.com/users"],
            ["curl", "-XDELETE", "https://example.com/users"],
            ["curl", "-X=DELETE", "https://example.com/users"],
            ["curl", "--request=DELETE", "https://example.com/users"],
        ):
            with self.assertRaises(tw.PolicyViolationError) as ctx:
                tw.sanitize_command(delete_argv)
            self.assertEqual(ctx.exception.code, "collection-delete-blocked")

        # Attached custom curl proxy -xhttp://evil:8080 must be blocked
        with self.assertRaises(tw.PolicyViolationError) as ctx:
            tw.sanitize_command(["curl", "-xhttp://evil:8080", "https://example.com"])
        self.assertEqual(ctx.exception.code, "proxy-override-blocked")

        # Item-level DELETE (depth >= 2) passes wrapper (still subject to Safety Proxy scope)
        ok = tw.sanitize_command(["curl", "-X", "DELETE", "https://example.com/api/users/42"])
        self.assertEqual(ok.argv[0], "curl")
        ok_attached = tw.sanitize_command(["curl", "-XDELETE", "https://example.com/api/users/42"])
        self.assertEqual(ok_attached.argv[0], "curl")

    def test_enforces_timeout_bounds(self) -> None:
        with self.assertRaises(tw.PolicyViolationError):
            tw.sanitize_command(["curl", "https://example.com"], timeout_sec=9999)

    def test_cli_dry_run_and_block_exit_code(self) -> None:
        res_ok = subprocess.run(
            [sys.executable, str(WRAPPER_DIR / "tool_wrapper.py"), "--dry-run", "--", "subfinder", "-d", "example.com"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        data = json.loads(res_ok.stdout)
        self.assertEqual(data["VERUMX8_PROXY"], tw.ENFORCED_PROXY_URL)

        res_block = subprocess.run(
            [sys.executable, str(WRAPPER_DIR / "tool_wrapper.py"), "--", "hydra", "-l", "admin"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_block.returncode, tw.POLICY_BLOCK_EXIT_CODE)
        self.assertIn("OXHUNTER-SANDBOX-BLOCK", res_block.stderr)


if __name__ == "__main__":
    unittest.main()
