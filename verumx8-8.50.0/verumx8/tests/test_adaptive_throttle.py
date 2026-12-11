#!/usr/bin/env python3
"""Comprehensive test suite for AdaptiveThrottle engine."""

import email.utils
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Add scripts directory to path
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
from adaptive_throttle import (
    AdaptiveThrottle,
    detect_waf_or_rate_limit,
    parse_ratelimit_reset,
    parse_retry_after,
)


class TestAdaptiveThrottle(unittest.TestCase):

    def test_parse_retry_after_seconds(self):
        self.assertEqual(parse_retry_after("15"), 15.0)
        self.assertEqual(parse_retry_after(" 2.5 "), 2.5)
        self.assertIsNone(parse_retry_after(None))
        self.assertIsNone(parse_retry_after(""))
        self.assertIsNone(parse_retry_after("invalid-text"))

    def test_parse_retry_after_http_date(self):
        future_dt = datetime.now(timezone.utc) + timedelta(seconds=20)
        date_str = email.utils.format_datetime(future_dt)
        res = parse_retry_after(date_str)
        self.assertIsNotNone(res)
        self.assertTrue(15.0 <= res <= 25.0)

    def test_parse_ratelimit_reset(self):
        self.assertEqual(parse_ratelimit_reset("60"), 60.0)
        future_ts = time.time() + 30
        res = parse_ratelimit_reset(str(int(future_ts)))
        self.assertIsNotNone(res)
        self.assertTrue(25.0 <= res <= 35.0)

    def test_detect_waf_and_rate_limits(self):
        # 1. Standard 429
        is_rl, is_waf, reason = detect_waf_or_rate_limit(429, {}, "Too Many Requests")
        self.assertTrue(is_rl)
        self.assertFalse(is_waf)
        self.assertIn("429", reason)

        # 2. Cloudflare Error 1015 (Rate limit)
        is_rl, is_waf, reason = detect_waf_or_rate_limit(403, {"Server": "cloudflare"}, "Error 1015: You are being rate limited")
        self.assertTrue(is_rl)
        self.assertTrue(is_waf)
        self.assertIn("1015", reason)

        # 3. Cloudflare Managed Challenge
        is_rl, is_waf, reason = detect_waf_or_rate_limit(403, {"cf-mitigated": "challenge"}, "Just a moment...")
        self.assertTrue(is_rl)
        self.assertTrue(is_waf)

        # 4. AWS WAF Block
        is_rl, is_waf, reason = detect_waf_or_rate_limit(403, {"x-amzn-waf-action": "block"}, "Blocked by AWS WAF")
        self.assertFalse(is_rl)
        self.assertTrue(is_waf)
        self.assertIn("AWS WAF", reason)

        # 5. Normal Application 403 (Should NOT be detected as WAF/Rate limit!)
        is_rl, is_waf, reason = detect_waf_or_rate_limit(403, {"Content-Type": "application/json"}, '{"error": "Forbidden: You do not own this document"}')
        self.assertFalse(is_rl)
        self.assertFalse(is_waf)
        self.assertIsNone(reason)

        # 6. Normal 200 OK
        is_rl, is_waf, reason = detect_waf_or_rate_limit(200, {"Content-Type": "application/json"}, '{"status": "ok"}')
        self.assertFalse(is_rl)
        self.assertFalse(is_waf)

    def test_execute_with_backoff_retry_success(self):
        throttle = AdaptiveThrottle(min_delay=0.01, base_backoff=0.2, max_retries=3, quiet=True)
        call_count = 0

        def mock_fetch(url, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                # First call: 429 with Retry-After: 0.1
                return {"ok": False, "status": 429, "headers": {"Retry-After": "0.1"}, "body": "Rate limited"}
            # Second call: 200 OK
            return {"ok": True, "status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"data": "success"}'}

        res = throttle.execute_with_backoff(mock_fetch, "https://api.example.com/items/1")
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["retries_attempted"], 1)
        self.assertFalse(res["is_rate_limited"])
        self.assertEqual(call_count, 2)

    def test_execute_with_backoff_exhaust_retries(self):
        throttle = AdaptiveThrottle(min_delay=0.01, base_backoff=0.1, max_retries=2, quiet=True)
        call_count = 0

        def persistent_429(url, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            return {"ok": False, "status": 429, "headers": {}, "body": "Too many requests"}

        res = throttle.execute_with_backoff(persistent_429, "https://api.example.com/stress")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], 429)
        self.assertTrue(res["is_rate_limited"])
        self.assertEqual(res["retries_attempted"], 2)
        # 1 initial + 2 retries = 3 calls
        self.assertEqual(call_count, 3)

    def test_host_pacing_concurrency(self):
        throttle = AdaptiveThrottle(min_delay=0.05, quiet=True)
        timestamps = []
        lock = threading.Lock()

        def worker():
            throttle.pace("https://api.example.com/test")
            with lock:
                timestamps.append(time.time())

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(timestamps), 3)
        timestamps.sort()
        # Verify that requests were paced apart by approximately 0.05s
        diff1 = timestamps[1] - timestamps[0]
        diff2 = timestamps[2] - timestamps[1]
        self.assertTrue(diff1 >= 0.03, f"Expected >= 0.03s between req 0 and 1, got {diff1}")
        self.assertTrue(diff2 >= 0.03, f"Expected >= 0.03s between req 1 and 2, got {diff2}")


if __name__ == "__main__":
    unittest.main()
