#!/usr/bin/env python3
"""
Adaptive Throttling & Jitter Backoff Engine for VerumX8.
Authorized security testing only.

Features:
- RFC 7231 & RFC 2822 compliant Retry-After & X-RateLimit-Reset header parsing
- Status 429 and WAF challenge / rate-limit detection (Cloudflare, AWS WAF, Akamai, DataDome, Imperva)
- Exponential backoff with random jitter to defeat heuristic bot / burst traps
- Per-host pacing (configurable RPM / minimum delay)
- Thread-safe multi-worker rate coordination
- Strict Critic Rule 9 enforcement (flags WAF / 429 pages so they are never mistaken for auth oracles)
"""
from __future__ import annotations

import email.utils
import json
import os
import random
import re
import ssl
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

# Realistic modern Chrome browser client headers to defeat anti-bot heuristics
STANDARD_BROWSER_HEADERS: Dict[str, str] = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Ch-Ua": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
}


def get_browser_headers(custom: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return realistic modern browser headers to avoid WAF bot classification."""
    h = dict(STANDARD_BROWSER_HEADERS)
    if custom:
        h.update(custom)
    return h


def get_modern_ssl_context() -> ssl.SSLContext:
    """Return modern TLS context matching Chrome cipher order."""
    ctx = ssl.create_default_context()
    ciphers = (
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
        "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384"
    )
    try:
        ctx.set_ciphers(ciphers)
    except Exception:
        pass
    return ctx


# Environment variable configuration defaults
DEFAULT_MIN_DELAY = float(os.getenv("VERUM_MIN_DELAY", "0.05"))
DEFAULT_MAX_RETRIES = int(os.getenv("VERUM_MAX_RETRIES", "4"))
DEFAULT_BASE_BACKOFF = float(os.getenv("VERUM_BASE_BACKOFF", "1.5"))
DEFAULT_MAX_BACKOFF = float(os.getenv("VERUM_MAX_BACKOFF", "30.0"))
DEFAULT_JITTER_RATIO = float(os.getenv("VERUM_JITTER_RATIO", "0.25"))
DEFAULT_RPM = int(os.getenv("VERUM_RPM", "0"))  # 0 means disabled, rely on min_delay


def parse_retry_after(header_val: Optional[str]) -> Optional[float]:
    """Parse a Retry-After header into seconds.
    
    Supports:
    - Delta-seconds: '120', '5'
    - HTTP-Date: 'Wed, 21 Oct 2026 07:28:00 GMT'
    """
    if not header_val:
        return None
    val = header_val.strip()
    if not val:
        return None

    # Try integer / float seconds
    try:
        sec = float(val)
        return max(0.1, sec)
    except ValueError:
        pass

    # Try HTTP-date
    try:
        dt = email.utils.parsedate_to_datetime(val)
        now = datetime.now(timezone.utc)
        diff = (dt - now).total_seconds()
        return max(0.1, diff)
    except Exception:
        pass

    return None


def parse_ratelimit_reset(header_val: Optional[str]) -> Optional[float]:
    """Parse X-RateLimit-Reset or RateLimit-Reset header.
    
    Supports:
    - Unix timestamp (e.g., 1750000000)
    - Delta-seconds (e.g., 60)
    """
    if not header_val:
        return None
    val = header_val.strip()
    try:
        num = float(val)
        # If timestamp is in the future (> 1e9), subtract current unix time
        now = time.time()
        if num > 1e9:
            diff = num - now
            return max(0.1, diff)
        return max(0.1, num)
    except Exception:
        return None


def detect_waf_or_rate_limit(
    status: int,
    headers: Dict[str, str],
    body: str,
) -> Tuple[bool, bool, Optional[str]]:
    """Detect if HTTP response represents a rate-limit (429) or WAF challenge/block.
    
    Returns:
        (is_rate_limited, is_waf_block, diagnostic_reason)
    """
    norm_headers = {str(k).lower(): str(v).lower() for k, v in headers.items()}
    body_lower = (body[:2000] if isinstance(body, str) else "").lower()

    # 1. Standard RFC 6585 HTTP 429
    if status == 429:
        return True, False, "HTTP 429 Too Many Requests"

    # 2. Status codes commonly hijacked by WAFs for rate-limiting or anti-bot blocks
    if status in (403, 503, 406, 999):
        # Cloudflare Rate Limiting / WAF
        if "cf-mitigated" in norm_headers and norm_headers["cf-mitigated"] == "challenge":
            return True, True, "Cloudflare Challenge (cf-mitigated: challenge)"
        if "cf-ray" in norm_headers or "cloudflare" in norm_headers.get("server", ""):
            if "1015" in body_lower or "rate limited" in body_lower:
                return True, True, "Cloudflare Error 1015: You are being rate limited"
            if any(term in body_lower for term in ["1020", "access denied", "attention required! | cloudflare", "just a moment...", "cf-chl-widget"]):
                return False, True, "Cloudflare WAF / Security Challenge Block"

        # AWS WAF
        if "x-amzn-waf-action" in norm_headers or "x-amzn-errortype" in norm_headers:
            action = norm_headers.get("x-amzn-waf-action", "block")
            return False, True, f"AWS WAF Action ({action})"
        if "awswaf" in body_lower or "token-challenge" in body_lower:
            return False, True, "AWS WAF Token Challenge"

        # Akamai Edge / Ghost
        if "akamaighost" in norm_headers.get("server", "") or "x-akamai-transformed" in norm_headers:
            if "access denied" in body_lower or "reference #" in body_lower:
                return False, True, "Akamai Edge WAF Block"

        # DataDome
        if "x-datadome" in norm_headers or "datadome" in norm_headers.get("set-cookie", "") or "protected by datadome" in body_lower:
            return True, True, "DataDome Anti-Bot / Rate Filter"

        # Imperva / Incapsula
        if "incap_ses" in norm_headers.get("set-cookie", "") or "_visid_incap" in norm_headers.get("set-cookie", "") or "powered by imperva" in body_lower:
            return False, True, "Imperva Incapsula WAF Block"

        # Generic Rate Limit indicators under 403 / 503
        if any(term in body_lower for term in [
            "rate limit exceeded",
            "too many requests",
            "request rate limit",
            "slow down",
            "exceeded your rate limit",
            "temporary block",
            "requests are temporarily blocked"
        ]):
            return True, False, f"HTTP {status} with Rate-Limit Body Marker"

    return False, False, None


class AdaptiveThrottle:
    """Thread-safe adaptive rate limiting and jitter backoff coordinator."""

    def __init__(
        self,
        min_delay: float = DEFAULT_MIN_DELAY,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff: float = DEFAULT_BASE_BACKOFF,
        max_backoff: float = DEFAULT_MAX_BACKOFF,
        jitter_ratio: float = DEFAULT_JITTER_RATIO,
        respect_retry_after: bool = True,
        rpm_limit: int = DEFAULT_RPM,
        quiet: bool = False,
    ) -> None:
        self.min_delay = max(0.0, min_delay)
        self.max_retries = max(0, max_retries)
        self.base_backoff = max(0.2, base_backoff)
        self.max_backoff = max(self.base_backoff, max_backoff)
        self.jitter_ratio = max(0.0, min(1.0, jitter_ratio))
        self.respect_retry_after = respect_retry_after
        self.rpm_limit = rpm_limit
        self.quiet = quiet

        self._lock = threading.Lock()
        self._host_last_req: Dict[str, float] = {}
        self._host_backoff_until: Dict[str, float] = {}
        self._host_consecutive_backoffs: Dict[str, int] = {}

    def extract_host(self, url: str) -> str:
        """Extract lowercase host:port string from target URL."""
        try:
            parsed = urllib.parse.urlparse(url)
            host = parsed.netloc.lower()
            return host or "default"
        except Exception:
            return "default"

    def pace(self, url: str) -> float:
        """Enforce per-host pacing and wait out any active backoff window.
        
        Returns the duration slept in seconds (0.0 if no sleep needed).
        """
        host = self.extract_host(url)
        slept = 0.0

        with self._lock:
            now = time.time()

            # 1. Wait out active backoff if host triggered 429/WAF recently
            backoff_until = self._host_backoff_until.get(host, 0.0)
            if backoff_until > now:
                wait_needed = backoff_until - now
                slept += wait_needed

            # 2. Enforce minimum request spacing (or RPM limit)
            effective_delay = self.min_delay
            if self.rpm_limit > 0:
                effective_delay = max(effective_delay, 60.0 / self.rpm_limit)

            last_req = self._host_last_req.get(host, 0.0)
            time_since = (now + slept) - last_req
            if time_since < effective_delay:
                wait_needed = effective_delay - time_since
                slept += wait_needed

            # Update planned time so concurrent threads queue up sequentially
            self._host_last_req[host] = now + slept

        if slept > 0:
            time.sleep(slept)

        return slept

    def compute_backoff(
        self,
        host: str,
        attempt: int,
        retry_after_sec: Optional[float] = None,
    ) -> float:
        """Calculate exponential backoff time with random jitter."""
        if retry_after_sec is not None and self.respect_retry_after:
            # Respect server's Retry-After with a small polite buffer
            jitter = random.uniform(0.1, 0.5)
            wait = min(self.max_backoff * 2, retry_after_sec + jitter)
        else:
            # Exponential backoff: base * 2^attempt
            exp_wait = min(self.max_backoff, self.base_backoff * (2 ** attempt))
            # Jitter: +/- jitter_ratio
            jitter_val = random.uniform(-self.jitter_ratio * exp_wait, self.jitter_ratio * exp_wait)
            wait = max(0.2, exp_wait + jitter_val)

        with self._lock:
            now = time.time()
            self._host_backoff_until[host] = max(self._host_backoff_until.get(host, 0.0), now + wait)
            self._host_consecutive_backoffs[host] = self._host_consecutive_backoffs.get(host, 0) + 1

        return wait

    def record_success(self, url: str) -> None:
        """Reset consecutive backoff streak upon successful non-blocked request."""
        host = self.extract_host(url)
        with self._lock:
            self._host_consecutive_backoffs[host] = 0

    def execute_with_backoff(
        self,
        fetch_fn: Callable[..., Dict[str, Any]],
        url: str,
        *args: Any,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Execute a fetch callable with transparent rate-limit detection and jitter backoff.
        
        The callable fetch_fn must return a dict containing at minimum:
        {'ok': bool, 'status': int, 'headers': dict or mapping, 'body': str, ...}
        
        Returns the final response dict enriched with rate-limit and WAF diagnosis fields.
        """
        host = self.extract_host(url)
        attempt = 0
        total_backoff_slept = 0.0

        while True:
            # 1. Pace before sending request
            pacing_slept = self.pace(url)

            # 2. Invoke underlying fetch
            res = fetch_fn(url, *args, **kwargs)

            # Extract response metadata
            status = res.get("status") or (200 if res.get("ok") else 0)
            headers = res.get("headers") or {}
            # Allow headers to be HTTPMessage or dict
            if hasattr(headers, "items"):
                header_dict = {str(k): str(v) for k, v in headers.items()}
            else:
                header_dict = dict(headers)
            body = res.get("body") or res.get("body_snippet") or ""

            # 3. Detect WAF or Rate Limit
            is_rl, is_waf, reason = detect_waf_or_rate_limit(status, header_dict, body)

            # If not rate-limited or WAF challenged, record success and return
            if not is_rl and not is_waf:
                self.record_success(url)
                res["is_rate_limited"] = False
                res["is_waf_block"] = False
                res["waf_reason"] = None
                res["retries_attempted"] = attempt
                res["throttled_wait_sec"] = round(total_backoff_slept, 3)
                return res

            # We hit a rate-limit or WAF barrier!
            if attempt >= self.max_retries:
                if not self.quiet:
                    sys.stderr.write(
                        f"[AdaptiveThrottle] Max retries ({self.max_retries}) reached for {host} "
                        f"({reason}). Returning throttled state.\n"
                    )
                res["is_rate_limited"] = is_rl
                res["is_waf_block"] = is_waf
                res["waf_reason"] = reason
                res["retries_attempted"] = attempt
                res["throttled_wait_sec"] = round(total_backoff_slept, 3)
                return res

            # Extract Retry-After or RateLimit-Reset headers if present
            retry_after_val = (
                header_dict.get("retry-after")
                or header_dict.get("Retry-After")
            )
            retry_sec = parse_retry_after(retry_after_val)

            if retry_sec is None:
                reset_val = (
                    header_dict.get("x-ratelimit-reset")
                    or header_dict.get("ratelimit-reset")
                )
                retry_sec = parse_ratelimit_reset(reset_val)

            wait = self.compute_backoff(host, attempt, retry_sec)
            total_backoff_slept += wait

            if not self.quiet:
                sys.stderr.write(
                    f"[AdaptiveThrottle] {reason} on {host}. "
                    f"Backing off for {wait:.2f}s with jitter (retry {attempt + 1}/{self.max_retries})...\n"
                )

            time.sleep(wait)
            attempt += 1


# Global shared instance for direct scripting usage
_GLOBAL_THROTTLE = AdaptiveThrottle()


def get_default_throttle() -> AdaptiveThrottle:
    """Return the global default AdaptiveThrottle instance."""
    return _GLOBAL_THROTTLE


if __name__ == "__main__":
    print("AdaptiveThrottle module loaded. Testing self-check...")
    t = AdaptiveThrottle(min_delay=0.01, base_backoff=0.2, quiet=True)
    p = t.pace("https://example.com/api")
    print(f"Pacing OK: slept {p:.4f}s")
