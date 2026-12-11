#!/usr/bin/env python3
"""VerumX8 Dynamic Anti-CSRF Harvester & Nonce Drift Handler.
Prevents false negatives (Critic Rule 7 & Critic Rule 16/17) caused by modern web framework
CSRF protections (Django, Laravel, Rails, Spring Boot, ASP.NET, Express csurf, Next.js).
Authorized security testing only.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any
from pathlib import Path

# Add scripts directory to sys.path
_scripts_dir = str(Path(__file__).parent.resolve())
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

try:
    from adaptive_throttle import AdaptiveThrottle, get_default_throttle
except ImportError:
    AdaptiveThrottle = None
    get_default_throttle = None


# Known CSRF token cookie names
CSRF_COOKIE_NAMES = (
    "csrftoken",
    "xsrf-token",
    "csrf-token",
    "_csrf",
    "_token",
    "xsrf_token",
    "csrf_token",
    "authenticity_token",
    "__requestverificationtoken",
)

# Known CSRF header variants
CSRF_HEADER_NAMES = [
    "X-CSRF-Token",
    "X-XSRF-Token",
    "X-CSRFToken",
    "CSRF-Token",
    "X-CSRF-Header",
    "RequestVerificationToken",
]

# Regex patterns to extract CSRF tokens from HTML DOM
META_PATTERNS = [
    re.compile(
        r'<meta\s+[^>]*name=["\'](?:csrf-token|csrf_token|xsrf-token|_csrf|csrf-param|csrf)["\'][^>]*content=["\']([^"\']+)["\']',
        re.IGNORECASE,
    ),
    re.compile(
        r'<meta\s+[^>]*content=["\']([^"\']+)["\'][^>]*name=["\'](?:csrf-token|csrf_token|xsrf-token|_csrf|csrf-param|csrf)["\']',
        re.IGNORECASE,
    ),
]

INPUT_PATTERNS = [
    re.compile(
        r'<input\s+[^>]*name=["\'](?:_token|csrf_token|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken|_csrf)["\'][^>]*value=["\']([^"\']+)["\']',
        re.IGNORECASE,
    ),
    re.compile(
        r'<input\s+[^>]*value=["\']([^"\']+)["\'][^>]*name=["\'](?:_token|csrf_token|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken|_csrf)["\']',
        re.IGNORECASE,
    ),
]

# Error signatures indicating request rejected by CSRF middleware before reaching auth logic
CSRF_ERROR_SIGNATURES = [
    "csrf token mismatch",
    "page expired",
    "csrf verification failed",
    "forbidden (csrf cookie not set",
    "forbidden (csrf token missing",
    "actioncontroller::invalidauthenticitytoken",
    "invalid authenticity token",
    "invalid csrf token",
    "missing csrf token",
    "could not verify the provided csrf token",
    "ebadcsrftoken",
    "antiforgery token",
    "anti-forgery",
    "xsrf token missing",
    "invalid xsrf token",
    "csrf validation failed",
    "csrf check failed",
    "bad csrf",
    "csrf error",
    "missing-action-signature",
]


def is_csrf_error(status: int, body: Any = None, headers: dict[str, str] | None = None) -> bool:
    """Inspects HTTP status, response body, and headers to identify CSRF middleware rejections.
    Returns True if response indicates Anti-CSRF failure rather than access control denial.
    """
    if status == 419:
        # HTTP 419 is Laravel's standard CSRF token expiration status
        return True

    if status not in {400, 403, 422}:
        return False

    body_str = ""
    if isinstance(body, dict):
        body_str = json.dumps(body).lower()
    elif isinstance(body, str):
        body_str = body.lower()
    elif isinstance(body, bytes):
        body_str = body.decode("utf-8", errors="replace").lower()

    for sig in CSRF_ERROR_SIGNATURES:
        if sig in body_str:
            return True

    # Check headers
    if headers:
        for hk, hv in headers.items():
            h_str = f"{hk}: {hv}".lower()
            if "csrf" in h_str and ("fail" in h_str or "invalid" in h_str or "miss" in h_str):
                return True

    return False


def extract_csrf_from_html(html_text: str) -> dict[str, str] | None:
    """Extracts CSRF token from HTML <meta> tags or hidden form <input> elements."""
    if not html_text:
        return None

    # Check meta tags
    for pattern in META_PATTERNS:
        match = pattern.search(html_text)
        if match:
            token = match.group(1).strip()
            if token:
                return {"token": token, "source": "html_meta", "header": "X-CSRF-Token"}

    # Check hidden inputs
    for pattern in INPUT_PATTERNS:
        match = pattern.search(html_text)
        if match:
            token = match.group(1).strip()
            if token:
                return {"token": token, "source": "html_input", "header": "X-CSRF-Token"}

    return None


def extract_csrf_from_cookies(cookie_str: str | None) -> dict[str, str] | None:
    """Extracts CSRF/XSRF token from Cookie or Set-Cookie header."""
    if not cookie_str:
        return None

    # Robust extraction across single, multi-line, or comma-folded Set-Cookie headers
    cookie_pattern = re.compile(
        r'(?:^|[\s,;])(' + '|'.join(re.escape(k) for k in CSRF_COOKIE_NAMES) + r')\s*=\s*([^;,\r\n]+)',
        re.IGNORECASE,
    )
    for match in cookie_pattern.finditer(cookie_str):
        name = match.group(1).strip()
        val = match.group(2).strip()
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1]
        val_clean = urllib.parse.unquote(val.strip())
        if val_clean:
            name_clean = name.lower()
            hdr = "X-XSRF-Token" if "xsrf" in name_clean else "X-CSRF-Token"
            return {"token": val_clean, "source": f"cookie[{name}]", "header": hdr}
    return None


def extract_csrf_from_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    """Extracts CSRF token from response headers or Set-Cookie."""
    if not headers:
        return None

    # Check direct headers
    for hk, hv in headers.items():
        hk_clean = hk.strip().lower()
        if hk_clean in {"x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken", "requestverificationtoken"}:
            val = hv.strip()
            if val:
                return {"token": val, "source": f"header[{hk}]", "header": hk}

    # Check Set-Cookie
    for hk, hv in headers.items():
        if hk.strip().lower() == "set-cookie":
            res = extract_csrf_from_cookies(hv)
            if res:
                res["source"] = "set_cookie"
                return res

    return None


def harvest_csrf_token(
    target_url: str,
    preflight_url: str | None = None,
    cookie: str | None = None,
    bearer: str | None = None,
    headers: dict[str, str] | None = None,
    proxy: str | None = None,
    timeout: float = 6.0,
    throttle: Any = None,
) -> dict[str, Any]:
    """Performs lightweight pre-flight request to harvest fresh Anti-CSRF token and updated cookies.
    Checks headers, cookies, and DOM HTML body.
    """
    # 1. Check if token can be extracted from current cookies directly
    existing_cookie_token = extract_csrf_from_cookies(cookie)

    # Determine probe URLs: specific preflight_url -> target_url -> host root
    urls_to_try: list[str] = []
    if preflight_url:
        urls_to_try.append(preflight_url)

    parsed = urllib.parse.urlparse(target_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}/"
    if target_url not in urls_to_try:
        urls_to_try.append(target_url)
    if root_url not in urls_to_try:
        urls_to_try.append(root_url)

    req_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
        "Connection": "close",
    }
    if headers:
        req_headers.update(headers)
    if cookie:
        req_headers["Cookie"] = cookie
    if bearer:
        req_headers["Authorization"] = f"Bearer {bearer}" if not bearer.startswith("Bearer ") else bearer

    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers) if handlers else urllib.request.build_opener()

    accumulated_cookies = list(filter(None, [c.strip() for c in cookie.split(";")])) if cookie else []

    for probe_url in urls_to_try:
        try:
            req = urllib.request.Request(probe_url, headers=req_headers, method="GET")

            def _send_probe(u: str) -> tuple[int, dict[str, str], str]:
                try:
                    with opener.open(req, timeout=timeout) as resp:
                        st = resp.status
                        hdrs = dict(resp.headers)
                        raw = resp.read().decode("utf-8", errors="replace")
                        return st, hdrs, raw
                except urllib.error.HTTPError as he:
                    return he.code, dict(he.headers) if he.headers else {}, he.read().decode("utf-8", errors="replace")

            if throttle and hasattr(throttle, "execute_with_backoff"):
                res_wrap = throttle.execute_with_backoff(lambda u: {"data": _send_probe(u)}, probe_url)
                status, resp_headers, body = res_wrap.get("data", (0, {}, ""))
            else:
                status, resp_headers, body = _send_probe(probe_url)

            # Record any Set-Cookie headers
            if "Set-Cookie" in resp_headers or "set-cookie" in resp_headers:
                sc_val = resp_headers.get("Set-Cookie") or resp_headers.get("set-cookie") or ""
                # Simple extraction of cookie name=value
                for part in sc_val.split(","):
                    c_pair = part.split(";")[0].strip()
                    if "=" in c_pair and c_pair not in accumulated_cookies:
                        accumulated_cookies.append(c_pair)

            # 2. Check response headers
            hdr_match = extract_csrf_from_headers(resp_headers)
            if hdr_match:
                hdr_match["updated_cookie"] = "; ".join(accumulated_cookies) if accumulated_cookies else cookie
                return hdr_match

            # 3. Check HTML DOM
            dom_match = extract_csrf_from_html(body)
            if dom_match:
                dom_match["updated_cookie"] = "; ".join(accumulated_cookies) if accumulated_cookies else cookie
                return dom_match

            # 4. Check JSON response body if framework returns { "csrfToken": "..." }
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    for k, v in data.items():
                        if isinstance(v, str) and k.lower() in {"csrf", "csrf_token", "csrftoken", "_token", "xsrf_token"}:
                            return {
                                "token": v,
                                "source": f"json_body[{k}]",
                                "header": "X-CSRF-Token",
                                "updated_cookie": "; ".join(accumulated_cookies) if accumulated_cookies else cookie,
                            }
            except Exception:
                pass

        except Exception:
            continue

    # Fallback to cookie token if pre-flight didn't find anything newer
    if existing_cookie_token:
        existing_cookie_token["updated_cookie"] = cookie
        return existing_cookie_token

    return {
        "token": "",
        "source": "none",
        "header": "X-CSRF-Token",
        "updated_cookie": "; ".join(accumulated_cookies) if accumulated_cookies else cookie,
    }


def inject_csrf_tokens(
    headers: dict[str, str],
    json_body: Any | None,
    csrf_token: str | None,
    primary_header: str = "X-CSRF-Token",
) -> tuple[dict[str, str], Any]:
    """Injects fresh CSRF token into request headers and body."""
    updated_headers = dict(headers)
    updated_body = json_body

    if not csrf_token:
        return updated_headers, updated_body

    # Inject standard headers
    updated_headers[primary_header] = csrf_token
    if primary_header != "X-CSRF-Token" and "X-CSRF-Token" not in updated_headers:
        updated_headers["X-CSRF-Token"] = csrf_token
    if primary_header != "X-XSRF-Token" and "X-XSRF-Token" not in updated_headers:
        updated_headers["X-XSRF-Token"] = csrf_token

    # Inject into body if body is dict
    if isinstance(updated_body, dict):
        updated_body = dict(updated_body)
        if "_token" not in updated_body and "csrf_token" not in updated_body:
            updated_body["_token"] = csrf_token

    return updated_headers, updated_body
