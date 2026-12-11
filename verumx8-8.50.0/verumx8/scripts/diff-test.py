#!/usr/bin/env python3
"""Compare one URL under two sessions with semantic differential analysis. Authorized testing only.

Features:
- Semantic JSON diffing (masks timestamps, nonces, request IDs, volatile CSRF tokens)
- SPA Soft-404 and HTML fallback detection on API routes
- Application-level error detection masquerading under HTTP 200
- Preserves bound redirects and strips credentials on cross-host transitions
- Prevents unsafe mutating methods without explicit --mutate
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Ensure scripts directory is in sys.path for internal modules
_scripts_dir = str(Path(__file__).parent.resolve())
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

try:
    from adaptive_throttle import AdaptiveThrottle, get_default_throttle, get_browser_headers, get_modern_ssl_context
except ImportError:
    import importlib.util
    spec_th = importlib.util.spec_from_file_location("adaptive_throttle", Path(__file__).parent / "adaptive_throttle.py")
    adaptive_throttle_mod = importlib.util.module_from_spec(spec_th)
    spec_th.loader.exec_module(adaptive_throttle_mod)
    AdaptiveThrottle = adaptive_throttle_mod.AdaptiveThrottle
    get_default_throttle = adaptive_throttle_mod.get_default_throttle
    get_browser_headers = adaptive_throttle_mod.get_browser_headers
    get_modern_ssl_context = adaptive_throttle_mod.get_modern_ssl_context


MAX_BODY = 200_000
UNSAFE = {"DELETE", "PUT", "PATCH", "POST"}

VOLATILE_KEYS = {
    "timestamp", "time", "servertime", "server_time", "date", "datetime",
    "request_id", "requestid", "req_id", "reqid", "trace_id", "traceid",
    "span_id", "nonce", "csrf", "csrf_token", "_csrf", "session_id",
    "sessionid", "expires_in", "duration_ms", "latency", "elapsed",
    "generation_time", "cache_bust", "_t"
}


def _hosts(raw: str | None) -> set[str]:
    out: set[str] = set()
    for part in (raw or "").split(","):
        part = part.strip().lower()
        if part:
            out.add(part.split(":")[0])
    return out


def _host_ok(url: str, allow: set[str]) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if not host:
        return False
    if not allow:
        return True
    if host in allow:
        return True
    return any(host.endswith("." + h) for h in allow)


class BoundRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow: set[str]) -> None:
        super().__init__()
        self.allow = allow
        self.hops: list[dict] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
        new_host = (urllib.parse.urlparse(newurl).hostname or "").lower()
        hop = {
            "from": req.full_url,
            "to": newurl,
            "status": code,
            "host_changed": old_host != new_host,
        }
        if self.allow and not _host_ok(newurl, self.allow):
            hop["blocked"] = "out-of-allow-hosts"
            self.hops.append(hop)
            return None
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            self.hops.append(hop)
            return None
        if hop["host_changed"]:
            for h in ("Cookie", "Authorization"):
                if h in new.headers:
                    del new.headers[h]
            hop["creds_stripped"] = True
        self.hops.append(hop)
        return new


def normalize_val(val: Any) -> Any:
    if isinstance(val, dict):
        cleaned = {}
        for k, v in val.items():
            if k.lower() in VOLATILE_KEYS:
                cleaned[k] = "<VOLATILE_MASKED>"
            else:
                cleaned[k] = normalize_val(v)
        return cleaned
    elif isinstance(val, list):
        return [normalize_val(item) for item in val]
    return val


def check_app_error(json_obj: Any) -> tuple[bool, str]:
    if isinstance(json_obj, dict):
        if json_obj.get("success") is False:
            return True, "json success:false"
        if "error" in json_obj and json_obj["error"]:
            return True, f"json error: {str(json_obj['error'])[:80]}"
        if "errors" in json_obj and json_obj["errors"]:
            return True, "json errors array present"
        if json_obj.get("status") in {"error", "fail", "unauthorized", "forbidden"}:
            return True, f"json status:{json_obj.get('status')}"
    return False, ""


import socket

def is_local_proxy_up(host: str = "127.0.0.1", port: int = 8080) -> bool:
    """Check if local proxy port is actively listening without third-party network egress."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def _raw_fetch(
    url: str,
    method: str = "GET",
    cookie: str | None = None,
    bearer: str | None = None,
    timeout: int = 20,
    allow: set[str] | None = None,
    proxy: str | None = None,
    body: bytes | None = None,
    extra_headers: dict | None = None,
) -> dict:
    allow = allow or set()
    if allow and not _host_ok(url, allow):
        return {"ok": False, "error": "host-not-allowed", "url": url, "headers": {}}
    headers = get_browser_headers(extra_headers)
    if body and "Content-Type" not in headers:
        stripped = body.strip()
        if stripped.startswith((b"{", b"[")):
            headers["Content-Type"] = "application/json"
        elif b"=" in stripped and not stripped.startswith(b"<"):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers)
    handler = BoundRedirect(allow)
    handlers = [handler, urllib.request.HTTPSHandler(context=get_modern_ssl_context())]
    parsed_host = urllib.parse.urlparse(url).hostname or ""
    is_localhost = parsed_host in {"127.0.0.1", "localhost", "::1"}
    if proxy and not is_localhost:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY + 1)
            truncated = len(raw) > MAX_BODY
            body_bytes = raw[:MAX_BODY]
            text = body_bytes.decode("utf-8", errors="replace")
            ctype = resp.headers.get("Content-Type", "")
            resp_headers = dict(resp.headers)
            
            parsed_json = None
            is_json = "json" in ctype.lower()
            try:
                parsed_json = json.loads(text)
                is_json = True
            except Exception:
                pass

            norm_json = normalize_val(parsed_json) if parsed_json is not None else None
            norm_hash = hashlib.sha256(json.dumps(norm_json, sort_keys=True).encode()).hexdigest()[:16] if norm_json is not None else None
            is_error, err_detail = check_app_error(parsed_json)

            return {
                "ok": True,
                "status": resp.status,
                "final_url": resp.geturl(),
                "len": len(body_bytes),
                "truncated": truncated,
                "sha256": hashlib.sha256(body_bytes).hexdigest()[:16],
                "norm_sha256": norm_hash,
                "is_json": is_json,
                "is_app_error": is_error,
                "app_error_detail": err_detail,
                "ctype": ctype,
                "headers": resp_headers,
                "parsed_json": parsed_json,
                "body": text,
                "body_snippet": text[:300].strip(),
                "redirects": handler.hops,
            }
    except urllib.error.HTTPError as e:
        raw = e.read(MAX_BODY + 1)
        truncated = len(raw) > MAX_BODY
        body_bytes = raw[:MAX_BODY]
        text = body_bytes.decode("utf-8", errors="replace")
        ctype = e.headers.get("Content-Type", "") if e.headers else ""
        resp_headers = dict(e.headers) if e.headers else {}
        parsed_json = None
        is_json = "json" in ctype.lower()
        try:
            parsed_json = json.loads(text)
            is_json = True
        except Exception:
            pass

        norm_json = normalize_val(parsed_json) if parsed_json is not None else None
        norm_hash = hashlib.sha256(json.dumps(norm_json, sort_keys=True).encode()).hexdigest()[:16] if norm_json is not None else None

        return {
            "ok": True,
            "status": e.code,
            "final_url": getattr(e, "url", url),
            "len": len(body_bytes),
            "truncated": truncated,
            "sha256": hashlib.sha256(body_bytes).hexdigest()[:16],
            "norm_sha256": norm_hash,
            "is_json": is_json,
            "is_app_error": True,
            "app_error_detail": f"HTTP {e.code}",
            "ctype": ctype,
            "headers": resp_headers,
            "parsed_json": parsed_json,
            "body": text,
            "body_snippet": text[:300].strip(),
            "redirects": handler.hops,
        }
    except Exception as e:
        return {"ok": False, "error": str(e), "redirects": getattr(handler, "hops", []), "headers": {}}


def fetch(
    url: str,
    method: str = "GET",
    cookie: str | None = None,
    bearer: str | None = None,
    timeout: int = 20,
    allow: set[str] | None = None,
    proxy: str | None = None,
    body: bytes | None = None,
    extra_headers: dict | None = None,
    throttle: AdaptiveThrottle | None = None,
) -> dict:
    th = throttle or get_default_throttle()
    return th.execute_with_backoff(
        _raw_fetch,
        url,
        method=method,
        cookie=cookie,
        bearer=bearer,
        timeout=timeout,
        allow=allow or set(),
        proxy=proxy,
        body=body,
        extra_headers=extra_headers,
    )



def main() -> int:
    ap = argparse.ArgumentParser(description="Semantic diff testing between sessions")
    ap.add_argument("--url", required=True)
    ap.add_argument("--engagement", default="")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--cookie-a")
    ap.add_argument("--cookie-b")
    ap.add_argument("--bearer-a")
    ap.add_argument("--bearer-b")
    ap.add_argument("--unauth", action="store_true")
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--mutate", action="store_true")
    ap.add_argument("--body", help="Request body string or JSON for mutating methods")
    ap.add_argument("--proxy", help="HTTP proxy URL (auto-detects Caido on 127.0.0.1:8080 by default)")
    ap.add_argument("--no-proxy", action="store_true", help="Disable proxy routing")
    ap.add_argument("--min-delay", type=float, default=None, help="Minimum delay between requests to same host in seconds")
    ap.add_argument("--rpm", type=int, default=None, help="Target maximum Requests Per Minute (RPM)")
    ap.add_argument("--max-retries", type=int, default=None, help="Max retry attempts on 429 or WAF blocks")
    ap.add_argument("--no-throttle", action="store_true", help="Disable adaptive rate limiting and backoff")
    args = ap.parse_args()
    method = args.method.upper()
    if method in UNSAFE and not args.mutate:
        print(json.dumps({"ok": False, "error": "mutating-method-requires --mutate", "method": method}))
        return 2

    if args.no_throttle:
        throttle = AdaptiveThrottle(min_delay=0.0, max_retries=0, quiet=True)
    else:
        min_delay = args.min_delay if args.min_delay is not None else float(os.getenv("VERUM_MIN_DELAY", "0.05"))
        rpm = args.rpm if args.rpm is not None else int(os.getenv("VERUM_RPM", "0"))
        max_retries = args.max_retries if args.max_retries is not None else int(os.getenv("VERUM_MAX_RETRIES", "4"))
        throttle = AdaptiveThrottle(min_delay=min_delay, rpm_limit=rpm, max_retries=max_retries)

    allow = _hosts(os.environ.get("VERUMX8_ALLOW_HOSTS"))
    for h in args.allow_host:
        allow |= _hosts(h)

    proxy = None
    if not args.no_proxy:
        if args.proxy:
            proxy = args.proxy
        elif os.environ.get("VERUMX8_PROXY"):
            proxy = os.environ.get("VERUMX8_PROXY")
        elif is_local_proxy_up("127.0.0.1", 8080):
            proxy = "http://127.0.0.1:8080"

    cookie_a = args.cookie_a or os.environ.get("COOKIE_A")
    cookie_b = args.cookie_b or os.environ.get("COOKIE_B")
    bearer_a = args.bearer_a or os.environ.get("TOKEN_A")
    bearer_b = args.bearer_b or os.environ.get("TOKEN_B")

    if not cookie_a and not bearer_a:
        try:
            watchdog_script = os.path.join(os.path.dirname(__file__), "auth-watchdog.py")
            if os.path.isfile(watchdog_script):
                import importlib.util
                spec = importlib.util.spec_from_file_location("auth_watchdog", watchdog_script)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                sec_a = mod.get_actor_session("a")
                bearer_a = sec_a.get("token") or bearer_a
                cookie_a = sec_a.get("cookie") or cookie_a
                sec_b = mod.get_actor_session("b")
                bearer_b = sec_b.get("token") or bearer_b
                cookie_b = sec_b.get("cookie") or cookie_b
        except Exception:
            pass

    body_bytes = args.body.encode("utf-8") if getattr(args, "body", None) else None

    rows: dict[str, dict] = {
        "A": fetch(args.url, method, cookie_a, bearer_a, args.timeout, allow, proxy=proxy, throttle=throttle, body=body_bytes),
        "B": fetch(args.url, method, cookie_b, bearer_b, args.timeout, allow, proxy=proxy, throttle=throttle, body=body_bytes),
    }
    if args.unauth:
        rows["UNAUTH"] = fetch(args.url, method, None, None, args.timeout, allow, proxy=proxy, throttle=throttle, body=body_bytes)

    notes = []
    semantic_verdict = "INCONCLUSIVE"

    if rows["A"].get("ok") and rows["B"].get("ok"):
        res_a = rows["A"]
        res_b = rows["B"]

        if res_a.get("truncated") or res_b.get("truncated"):
            notes.append("truncated-body — comparison is prefix-only")

        # Critic Rule 9: WAF / 429 page mistaken for an oracle
        if res_a.get("is_waf_block") or res_b.get("is_waf_block") or res_a.get("is_rate_limited") or res_b.get("is_rate_limited"):
            waf_msg = res_b.get("waf_reason") or res_a.get("waf_reason") or "WAF / Rate limit"
            notes.append(f"Blocked by WAF or Rate Limit ({waf_msg}) — Critic Rule 9: DO NOT treat as access-control oracle!")
            semantic_verdict = "BLOCKED_WAF_OR_RATE_LIMIT"

        # Check for HTML SPA Fallback on both
        elif "text/html" in res_a.get("ctype", "") and "text/html" in res_b.get("ctype", ""):
            if res_a.get("status") == 200 and res_b.get("status") == 200:
                notes.append("HTML-content-detected — likely SPA client route shell, not authenticated JSON API data")
                semantic_verdict = "SPA_FALLBACK_LIKELY"

        # Check for HTTP 200 but Application Error in B
        elif res_a.get("status") == 200 and res_b.get("status") == 200:
            if not res_a.get("is_app_error") and res_b.get("is_app_error"):
                notes.append(f"B returned application-level deny ({res_b.get('app_error_detail')}) despite HTTP 200")
                semantic_verdict = "ACCESS_DENIED_SEMANTIC"
            elif res_a.get("norm_sha256") and res_a.get("norm_sha256") == res_b.get("norm_sha256"):
                notes.append("semantic-match — identical JSON after volatile field masking (likely public or same object)")
                semantic_verdict = "IDENTICAL_DATA"
            elif res_a.get("sha256") == res_b.get("sha256"):
                notes.append("exact-raw-match — identical raw bytes")
                semantic_verdict = "IDENTICAL_RAW"
            else:
                notes.append("semantic-different-body — genuine data variance after volatile masking; inspect for IDOR or tenant isolation")
                semantic_verdict = "DIFFERENTIAL_OBSERVED"

        elif res_a.get("status") == 200 and res_b.get("status") in (401, 403, 404):
            notes.append(f"B denied (HTTP {res_b.get('status')}) while A allowed (HTTP 200) — expected isolation if B is other user")
            semantic_verdict = "ACCESS_DENIED_HTTP"
        elif res_a.get("status") in (401, 403) and res_b.get("status") in (401, 403):
            notes.append("both-denied — endpoint gated for both sessions")
            semantic_verdict = "BOTH_DENIED"

    # Check UNAUTH baseline
    if "UNAUTH" in rows and rows["UNAUTH"].get("ok"):
        res_u = rows["UNAUTH"]
        res_a = rows["A"]
        if res_u.get("status") == 200 and res_a.get("status") == 200:
            if res_u.get("norm_sha256") and res_u.get("norm_sha256") == res_a.get("norm_sha256"):
                notes.append("UNAUTH-matches-ActorA — endpoint is public-by-design or missing auth entirely (not IDOR)")
                if semantic_verdict == "DIFFERENTIAL_OBSERVED":
                    semantic_verdict = "PUBLIC_OR_MISSING_AUTH"

    payload = {
        "url": args.url,
        "method": method,
        "proxy": proxy,
        "allow_hosts": sorted(allow),
        "semantic_verdict": semantic_verdict,
        "notes": notes,
        "rows": rows,
    }
    if args.engagement:
        try:
            import guardian_scope
            import observe

            status = None
            body = ""
            for key in ("A", "B", "UNAUTH"):
                rec = rows.get(key) if isinstance(rows, dict) else None
                if isinstance(rec, dict):
                    status = rec.get("status")
                    body = str(rec.get("body") or rec.get("norm") or "")[:500]
                    break
            with guardian_scope.using_engagement(args.engagement):
                obs = observe.record_http(
                    Path(args.engagement),
                    tool="diff-test",
                    url=args.url,
                    method=method,
                    status=status,
                    body=body,
                )
            payload["observation_id"] = obs.get("id")
        except Exception as exc:
            payload["observe_error"] = str(exc)
    json.dump(payload, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

