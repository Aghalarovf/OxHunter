#!/usr/bin/env python3
"""High-yield API convention, version-drift, and hidden route prober for VerumX8.
Features Soft-404 / SPA baseline filtering, HTTP redirect trap interception (NoRedirect),
AdaptiveThrottle rate-limiting, proxy routing, and structured JSON output.
Authorized security testing only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Ensure scripts directory is in sys.path
_scripts_dir = str(Path(__file__).parent.resolve())
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

try:
    from adaptive_throttle import AdaptiveThrottle, get_default_throttle, get_modern_ssl_context
except ImportError:
    import importlib.util
    spec_th = importlib.util.spec_from_file_location("adaptive_throttle", Path(__file__).parent / "adaptive_throttle.py")
    if spec_th and spec_th.loader:
        adaptive_throttle_mod = importlib.util.module_from_spec(spec_th)
        spec_th.loader.exec_module(adaptive_throttle_mod)
        AdaptiveThrottle = adaptive_throttle_mod.AdaptiveThrottle
        get_default_throttle = adaptive_throttle_mod.get_default_throttle
        get_modern_ssl_context = adaptive_throttle_mod.get_modern_ssl_context
    else:
        AdaptiveThrottle = None
        get_default_throttle = None
        get_modern_ssl_context = None


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents automatic redirect following to capture raw 3xx location headers and prevent soft-200 traps."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_local_proxy_up(host: str = "127.0.0.1", port: int = 8080) -> bool:
    """Check if local proxy port is open and actively listening."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def make_opener(proxy: str | None = None, follow_redirects: bool = False) -> urllib.request.OpenerDirector:
    """Build OpenerDirector with modern SSL and optional proxy/no-redirect handlers."""
    handlers: list[Any] = []
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ssl_ctx = None
    if get_modern_ssl_context:
        try:
            ssl_ctx = get_modern_ssl_context()
        except Exception:
            pass
    if ssl_ctx:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
    return urllib.request.build_opener(*handlers)


# Standard API conventions across SaaS architectures
CONVENTION_TEMPLATES = [
    # Diagnostics & Management Tools
    "tools/ping",
    "tools/diagnostic",
    "tools/traceroute",
    "tools/network",
    "health",
    "ping",
    "status",
    "version",
    "metrics",
    "debug",
    "info",
    "ready",
    # Files, Import/Export & Document Management
    "files/download",
    "files/upload",
    "uploads/avatar",
    "uploads",
    "import/archive",
    "import/xml",
    "import",
    "export",
    "download",
    "reports/export",
    # Workspaces, Members & Identity Operations
    "workspaces/{tenant}/members",
    "workspaces/{tenant}/members/{user_id}",
    "workspaces/current/members",
    "profile/email",
    "auth/password-reset",
    "auth/refresh",
    "auth/revoke",
    "auth/tokens",
    "auth/me",
    "users/me",
    "users/current",
    "mailbox",
    "api-keys",
    "invitations",
    # Commerce, State Machines & Discounts
    "orders/{order_id}/transition",
    "orders/{order_id}",
    "checkout/quote",
    "coupons/ONCE25/redeem",
    "coupons/ONCE25/status",
    "coupons/redeem",
    "coupons/status",
    "coupons/{code}/redeem",
    "webhooks",
    "webhooks/{id}",
    "invites",
    "invites/{id}",
    "oauth/authorize",
    "oauth/token",
    "oauth/callback",
    "ws",
    "websocket",
    "sse",
    "events",
    "graphql",
    "billing/invoices",
    "billing/subscription",
    # Background Processing & Job Control
    "jobs/restore",
    "jobs/{job_id}",
    "saved-searches/{search_id}/run",
    "export/jobs/{job_id}/download",
    "tasks",
    # Public & Sharing Links
    "share/invoice/{invoice_id}",
    "share/{resource}/{id}",
    "continue",
    # Admin Controls & Feature Toggles
    "admin/feature-flags",
    "admin/audit/users/{user_id}",
    "admin/review/tickets/{ticket_id}",
    "admin/review",
    "admin/users",
    "admin/settings",
    "admin/logs",
    "admin/config",
]

EXISTENCE_STATUSES = {200, 201, 202, 204, 301, 302, 303, 307, 308, 400, 401, 403, 405, 415, 422, 500}


def test_url(
    url: str,
    headers: dict[str, str],
    timeout: float = 4.0,
    proxy: str | None = None,
    follow_redirects: bool = False,
    throttle: AdaptiveThrottle | None = None,
    method: str = "GET",
) -> dict[str, Any] | None:
    """Send probe request returning normalized response metadata."""
    th = throttle or (get_default_throttle() if get_default_throttle else None)
    opener = make_opener(proxy=proxy, follow_redirects=follow_redirects)
    req = urllib.request.Request(url, headers=headers, method=method.upper())

    max_attempts = 3
    for attempt in range(max_attempts):
        if th and hasattr(th, "pace"):
            try:
                th.pace(url)
            except Exception:
                pass

        try:
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                body = resp.read(65536)
                resp_hdrs = dict(resp.headers.items())
                ctype = resp_hdrs.get("Content-Type", "")
                loc = resp_hdrs.get("Location") or resp_hdrs.get("location")
                raw_text = body.decode("utf-8", errors="replace")

                if th and hasattr(th, "record_success") and status not in {429, 503}:
                    try:
                        th.record_success(url)
                    except Exception:
                        pass

                return {
                    "url": url,
                    "status": status,
                    "len": len(body),
                    "ctype": ctype,
                    "location": loc,
                    "exists": True,
                    "method": method.upper(),
                    "body_snippet": raw_text[:200].strip(),
                    "body_hash": hashlib.sha256(body).hexdigest()[:16],
                }

        except urllib.error.HTTPError as e:
            body = e.read(65536) if e.fp else b""
            resp_hdrs = dict(e.headers.items()) if e.headers else {}
            ctype = resp_hdrs.get("Content-Type", "")
            loc = resp_hdrs.get("Location") or resp_hdrs.get("location")
            raw_text = body.decode("utf-8", errors="replace")

            if th and e.code in {429, 503} and attempt < max_attempts - 1:
                try:
                    retry_after = float(resp_hdrs.get("Retry-After", 0)) if resp_hdrs.get("Retry-After") else None
                    th.compute_backoff(th.extract_host(url), attempt, retry_after)
                    continue
                except Exception:
                    pass

            exists = (e.code in EXISTENCE_STATUSES)
            return {
                "url": url,
                "status": e.code,
                "len": len(body),
                "ctype": ctype,
                "location": loc,
                "exists": exists,
                "method": method.upper(),
                "body_snippet": raw_text[:200].strip(),
                "body_hash": hashlib.sha256(body).hexdigest()[:16],
            }

        except Exception as exc:
            return None

    return None


def get_baseline(
    base_url: str,
    headers: dict[str, str],
    timeout: float,
    proxy: str | None = None,
    throttle: AdaptiveThrottle | None = None,
) -> dict[str, Any] | None:
    """Probe a non-existent route to establish Soft-404, wildcard redirect, or SPA fallback baseline."""
    rnd = "vx8_baseline_" + re.sub(r"[^0-9a-f]", "", str(hash(base_url)))[:8]
    test_target = f"{base_url.rstrip('/')}/{rnd}"
    return test_url(test_target, headers, timeout=timeout, proxy=proxy, follow_redirects=False, throttle=throttle)


def probe_routes(
    base_url: str,
    routes: list[str],
    headers: dict[str, str],
    concurrency: int = 10,
    timeout: float = 4.0,
    proxy: str | None = None,
    throttle: AdaptiveThrottle | None = None,
    follow_redirects: bool = False,
    method: str = "GET",
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Probe candidate routes concurrently with soft-404 and redirect trap defenses."""
    base = base_url.rstrip("/")
    baseline = get_baseline(base, headers, timeout, proxy=proxy, throttle=throttle)

    baseline_status = baseline.get("status") if baseline else None
    baseline_len = baseline.get("len", 0) if baseline else 0
    baseline_hash = baseline.get("body_hash", "") if baseline else ""
    baseline_loc = baseline.get("location") if baseline else None
    is_wildcard = baseline and baseline.get("status") in {200, 301, 302, 303, 307, 308}

    urls_to_test = []
    for r in routes:
        path = r.strip()
        if not path.startswith("/"):
            path = "/" + path
        urls_to_test.append(f"{base}{path}")

    discovered: list[dict[str, Any]] = []

    def _worker(u: str) -> dict[str, Any] | None:
        return test_url(
            url=u,
            headers=headers,
            timeout=timeout,
            proxy=proxy,
            follow_redirects=follow_redirects,
            throttle=throttle,
            method=method,
        )

    # Use ThreadPoolExecutor for concurrent requests
    max_workers = max(1, min(concurrency, len(urls_to_test) or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(_worker, u): u for u in urls_to_test}
        for future in concurrent.futures.as_completed(future_map):
            res = future.result()
            if not res or not res.get("exists"):
                continue

            status = res["status"]
            loc = res.get("location")
            body_len = res.get("len", 0)
            body_hash = res.get("body_hash", "")
            ctype = res.get("ctype", "").lower()

            # Soft-404 / Wildcard SPA / Catch-all Redirect Filter
            if is_wildcard:
                # 1. Exact hash match with baseline 404/wildcard
                if body_hash and body_hash == baseline_hash and status == baseline_status:
                    continue

                # 2. Redirect baseline match (e.g. wildcard redirects to /login)
                if status in {301, 302, 303, 307, 308} and baseline_status in {301, 302, 303, 307, 308}:
                    if loc and baseline_loc and loc == baseline_loc:
                        continue

                # 3. Soft-404 length threshold respecting content types
                if status == baseline_status:
                    baseline_ctype = (baseline.get("ctype") or "").lower()
                    both_html = ("text/html" in ctype and "text/html" in baseline_ctype)
                    both_json = ("application/json" in ctype and "application/json" in baseline_ctype)

                    if both_html:
                        if abs(body_len - baseline_len) < 256:
                            continue
                    elif both_json:
                        if abs(body_len - baseline_len) < 64:
                            continue
                    elif abs(body_len - baseline_len) < 8:
                        continue

            # Classify authentication gating and redirects
            parsed_u = urllib.parse.urlparse(res["url"])
            is_redirect = status in {301, 302, 303, 307, 308}
            auth_required = False

            if status in {401, 403}:
                auth_required = True
            elif is_redirect and loc:
                loc_lower = loc.lower()
                if any(kw in loc_lower for kw in ["/login", "/auth", "/signin", "oauth", "sso"]):
                    auth_required = True

            res["path"] = parsed_u.path
            res["is_redirect"] = is_redirect
            res["auth_required"] = auth_required

            discovered.append(res)

    discovered.sort(key=lambda x: (x.get("path") or x["url"]))
    return discovered, baseline


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Probe API convention and version-drift routes with Soft-404 & Redirect Trap filtering"
    )
    parser.add_argument("--base", required=True, help="Base URL, e.g. https://api.target.com")
    parser.add_argument("--cookie", help="Optional cookie string for authenticated probing")
    parser.add_argument("--bearer", help="Optional bearer token")
    parser.add_argument("--prefixes", default="/api/v2,/api/v1,/api,/", help="Comma-separated API prefixes")
    parser.add_argument("--tenant", default="tenant", help="Sample tenant name for path substitution")
    parser.add_argument("--sample-id", default="1", help="Sample ID for path substitution")
    parser.add_argument("--wordlist", help="Optional path to custom wordlist file")
    parser.add_argument("--concurrency", type=int, default=10, help="Concurrent workers (default: 10)")
    parser.add_argument("--timeout", type=float, default=4.0, help="Request timeout (default: 4.0s)")
    parser.add_argument("--method", default="GET", help="HTTP Method (default: GET)")
    parser.add_argument("--follow-redirects", action="store_true", help="Follow 3xx redirects (default: False)")
    parser.add_argument("--proxy", help="HTTP proxy URL, e.g. http://127.0.0.1:8080")
    parser.add_argument("--no-throttle", action="store_true", help="Disable adaptive rate throttling")
    parser.add_argument("--rpm", type=int, default=0, help="Target RPM limit (0 = automatic)")
    parser.add_argument("--output", help="Save structured JSON results to file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON to stdout")
    parser.add_argument("--engagement", default="", help="Write a tool observation of this call")
    args = parser.parse_args()

    headers = {
        "User-Agent": "verumx8-endpoint-probe/8.21.0",
        "Accept": "application/json, text/plain, */*",
    }
    if args.cookie:
        headers["Cookie"] = args.cookie
    if args.bearer:
        headers["Authorization"] = f"Bearer {args.bearer}" if not args.bearer.startswith("Bearer ") else args.bearer

    # Proxy resolution
    proxy = args.proxy or os.environ.get("VERUMX8_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    if not proxy and is_local_proxy_up():
        parsed_base = urllib.parse.urlparse(args.base)
        if parsed_base.hostname not in {"127.0.0.1", "localhost", "::1"}:
            proxy = "http://127.0.0.1:8080"

    # Throttle configuration
    throttle = None
    if not args.no_throttle and AdaptiveThrottle:
        throttle = AdaptiveThrottle(rpm_limit=args.rpm) if args.rpm > 0 else (get_default_throttle() if get_default_throttle else None)

    # Build candidate routes
    candidates = set()
    prefixes = [p.strip().rstrip("/") for p in args.prefixes.split(",") if p.strip()]

    templates = list(CONVENTION_TEMPLATES)
    if args.wordlist and os.path.isfile(args.wordlist):
        try:
            with open(args.wordlist, "r", encoding="utf-8", errors="replace") as wf:
                for line in wf:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        templates.append(line)
        except Exception as e:
            sys.stderr.write(f"Warning: could not read wordlist: {e}\n")

    for tmpl in templates:
        concrete = (
            tmpl.replace("{tenant}", args.tenant)
            .replace("{user_id}", args.sample_id)
            .replace("{order_id}", args.sample_id)
            .replace("{job_id}", args.sample_id)
            .replace("{search_id}", args.sample_id)
            .replace("{invoice_id}", args.sample_id)
            .replace("{resource}", "invoice")
            .replace("{id}", args.sample_id)
            .replace("{ticket_id}", args.sample_id)
        )

        for pfx in prefixes:
            if pfx:
                candidates.add(f"{pfx}/{concrete}")
            else:
                candidates.add(f"/{concrete}")

    live_endpoints, baseline = probe_routes(
        base_url=args.base,
        routes=sorted(candidates),
        headers=headers,
        concurrency=args.concurrency,
        timeout=args.timeout,
        proxy=proxy,
        throttle=throttle,
        follow_redirects=args.follow_redirects,
        method=args.method,
    )

    result_payload = {
        "base_url": args.base,
        "total_probed": len(candidates),
        "discovered_count": len(live_endpoints),
        "wildcard_baseline": {
            "status": baseline.get("status") if baseline else None,
            "len": baseline.get("len") if baseline else None,
            "location": baseline.get("location") if baseline else None,
            "is_wildcard": bool(baseline and baseline.get("status") in {200, 301, 302, 303, 307, 308}),
        },
        "endpoints": live_endpoints,
    }

    if args.output:
        try:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(result_payload, indent=2), encoding="utf-8")
        except Exception as e:
            sys.stderr.write(f"Warning: could not write to {args.output}: {e}\n")

    if args.engagement:
        try:
            import observe

            rec = observe.record_cli(
                args.engagement,
                tool="endpoint-probe",
                url=args.base,
                method=args.method,
                status=200,
                body=json.dumps({"discovered_count": result_payload.get("discovered_count")})[:500],
            )
            if rec:
                result_payload["observation_id"] = rec.get("id")
        except Exception:
            pass
    if args.json:
        print(json.dumps(result_payload, indent=2))
    else:
        print(f"## endpoint-probe: Discovered {len(live_endpoints)} live routes on {args.base}")
        if baseline and baseline.get("status") in {200, 301, 302, 303, 307, 308}:
            print(f"[*] Soft-404 / Wildcard filtered via baseline HTTP {baseline['status']} (len={baseline['len']})")
        for ep in live_endpoints:
            tag = " [AUTH-REQUIRED]" if ep.get("auth_required") else ""
            redir = f" -> {ep['location']}" if ep.get("location") else ""
            print(f"{ep['status']} {ep.get('path', ep['url'])} (len={ep['len']}){redir}{tag}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
