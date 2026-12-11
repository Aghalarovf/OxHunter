#!/usr/bin/env python3
"""
Dual-Role Authorization Matrix & Horizontal IDOR Orchestrator for VerumX8.
Authorized testing only. Evaluates cross-tenant access and BOLA/IDOR flaws
between Session A (Owner) and Session B (Attacker/Lateral Tenant).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import importlib.util
import json
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

# Dynamically import helper functions from diff-test.py
diff_test_path = Path(__file__).parent / "diff-test.py"
spec = importlib.util.spec_from_file_location("diff_test", diff_test_path)
diff_test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diff_test)

fetch = diff_test.fetch
is_local_proxy_up = diff_test.is_local_proxy_up
_hosts = diff_test._hosts
_host_ok = diff_test._host_ok
normalize_val = diff_test.normalize_val
check_app_error = diff_test.check_app_error
VOLATILE_KEYS = diff_test.VOLATILE_KEYS


# Dynamically import CSRF helpers with fallback
try:
    from csrf_handler import is_csrf_error, harvest_csrf_token, inject_csrf_tokens
except ImportError:
    csrf_path = Path(__file__).parent / "csrf_handler.py"
    if csrf_path.is_file():
        spec_c = importlib.util.spec_from_file_location("csrf_handler", csrf_path)
        c_mod = importlib.util.module_from_spec(spec_c)
        spec_c.loader.exec_module(c_mod)
        is_csrf_error = c_mod.is_csrf_error
        harvest_csrf_token = c_mod.harvest_csrf_token
        inject_csrf_tokens = c_mod.inject_csrf_tokens
    else:
        def is_csrf_error(status: int, body: Any = None, headers: dict | None = None) -> bool:
            return False
        def harvest_csrf_token(*args: Any, **kwargs: Any) -> str | None:
            return None
        def inject_csrf_tokens(headers: dict, json_body: Any, csrf_token: str | None, primary_header: str = "X-CSRF-Token") -> tuple[dict, Any]:
            return headers, json_body


class RouteItem:
    """Represents a discovered HTTP route with optional payload body and headers."""
    def __init__(
        self,
        method: str,
        url: str,
        body: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.method = method.upper()
        self.url = url
        self.body = body
        self.headers = dict(headers or {})

    def __getitem__(self, idx: int) -> Any:
        if idx == 0:
            return self.method
        if idx == 1:
            return self.url
        if idx == 2:
            return self.body
        if idx == 3:
            return self.headers
        raise IndexError("RouteItem index out of range")

    def __iter__(self):
        # Enables seamless tuple unpacking: `m, u = route`
        return iter((self.method, self.url))

    def __len__(self) -> int:
        return 2

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, RouteItem):
            return (self.method, self.url, self.body) == (other.method, other.url, other.body)
        if isinstance(other, (tuple, list)) and len(other) >= 2:
            return (self.method, self.url) == (other[0], other[1])
        return False

    def __hash__(self) -> int:
        return hash((self.method, self.url, self.body))

    def __repr__(self) -> str:
        body_prev = f", body='{self.body[:30]}...'" if self.body else ""
        return f"RouteItem({self.method} {self.url}{body_prev})"


def parse_route_line(line: str, base_url: str | None = None) -> RouteItem | None:
    """Extract RouteItem from plain line, JSON line, or structured route line."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    # 1. Try JSON format (e.g. browser-sensor, httpx, or structured NDJSON)
    if line.startswith("{") and line.endswith("}"):
        try:
            data = json.loads(line)
            url = data.get("url") or data.get("clean_url")
            method = (data.get("method") or "GET").upper()
            body = data.get("post_data") or data.get("body") or data.get("data")
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            headers = data.get("headers") or {}
            if url:
                if base_url and not url.startswith(("http://", "https://")):
                    url = urllib.parse.urljoin(base_url, url)
                return RouteItem(method, url, body=body, headers=headers)
        except Exception:
            pass

    # 2. Try "METHOD URL BODY" or "METHOD URL" or plain "URL"
    parts = line.split(None, 2)
    http_methods = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}

    if len(parts) == 3 and parts[0].upper() in http_methods:
        method = parts[0].upper()
        raw_url = parts[1].strip()
        body = parts[2].strip()
    elif len(parts) == 2 and parts[0].upper() in http_methods:
        method = parts[0].upper()
        raw_url = parts[1].strip()
        body = None
    elif len(parts) >= 1:
        method = "GET"
        raw_url = parts[0].strip()
        body = parts[1].strip() if len(parts) > 1 else None
    else:
        return None

    if base_url and not raw_url.startswith(("http://", "https://")):
        url = urllib.parse.urljoin(base_url, raw_url)
    else:
        url = raw_url

    if url.startswith(("http://", "https://")):
        return RouteItem(method, url, body=body)
    return None


def extract_routes_from_text(raw_text: str, base_url: str | None = None) -> list[RouteItem]:
    """Extract RouteItem list from plain text, JSON lines, browser-sensor JSON export, or HAR file."""
    routes: list[RouteItem] = []
    trimmed = raw_text.strip()

    if trimmed.startswith("{") and trimmed.endswith("}"):
        try:
            data = json.loads(trimmed)
            # Case A: browser-sensor JSON export with "requests": [...]
            if isinstance(data, dict) and "requests" in data and isinstance(data["requests"], list):
                for req in data["requests"]:
                    url = req.get("url") or req.get("clean_url")
                    method = (req.get("method") or "GET").upper()
                    body = req.get("post_data") or req.get("body")
                    if isinstance(body, (dict, list)):
                        body = json.dumps(body)
                    headers = req.get("headers") or {}
                    if url:
                        if base_url and not url.startswith(("http://", "https://")):
                            url = urllib.parse.urljoin(base_url, url)
                        routes.append(RouteItem(method, url, body=body, headers=headers))
                if routes:
                    return routes

            # Case B: HAR file export with "log": {"entries": [...]}
            if isinstance(data, dict) and "log" in data and isinstance(data["log"].get("entries"), list):
                for entry in data["log"]["entries"]:
                    req = entry.get("request", {})
                    url = req.get("url")
                    method = (req.get("method") or "GET").upper()
                    body = req.get("postData", {}).get("text")
                    headers = {h.get("name"): h.get("value") for h in req.get("headers", []) if h.get("name")}
                    if url:
                        if base_url and not url.startswith(("http://", "https://")):
                            url = urllib.parse.urljoin(base_url, url)
                        routes.append(RouteItem(method, url, body=body, headers=headers))
                if routes:
                    return routes
        except Exception:
            pass

    # Line by line parsing
    for line in raw_text.splitlines():
        res = parse_route_line(line, base_url=base_url)
        if res:
            routes.append(res)
    return routes


def substitute_id(url: str, id_val: str | None) -> str:
    """Replace dynamic ID templates ({id}, {uuid}, {user_id}, {oid}) with concrete ID value."""
    if not id_val:
        return url
    patterns = [
        r"\{id\}",
        r"\{user_id\}",
        r"\{userId\}",
        r"\{uuid\}",
        r"\{oid\}",
        r"\{account_id\}",
        r"\{accountId\}",
        r":id\b",
        r":user_id\b",
        r":userId\b",
    ]
    res = url
    for pat in patterns:
        res = re.sub(pat, id_val, res, flags=re.IGNORECASE)
    return res


def substitute_id_in_body(body: str | None, new_id: str | None, old_id: str | None = None) -> str | None:
    """Replace ID templates or entity IDs inside JSON or form bodies."""
    if not body:
        return None
    if not new_id and not old_id:
        return body

    res = body

    # 1. Substitute templates
    if new_id:
        patterns = [
            r"\{id\}",
            r"\{user_id\}",
            r"\{userId\}",
            r"\{uuid\}",
            r"\{oid\}",
            r"\{account_id\}",
            r"\{accountId\}",
        ]
        for pat in patterns:
            res = re.sub(pat, new_id, res, flags=re.IGNORECASE)

    # 2. Specific ID substitution (old_id -> new_id)
    if old_id and new_id and old_id != new_id:
        try:
            parsed = json.loads(res)

            def _replace_recursive(node: Any) -> Any:
                if isinstance(node, dict):
                    return {k: _replace_recursive(v) for k, v in node.items()}
                elif isinstance(node, list):
                    return [_replace_recursive(v) for v in node]
                elif isinstance(node, str) and node == old_id:
                    return new_id
                elif isinstance(node, (int, float)) and str(node) == old_id:
                    return int(new_id) if new_id.isdigit() else new_id
                return node

            updated = _replace_recursive(parsed)
            res = json.dumps(updated)
        except Exception:
            escaped_old = re.escape(old_id)
            res = re.sub(r'([":=\'\s,&])' + escaped_old + r'([":=\'\s,&}])', r'\g<1>' + new_id + r'\g<2>', res)

    return res


def test_endpoint(
    method: str,
    raw_url: str,
    cookie_a: str | None,
    bearer_a: str | None,
    cookie_b: str | None,
    bearer_b: str | None,
    id_a: str | None = None,
    id_b: str | None = None,
    body: str | None = None,
    headers: dict[str, str] | None = None,
    csrf_a: str | None = None,
    csrf_b: str | None = None,
    auto_csrf: bool = True,
    unauth: bool = True,
    timeout: int = 15,
    allow: set[str] | None = None,
    proxy: str | None = None,
) -> dict:
    allow = allow or set()
    is_mutating = method.upper() in {"POST", "PUT", "PATCH", "DELETE"}

    # Determine concrete target URLs
    url_a = substitute_id(raw_url, id_a)
    url_b_own = substitute_id(raw_url, id_b) if id_b else None

    # Prepare bodies with parameter substitution
    body_a = substitute_id_in_body(body, id_a)
    # Actor B cross-tenant mutation attempts to manipulate Actor A's resource/payload
    body_b_cross = body_a
    # Actor B own baseline replaces Actor A's ID with Actor B's ID
    body_b_own = substitute_id_in_body(body_a, id_b, old_id=id_a) if id_b else body_a
    body_unauth = body_a

    # Prepare Anti-CSRF tokens for mutating methods
    token_a = csrf_a
    token_b = csrf_b
    if is_mutating and auto_csrf:
        try:
            if not token_a and (cookie_a or bearer_a):
                h_a = harvest_csrf_token(url_a, cookie=cookie_a, bearer=bearer_a, timeout=timeout, proxy=proxy)
                token_a = h_a.get("token") if isinstance(h_a, dict) else h_a
            if not token_b and (cookie_b or bearer_b):
                h_b = harvest_csrf_token(url_a, cookie=cookie_b, bearer=bearer_b, timeout=timeout, proxy=proxy)
                token_b = h_b.get("token") if isinstance(h_b, dict) else h_b
        except Exception:
            pass

    hdrs_a = dict(headers or {})
    hdrs_b = dict(headers or {})
    hdrs_u = dict(headers or {})

    if token_a and str(token_a).strip():
        hdrs_a, _ = inject_csrf_tokens(hdrs_a, None, str(token_a).strip())
    if token_b and str(token_b).strip():
        hdrs_b, _ = inject_csrf_tokens(hdrs_b, None, str(token_b).strip())

    # Auto-detect JSON or form Content-Type if body present
    if body_a and "Content-Type" not in hdrs_a:
        stripped = body_a.strip()
        if stripped.startswith(("{", "[")):
            hdrs_a["Content-Type"] = "application/json"
            hdrs_b["Content-Type"] = "application/json"
            hdrs_u["Content-Type"] = "application/json"
        elif "=" in stripped:
            hdrs_a["Content-Type"] = "application/x-www-form-urlencoded"
            hdrs_b["Content-Type"] = "application/x-www-form-urlencoded"
            hdrs_u["Content-Type"] = "application/x-www-form-urlencoded"

    body_bytes_a = body_a.encode("utf-8") if body_a else None
    body_bytes_b = body_b_cross.encode("utf-8") if body_b_cross else None
    body_bytes_u = body_unauth.encode("utf-8") if body_unauth else None
    body_bytes_b_own = body_b_own.encode("utf-8") if body_b_own else None

    # Step 1: Request Actor A's resource with Actor A (Owner baseline)
    res_a = fetch(url_a, method, cookie_a, bearer_a, timeout, allow, proxy=proxy, body=body_bytes_a, extra_headers=hdrs_a)

    # Step 2: Request Actor A's resource with UNAUTH
    res_unauth = fetch(url_a, method, None, None, timeout, allow, proxy=proxy, body=body_bytes_u, extra_headers=hdrs_u) if unauth else None

    # Step 3: Request Actor A's resource with Actor B (Attacker - Horizontal IDOR attempt)
    res_b_cross = fetch(url_a, method, cookie_b, bearer_b, timeout, allow, proxy=proxy, body=body_bytes_b, extra_headers=hdrs_b)

    # Step 4: If Actor B has an ID or body differed, test Actor B's own baseline
    res_b_own = None
    target_b_own_url = url_b_own or url_a
    if (url_b_own and url_b_own != url_a) or (body_b_own and body_b_own != body_a):
        res_b_own = fetch(target_b_own_url, method, cookie_b, bearer_b, timeout, allow, proxy=proxy, body=body_bytes_b_own, extra_headers=hdrs_b)

    # Classification logic
    status_a = res_a.get("status", 0)
    status_b = res_b_cross.get("status", 0)
    status_u = res_unauth.get("status", 0) if res_unauth else 0

    verdict = "INCONCLUSIVE"
    finding_severity = None
    notes = []

    # Check for SPA Fallback
    if "text/html" in res_a.get("ctype", "") and "text/html" in res_b_cross.get("ctype", ""):
        if status_a == 200 and status_b == 200:
            verdict = "SPA_FALLBACK"
            notes.append("HTML shell returned — client-side routing fallback, not sensitive API response.")

    # Critic Rule 9: WAF or Rate-limiting
    elif res_b_cross.get("is_waf_block") or res_b_cross.get("is_rate_limited") or res_a.get("is_waf_block") or res_a.get("is_rate_limited"):
        verdict = "WAF_OR_RATE_LIMITED"
        waf_detail = res_b_cross.get("waf_reason") or res_a.get("waf_reason") or "WAF / Rate limit"
        notes.append(f"INCONCLUSIVE (Critic Rule 9): Response was blocked by WAF or Rate Limit ({waf_detail}). Do NOT treat as access defense.")
        finding_severity = "INFO"

    # Anti-CSRF Rejection Check
    elif is_mutating and (is_csrf_error(status_a, res_a.get("body", ""), res_a.get("headers", {})) or
                          is_csrf_error(status_b, res_b_cross.get("body", ""), res_b_cross.get("headers", {}))):
        csrf_a_blocked = is_csrf_error(status_a, res_a.get("body", ""), res_a.get("headers", {}))
        if csrf_a_blocked:
            verdict = "BLOCKED_CSRF_ACTOR_A"
            notes.append("Owner (Actor A) mutation was rejected by anti-CSRF filter (HTTP 403/419).")
        else:
            verdict = "BLOCKED_CSRF_REJECTED"
            notes.append("INCONCLUSIVE (Critic Rule 7): Actor B cross-tenant request was rejected by anti-CSRF filter before reaching authorization check.")
        finding_severity = "INFO"

    # Owner baseline checks
    elif is_mutating and status_a not in (200, 201, 204):
        if status_a in (401, 403, 404):
            verdict = "GATED_OR_ABSENT"
            notes.append(f"Owner (Actor A) received HTTP {status_a}; endpoint inactive or requires different privileges.")
        else:
            verdict = "APP_ERROR_ACTOR_A"
            notes.append(f"Owner received application error HTTP {status_a}: {res_a.get('app_error_detail') or res_a.get('body_snippet')}")

    elif not is_mutating and status_a in (401, 403, 404):
        verdict = "GATED_OR_ABSENT"
        notes.append(f"Owner (Actor A) received HTTP {status_a}; endpoint inactive or requires different privileges.")

    elif not is_mutating and status_a == 200 and res_a.get("is_app_error"):
        verdict = "APP_ERROR_ACTOR_A"
        notes.append(f"Owner received application error: {res_a.get('app_error_detail')}")

    # Owner (Actor A) baseline succeeded!
    else:
        hash_a = res_a.get("norm_sha256") or res_a.get("sha256")
        hash_b = res_b_cross.get("norm_sha256") or res_b_cross.get("sha256")
        hash_u = (res_unauth.get("norm_sha256") or res_unauth.get("sha256")) if res_unauth else None

        # Check Unauth
        unauth_leaked = False
        if res_unauth and not res_unauth.get("is_app_error"):
            if is_mutating and status_u in (200, 201, 204):
                unauth_leaked = True
            elif not is_mutating and status_u == 200 and hash_u == hash_a:
                unauth_leaked = True

        # Check Actor B
        if status_b in (401, 403, 404):
            # If read request, test batch bypass (Critic Rule 33)
            batch_bypass_found = False
            if not is_mutating and id_a and id_a in url_a:
                try:
                    from batch_probe import test_batch_bypass
                    batch_res = test_batch_bypass(
                        base_url=url_a,
                        id_a=id_a,
                        id_b=id_b,
                        cookie_a=cookie_a,
                        bearer_a=bearer_a,
                        cookie_b=cookie_b,
                        bearer_b=bearer_b,
                        method=method,
                        timeout=timeout,
                        allow_hosts=allow,
                        proxy=proxy,
                    )
                    if batch_res.get("survives"):
                        batch_bypass_found = True
                        verdict = "UNEXPECTED_READ_BATCH"
                        win_desc = batch_res["winning_permutation"]["description"]
                        notes.append(f"CRITICAL (Critic Rule 33): Bypassed single-ID {status_b} deny via batch syntax! ({win_desc})")
                        finding_severity = "HIGH"
                except Exception:
                    pass

            if not batch_bypass_found:
                verdict = "EXPECTED_DENY"
                notes.append(f"Properly isolated: Actor B received HTTP {status_b} on access attempt.")

        elif (status_b in (200, 201, 204)) and res_b_cross.get("is_app_error"):
            verdict = "EXPECTED_DENY_SEMANTIC"
            notes.append(f"Properly isolated: Actor B received application deny ({res_b_cross.get('app_error_detail')}).")

        elif status_b in (200, 201, 204):
            if unauth_leaked:
                verdict = "PUBLIC_OR_MISSING_AUTH"
                if is_mutating:
                    notes.append(f"CRITICAL: Unauthenticated request successfully mutated endpoint with HTTP {status_u}!")
                    finding_severity = "HIGH"
                else:
                    notes.append("Unauthenticated request returned same data as Actor A — endpoint is public or missing auth.")
                    finding_severity = "LOW"
            elif is_mutating:
                verdict = "WRITE_IDOR_CONFIRMED"
                finding_severity = "HIGH"
                notes.append(f"CRITICAL: Actor B successfully mutated Actor A's resource ({url_a}) with HTTP {status_b} (Write-IDOR / BOLA)!")
            elif hash_a == hash_b:
                verdict = "UNEXPECTED_READ"
                finding_severity = "HIGH"
                notes.append("CRITICAL: Actor B accessed Actor A's private object/tenant data (Horizontal IDOR)!")
            elif id_a and (id_a in url_a or (body_a and id_a in body_a)):
                verdict = "UNEXPECTED_READ"
                finding_severity = "HIGH"
                notes.append(f"HIGH: Actor B successfully retrieved Actor A's object ({id_a}) with HTTP {status_b}!")
            else:
                verdict = "ISOLATED_DIFFERENTIAL"
                notes.append("Both sessions return success with distinct session-scoped data.")

    return {
        "method": method,
        "raw_url": raw_url,
        "tested_url": url_a,
        "body": body_a,
        "verdict": verdict,
        "severity": finding_severity,
        "notes": notes,
        "actor_a": {"status": status_a, "is_app_error": res_a.get("is_app_error", False), "len": res_a.get("len", 0)},
        "actor_b": {"status": status_b, "is_app_error": res_b_cross.get("is_app_error", False), "len": res_b_cross.get("len", 0)},
        "unauth": {"status": status_u, "len": res_unauth.get("len", 0)} if res_unauth else None,
        "diff_notes": res_a.get("notes", []),
    }


def generate_matrix_md(results: list[dict], output_path: str = "MATRIX.md") -> None:
    """Generate or update MATRIX.md according to VerumX8's matrix schema."""
    lines = [
        "# MATRIX.md — Horizontal Authorization & IDOR Matrix",
        "",
        "## Summary",
        "",
        f"- Total Endpoints Tested: `{len(results)}`",
        f"- Unexpected Reads (Horizontal IDOR): `{sum(1 for r in results if r['verdict'] in ('UNEXPECTED_READ', 'UNEXPECTED_READ_BATCH'))}`",
        f"- Write-IDOR / Unauthorized Mutations: `{sum(1 for r in results if r['verdict'] == 'WRITE_IDOR_CONFIRMED')}`",
        f"- Missing Auth / Public: `{sum(1 for r in results if r['verdict'] == 'PUBLIC_OR_MISSING_AUTH')}`",
        f"- Expected Deny (Securely Gated): `{sum(1 for r in results if r['verdict'].startswith('EXPECTED_DENY'))}`",
        f"- WAF / Rate Limited (Critic Rule 9): `{sum(1 for r in results if r['verdict'] == 'WAF_OR_RATE_LIMITED')}`",
        f"- SPA Fallbacks / Inconclusive: `{sum(1 for r in results if r['verdict'] in {'SPA_FALLBACK', 'GATED_OR_ABSENT', 'INCONCLUSIVE', 'BLOCKED_CSRF_REJECTED', 'BLOCKED_CSRF_ACTOR_A'})}`",
        "",
        "## Authorization Grid",
        "",
        "| Method | Endpoint | Actor A (Owner) | Actor B (Cross-Tenant) | Unauth | Verdict | Severity |",
        "| :--- | :--- | :---: | :---: | :---: | :--- | :---: |",
    ]

    for r in results:
        status_a = r["actor_a"]["status"]
        status_b = r["actor_b"]["status"]
        status_u = r["unauth"]["status"] if r["unauth"] else "-"
        verdict = r["verdict"]
        sev = r["severity"] or "-"

        # Format markdown flags
        if verdict == "UNEXPECTED_READ":
            verdict_badge = "**🚨 UNEXPECTED-READ**"
            sev_badge = f"**{sev}**"
        elif verdict == "UNEXPECTED_READ_BATCH":
            verdict_badge = "**🚨 BATCH-IDOR (Critic 33)**"
            sev_badge = f"**{sev}**"
        elif verdict == "WRITE_IDOR_CONFIRMED":
            verdict_badge = "**🚨 WRITE-IDOR (BOLA)**"
            sev_badge = f"**{sev}**"
        elif verdict.startswith("EXPECTED_DENY"):
            verdict_badge = "✅ expected-deny"
            sev_badge = "-"
        elif verdict == "PUBLIC_OR_MISSING_AUTH":
            verdict_badge = "⚠️ missing-auth"
            sev_badge = sev
        elif verdict == "WAF_OR_RATE_LIMITED":
            verdict_badge = "🛡️ waf-rate-limited"
            sev_badge = "INFO"
        elif verdict in ("BLOCKED_CSRF_REJECTED", "BLOCKED_CSRF_ACTOR_A"):
            verdict_badge = "🛡️ blocked-csrf"
            sev_badge = "INFO"
        else:
            verdict_badge = f"`{verdict.lower()}`"
            sev_badge = "-"

        path = urllib.parse.urlparse(r["tested_url"]).path or r["tested_url"]
        lines.append(f"| `{r['method']}` | `{path}` | HTTP {status_a} | HTTP {status_b} | HTTP {status_u} | {verdict_badge} | {sev_badge} |")

    lines.append("")
    Path(output_path).write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Dual-Role Authorization Matrix & Horizontal IDOR Orchestrator")
    parser.add_argument("--routes", help="File containing list of routes, URLs, or browser-sensor JSON lines")
    parser.add_argument("--url", help="Single URL to test directly")
    parser.add_argument("--base-url", help="Base URL to prepend to relative route paths (e.g. https://api.example.com)")
    parser.add_argument("--body", help="Default request body for mutating methods or --url")
    parser.add_argument("--cookie-a", help="Cookie string for Actor A (Owner)")
    parser.add_argument("--bearer-a", help="Bearer token for Actor A (Owner)")
    parser.add_argument("--cookie-b", help="Cookie string for Actor B (Attacker / Lateral Tenant)")
    parser.add_argument("--bearer-b", help="Bearer token for Actor B (Attacker / Lateral Tenant)")
    parser.add_argument("--csrf-a", help="Anti-CSRF token for Actor A")
    parser.add_argument("--csrf-b", help="Anti-CSRF token for Actor B")
    parser.add_argument("--no-csrf", action="store_true", help="Disable automatic CSRF harvesting")
    parser.add_argument("--id-a", help="Resource/User ID belonging to Actor A (e.g. 101, usr_alice)")
    parser.add_argument("--id-b", help="Resource/User ID belonging to Actor B (e.g. 102, usr_bob)")
    parser.add_argument("--concurrency", "-c", type=int, default=5, help="Number of concurrent test threads (default: 5)")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay in seconds between requests per thread")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP request timeout in seconds")
    parser.add_argument("--no-unauth", action="store_true", help="Skip unauthenticated baseline requests")
    parser.add_argument("--allow-host", action="append", default=[], help="Allowed host boundary")
    parser.add_argument("--proxy", help="Proxy URL (defaults to auto-detecting Caido on 127.0.0.1:8080)")
    parser.add_argument("--no-proxy", action="store_true", help="Disable proxy routing")
    parser.add_argument("--mutate", action="store_true", help="Allow testing mutating methods (POST, PUT, PATCH, DELETE). Safe methods only by default.")
    parser.add_argument("--output-json", help="Save detailed results to JSON file")
    parser.add_argument("--output-matrix", help="Path to write/update MATRIX.md (default: None)")
    parser.add_argument("--min-delay", type=float, default=None, help="Minimum delay between requests to same host in seconds")
    parser.add_argument("--rpm", type=int, default=None, help="Target maximum Requests Per Minute (RPM)")
    parser.add_argument("--max-retries", type=int, default=None, help="Max retry attempts on 429 or WAF blocks")
    parser.add_argument("--no-throttle", action="store_true", help="Disable adaptive rate limiting and backoff")
    args = parser.parse_args()

    # Load environment credentials if flags missing
    cookie_a = args.cookie_a or os.environ.get("SESSION_A_COOKIE") or os.environ.get("COOKIE_A")
    bearer_a = args.bearer_a or os.environ.get("TOKEN_A")
    cookie_b = args.cookie_b or os.environ.get("SESSION_B_COOKIE") or os.environ.get("COOKIE_B")
    bearer_b = args.bearer_b or os.environ.get("TOKEN_B")
    csrf_a = args.csrf_a or os.environ.get("CSRF_A") or os.environ.get("X_CSRF_TOKEN_A")
    csrf_b = args.csrf_b or os.environ.get("CSRF_B") or os.environ.get("X_CSRF_TOKEN_B")

    if not (cookie_a or bearer_a) or not (cookie_b or bearer_b):
        try:
            watchdog_script = os.path.join(os.path.dirname(__file__), "auth-watchdog.py")
            if os.path.isfile(watchdog_script):
                spec_w = importlib.util.spec_from_file_location("auth_watchdog", watchdog_script)
                mod_w = importlib.util.module_from_spec(spec_w)
                spec_w.loader.exec_module(mod_w)
                sec_a = mod_w.get_actor_session("a")
                bearer_a = bearer_a or sec_a.get("token")
                cookie_a = cookie_a or sec_a.get("cookie")
                csrf_a = csrf_a or sec_a.get("csrf")
                sec_b = mod_w.get_actor_session("b")
                bearer_b = bearer_b or sec_b.get("token")
                cookie_b = cookie_b or sec_b.get("cookie")
                csrf_b = csrf_b or sec_b.get("csrf")
        except Exception:
            pass

    if not (cookie_a or bearer_a) or not (cookie_b or bearer_b):
        sys.stderr.write("ERROR: Both Actor A (--cookie-a / --bearer-a) and Actor B (--cookie-b / --bearer-b) credentials are required.\n")
        return 1

    # Gather raw routes text
    raw_text = ""
    if args.url:
        raw_text = args.url
    elif args.routes:
        if not os.path.isfile(args.routes):
            sys.stderr.write(f"ERROR: Route file '{args.routes}' not found.\n")
            return 1
        with open(args.routes, "r", encoding="utf-8") as f:
            raw_text = f.read()
    elif not sys.stdin.isatty():
        raw_text = sys.stdin.read()
    else:
        sys.stderr.write("ERROR: No routes provided. Use --routes <file>, --url <url>, or pipe via stdin.\n")
        return 1

    # Parse and deduplicate routes
    all_extracted = extract_routes_from_text(raw_text, base_url=args.base_url)
    seen = set()
    parsed_routes: list[RouteItem] = []
    skipped_mutating = 0
    unsafe_methods = {"POST", "PUT", "PATCH", "DELETE"}

    for route in all_extracted:
        dedup_key = (route.method, route.url, route.body)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        if route.method in unsafe_methods and not args.mutate:
            skipped_mutating += 1
            continue
        parsed_routes.append(route)

    if skipped_mutating > 0:
        sys.stderr.write(f"[*] Skipped {skipped_mutating} mutating routes (POST/PUT/PATCH/DELETE). Pass --mutate to enable Write-IDOR testing.\n")

    if not parsed_routes:
        sys.stderr.write("ERROR: No valid testable HTTP routes could be extracted from input.\n")
        return 1

    allow = _hosts(os.environ.get("VERUMX8_ALLOW_HOSTS"))
    for h in args.allow_host:
        allow |= _hosts(h)

    # Proxy resolution
    proxy = None
    if not args.no_proxy:
        if args.proxy:
            proxy = args.proxy
        elif os.environ.get("VERUMX8_PROXY"):
            proxy = os.environ.get("VERUMX8_PROXY")
        elif is_local_proxy_up("127.0.0.1", 8080):
            proxy = "http://127.0.0.1:8080"

    sys.stderr.write(f"[*] Starting Dual-Role Matrix testing across {len(parsed_routes)} routes...\n")
    sys.stderr.write(f"[*] Concurrency: {args.concurrency} workers | Caido Proxy: {proxy or 'direct'}\n")
    if args.id_a:
        sys.stderr.write(f"[*] Parameter Swapping: Actor A ID = '{args.id_a}'\n")

    results = []
    idor_count = 0

    def worker(item: RouteItem) -> dict:
        if args.delay > 0:
            time.sleep(args.delay)
        body = getattr(item, "body", None) or args.body
        hdrs = getattr(item, "headers", None) or {}
        return test_endpoint(
            method=item.method if hasattr(item, "method") else item[0],
            raw_url=item.url if hasattr(item, "url") else item[1],
            cookie_a=cookie_a,
            bearer_a=bearer_a,
            cookie_b=cookie_b,
            bearer_b=bearer_b,
            id_a=args.id_a,
            id_b=args.id_b,
            body=body,
            headers=hdrs,
            csrf_a=csrf_a,
            csrf_b=csrf_b,
            auto_csrf=not args.no_csrf,
            unauth=not args.no_unauth,
            timeout=args.timeout,
            allow=allow,
            proxy=proxy,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
        futures = {executor.submit(worker, r): r for r in parsed_routes}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            results.append(res)
            v = res["verdict"]
            path = urllib.parse.urlparse(res["tested_url"]).path or res["tested_url"]
            if v in ("UNEXPECTED_READ", "UNEXPECTED_READ_BATCH"):
                idor_count += 1
                tag = "🚨 BATCH-IDOR (CRITIC 33)" if v == "UNEXPECTED_READ_BATCH" else "🚨 IDOR CONFIRMED"
                sys.stderr.write(f"\033[91m[{tag}]\033[0m {res['method']} {path} (A={res['actor_a']['status']} B={res['actor_b']['status']})\n")
            elif v == "WRITE_IDOR_CONFIRMED":
                idor_count += 1
                sys.stderr.write(f"\033[91m[🚨 WRITE-IDOR CONFIRMED]\033[0m {res['method']} {path} (Actor B successfully mutated Actor A resource! A={res['actor_a']['status']} B={res['actor_b']['status']})\n")
            elif v == "PUBLIC_OR_MISSING_AUTH":
                sys.stderr.write(f"\033[93m[⚠️ MISSING-AUTH]\033[0m {res['method']} {path}\n")
            elif v.startswith("EXPECTED_DENY"):
                sys.stderr.write(f"\033[92m[✅ ISOLATED]\033[0m {res['method']} {path} (B={res['actor_b']['status']})\n")
            elif v == "WAF_OR_RATE_LIMITED":
                sys.stderr.write(f"\033[94m[🛡️ WAF/RATE-LIMITED]\033[0m {res['method']} {path} (Critic Rule 9: Inconclusive)\n")
            elif v in ("BLOCKED_CSRF_REJECTED", "BLOCKED_CSRF_ACTOR_A"):
                sys.stderr.write(f"\033[94m[🛡️ BLOCKED-CSRF]\033[0m {res['method']} {path} (Critic Rule 7: Inconclusive)\n")
            else:
                sys.stderr.write(f"\033[90m[-- {v}]\033[0m {res['method']} {path}\n")

    sys.stderr.write(f"\n[+] Matrix Complete. Tested: {len(results)} | Findings: {idor_count}\n")

    # Save outputs
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        sys.stderr.write(f"[+] JSON report saved to {args.output_json}\n")

    if args.output_matrix:
        generate_matrix_md(results, args.output_matrix)
        sys.stderr.write(f"[+] MATRIX.md generated at {args.output_matrix}\n")

    # Output concise JSON results to stdout
    print(json.dumps({
        "total_tested": len(results),
        "idor_count": idor_count,
        "unexpected_reads": [r for r in results if r["verdict"] in ("UNEXPECTED_READ", "UNEXPECTED_READ_BATCH")],
        "write_idors": [r for r in results if r["verdict"] == "WRITE_IDOR_CONFIRMED"],
        "findings": [r for r in results if r["verdict"] in ("UNEXPECTED_READ", "UNEXPECTED_READ_BATCH", "WRITE_IDOR_CONFIRMED")],
        "results": results,
    }, indent=2))

    return 0 if idor_count == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
