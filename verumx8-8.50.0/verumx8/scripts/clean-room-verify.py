#!/usr/bin/env python3
"""
Clean-Room Deterministic A-B-A Replay Validator for VerumX8.
Authorized testing only. Enforces Critic Kill-List Rules (references/critic.md):
- Rules 3 & 13: Eliminates CDN/proxy cache artifacts & status-only false positives.
- Rule 1 & 2: Validates against public-by-design & self-object traps.
- Rule 19 & 24: Enforces isolated A-B-A stateful recheck.
- Rule 35: Detects dead/expired session fallacies.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Import helper functions from diff-test.py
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

# Import anti-CSRF helpers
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
        return status == 419

    def harvest_csrf_token(*args: Any, **kwargs: Any) -> dict:
        return {"token": "", "source": "none"}

    def inject_csrf_tokens(headers: dict, json_body: Any, csrf_token: str | None, primary_header: str = "X-CSRF-Token") -> tuple[dict, Any]:
        h = dict(headers)
        if csrf_token:
            h[primary_header] = csrf_token
        return h, json_body


CACHE_SIGNAL_HEADERS = [
    "cf-cache-status",
    "x-cache",
    "x-cache-hits",
    "x-served-by",
    "age",
    "cache-control",
    "x-proxy-cache",
    "via",
]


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
            def _replace_in_obj(obj: Any) -> Any:
                if isinstance(obj, dict):
                    return {k: _replace_in_obj(v) for k, v in obj.items()}
                elif isinstance(obj, list):
                    return [_replace_in_obj(item) for item in obj]
                elif isinstance(obj, (str, int)):
                    if str(obj) == str(old_id):
                        return type(obj)(new_id) if isinstance(obj, int) and new_id.isdigit() else str(new_id)
                return obj
            new_obj = _replace_in_obj(parsed)
            res = json.dumps(new_obj)
        except Exception:
            res = re.sub(r'(["\']?)' + re.escape(str(old_id)) + r'(["\']?)', r'\g<1>' + str(new_id) + r'\g<2>', res)

    return res


def clean_fetch(
    url: str,
    method: str = "GET",
    cookie: str | None = None,
    bearer: str | None = None,
    body: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: int = 15,
    allow: set[str] | None = None,
    proxy: str | None = None,
    bust_cache: bool = False,
    csrf_token: str | None = None,
) -> dict:
    """Execute clean, isolated HTTP request without connection reuse."""
    target_url = url
    m_upper = method.upper()
    if bust_cache and m_upper == "GET":
        delim = "&" if "?" in target_url else "?"
        target_url += f"{delim}_cb={int(time.time() * 1000)}"

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) VerumX8-CleanRoom/1.0",
        "Accept": "application/json, text/plain, */*",
        "Connection": "close",  # Strictly disable keep-alive connection reuse
    }
    if bust_cache and m_upper == "GET":
        headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        headers["Pragma"] = "no-cache"

    if extra_headers:
        headers.update(extra_headers)

    # Inject CSRF token if provided
    final_body = body
    if csrf_token and str(csrf_token).strip():
        tok_str = str(csrf_token).strip()
        headers, _ = inject_csrf_tokens(headers, None, tok_str)
        if final_body and final_body.strip().startswith("{"):
            try:
                b_obj = json.loads(final_body)
                if isinstance(b_obj, dict):
                    _, b_obj = inject_csrf_tokens({}, b_obj, tok_str)
                    final_body = json.dumps(b_obj)
            except Exception:
                pass

    # Auto-detect Content-Type if body present and not explicitly set
    if final_body and "Content-Type" not in headers:
        stripped = final_body.strip()
        if stripped.startswith(("{", "[")):
            headers["Content-Type"] = "application/json"
        elif "=" in stripped:
            headers["Content-Type"] = "application/x-www-form-urlencoded"

    body_bytes = final_body.encode("utf-8") if final_body else None
    res = fetch(
        url=target_url,
        method=m_upper,
        cookie=cookie,
        bearer=bearer,
        timeout=timeout,
        allow=allow or set(),
        proxy=proxy,
        body=body_bytes,
        extra_headers=headers,
    )
    return res


def extract_cache_metadata(headers_dict: dict | None) -> dict:
    """Inspect and report cache indicators."""
    meta = {}
    if not headers_dict:
        return meta
    for k, v in headers_dict.items():
        k_lower = k.lower()
        if k_lower in CACHE_SIGNAL_HEADERS:
            meta[k_lower] = v
    return meta


def clean_room_verify(
    url: str,
    method: str = "GET",
    cookie_a: str | None = None,
    bearer_a: str | None = None,
    cookie_b: str | None = None,
    bearer_b: str | None = None,
    id_a: str | None = None,
    id_b: str | None = None,
    body: str | None = None,
    is_graphql: bool = False,
    timeout: int = 15,
    allow: set[str] | None = None,
    proxy: str | None = None,
    csrf_a: str | None = None,
    csrf_b: str | None = None,
    auto_csrf: bool = True,
    readback_url: str | None = None,
    readback_method: str = "GET",
) -> dict:
    """
    Executes rigorous clean-room A-B-A verification sequence.
    Handles both Read-IDOR/BOLA and Stateful Write-IDOR (Critic Rules 1, 2, 3, 7, 13, 16, 17, 19, 35).
    """
    allow = allow or set()
    method_upper = method.upper()
    is_mutating = method_upper in ("POST", "PUT", "PATCH", "DELETE")

    extra_h = {"Content-Type": "application/json"} if (is_graphql or body) else {}

    # Target URL and Body for Actor A
    url_a = substitute_id(url, id_a)
    body_a = substitute_id_in_body(body, id_a)

    # Actor B targets
    url_b = None
    body_b_own = body_a
    if id_b:
        url_b = substitute_id(url, id_b)
        if url_b == url_a and id_a and id_a in url_a:
            url_b = url_a.replace(id_a, id_b)
        body_b_own = substitute_id_in_body(body_a, id_b, old_id=id_a)

    # Prepare Anti-CSRF tokens for mutating requests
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

    step_log = []
    verdict = "INCONCLUSIVE"
    reasons = []
    evidence = {}

    # =========================================================================
    # BRANCH 1: STATEFUL WRITE-IDOR VERIFICATION (POST, PUT, PATCH, DELETE)
    # Critic Rules 16 & 17: Enforces independent state readback differential.
    # Critic Rule 7: Validates anti-CSRF resilience.
    # =========================================================================
    if is_mutating:
        # Determine readback target for Actor A
        rb_url = readback_url or url_a
        rb_url = substitute_id(rb_url, id_a)
        rb_method = (readback_method or "GET").upper()

        # Step 1: Pre-Mutation Baseline State Readback for Actor A (State A0)
        res_read_pre = clean_fetch(
            rb_url,
            method=rb_method,
            cookie=cookie_a,
            bearer=bearer_a,
            timeout=timeout,
            allow=allow,
            proxy=proxy,
            bust_cache=True,
            csrf_token=token_a,
        )
        status_read_pre = res_read_pre.get("status", 0)
        hash_read_pre = res_read_pre.get("norm_sha256") or res_read_pre.get("sha256")
        body_read_pre = res_read_pre.get("body", "") or res_read_pre.get("body_snippet", "")
        headers_read_pre = res_read_pre.get("headers", {})

        has_readback = (status_read_pre == 200 and not res_read_pre.get("is_app_error"))

        step_log.append({
            "step": 1,
            "actor": "Actor A (Owner Pre-Mutation State Readback)",
            "url": rb_url,
            "method": rb_method,
            "status": status_read_pre,
            "hash": hash_read_pre,
            "has_readback": has_readback,
        })

        if is_csrf_error(status_read_pre, body_read_pre, headers_read_pre):
            verdict = "BLOCKED_CSRF_ACTOR_A"
            reasons.append(f"Owner (Actor A) baseline readback was rejected by anti-CSRF filter (HTTP {status_read_pre}).")
            return build_result(verdict, reasons, step_log, evidence)

        if status_read_pre in (401, 403):
            verdict = "REFUTED_DEAD_SESSION"
            reasons.append(f"Kill-list #35: Actor A session is dead or unauthorized (HTTP {status_read_pre}). Cannot establish baseline.")
            return build_result(verdict, reasons, step_log, evidence)

        # Step 2: Unauthenticated Mutation Control
        res_u = clean_fetch(
            url_a,
            method=method_upper,
            cookie=None,
            bearer=None,
            body=body_a,
            extra_headers=extra_h,
            timeout=timeout,
            allow=allow,
            proxy=proxy,
        )
        status_u = res_u.get("status", 0)

        step_log.append({
            "step": 2,
            "actor": "Unauthenticated Mutation Control",
            "url": url_a,
            "method": method_upper,
            "status": status_u,
            "is_app_error": res_u.get("is_app_error", False),
        })

        if status_u in (200, 201, 204) and not res_u.get("is_app_error"):
            if has_readback:
                res_u_check = clean_fetch(
                    rb_url,
                    method=rb_method,
                    cookie=cookie_a,
                    bearer=bearer_a,
                    timeout=timeout,
                    allow=allow,
                    proxy=proxy,
                    bust_cache=True,
                    csrf_token=token_a,
                )
                hash_u_check = res_u_check.get("norm_sha256") or res_u_check.get("sha256")
                status_u_check = res_u_check.get("status", 0)
                if (method_upper == "DELETE" and status_u_check in (404, 410)) or (hash_u_check != hash_read_pre):
                    verdict = "REFUTED_PUBLIC_BY_DESIGN"
                    reasons.append(f"Kill-list #1 & #28: Unauthenticated request mutated Actor A's resource (HTTP {status_u}) and changed state. This is Missing Authentication / Public-by-Design, not Horizontal IDOR.")
                    return build_result(verdict, reasons, step_log, evidence)
            else:
                verdict = "REFUTED_PUBLIC_BY_DESIGN"
                reasons.append(f"Kill-list #1 & #28: Unauthenticated request successfully mutated endpoint (HTTP {status_u}). Endpoint is public-by-design or missing authentication entirely.")
                return build_result(verdict, reasons, step_log, evidence)

        # Step 3: Actor B Self-Object Baseline (Negative Control)
        if url_b and url_b != url_a:
            res_b_own = clean_fetch(
                url_b,
                method=method_upper,
                cookie=cookie_b,
                bearer=bearer_b,
                body=body_b_own,
                extra_headers=extra_h,
                timeout=timeout,
                allow=allow,
                proxy=proxy,
                csrf_token=token_b,
            )
            status_b_own = res_b_own.get("status", 0)
            step_log.append({
                "step": 3,
                "actor": "Actor B Self-Object Baseline",
                "url": url_b,
                "method": method_upper,
                "status": status_b_own,
                "is_app_error": res_b_own.get("is_app_error", False),
            })
            if is_csrf_error(status_b_own, res_b_own.get("body", ""), res_b_own.get("headers", {})):
                verdict = "BLOCKED_CSRF_ACTOR_B"
                reasons.append(f"Kill-list #7: Actor B mutation on own object was rejected by anti-CSRF filter (HTTP {status_b_own}). Supply valid --csrf-b.")
                return build_result(verdict, reasons, step_log, evidence)
            if status_b_own in (401, 403):
                verdict = "REFUTED_DEAD_SESSION"
                reasons.append(f"Kill-list #35: Actor B cannot mutate their own object (HTTP {status_b_own}). Actor B session is dead or unauthorized.")
                return build_result(verdict, reasons, step_log, evidence)

        # Step 4: Actor B Cross-Tenant Mutation Attempt (Targeting Actor A)
        res_b_cross = clean_fetch(
            url_a,
            method=method_upper,
            cookie=cookie_b,
            bearer=bearer_b,
            body=body_a,
            extra_headers=extra_h,
            timeout=timeout,
            allow=allow,
            proxy=proxy,
            csrf_token=token_b,
        )
        status_b = res_b_cross.get("status", 0)
        body_b = res_b_cross.get("body", "") or res_b_cross.get("body_snippet", "")
        headers_b = res_b_cross.get("headers", {})
        hash_b = res_b_cross.get("norm_sha256") or res_b_cross.get("sha256")

        step_log.append({
            "step": 4,
            "actor": "Actor B Cross-Tenant Mutation Probe",
            "url": url_a,
            "method": method_upper,
            "status": status_b,
            "hash": hash_b,
            "is_app_error": res_b_cross.get("is_app_error", False),
        })

        # Anti-CSRF Rejection Check (Critic Rule 7)
        if is_csrf_error(status_b, body_b, headers_b):
            verdict = "BLOCKED_CSRF_REJECTED"
            reasons.append(f"Kill-list #7: Actor B cross-tenant mutation was rejected by Anti-CSRF filter (HTTP {status_b}) before authorization logic was reached. Supply valid --csrf-b or verify CSRF protection.")
            return build_result(verdict, reasons, step_log, evidence)

        # Authorization Deny Check
        if status_b in (401, 403, 404) or res_b_cross.get("is_app_error"):
            verdict = "REFUTED_PROPERLY_ISOLATED"
            reasons.append(f"Actor B was denied write access (HTTP {status_b}). Authorization controls are functioning properly.")
            return build_result(verdict, reasons, step_log, evidence)

        if status_b not in (200, 201, 204):
            verdict = "REFUTED_MUTATION_FAILED"
            reasons.append(f"Actor B cross-tenant mutation failed with unexpected HTTP {status_b}.")
            return build_result(verdict, reasons, step_log, evidence)

        # Step 5: Post-Mutation State Readback for Actor A (State A1 - A-B-A Closure)
        if has_readback:
            res_read_post = clean_fetch(
                rb_url,
                method=rb_method,
                cookie=cookie_a,
                bearer=bearer_a,
                timeout=timeout,
                allow=allow,
                proxy=proxy,
                bust_cache=True,
                csrf_token=token_a,
            )
            status_read_post = res_read_post.get("status", 0)
            hash_read_post = res_read_post.get("norm_sha256") or res_read_post.get("sha256")
            body_read_post = res_read_post.get("body", "") or res_read_post.get("body_snippet", "")

            step_log.append({
                "step": 5,
                "actor": "Actor A Post-Mutation Readback Re-check (A-B-A Close)",
                "url": rb_url,
                "method": rb_method,
                "status": status_read_post,
                "hash": hash_read_post,
            })

            if method_upper == "DELETE":
                if status_read_post in (404, 410):
                    verdict = "SURVIVES"
                    reasons.append(f"Clean-room A-B-A readback verified Write-IDOR: Actor B successfully deleted Actor A's resource (HTTP {status_read_pre} -> {status_read_post}). Critic Rules 16, 17, 19 satisfied.")
                    evidence = {
                        "verified_url": url_a,
                        "method": method_upper,
                        "id_a": id_a,
                        "id_b": id_b,
                        "mutation_type": "DELETE",
                        "pre_status": status_read_pre,
                        "post_status": status_read_post,
                        "b_status": status_b,
                        "readback_url": rb_url,
                        "critic_verdict": "SURVIVES",
                        "verification_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    return build_result(verdict, reasons, step_log, evidence)
                else:
                    verdict = "REFUTED_NO_STATE_CHANGE"
                    reasons.append(f"Kill-list #16: Server returned HTTP {status_b} to Actor B's DELETE request, but Actor A's resource still exists with status HTTP {status_read_post}. Mutation was not persisted.")
                    return build_result(verdict, reasons, step_log, evidence)
            else:
                # POST, PUT, PATCH
                if hash_read_post and hash_read_post != hash_read_pre:
                    verdict = "SURVIVES"
                    reasons.append(f"Clean-room A-B-A readback verified Write-IDOR: Actor B successfully mutated Actor A's resource. State hash changed ({hash_read_pre[:16]} -> {hash_read_post[:16]}). Critic Rules 16, 17, 19 satisfied.")
                    evidence = {
                        "verified_url": url_a,
                        "method": method_upper,
                        "id_a": id_a,
                        "id_b": id_b,
                        "mutation_type": method_upper,
                        "b_status": status_b,
                        "pre_hash": hash_read_pre,
                        "post_hash": hash_read_post,
                        "pre_snippet": body_read_pre[:300],
                        "post_snippet": body_read_post[:300],
                        "readback_url": rb_url,
                        "critic_verdict": "SURVIVES",
                        "verification_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    return build_result(verdict, reasons, step_log, evidence)
                else:
                    verdict = "REFUTED_NO_STATE_CHANGE"
                    reasons.append(f"Kill-list #16/#17: Server returned HTTP {status_b} to Actor B's mutation request, but Actor A's readback showed identical state. Mutation was not persisted (no-op or silent ignore).")
                    return build_result(verdict, reasons, step_log, evidence)

        else:
            # Independent readback was not available
            # Check if Actor B's mutation response returned Actor A's updated object representation
            if id_a and id_a in body_b:
                verdict = "SURVIVES"
                reasons.append(f"Actor B cross-tenant mutation succeeded with HTTP {status_b} and returned updated representation with Actor A's semantic witness ('{id_a}').")
                evidence = {
                    "verified_url": url_a,
                    "method": method_upper,
                    "id_a": id_a,
                    "id_b": id_b,
                    "b_status": status_b,
                    "response_b_snippet": body_b[:400],
                    "critic_verdict": "SURVIVES",
                    "verification_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
                return build_result(verdict, reasons, step_log, evidence)
            else:
                verdict = "WEAK_STATUS_ONLY_WRITE"
                reasons.append(f"Kill-list #16: Mutating request returned HTTP {status_b}, but no independent readback was available to confirm state persistence. Provide --readback-url to verify.")
                return build_result(verdict, reasons, step_log, evidence)

    # =========================================================================
    # BRANCH 2: READ-IDOR / BOLA VERIFICATION (GET / READ)
    # =========================================================================

    # Step 1: Actor A Baseline (Owner)
    res_a1 = clean_fetch(url_a, method_upper, cookie_a, bearer_a, body_a, extra_h, timeout, allow, proxy, csrf_token=token_a)
    status_a1 = res_a1.get("status", 0)
    hash_a1 = res_a1.get("norm_sha256") or res_a1.get("sha256")
    body_a1 = res_a1.get("body_snippet", "")
    headers_a1 = res_a1.get("headers", {})

    step_log.append({
        "step": 1,
        "actor": "Actor A (Owner Baseline)",
        "url": url_a,
        "status": status_a1,
        "hash": hash_a1,
        "is_app_error": res_a1.get("is_app_error", False),
    })

    if is_csrf_error(status_a1, body_a1, headers_a1):
        verdict = "BLOCKED_CSRF_ACTOR_A"
        reasons.append(f"Owner (Actor A) baseline was rejected by anti-CSRF filter (HTTP {status_a1}).")
        return build_result(verdict, reasons, step_log, evidence)

    if status_a1 in (401, 403):
        verdict = "REFUTED_DEAD_SESSION"
        reasons.append(f"Kill-list #35: Actor A session is dead or unauthorized (HTTP {status_a1}). Cannot establish baseline.")
        return build_result(verdict, reasons, step_log, evidence)

    if status_a1 != 200 or res_a1.get("is_app_error"):
        verdict = "REFUTED_INVALID_BASELINE"
        reasons.append(f"Actor A could not retrieve valid baseline data (HTTP {status_a1}).")
        return build_result(verdict, reasons, step_log, evidence)

    # Verify Semantic Witness for Actor A
    has_semantic_witness = False
    if id_a and id_a in body_a1:
        has_semantic_witness = True

    # Step 2: Unauthenticated Baseline Control
    res_u = clean_fetch(url_a, method_upper, None, None, body_a, extra_h, timeout, allow, proxy)
    status_u = res_u.get("status", 0)
    hash_u = res_u.get("norm_sha256") or res_u.get("sha256")

    step_log.append({
        "step": 2,
        "actor": "Unauthenticated Control",
        "url": url_a,
        "status": status_u,
        "hash": hash_u,
    })

    if status_u == 200 and hash_u == hash_a1:
        verdict = "REFUTED_PUBLIC_BY_DESIGN"
        reasons.append("Kill-list #1: Unauthenticated request returned identical data to Actor A. Endpoint is public-by-design or missing auth entirely.")
        return build_result(verdict, reasons, step_log, evidence)

    # Step 3: Actor B Self-Object Baseline (Negative Control)
    if url_b and url_b != url_a:
        res_b_own = clean_fetch(url_b, method_upper, cookie_b, bearer_b, body_b_own, extra_h, timeout, allow, proxy, csrf_token=token_b)
        status_b_own = res_b_own.get("status", 0)
        hash_b_own = res_b_own.get("norm_sha256") or res_b_own.get("sha256")
        step_log.append({
            "step": 3,
            "actor": "Actor B Self-Object Baseline",
            "url": url_b,
            "status": status_b_own,
            "hash": hash_b_own,
        })
        if hash_b_own and hash_b_own == hash_a1:
            verdict = "REFUTED_SELF_OBJECT"
            reasons.append("Kill-list #2: Actor B's own record matches Actor A's record. Data is static or shared across all users.")
            return build_result(verdict, reasons, step_log, evidence)

    # Step 4: Actor B Cross-Tenant Request (Targeting Actor A)
    res_b_cross = clean_fetch(url_a, method_upper, cookie_b, bearer_b, body_a, extra_h, timeout, allow, proxy, csrf_token=token_b)
    status_b = res_b_cross.get("status", 0)
    hash_b = res_b_cross.get("norm_sha256") or res_b_cross.get("sha256")
    body_b = res_b_cross.get("body_snippet", "")
    headers_b = res_b_cross.get("headers", {})
    cache_b = extract_cache_metadata(res_b_cross.get("headers"))

    step_log.append({
        "step": 4,
        "actor": "Actor B Cross-Tenant Probe",
        "url": url_a,
        "status": status_b,
        "hash": hash_b,
        "is_app_error": res_b_cross.get("is_app_error", False),
        "cache_headers": cache_b,
    })

    if is_csrf_error(status_b, body_b, headers_b):
        verdict = "BLOCKED_CSRF_REJECTED"
        reasons.append(f"Kill-list #7: Actor B cross-tenant request was rejected by Anti-CSRF filter (HTTP {status_b}). Supply valid --csrf-b.")
        return build_result(verdict, reasons, step_log, evidence)

    if status_b in (401, 403, 404) or res_b_cross.get("is_app_error"):
        verdict = "REFUTED_PROPERLY_ISOLATED"
        reasons.append(f"Actor B was denied access (HTTP {status_b}). Authorization controls are functioning properly.")
        return build_result(verdict, reasons, step_log, evidence)

    # Did Actor B receive Actor A's data?
    actor_b_received_data = False
    if status_b == 200 and hash_b == hash_a1:
        actor_b_received_data = True
    elif status_b == 200 and id_a and id_a in body_b:
        actor_b_received_data = True

    if not actor_b_received_data:
        verdict = "REFUTED_NO_DATA_LEAK"
        reasons.append("Kill-list #13: Status-only 200 with no semantic witness of Actor A's data.")
        return build_result(verdict, reasons, step_log, evidence)

    # Step 5: Cache-Busting Origin Verification
    res_b_bust = clean_fetch(url_a, method_upper, cookie_b, bearer_b, body_a, extra_h, timeout, allow, proxy, bust_cache=True, csrf_token=token_b)
    status_bust = res_b_bust.get("status", 0)
    hash_bust = res_b_bust.get("norm_sha256") or res_b_bust.get("sha256")
    body_bust = res_b_bust.get("body_snippet", "")

    step_log.append({
        "step": 5,
        "actor": "Actor B Origin Cache-Busted Check",
        "url": url_a,
        "status": status_bust,
        "hash": hash_bust,
        "is_app_error": res_b_bust.get("is_app_error", False),
    })

    if status_bust in (401, 403) or (hash_bust and hash_bust != hash_a1 and (not id_a or id_a not in body_bust)):
        verdict = "WEAK_CACHE_ARTIFACT"
        reasons.append("Kill-list #3: Response was served from CDN cache. Direct origin request with cache-busting denied Actor B. Not an origin BOLA.")
        return build_result(verdict, reasons, step_log, evidence)

    # Step 6: Actor A Re-check (A-B-A Loop Closure)
    res_a2 = clean_fetch(url_a, method_upper, cookie_a, bearer_a, body_a, extra_h, timeout, allow, proxy, csrf_token=token_a)
    status_a2 = res_a2.get("status", 0)
    hash_a2 = res_a2.get("norm_sha256") or res_a2.get("sha256")

    step_log.append({
        "step": 6,
        "actor": "Actor A Re-check (A-B-A Close)",
        "url": url_a,
        "status": status_a2,
        "hash": hash_a2,
    })

    if status_a2 != 200:
        verdict = "WEAK_STATE_CORRUPTED"
        reasons.append("Kill-list #19: Actor A re-check failed. Actor B's request corrupted session or object state unexpectedly.")
        return build_result(verdict, reasons, step_log, evidence)

    # Final Confirmation: SURVIVES!
    verdict = "SURVIVES"
    reasons.append("Clean-room A-B-A recheck succeeded. Origin application genuinely returns Actor A's data to Actor B.")
    if has_semantic_witness:
        reasons.append(f"Semantic witness verified: Actor A identifier ('{id_a}') confirmed in Actor B response.")
    reasons.append("Cache-busting confirmed: vulnerability resides in origin database/application logic, not CDN cache.")

    evidence = {
        "verified_url": url_a,
        "method": method_upper,
        "id_a": id_a,
        "id_b": id_b,
        "hash_baseline_a": hash_a1,
        "hash_cross_b": hash_b,
        "hash_origin_busted": hash_bust,
        "hash_recheck_a": hash_a2,
        "response_a_snippet": body_a1[:400],
        "response_b_snippet": body_b[:400],
        "critic_verdict": "SURVIVES",
        "verification_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    return build_result(verdict, reasons, step_log, evidence)


def build_result(verdict: str, reasons: list[str], steps: list[dict], evidence: dict) -> dict:
    return {
        "verdict": verdict,
        "survives": verdict == "SURVIVES",
        "reasons": reasons,
        "steps_count": len(steps),
        "steps": steps,
        "evidence": evidence,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Clean-Room Deterministic A-B-A Replay Validator")
    parser.add_argument("--url", required=True, help="Target URL (e.g. https://api.target.com/v1/users/{id})")
    parser.add_argument("--method", default="GET", help="HTTP Method (default: GET)")
    parser.add_argument("--cookie-a", help="Cookie string for Actor A (Owner)")
    parser.add_argument("--bearer-a", help="Bearer token for Actor A (Owner)")
    parser.add_argument("--cookie-b", help="Cookie string for Actor B (Attacker / Lateral Tenant)")
    parser.add_argument("--bearer-b", help="Bearer token for Actor B (Attacker / Lateral Tenant)")
    parser.add_argument("--id-a", help="Resource identifier belonging to Actor A (e.g. 101, usr_alice)")
    parser.add_argument("--id-b", help="Resource identifier belonging to Actor B (e.g. 102, usr_bob)")
    parser.add_argument("--body", help="JSON or form body for request")
    parser.add_argument("--graphql", action="store_true", help="GraphQL request format")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP request timeout")
    parser.add_argument("--allow-host", action="append", default=[], help="Allowed host boundary")
    parser.add_argument("--proxy", help="Proxy URL (defaults to auto-detecting Caido on 127.0.0.1:8080)")
    parser.add_argument("--no-proxy", action="store_true", help="Disable proxy routing")
    parser.add_argument("--output-evidence", default="evidence", help="Directory to save cryptographic verification proof")
    parser.add_argument("--csrf-a", help="Anti-CSRF token for Actor A")
    parser.add_argument("--csrf-b", help="Anti-CSRF token for Actor B")
    parser.add_argument("--no-auto-csrf", action="store_true", help="Disable automatic CSRF harvesting")
    parser.add_argument("--readback-url", help="URL to read back Actor A's state for stateful Write-IDOR verification")
    parser.add_argument("--readback-method", default="GET", help="HTTP method for readback (default: GET)")
    args = parser.parse_args()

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

    cookie_a = args.cookie_a or os.environ.get("SESSION_A_COOKIE") or os.environ.get("COOKIE_A")
    bearer_a = args.bearer_a or os.environ.get("TOKEN_A")
    cookie_b = args.cookie_b or os.environ.get("SESSION_B_COOKIE") or os.environ.get("COOKIE_B")
    bearer_b = args.bearer_b or os.environ.get("TOKEN_B")
    csrf_a = args.csrf_a or os.environ.get("CSRF_A") or os.environ.get("X_CSRF_TOKEN_A")
    csrf_b = args.csrf_b or os.environ.get("CSRF_B") or os.environ.get("X_CSRF_TOKEN_B")

    if not (cookie_a or bearer_a) or not (cookie_b or bearer_b) or not (csrf_a and csrf_b):
        try:
            watchdog_script = os.path.join(os.path.dirname(__file__), "auth-watchdog.py")
            if os.path.isfile(watchdog_script):
                import importlib.util
                spec = importlib.util.spec_from_file_location("auth_watchdog", watchdog_script)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                sec_a = mod.get_actor_session("a")
                bearer_a = bearer_a or sec_a.get("token")
                cookie_a = cookie_a or sec_a.get("cookie")
                csrf_a = csrf_a or sec_a.get("csrf")
                sec_b = mod.get_actor_session("b")
                bearer_b = bearer_b or sec_b.get("token")
                cookie_b = cookie_b or sec_b.get("cookie")
                csrf_b = csrf_b or sec_b.get("csrf")
        except Exception:
            pass

    if not (cookie_a or bearer_a) or not (cookie_b or bearer_b):
        sys.stderr.write("ERROR: Both Actor A (--cookie-a / --bearer-a) and Actor B (--cookie-b / --bearer-b) are required.\n")
        return 1

    sys.stderr.write(f"[*] Initializing Clean-Room Deterministic A-B-A Verification...\n")
    sys.stderr.write(f"[*] Target: {args.method.upper()} {args.url}\n")
    sys.stderr.write(f"[*] Actor A ID: '{args.id_a}' | Actor B ID: '{args.id_b}'\n")
    if args.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        sys.stderr.write(f"[*] Mode: Stateful Write-IDOR / BOLA Verification\n")
        if args.readback_url:
            sys.stderr.write(f"[*] Readback Target: {args.readback_method} {args.readback_url}\n")

    res = clean_room_verify(
        url=args.url,
        method=args.method,
        cookie_a=cookie_a,
        bearer_a=bearer_a,
        cookie_b=cookie_b,
        bearer_b=bearer_b,
        id_a=args.id_a,
        id_b=args.id_b,
        body=args.body,
        is_graphql=args.graphql,
        timeout=args.timeout,
        allow=allow,
        proxy=proxy,
        csrf_a=csrf_a,
        csrf_b=csrf_b,
        auto_csrf=not args.no_auto_csrf,
        readback_url=args.readback_url,
        readback_method=args.readback_method,
    )

    verdict = res["verdict"]
    sys.stderr.write(f"\n=======================================================\n")
    if res["survives"]:
        sys.stderr.write(f"\033[92m[🏆 CRITIC SURVIVES]\033[0m Clean-Room A-B-A Verification Passed!\n")
    else:
        sys.stderr.write(f"\033[91m[❌ CRITIC {verdict}]\033[0m Finding Failed Verification.\n")

    for r in res["reasons"]:
        sys.stderr.write(f" - {r}\n")
    sys.stderr.write(f"=======================================================\n")

    # Save evidence file if survives
    if res["survives"]:
        ev_dir = Path(args.output_evidence)
        ev_dir.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^a-zA-Z0-9_-]", "_", urllib.parse.urlparse(args.url).path or "proof").strip("_")
        ev_file = ev_dir / f"PROOF-SURVIVES-{slug}.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
        sys.stderr.write(f"[+] Cryptographic proof card saved to: {ev_file}\n")

    print(json.dumps(res, indent=2))
    return 0 if res["survives"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
