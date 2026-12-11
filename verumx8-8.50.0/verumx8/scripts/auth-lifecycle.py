#!/usr/bin/env python3
"""Standard session, token rotation, and authorization boundary tester for VerumX8.
Prevents false positives from HTTP redirects, SPA shells, and unverified status codes.
Authorized security testing only.
"""
from __future__ import annotations

import argparse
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

try:
    from csrf_handler import harvest_csrf_token, inject_csrf
except ImportError:
    harvest_csrf_token = None
    inject_csrf = None

try:
    from diff_test import check_app_error
except ImportError:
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


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents automatic redirect following to capture raw 3xx location headers and prevent redirect traps."""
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


def send_http(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: dict | list | None = None,
    form_data: dict[str, str] | str | None = None,
    timeout: float = 10.0,
    proxy: str | None = None,
    follow_redirects: bool = False,
    throttle: AdaptiveThrottle | None = None,
) -> tuple[int, dict[str, str], bytes, str, Any | None, str | None]:
    """Robust HTTP client returning (status, resp_headers, body_bytes, body_text, parsed_json, location)."""
    th = throttle or (get_default_throttle() if get_default_throttle else None)

    req_headers = {
        "User-Agent": "verumx8-auth-lifecycle/8.21.0",
        "Accept": "application/json, text/plain, */*",
    }
    if headers:
        req_headers.update(headers)

    body_bytes: bytes | None = None
    if data is not None:
        if "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"
        body_bytes = json.dumps(data).encode("utf-8")
    elif form_data is not None:
        if "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        if isinstance(form_data, str):
            body_bytes = form_data.encode("utf-8")
        else:
            body_bytes = urllib.parse.urlencode(form_data).encode("utf-8")

    opener = make_opener(proxy=proxy, follow_redirects=follow_redirects)
    max_attempts = 3

    for attempt in range(max_attempts):
        if th and hasattr(th, "pace"):
            try:
                th.pace(url)
            except Exception:
                pass

        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method.upper())
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                raw = resp.read()
                text = raw.decode("utf-8", errors="replace")
                resp_hdrs = dict(resp.headers.items())
                loc = resp_hdrs.get("Location") or resp_hdrs.get("location")
                parsed = None
                try:
                    parsed = json.loads(text)
                except Exception:
                    pass

                if th and hasattr(th, "record_success") and status not in {429, 503}:
                    try:
                        th.record_success(url)
                    except Exception:
                        pass
                return status, resp_hdrs, raw, text, parsed, loc
        except urllib.error.HTTPError as e:
            raw = e.read() if e.fp else b""
            text = raw.decode("utf-8", errors="replace")
            resp_hdrs = dict(e.headers.items()) if e.headers else {}
            loc = resp_hdrs.get("Location") or resp_hdrs.get("location")
            parsed = None
            try:
                parsed = json.loads(text)
            except Exception:
                pass

            if th and e.code in {429, 503} and attempt < max_attempts - 1:
                try:
                    retry_after = float(resp_hdrs.get("Retry-After", 0)) if resp_hdrs.get("Retry-After") else None
                    th.compute_backoff(th.extract_host(url), attempt, retry_after)
                    continue
                except Exception:
                    pass

            return e.code, resp_hdrs, raw, text, parsed, loc
        except Exception as exc:
            return 0, {}, b"", str(exc), None, None

    return 0, {}, b"", "Max retries exceeded", None, None


def test_stale_session(
    me_url: str,
    stale_token: str | None = None,
    cookie: str | None = None,
    bearer: str | None = None,
    timeout: float = 10.0,
    proxy: str | None = None,
    throttle: AdaptiveThrottle | None = None,
) -> dict[str, Any]:
    """Test if server accepts an expired or revoked session identifier without redirect traps."""
    auth_headers: dict[str, str] = {}
    if bearer:
        auth_headers["Authorization"] = f"Bearer {bearer}" if not bearer.startswith("Bearer ") else bearer
    elif stale_token and (stale_token.startswith("ey") or len(stale_token) > 40):
        auth_headers["Authorization"] = f"Bearer {stale_token}"

    if cookie:
        auth_headers["Cookie"] = cookie
    elif stale_token and "Authorization" not in auth_headers:
        auth_headers["Cookie"] = f"sid={stale_token}; session={stale_token}"

    # Step 1: Negative Baseline (Unauthenticated Request)
    unauth_status, unauth_hdrs, unauth_bytes, unauth_text, unauth_json, unauth_loc = send_http(
        url=me_url,
        method="GET",
        headers={},
        timeout=timeout,
        proxy=proxy,
        follow_redirects=False,
        throttle=throttle,
    )

    unauth_is_html = "text/html" in unauth_hdrs.get("Content-Type", "").lower()
    unauth_is_200 = (unauth_status == 200)

    # Step 2: Test Stale / Revoked Credentials without following redirects
    status, hdrs, b_bytes, b_text, parsed, loc = send_http(
        url=me_url,
        method="GET",
        headers=auth_headers,
        timeout=timeout,
        proxy=proxy,
        follow_redirects=False,
        throttle=throttle,
    )

    is_error, err_msg = check_app_error(parsed) if parsed else (False, "")
    vulnerable = False
    verdict = "EXPECTED_DENY_ENFORCED"
    description = "Server properly rejected stale session credentials."

    if status in {301, 302, 303, 307, 308}:
        verdict = "EXPECTED_DENY_REDIRECT_TO_LOGIN"
        description = f"Server rejected stale session and redirected (HTTP {status}) to: {loc or 'login page'}."
        vulnerable = False

    elif status in {401, 403}:
        verdict = "EXPECTED_DENY_STATUS_REJECTED"
        description = f"Server rejected stale session with HTTP {status} Unauthorized/Forbidden."
        vulnerable = False

    elif status == 200:
        if is_error:
            verdict = "REFUTED_APP_ERROR"
            description = f"Server returned HTTP 200 with application-level rejection: {err_msg}."
            vulnerable = False

        elif "text/html" in hdrs.get("Content-Type", "").lower() and unauth_is_200 and unauth_is_html:
            verdict = "REFUTED_PUBLIC_OR_SPA_FALLBACK"
            description = (
                "Server returned HTTP 200 static HTML shell identical to unauthenticated baseline. "
                "Per Critic Rules 13 & 31, SPA client shells without authenticated data leaks are NOT marked vulnerable."
            )
            vulnerable = False

        elif parsed is not None:
            vulnerable = True
            verdict = "STALE_SESSION_ACCEPTED_CONFIRMED"
            description = (
                "Server accepted expired/revoked session credentials and returned active user state or profile data."
            )
        else:
            if "login" in b_text.lower() or "sign in" in b_text.lower():
                verdict = "EXPECTED_DENY_SOFT_LOGIN"
                description = "Server returned HTTP 200 login page for stale session."
                vulnerable = False
            else:
                verdict = "STALE_SESSION_ACCEPTED_POTENTIAL"
                description = "Server returned HTTP 200 for stale session; verify private data content."
                vulnerable = True

    return {
        "test": "stale_session_accepted",
        "url": me_url,
        "vulnerable": vulnerable,
        "verdict": verdict,
        "description": description,
        "status": status,
        "location": loc,
        "unauthenticated_baseline_status": unauth_status,
        "is_app_error": is_error,
        "body_snippet": b_text[:400].strip(),
    }


def test_refresh_token_replay(
    refresh_url: str,
    refresh_token: str,
    client_id: str | None = None,
    client_secret: str | None = None,
    scope: str | None = None,
    timeout: float = 10.0,
    proxy: str | None = None,
    throttle: AdaptiveThrottle | None = None,
) -> dict[str, Any]:
    """Test OAuth 2.0 (RFC 6749) Refresh Token Rotation and Replay Defense."""
    form_payload: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    if client_id:
        form_payload["client_id"] = client_id
    if client_secret:
        form_payload["client_secret"] = client_secret
    if scope:
        form_payload["scope"] = scope

    # Step 1: Attempt 1 - Establish initial refresh baseline
    res1_status, res1_hdrs, _, res1_text, res1_json, _ = send_http(
        url=refresh_url,
        method="POST",
        form_data=form_payload,
        timeout=timeout,
        proxy=proxy,
        throttle=throttle,
    )

    used_json_format = False
    if res1_status in {415, 400} and ("json" in res1_text.lower() or "unsupported" in res1_text.lower()):
        used_json_format = True
        json_payload = dict(form_payload)
        res1_status, res1_hdrs, _, res1_text, res1_json, _ = send_http(
            url=refresh_url,
            method="POST",
            data=json_payload,
            timeout=timeout,
            proxy=proxy,
            throttle=throttle,
        )

    has_token_1 = False
    if res1_json and isinstance(res1_json, dict):
        has_token_1 = any(k in res1_json for k in ["access_token", "token", "id_token", "accessToken"])

    is_err_1, _ = check_app_error(res1_json) if res1_json else (False, "")

    if res1_status not in {200, 201} or is_err_1 or not has_token_1:
        return {
            "test": "refresh_token_replay",
            "url": refresh_url,
            "vulnerable": False,
            "verdict": "BASELINE_REFRESH_FAILED",
            "description": (
                f"Initial refresh attempt failed with HTTP {res1_status}. "
                "The endpoint rejected the baseline refresh token, so replay rotation cannot be evaluated."
            ),
            "attempt_1_status": res1_status,
            "attempt_1_body": res1_text[:300].strip(),
            "attempt_2_status": None,
            "attempt_2_body": None,
        }

    # Step 2: Attempt 2 - Send the exact SAME original refresh token again
    if used_json_format:
        res2_status, res2_hdrs, _, res2_text, res2_json, _ = send_http(
            url=refresh_url,
            method="POST",
            data=dict(form_payload),
            timeout=timeout,
            proxy=proxy,
            throttle=throttle,
        )
    else:
        res2_status, res2_hdrs, _, res2_text, res2_json, _ = send_http(
            url=refresh_url,
            method="POST",
            form_data=form_payload,
            timeout=timeout,
            proxy=proxy,
            throttle=throttle,
        )

    has_token_2 = False
    if res2_json and isinstance(res2_json, dict):
        has_token_2 = any(k in res2_json for k in ["access_token", "token", "id_token", "accessToken"])

    is_err_2, err_msg_2 = check_app_error(res2_json) if res2_json else (False, "")

    if res2_status in {400, 401, 403} or is_err_2 or ("invalid_grant" in res2_text.lower() or "revoked" in res2_text.lower()):
        vulnerable = False
        verdict = "EXPECTED_ROTATION_ENFORCED"
        description = (
            f"Proper OAuth 2.0 RFC 6749 Token Rotation enforced! Replayed refresh token was rejected "
            f"(HTTP {res2_status}): {err_msg_2 or res2_text[:120].strip()}"
        )

    elif res2_status in {200, 201} and has_token_2:
        vulnerable = True
        verdict = "REFRESH_TOKEN_REPLAY_CONFIRMED"
        description = (
            "RFC 6749 Token Rotation Failure: The server accepted an already-used refresh token multiple times "
            "and issued fresh access tokens without revocation or rotation."
        )

    else:
        vulnerable = False
        verdict = "UNCONFIRMED_SOFT_RESPONSE"
        description = f"Second refresh attempt returned HTTP {res2_status} without verified access token."

    return {
        "test": "refresh_token_replay",
        "url": refresh_url,
        "vulnerable": vulnerable,
        "verdict": verdict,
        "description": description,
        "format_used": "json" if used_json_format else "form-urlencoded",
        "attempt_1_status": res1_status,
        "attempt_2_status": res2_status,
        "attempt_1_token_issued": has_token_1,
        "attempt_2_token_issued": has_token_2,
        "attempt_1_snippet": res1_text[:200].strip(),
        "attempt_2_snippet": res2_text[:200].strip(),
    }


def test_member_promotion(
    member_url: str,
    cookie: str | None = None,
    bearer: str | None = None,
    csrf_token: str | None = None,
    target_role: str = "owner",
    readback_url: str | None = None,
    method: str = "PATCH",
    custom_body: dict | None = None,
    timeout: float = 10.0,
    proxy: str | None = None,
    throttle: AdaptiveThrottle | None = None,
) -> dict[str, Any]:
    """Test if workspace member can promote another member to owner/admin (BFLA) with state verification."""
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}" if not bearer.startswith("Bearer ") else bearer

    active_csrf = csrf_token
    if not active_csrf and harvest_csrf_token:
        try:
            c_res = harvest_csrf_token(member_url, cookie=cookie, bearer=bearer, proxy=proxy, timeout=timeout, throttle=throttle)
            if c_res.get("csrf_token"):
                active_csrf = c_res["csrf_token"]
        except Exception:
            pass

    if active_csrf and inject_csrf:
        inject_csrf(headers, {}, active_csrf)
    elif active_csrf:
        headers["X-CSRF-Token"] = active_csrf

    payload = custom_body or {"role": target_role}

    # Step 1: Optional Pre-readback
    pre_state = None
    if readback_url:
        _, _, _, pre_text, pre_json, _ = send_http(
            url=readback_url,
            method="GET",
            headers=headers,
            timeout=timeout,
            proxy=proxy,
            throttle=throttle,
        )
        pre_state = pre_json or pre_text

    # Step 2: Send Promotion Mutation
    status, resp_hdrs, _, resp_text, resp_json, loc = send_http(
        url=member_url,
        method=method,
        headers=headers,
        data=payload,
        timeout=timeout,
        proxy=proxy,
        throttle=throttle,
    )

    is_err, err_msg = check_app_error(resp_json) if resp_json else (False, "")
    is_html = "text/html" in resp_hdrs.get("Content-Type", "").lower()

    vulnerable = False
    verdict = "EXPECTED_DENY_ENFORCED"
    description = "Server properly denied unauthorized member role escalation."

    if status in {401, 403}:
        verdict = "EXPECTED_DENY_ENFORCED"
        description = f"Server denied promotion with HTTP {status} Forbidden/Unauthorized."
        vulnerable = False

    elif status in {400, 404, 405, 422}:
        verdict = "MUTATION_REJECTED"
        description = f"Server rejected mutation with HTTP {status}."
        vulnerable = False

    elif is_html:
        verdict = "REFUTED_HTML_SPA_FALLBACK"
        description = "Server returned HTML page rather than API response; request likely unhandled."
        vulnerable = False

    elif is_err:
        verdict = "REFUTED_APP_ERROR"
        description = f"Server returned HTTP {status} with application-level rejection: {err_msg}."
        vulnerable = False

    elif status in {200, 204}:
        if readback_url:
            _, _, _, post_text, post_json, _ = send_http(
                url=readback_url,
                method="GET",
                headers=headers,
                timeout=timeout,
                proxy=proxy,
                throttle=throttle,
            )
            role_found = target_role.lower() in (json.dumps(post_json).lower() if post_json else post_text.lower())
            if role_found:
                vulnerable = True
                verdict = "BFLA_PROMOTION_CONFIRMED"
                description = f"BFLA Confirmed: Role escalated to '{target_role}' and verified via readback differential."
            else:
                verdict = "REFUTED_NO_STATE_MUTATION"
                description = "Server returned 200/204 but readback showed role did not persist (echo-only or ignored)."
                vulnerable = False
        else:
            if resp_json and isinstance(resp_json, dict) and (resp_json.get("role") == target_role or target_role.lower() in str(resp_json).lower()):
                vulnerable = True
                verdict = "BFLA_PROMOTION_CONFIRMED"
                description = f"BFLA Confirmed: Server returned HTTP {status} with escalated role '{target_role}' in response."
            elif status == 204:
                vulnerable = True
                verdict = "BFLA_PROMOTION_POTENTIAL_204"
                description = f"Server accepted role promotion with HTTP 204 No Content."
            else:
                verdict = "UNVERIFIED_STATUS_ONLY"
                description = (
                    f"Server returned HTTP {status}, but response body did not confirm '{target_role}'. "
                    "Per Critic Rule 17, status-only responses without state verification are NOT marked vulnerable."
                )
                vulnerable = False

    return {
        "test": "member_promotion_bfla",
        "url": member_url,
        "method": method,
        "vulnerable": vulnerable,
        "verdict": verdict,
        "description": description,
        "status": status,
        "target_role": target_role,
        "readback_verified": bool(readback_url and vulnerable),
        "body_snippet": resp_text[:400].strip(),
    }


def test_feature_flags(
    flags_url: str,
    cookie: str | None = None,
    bearer: str | None = None,
    csrf_token: str | None = None,
    readback_url: str | None = None,
    custom_body: dict | None = None,
    timeout: float = 10.0,
    proxy: str | None = None,
    throttle: AdaptiveThrottle | None = None,
) -> dict[str, Any]:
    """Test if low-privileged role can modify platform settings or feature flags (BFLA)."""
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}" if not bearer.startswith("Bearer ") else bearer

    active_csrf = csrf_token
    if not active_csrf and harvest_csrf_token:
        try:
            c_res = harvest_csrf_token(flags_url, cookie=cookie, bearer=bearer, proxy=proxy, timeout=timeout, throttle=throttle)
            if c_res.get("csrf_token"):
                active_csrf = c_res["csrf_token"]
        except Exception:
            pass

    if active_csrf and inject_csrf:
        inject_csrf(headers, {}, active_csrf)
    elif active_csrf:
        headers["X-CSRF-Token"] = active_csrf

    candidates = [custom_body] if custom_body else [
        {"name": "beta_features", "enabled": True},
        {"name": "admin_portal", "enabled": True},
        {"feature": "enterprise_audit", "enabled": True},
    ]

    last_res = None
    for payload in candidates:
        for m in ["PUT", "PATCH", "POST"]:
            status, resp_hdrs, _, resp_text, resp_json, loc = send_http(
                url=flags_url,
                method=m,
                headers=headers,
                data=payload,
                timeout=timeout,
                proxy=proxy,
                throttle=throttle,
            )
            is_err, err_msg = check_app_error(resp_json) if resp_json else (False, "")
            is_html = "text/html" in resp_hdrs.get("Content-Type", "").lower()

            last_res = {
                "status": status,
                "text": resp_text,
                "json": resp_json,
                "is_err": is_err,
                "is_html": is_html,
                "payload": payload,
                "method": m,
            }

            if status in {200, 204} and not is_err and not is_html:
                confirmed = False
                if status == 204:
                    confirmed = True
                elif resp_json and isinstance(resp_json, dict):
                    if resp_json.get("enabled") is True or resp_json.get("success") is True:
                        confirmed = True
                    elif any(k in resp_json for k in ["beta_features", "admin_portal", "enterprise_audit"]):
                        confirmed = True

                if confirmed:
                    return {
                        "test": "feature_flags_bfla",
                        "url": flags_url,
                        "vulnerable": True,
                        "verdict": "FEATURE_FLAGS_BFLA_CONFIRMED",
                        "description": f"BFLA Confirmed: Platform settings or feature flags modified via {m} request.",
                        "status": status,
                        "winning_method": m,
                        "winning_payload": payload,
                        "body_snippet": resp_text[:400].strip(),
                    }

    return {
        "test": "feature_flags_bfla",
        "url": flags_url,
        "vulnerable": False,
        "verdict": "EXPECTED_DENY_ENFORCED",
        "description": "Server properly denied unauthorized feature flag and settings mutation.",
        "status": last_res["status"] if last_res else 0,
        "body_snippet": (last_res["text"][:400].strip()) if last_res else "",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Auth & Token Lifecycle Security Tester (Stale Session, OAuth 2.0 Replay, BFLA Member Promotion, Feature Flags)"
    )
    parser.add_argument(
        "--test",
        choices=["refresh_replay", "stale_session", "member_promotion", "feature_flags", "all"],
        required=True,
        help="Test mode to execute",
    )
    parser.add_argument("--url", required=True, help="Target endpoint URL")
    parser.add_argument("--token", help="Refresh token or session token value")
    parser.add_argument("--bearer", help="Bearer token for Authorization header")
    parser.add_argument("--cookie", help="Session cookie string, e.g. sid=... or session=...")
    parser.add_argument("--csrf-token", help="Anti-CSRF token")
    parser.add_argument("--client-id", help="OAuth 2.0 client_id")
    parser.add_argument("--client-secret", help="OAuth 2.0 client_secret")
    parser.add_argument("--scope", help="OAuth 2.0 scope")
    parser.add_argument("--role", default="owner", help="Target role for member promotion test (default: owner)")
    parser.add_argument("--readback-url", help="URL to verify state change persistence")
    parser.add_argument("--method", default="PATCH", help="HTTP Method for promotion (default: PATCH)")
    parser.add_argument("--body", help="Custom JSON body for promotion or feature flags")
    parser.add_argument("--proxy", help="HTTP proxy URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds")
    parser.add_argument("--no-throttle", action="store_true", help="Disable adaptive rate throttling")
    parser.add_argument("--output", help="Save structured JSON results to file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout")
    args = parser.parse_args()

    custom_body = None
    if args.body:
        try:
            custom_body = json.loads(args.body)
        except Exception as e:
            sys.stderr.write(f"Warning: could not parse --body as JSON: {e}\n")

    proxy = args.proxy or os.environ.get("VERUMX8_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    if not proxy and is_local_proxy_up():
        parsed_target = urllib.parse.urlparse(args.url)
        if parsed_target.hostname not in {"127.0.0.1", "localhost", "::1"}:
            proxy = "http://127.0.0.1:8080"

    throttle = None if args.no_throttle else (get_default_throttle() if get_default_throttle else None)

    results: list[dict[str, Any]] = []

    if args.test in {"refresh_replay", "all"}:
        token = args.token or args.bearer
        if not token:
            sys.stderr.write("[-] Missing --token or --bearer for refresh_replay test.\n")
            if args.test != "all":
                return 1
        else:
            res = test_refresh_token_replay(
                refresh_url=args.url,
                refresh_token=token,
                client_id=args.client_id,
                client_secret=args.client_secret,
                scope=args.scope,
                timeout=args.timeout,
                proxy=proxy,
                throttle=throttle,
            )
            results.append(res)

    if args.test in {"stale_session", "all"}:
        res = test_stale_session(
            me_url=args.url,
            stale_token=args.token,
            cookie=args.cookie,
            bearer=args.bearer,
            timeout=args.timeout,
            proxy=proxy,
            throttle=throttle,
        )
        results.append(res)

    if args.test in {"member_promotion", "all"}:
        if not args.cookie and not args.bearer and not args.token:
            sys.stderr.write("[-] Missing auth credential (--cookie, --bearer, or --token) for member_promotion test.\n")
            if args.test != "all":
                return 1
        else:
            res = test_member_promotion(
                member_url=args.url,
                cookie=args.cookie,
                bearer=args.bearer or args.token,
                csrf_token=args.csrf_token,
                target_role=args.role,
                readback_url=args.readback_url,
                method=args.method,
                custom_body=custom_body,
                timeout=args.timeout,
                proxy=proxy,
                throttle=throttle,
            )
            results.append(res)

    if args.test in {"feature_flags", "all"}:
        if not args.cookie and not args.bearer and not args.token:
            sys.stderr.write("[-] Missing auth credential (--cookie, --bearer, or --token) for feature_flags test.\n")
            if args.test != "all":
                return 1
        else:
            res = test_feature_flags(
                flags_url=args.url,
                cookie=args.cookie,
                bearer=args.bearer or args.token,
                csrf_token=args.csrf_token,
                readback_url=args.readback_url,
                custom_body=custom_body,
                timeout=args.timeout,
                proxy=proxy,
                throttle=throttle,
            )
            results.append(res)

    if args.output:
        try:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(results, indent=2), encoding="utf-8")
        except Exception as e:
            sys.stderr.write(f"Warning: could not write to {args.output}: {e}\n")

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
