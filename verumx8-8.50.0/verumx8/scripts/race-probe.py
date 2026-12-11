#!/usr/bin/env python3
"""High-concurrency race condition tester with Last-Byte Synchronization and Readback State Verification.
Enforces Critic Rules 23 & 33 (requires verifiable state transition or concurrent lock leaks; rejects echo-only claims).
Authorized testing only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

# Ensure scripts dir in sys.path
_scripts_dir = os.path.dirname(os.path.abspath(__file__))
if _scripts_dir not in sys.path:
    sys.path.insert(0, _scripts_dir)

try:
    from csrf_handler import harvest_csrf_token, inject_csrf_tokens
    HAVE_CSRF = True
except ImportError:
    HAVE_CSRF = False


def parse_raw_http_response(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse raw socket bytes into structured HTTP response."""
    try:
        header_part, _, body_part = raw_bytes.partition(b"\r\n\r\n")
        lines = header_part.split(b"\r\n")
        status_line = lines[0].decode("latin1", errors="replace") if lines else ""
        parts = status_line.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

        headers = {}
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin1", errors="replace").strip().lower()] = v.decode("latin1", errors="replace").strip()

        body_text = body_part.decode("utf-8", errors="replace")
        try:
            parsed_json = json.loads(body_text)
        except Exception:
            parsed_json = body_text

        return {
            "status": status,
            "status_line": status_line,
            "headers": headers,
            "body": parsed_json,
            "raw_body": body_text,
            "ok": status in (200, 201, 202, 204),
        }
    except Exception as exc:
        return {
            "status": 0,
            "error": str(exc),
            "body": None,
            "raw_body": "",
            "ok": False,
        }


def read_http_socket(sock: socket.socket, timeout: float = 5.0) -> bytes:
    """Read full HTTP response from socket until EOF or Content-Length satisfied."""
    sock.settimeout(timeout)
    buf = bytearray()
    content_len: Optional[int] = None
    header_found = False

    while True:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)

            if not header_found and b"\r\n\r\n" in buf:
                header_found = True
                header_part, _, body_part = buf.partition(b"\r\n\r\n")
                for line in header_part.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        try:
                            content_len = int(line.split(b":")[1].strip())
                        except ValueError:
                            pass
                        break
                if content_len is not None and len(body_part) >= content_len:
                    break
            elif header_found and content_len is not None:
                _, _, body_part = buf.partition(b"\r\n\r\n")
                if len(body_part) >= content_len:
                    break
        except socket.timeout:
            break
        except Exception:
            break
    return bytes(buf)


def fire_last_byte_sync(
    url: str,
    method: str,
    body: Optional[bytes],
    headers: Dict[str, str],
    concurrency: int,
    timeout: float = 5.0,
) -> Tuple[List[Dict[str, Any]], float]:
    """Execute PortSwigger Turbo Intruder style Last-Byte Synchronization across TCP/TLS sockets.
    Pre-connects N sockets, sends all headers and data except the final byte,
    then bursts the last byte simultaneously across all sockets for sub-millisecond synchronization.
    """
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers = dict(headers)
    if "Host" not in req_headers:
        req_headers["Host"] = f"{host}:{port}" if parsed.port else host
    if "Connection" not in req_headers:
        req_headers["Connection"] = "close"
    if "User-Agent" not in req_headers:
        req_headers["User-Agent"] = "verumx8-race-probe"

    body_bytes = body or b""
    req_headers["Content-Length"] = str(len(body_bytes))

    header_lines = [f"{method.upper()} {path} HTTP/1.1"]
    for k, v in req_headers.items():
        header_lines.append(f"{k}: {v}")
    raw_head = "\r\n".join(header_lines) + "\r\n\r\n"
    full_req = raw_head.encode("latin1") + body_bytes

    front_part = full_req[:-1]
    last_byte = full_req[-1:]

    ssl_ctx = None
    if scheme == "https":
        ssl_ctx = ssl._create_unverified_context()

    sockets: List[socket.socket] = []
    try:
        # Pre-connect and send front part to buffer on wire
        for _ in range(concurrency):
            sock = socket.create_connection((host, port), timeout=timeout)
            if ssl_ctx:
                sock = ssl_ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(front_part)
            sockets.append(sock)

        # Synchronously release the final byte in parallel threads
        barrier = threading.Barrier(len(sockets))
        timestamps: List[float] = []
        lock = threading.Lock()

        def release_last_byte(s: socket.socket):
            try:
                barrier.wait(timeout=5.0)
            except threading.BrokenBarrierError:
                pass
            t = time.time()
            s.sendall(last_byte)
            with lock:
                timestamps.append(t)

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(sockets)) as executor:
            list(executor.map(release_last_byte, sockets))

        arrival_jitter = (max(timestamps) - min(timestamps)) * 1000.0 if timestamps else 0.0

        # Read all responses
        results = []
        for s in sockets:
            resp_bytes = read_http_socket(s, timeout=timeout)
            parsed_resp = parse_raw_http_response(resp_bytes)
            results.append(parsed_resp)
            try:
                s.close()
            except Exception:
                pass

        return results, round(arrival_jitter, 3)

    except Exception as exc:
        # Fallback to threaded barrier mode if raw socket fails (e.g. proxy environment)
        for s in sockets:
            try:
                s.close()
            except Exception:
                pass
        return fire_barrier_threads(url, method, body, headers, concurrency, timeout), 0.0


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents HTTP 301/302 redirects from being followed, avoiding Soft-200 false positives."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fire_barrier_threads(
    url: str,
    method: str,
    data: Optional[bytes],
    headers: Dict[str, str],
    concurrency: int,
    timeout: float = 5.0,
) -> List[Dict[str, Any]]:
    """Fallback synchronized HTTP request execution using threading.Barrier."""
    barrier = threading.Barrier(concurrency)
    results = []

    def single_req():
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            barrier.wait(timeout=10.0)
        except threading.BrokenBarrierError:
            pass
        start = time.time()
        ctx = ssl._create_unverified_context()
        opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=ctx))
        try:
            with opener.open(req, timeout=timeout) as resp:
                elapsed = time.time() - start
                body = resp.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(body)
                except Exception:
                    parsed = body
                status = getattr(resp, "status", getattr(resp, "code", 200))
                return {"status": status, "body": parsed, "raw_body": body, "elapsed": elapsed, "ok": 200 <= status < 300}
        except urllib.error.HTTPError as e:
            elapsed = time.time() - start
            body = e.read().decode("utf-8", errors="replace") if e.fp else ""
            try:
                parsed = json.loads(body)
            except Exception:
                parsed = body
            return {"status": e.code, "body": parsed, "raw_body": body, "elapsed": elapsed, "ok": 200 <= e.code < 300}
        except Exception as exc:
            return {"status": 0, "error": str(exc), "body": None, "raw_body": "", "elapsed": time.time() - start, "ok": False}

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(single_req) for _ in range(concurrency)]
        for f in concurrent.futures.as_completed(futures):
            results.append(f.result())

    return results


def fetch_status(url: str, headers: Dict[str, str], timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    """Fetch status or account state before and after race to verify state mutation."""
    try:
        ctx = ssl._create_unverified_context()
        opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=ctx))
        req = urllib.request.Request(url, headers=headers, method="GET")
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", getattr(resp, "code", 200))
            if status >= 300:
                return None
            body = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(body)
            except Exception:
                return {"raw": body}
    except Exception:
        return None


def run_race(
    url: str,
    method: str = "POST",
    data: Optional[Dict[str, Any] | str | bytes] = None,
    cookie: Optional[str] = None,
    bearer: Optional[str] = None,
    csrf: Optional[str] = None,
    auto_csrf: bool = True,
    extra_headers: Optional[Dict[str, str]] = None,
    concurrency: int = 10,
    sync_mode: str = "last-byte",
    status_url: Optional[str] = None,
    status_field: Optional[str] = None,
    max_expected_successes: int = 1,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Run synchronized race prober and verify against Critic Rule 23."""
    headers = {
        "User-Agent": "verumx8-race-probe",
        "Accept": "application/json, text/plain, */*",
    }
    if extra_headers:
        headers.update(extra_headers)
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"

    # Auto-harvest CSRF if mutating
    if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        if csrf:
            headers["X-CSRF-Token"] = csrf
        elif auto_csrf and HAVE_CSRF:
            try:
                c_info = harvest_csrf_token(url, cookie=cookie, bearer=bearer, timeout=4.0)
                harvested_token = c_info.get("token")
                if harvested_token:
                    headers["X-CSRF-Token"] = harvested_token
                    if "csrf_headers" in c_info:
                        headers.update(c_info["csrf_headers"])
            except Exception:
                pass

    # Encode body
    body_bytes: Optional[bytes] = None
    if data is not None:
        if isinstance(data, dict):
            body_str = json.dumps(data)
            body_bytes = body_str.encode("utf-8")
            if "Content-Type" not in headers:
                headers["Content-Type"] = "application/json"
        elif isinstance(data, str):
            body_bytes = data.encode("utf-8")
            if "Content-Type" not in headers:
                if data.strip().startswith(("{", "[")):
                    headers["Content-Type"] = "application/json"
                else:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(data, bytes):
            body_bytes = data

    # 1. Pre-race baseline state query
    pre_state = None
    if status_url:
        status_h = dict(headers)
        status_h.pop("Content-Type", None)
        status_h.pop("Content-Length", None)
        pre_state = fetch_status(status_url, status_h, timeout=timeout)

    # 2. Fire synchronized concurrent requests
    jitter_ms = 0.0
    if sync_mode == "last-byte":
        results, jitter_ms = fire_last_byte_sync(url, method, body_bytes, headers, concurrency, timeout=timeout)
    else:
        results = fire_barrier_threads(url, method, body_bytes, headers, concurrency, timeout=timeout)

    # 3. Post-race state query
    post_state = None
    if status_url:
        status_h = dict(headers)
        status_h.pop("Content-Type", None)
        status_h.pop("Content-Length", None)
        time.sleep(0.05)  # brief pause for DB transaction commits
        post_state = fetch_status(status_url, status_h, timeout=timeout)

    # Analyze response codes
    successes = [r for r in results if r.get("ok") and r.get("status") in (200, 201, 202, 204)]
    conflicts = [r for r in results if r.get("status") in (400, 409, 422, 423)]
    rate_limits = [r for r in results if r.get("status") in (429, 503)]

    # 4. Rigorous verdict classification (Critic Rules 23 & 33)
    verdict = "INCONCLUSIVE"
    vulnerable = False
    reasons = []

    # Check for state readback differential
    state_delta: Dict[str, Any] = {}
    if pre_state and post_state and isinstance(pre_state, dict) and isinstance(post_state, dict):
        if status_field and status_field in pre_state and status_field in post_state:
            val_pre = pre_state[status_field]
            val_post = post_state[status_field]
            state_delta = {"field": status_field, "before": val_pre, "after": val_post}
            if isinstance(val_pre, (int, float)) and isinstance(val_post, (int, float)):
                diff = abs(val_post - val_pre)
                state_delta["numeric_delta"] = diff
                if diff > max_expected_successes:
                    vulnerable = True
                    verdict = "CONFIRMED_RACE_CONDITION"
                    reasons.append(f"State differential violation: '{status_field}' changed by {diff} (expected max {max_expected_successes}).")
        elif pre_state != post_state:
            state_delta = {"state_changed": True}

    if not vulnerable:
        if len(rate_limits) == len(results):
            verdict = "BLOCKED_RATE_LIMIT_OR_WAF"
            vulnerable = False
            reasons.append("All concurrent requests were rate-limited or blocked by WAF.")
        elif len(conflicts) > 0 and len(successes) > max_expected_successes:
            # Classic race: locking mechanism exists, but leaked multiple successes through the concurrent window
            verdict = "CONFIRMED_RACE_CONDITION"
            vulnerable = True
            reasons.append(
                f"Critic Rule 23: {len(successes)} requests succeeded concurrently while {len(conflicts)} requests hit conflict/locking defenses."
            )
        elif len(successes) <= max_expected_successes and len(conflicts) > 0:
            verdict = "EXPECTED_DEFENSE_LOCKED"
            vulnerable = False
            reasons.append(
                f"Critic Rule 23: Application correctly locked: only {len(successes)} request succeeded and {len(conflicts)} hit conflict defense."
            )
        elif len(successes) == len(results) and len(conflicts) == 0:
            if status_url and state_delta.get("numeric_delta", 0) > max_expected_successes:
                verdict = "CONFIRMED_RACE_CONDITION"
                vulnerable = True
                reasons.append(f"Confirmed limit bypass via readback delta on '{status_field}'.")
            else:
                verdict = "INCONCLUSIVE_REPEATABLE_ENDPOINT"
                vulnerable = False
                reasons.append(
                    f"All {len(results)} requests succeeded with 0 conflicts. Endpoint appears repeatable/idempotent. Provide --status-url to prove state duplication."
                )
        else:
            verdict = "INCONCLUSIVE"
            vulnerable = False
            reasons.append(f"Mixed statuses: {len(successes)} successes, {len(conflicts)} conflicts.")

    return {
        "test": "race_condition",
        "url": url,
        "method": method.upper(),
        "concurrency": concurrency,
        "sync_mode": sync_mode,
        "arrival_jitter_ms": jitter_ms,
        "total_requests": len(results),
        "successful_requests": len(successes),
        "conflict_requests": len(conflicts),
        "rate_limited_requests": len(rate_limits),
        "vulnerable": vulnerable,
        "verdict": verdict,
        "reasons": reasons,
        "pre_race_state": pre_state,
        "post_race_state": post_state,
        "state_delta": state_delta,
        "sample_success": successes[0] if successes else None,
        "sample_conflict": conflicts[0] if conflicts else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Concurrent Race Condition Prober with Last-Byte Synchronization")
    parser.add_argument("--url", required=True, help="Target endpoint URL (e.g. /api/v2/coupons/ONCE25/redeem)")
    parser.add_argument("--method", default="POST", help="HTTP Method (POST, PUT, PATCH, GET, DELETE)")
    parser.add_argument("--body", "--data", dest="body", help="Request body string (JSON or form)")
    parser.add_argument("--header", action="append", help="Extra header in 'Key: Value' format (can specify multiple)")
    parser.add_argument("--cookie", help="Cookie string for authentication")
    parser.add_argument("--bearer", help="Bearer token for authentication")
    parser.add_argument("--csrf", help="Explicit Anti-CSRF token")
    parser.add_argument("--no-auto-csrf", action="store_true", help="Disable automatic CSRF token harvesting")
    parser.add_argument("--concurrency", type=int, default=10, help="Number of concurrent synchronized requests")
    parser.add_argument("--sync-mode", choices=["last-byte", "barrier"], default="last-byte", help="Synchronization mechanism")
    parser.add_argument("--status-url", help="Optional status URL to verify pre/post-race state")
    parser.add_argument("--status-field", help="Optional JSON field in status to monitor for delta (e.g. balance, credits)")
    parser.add_argument("--max-success", type=int, default=1, help="Maximum allowable successes for single-use action (default 1)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds")
    args = parser.parse_args()

    extra_headers: Dict[str, str] = {}
    if args.header:
        for h_str in args.header:
            if ":" in h_str:
                k, v = h_str.split(":", 1)
                extra_headers[k.strip()] = v.strip()

    race_result = run_race(
        url=args.url,
        method=args.method,
        data=args.body,
        cookie=args.cookie,
        bearer=args.bearer,
        csrf=args.csrf,
        auto_csrf=not args.no_auto_csrf,
        extra_headers=extra_headers,
        concurrency=args.concurrency,
        sync_mode=args.sync_mode,
        status_url=args.status_url,
        status_field=args.status_field,
        max_expected_successes=args.max_success,
        timeout=args.timeout,
    )

    print(json.dumps(race_result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

