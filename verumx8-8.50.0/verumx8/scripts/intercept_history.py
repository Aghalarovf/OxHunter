#!/usr/bin/env python3
"""Intercept history as hunt eyes (Caido GraphQL, Burp REST, or HAR dump).

Does not hunt. Does not re-exploit. Missing proxy/token is TOOL-ABSENT;
hunt continues. Live pull or a history dump merges via harvest_surface
without recon_pass.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

import harvest_surface  # noqa: E402

_PROXY_BINS = ("caido-cli", "caido", "burpsuite", "BurpSuiteCommunity", "burp")
_CAIDO_QUERY = """
query($first: Int!) {
  requests(first: $first) {
    edges {
      node {
        id
        host
        method
        path
        query
        port
        isTls
        response { statusCode }
      }
    }
  }
}
"""
_BURP_HISTORY_PATHS = (
    "/proxy/history",
    "/v0.1/proxy/history",
    "/burp/proxy/history",
    "/history",
    "/api/proxy/history",
)


def _port_open(host: str = "127.0.0.1", port: int = 8080, timeout: float = 0.15) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def proxy_status(*, host: str = "127.0.0.1", port: int = 8080) -> dict[str, Any]:
    """Fail-open: no binary and no loopback proxy → TOOL-ABSENT."""
    found = next((name for name in _PROXY_BINS if shutil.which(name)), None)
    up = _port_open(host, port)
    if not found and not up:
        return {
            "ok": False,
            "reason": "TOOL-ABSENT",
            "proxy": None,
            "port": port,
            "binary": None,
        }
    return {
        "ok": True,
        "reason": "proxy-up" if up else "binary-present",
        "proxy": f"http://{host}:{port}" if up else None,
        "port": port,
        "binary": found,
    }


def _session_kv(engagement: Path | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not engagement:
        return out
    path = Path(engagement) / "SESSION.md"
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*([A-Z][A-Z0-9_]*)\s*[:=]\s*(\S+)", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip("`\"'")
    return out


def _secret(name: str, engagement: Path | None = None) -> str:
    env = os.environ.get(name) or os.environ.get(name.lower()) or ""
    if env.strip():
        return env.strip()
    return _session_kv(engagement).get(name, "")


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> tuple[int, Any]:
    hdrs = {"User-Agent": "verumx8-intercept-history", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        hdrs.setdefault("Content-Type", "application/json")
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            code = int(resp.status)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        code = int(exc.code)
    except Exception as exc:
        return 0, {"error": str(exc)}
    try:
        return code, json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return code, {"raw": raw[:400]}


def _url_from_caido_node(node: dict[str, Any]) -> str:
    host = str(node.get("host") or "")
    path = str(node.get("path") or "/")
    query = str(node.get("query") or "").lstrip("?")
    try:
        port = int(node.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    tls = bool(node.get("isTls") or node.get("is_tls"))
    scheme = "https" if tls else "http"
    if not host:
        return path
    default = 443 if tls else 80
    netloc = host if (not port or port == default) else f"{host}:{port}"
    url = f"{scheme}://{netloc}{path}"
    if query:
        url += "?" + query
    return url


def entries_from_caido_graphql(blob: Any) -> list[dict[str, Any]]:
    data = blob.get("data") if isinstance(blob, dict) else None
    conn = (data or {}).get("requests") if isinstance(data, dict) else None
    edges = (conn or {}).get("edges") if isinstance(conn, dict) else None
    out: list[dict[str, Any]] = []
    for edge in edges or []:
        node = (edge or {}).get("node") if isinstance(edge, dict) else None
        if not isinstance(node, dict):
            continue
        resp = node.get("response") if isinstance(node.get("response"), dict) else {}
        out.append(
            {
                "method": str(node.get("method") or "GET"),
                "url": _url_from_caido_node(node),
                "status": resp.get("statusCode") or resp.get("status"),
                "body": "",
            }
        )
    return out


def pull_caido(
    *,
    base: str = "http://127.0.0.1:8080",
    token: str = "",
    first: int = 100,
    timeout: float = 8.0,
) -> dict[str, Any]:
    gql = base.rstrip("/") + "/graphql"
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    code, blob = _http_json(
        gql,
        payload={"query": _CAIDO_QUERY, "variables": {"first": int(first)}},
        headers=headers,
        timeout=timeout,
    )
    if isinstance(blob, dict) and blob.get("errors"):
        reason = ""
        err0 = (blob.get("errors") or [{}])[0]
        if isinstance(err0, dict):
            ext = err0.get("extensions") or {}
            caido = ext.get("CAIDO") if isinstance(ext, dict) else {}
            reason = str((caido or {}).get("reason") or err0.get("message") or "")
        if "INVALID_TOKEN" in reason or "AUTHORIZATION" in reason:
            return {"ok": False, "source": "caido", "reason": "auth-required", "entries": []}
        return {"ok": False, "source": "caido", "reason": reason or "graphql-error", "entries": []}
    entries = entries_from_caido_graphql(blob)
    if code == 0:
        return {"ok": False, "source": "caido", "reason": "TOOL-ABSENT", "entries": []}
    return {
        "ok": True,
        "source": "caido",
        "reason": "pulled",
        "entries": entries,
        "count": len(entries),
    }


def _burp_entries(blob: Any) -> list[dict[str, Any]]:
    if isinstance(blob, list):
        rows = blob
    elif isinstance(blob, dict):
        for key in ("data", "items", "history", "messages", "requests", "proxyHistory"):
            if isinstance(blob.get(key), list):
                rows = blob[key]
                break
        else:
            rows = []
    else:
        rows = []
    out: list[dict[str, Any]] = []
    for ent in rows:
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
        url = str(ent.get("url") or req.get("url") or ent.get("path") or "")
        if not url:
            continue
        out.append(
            {
                "method": str(ent.get("method") or req.get("method") or "GET"),
                "url": url,
                "status": (
                    (ent.get("response") or {}).get("status")
                    if isinstance(ent.get("response"), dict)
                    else ent.get("status")
                ),
                "body": ent.get("body") or ent.get("response_body") or "",
            }
        )
    return out


def parse_raw_http_request(raw: str) -> dict[str, Any] | None:
    """Turn a raw HTTP/1 request (+ optional response) into harvest {method,url,status}."""
    text = raw.replace("\r\n", "\n")
    if not text.strip():
        return None
    req_part, _, resp_part = text.partition("\n\nHTTP/")
    if resp_part:
        resp_part = "HTTP/" + resp_part
    lines = req_part.split("\n")
    start = (lines[0] if lines else "").split()
    if len(start) < 2:
        return None
    method, target = start[0].upper(), start[1]
    host = ""
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    if target.startswith("http://") or target.startswith("https://"):
        url = target
    elif host:
        scheme = "https" if ":443" in host or (not target.startswith("http") and "443" in host) else "http"
        if ":443" in host:
            scheme = "https"
        url = scheme + "://" + host + (target if target.startswith("/") else "/" + target)
    else:
        url = target if target.startswith("/") else "/" + target
    status = None
    if resp_part:
        r0 = resp_part.split("\n", 1)[0].split()
        if len(r0) >= 2 and r0[1].isdigit():
            status = int(r0[1])
    return {"method": method, "url": url, "status": status, "body": ""}


def entries_from_mcp_history(result: Any) -> list[dict[str, Any]]:
    """Parse tools/call get_proxy_http_history JSON-RPC result."""
    if not isinstance(result, dict):
        return []
    content = result.get("content") or result.get("result", {}).get("content") if "result" in result else result.get("content")
    if isinstance(result.get("result"), dict) and content is None:
        content = result["result"].get("content")
    out: list[dict[str, Any]] = []
    if isinstance(content, str):
        content = [{"type": "text", "text": content}]
    for block in content or []:
        text = ""
        if isinstance(block, str):
            text = block
        elif isinstance(block, dict):
            text = str(block.get("text") or "")
        if not text or text.strip() in {"Reached end of items", "No items"}:
            continue
        blob: Any = text
        if text.lstrip().startswith("{") or text.lstrip().startswith("["):
            try:
                blob = json.loads(text)
            except json.JSONDecodeError:
                blob = text
        rows = blob if isinstance(blob, list) else [blob]
        for row in rows:
            if isinstance(row, dict):
                url = str(row.get("url") or "")
                req = row.get("request")
                if not url and isinstance(req, str):
                    parsed = parse_raw_http_request(req + ("\n\n" + row["response"] if row.get("response") else ""))
                    if parsed:
                        out.append(parsed)
                        continue
                if isinstance(req, dict):
                    url = url or str(req.get("url") or "")
                    method = str(row.get("method") or req.get("method") or "GET")
                else:
                    method = str(row.get("method") or "GET")
                if url:
                    st = row.get("status")
                    if isinstance(row.get("response"), dict):
                        st = st or row["response"].get("status")
                    out.append({"method": method, "url": url, "status": st, "body": ""})
                    continue
            if isinstance(row, str) and row.split()[:1] and row.split()[0].upper() in {
                "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
            }:
                parsed = parse_raw_http_request(row)
                if parsed:
                    out.append(parsed)
    return out


def _mcp_sse_call(
    *,
    host: str = "127.0.0.1",
    port: int = 9876,
    tool: str = "get_proxy_http_history",
    arguments: dict[str, Any] | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Minimal MCP SSE client for Burp (GET / stream + POST /?sessionId=)."""
    import time

    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.sendall(
            (
                f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\n"
                "Accept: text/event-stream\r\nCache-Control: no-cache\r\n"
                "Connection: keep-alive\r\n\r\n"
            ).encode()
        )
        sock.settimeout(timeout)
        buf = b""
        sid = ""
        deadline = time.time() + timeout
        while time.time() < deadline and not sid:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            m = re.search(br"sessionId=([0-9a-fA-F-]+)", buf)
            if m:
                sid = m.group(1).decode()
        if not sid:
            return {"ok": False, "reason": "TOOL-ABSENT", "error": "no-session"}

        def post(payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode()
            url = f"http://{host}:{port}/?sessionId={sid}"
            req = urllib.request.Request(
                url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=timeout)

        def wait_id(want: int) -> dict[str, Any]:
            acc = buf
            end = time.time() + timeout
            sock.settimeout(1)
            while time.time() < end:
                try:
                    chunk = sock.recv(16384)
                except TimeoutError:
                    chunk = b""
                except OSError:
                    break
                if chunk:
                    acc += chunk
                text = acc.decode("utf-8", errors="replace")
                for part in text.split("\n\n"):
                    if f'"id":{want}' not in part.replace(" ", "") and f'"id": {want}' not in part:
                        continue
                    for line in part.splitlines():
                        if line.startswith("data:"):
                            try:
                                return json.loads(line[5:].strip())
                            except json.JSONDecodeError:
                                continue
            return {}

        post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "verumx8", "version": "8.50.0"},
                },
            }
        )
        wait_id(1)
        post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        post(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments or {"count": 50, "offset": 0}},
            }
        )
        msg = wait_id(2)
        return {"ok": True, "message": msg, "session": sid}
    except OSError as exc:
        return {"ok": False, "reason": "TOOL-ABSENT", "error": str(exc)}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def pull_burp_mcp(
    *,
    host: str = "127.0.0.1",
    port: int = 9876,
    count: int = 80,
    timeout: float = 12.0,
) -> dict[str, Any]:
    if not _port_open(host, port):
        return {"ok": False, "source": "burp-mcp", "reason": "TOOL-ABSENT", "entries": []}
    raw = _mcp_sse_call(
        host=host,
        port=port,
        tool="get_proxy_http_history",
        arguments={"count": int(count), "offset": 0},
        timeout=timeout,
    )
    if not raw.get("ok"):
        return {
            "ok": False,
            "source": "burp-mcp",
            "reason": raw.get("reason") or "TOOL-ABSENT",
            "entries": [],
        }
    msg = raw.get("message") or {}
    result = msg.get("result") if isinstance(msg, dict) else {}
    entries = entries_from_mcp_history({"result": result} if result else msg)
    return {
        "ok": True,
        "source": "burp-mcp",
        "reason": "pulled" if entries else "empty-history",
        "entries": entries,
        "count": len(entries),
        "history": True,
    }


def build_raw_http(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
) -> tuple[str, str, int, bool]:
    """Return (raw_http, hostname, port, uses_https). Does not send."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    https = parsed.scheme == "https"
    hostname = parsed.hostname or ""
    port = int(parsed.port or (443 if https else 80))
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    hdrs = dict(headers or {})
    hdrs.setdefault("Host", parsed.netloc.split("@")[-1] if parsed.netloc else hostname)
    hdrs.setdefault("User-Agent", "verumx8-repeater")
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body.encode()))
    lines = [f"{method.upper()} {path} HTTP/1.1"]
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    raw = "\r\n".join(lines) + "\r\n\r\n" + (body or "")
    return raw, hostname, port, https


def send_http1(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Repeater-style one shot via Burp MCP send_http1_request. Does not hunt."""
    raw, hostname, port, https = build_raw_http(url, method=method, headers=headers, body=body)
    if not _port_open("127.0.0.1", 9876):
        return {"ok": False, "reason": "TOOL-ABSENT", "source": "burp-mcp"}
    raw_call = _mcp_sse_call(
        tool="send_http1_request",
        arguments={
            "content": raw,
            "targetHostname": hostname,
            "targetPort": port,
            "usesHttps": https,
        },
        timeout=timeout,
    )
    if not raw_call.get("ok"):
        return {
            "ok": False,
            "reason": raw_call.get("reason") or "TOOL-ABSENT",
            "source": "burp-mcp",
        }
    msg = raw_call.get("message") or {}
    result = msg.get("result") if isinstance(msg, dict) else {}
    text = ""
    for block in (result or {}).get("content") or []:
        if isinstance(block, dict):
            text += str(block.get("text") or "")
        elif isinstance(block, str):
            text += block
    status = None
    first = (text.replace("\r\n", "\n").split("\n") or [""])[0]
    bits = first.split()
    if len(bits) >= 2 and bits[1].isdigit():
        status = int(bits[1])
    return {
        "ok": not bool((result or {}).get("isError")),
        "source": "burp-mcp",
        "reason": "sent",
        "status": status,
        "response": text[:8000],
        "url": url,
        "method": method.upper(),
    }


def repeater_loop(
    url: str,
    *,
    n: int = 8,
    method: str = "GET",
    timeout: float = 20.0,
) -> dict[str, Any]:
    """N Repeater sends of the same in-scope URL (max 15). Does not declare FINDINGS."""
    n = max(1, min(int(n), 15))
    shots: list[dict[str, Any]] = []
    for i in range(n):
        hit = send_http1(url, method=method, timeout=timeout)
        shots.append(
            {
                "i": i,
                "ok": hit.get("ok"),
                "status": hit.get("status"),
                "reason": hit.get("reason"),
            }
        )
        if not hit.get("ok") and hit.get("reason") == "TOOL-ABSENT":
            return {
                "ok": False,
                "reason": "TOOL-ABSENT",
                "source": "burp-mcp",
                "shots": shots,
            }
    statuses = [s.get("status") for s in shots]
    return {
        "ok": True,
        "reason": "repeater-loop",
        "source": "burp-mcp",
        "n": n,
        "url": url,
        "shots": shots,
        "status_set": sorted({x for x in statuses if x is not None}),
    }


def pull_burp(
    *,
    base: str = "",
    api_key: str = "",
    timeout: float = 8.0,
) -> dict[str, Any]:
    api_key = api_key or os.environ.get("BURP_API_KEY") or os.environ.get("burp_api_key") or ""
    base = (base or os.environ.get("BURP_HOST") or "http://127.0.0.1:1337").rstrip("/")
    host = base.split("://", 1)[-1].split("/")[0]
    port_s = host.split(":")[-1] if ":" in host else "1337"
    try:
        port = int(port_s)
    except ValueError:
        port = 1337
    hname = host.split(":")[0]
    if not _port_open(hname, port):
        extra = 9090
        if _port_open("127.0.0.1", extra):
            base = "http://127.0.0.1:9090"
        else:
            return {"ok": False, "source": "burp", "reason": "TOOL-ABSENT", "entries": []}
    headers: dict[str, str] = {}
    if api_key:
        headers["Authorization"] = api_key
        headers["API-KEY"] = api_key
    last = "TOOL-ABSENT"
    for path in _BURP_HISTORY_PATHS:
        urls = [base + path]
        if api_key and path.startswith("/v0.1"):
            urls.append(base + "/" + api_key + path)
        for u in urls:
            code, blob = _http_json(u, headers=headers, timeout=timeout)
            if code == 401 or code == 403:
                return {"ok": False, "source": "burp", "reason": "auth-required", "entries": []}
            entries = _burp_entries(blob)
            if entries:
                return {
                    "ok": True,
                    "source": "burp",
                    "reason": "pulled",
                    "entries": entries,
                    "count": len(entries),
                }
            if code == 200:
                last = "empty-history"
            elif code:
                last = f"http-{code}"
    # Official Burp REST (scan / issue_definitions) — no proxy history on this API.
    if api_key:
        defn = f"{base}/{api_key}/v0.1/knowledge_base/issue_definitions"
        code, blob = _http_json(defn, headers=headers, timeout=timeout)
        n = len(blob) if isinstance(blob, list) else 0
        if code == 200 and n:
            return {
                "ok": True,
                "source": "burp",
                "reason": "rest-live",
                "entries": [],
                "count": 0,
                "issue_definitions": n,
                "history": False,
                "note": "official REST has scan/definitions, not proxy history; use MCP or HAR for eyes",
            }
        if code in (401, 403):
            return {"ok": False, "source": "burp", "reason": "auth-required", "entries": []}
    return {"ok": False, "source": "burp", "reason": last, "entries": []}


def pull_live(
    *,
    engagement: Path | None = None,
    caido_base: str = "http://127.0.0.1:8080",
    burp_base: str = "",
    first: int = 100,
) -> dict[str, Any]:
    """Try Burp MCP history, then Caido GraphQL, then Burp REST. Never prints secrets."""
    caido_token = _secret("CAIDO_TOKEN", engagement)
    burp_key = _secret("BURP_API_KEY", engagement)
    burp_host = _secret("BURP_HOST", engagement) or burp_base
    mcp = pull_burp_mcp(count=first)
    if mcp.get("ok") and mcp.get("entries"):
        return mcp
    if _port_open("127.0.0.1", 8080) or caido_token:
        hit = pull_caido(base=caido_base, token=caido_token, first=first)
        if hit.get("ok") and hit.get("entries"):
            return hit
        caido_miss = hit
    else:
        caido_miss = {"ok": False, "reason": "TOOL-ABSENT", "source": "caido"}
    burp = pull_burp(base=burp_host, api_key=burp_key)
    if burp.get("ok") and burp.get("entries"):
        return burp
    if mcp.get("ok"):
        return mcp
    reason = "auth-required" if (
        caido_miss.get("reason") == "auth-required" or burp.get("reason") == "auth-required"
    ) else "TOOL-ABSENT"
    return {
        "ok": False,
        "reason": reason,
        "source": "none",
        "caido": caido_miss.get("reason"),
        "burp": burp.get("reason"),
        "entries": [],
    }


def _stamp(engagement: Path, extra: dict[str, Any]) -> None:
    engagement = Path(engagement)
    engagement.mkdir(parents=True, exist_ok=True)
    path = engagement / "hunt-state.json"
    state: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except json.JSONDecodeError:
            state = {}
    state["intercept_eyes"] = extra.get("reason") or "TOOL-ABSENT"
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def ingest(
    engagement: Path | str | None,
    source: Any = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> dict[str, Any]:
    """Merge intercept/HAR history into hunt-state. No recon_pass. No exploit."""
    status = proxy_status(host=host, port=port)
    if source is None or source == "":
        live = pull_live(engagement=Path(engagement) if engagement else None)
        if live.get("ok") and live.get("entries"):
            harvested = harvest_surface.harvest(live["entries"])
            out: dict[str, Any] = {
                "ok": True,
                "reason": "pulled",
                "ingested": True,
                "source": live.get("source"),
                "proxy": status,
                "instance_routes": harvested.get("instance_routes") or [],
                "collection_routes": harvested.get("collection_routes") or [],
                "count": live.get("count") or len(live.get("entries") or []),
            }
            if engagement:
                harvest_surface.merge_into_state(Path(engagement), harvested)
                hs = Path(engagement) / "hunt-state.json"
                state: dict[str, Any] = {}
                if hs.is_file():
                    try:
                        loaded = json.loads(hs.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict):
                            state = loaded
                    except json.JSONDecodeError:
                        state = {}
                state["intercept_eyes"] = "pulled:" + str(live.get("source") or "api")
                state["recon_pass_done"] = True
                hs.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
                out["instance_routes"] = state.get("instance_routes") or out["instance_routes"]
            return out
        if engagement:
            _stamp(Path(engagement), {"reason": live.get("reason") or status.get("reason")})
        return {
            **status,
            "ok": False,
            "reason": live.get("reason") or status.get("reason") or "TOOL-ABSENT",
            "ingested": False,
            "instance_routes": [],
            "caido": live.get("caido"),
            "burp": live.get("burp"),
        }
    harvested = harvest_surface.harvest(source)
    out: dict[str, Any] = {
        "ok": True,
        "reason": "ingested",
        "ingested": True,
        "proxy": status,
        "instance_routes": harvested.get("instance_routes") or [],
        "collection_routes": harvested.get("collection_routes") or [],
        "sinks": harvested.get("sinks") or [],
        "leaks": harvested.get("leaks") or [],
    }
    if engagement:
        harvest_surface.merge_into_state(Path(engagement), harvested)
        hs = Path(engagement) / "hunt-state.json"
        state: dict[str, Any] = {}
        if hs.is_file():
            try:
                loaded = json.loads(hs.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    state = loaded
            except json.JSONDecodeError:
                state = {}
        state["intercept_eyes"] = "ingested"
        state["recon_pass_done"] = True
        hs.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        out["instance_routes"] = state.get("instance_routes") or out["instance_routes"]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Ingest Caido/Burp/HAR intercept history (does not hunt)")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--source", default="", help="HAR / Caido / Burp JSON dump")
    ap.add_argument("--probe-only", action="store_true")
    ap.add_argument("--pull", action="store_true", help="Pull live Caido GraphQL / Burp MCP history")
    ap.add_argument("--send", default="", help="Repeater: send this URL via Burp MCP send_http1_request")
    ap.add_argument("--repeater", default="", help="N Repeater sends of the same URL (default n=8)")
    ap.add_argument("--n", type=int, default=8)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--body", default="")
    args = ap.parse_args(argv)
    if args.repeater:
        result = repeater_loop(args.repeater, n=args.n, method=args.method)
        print(json.dumps(result, indent=2, default=str)[:20000])
        return 0 if result.get("ok") else 1
    if args.send:
        result = send_http1(args.send, method=args.method, body=args.body)
        print(json.dumps(result, indent=2, default=str)[:20000])
        return 0 if result.get("ok") else 1
    if args.probe_only:
        result = proxy_status()
        if args.engagement:
            _stamp(Path(args.engagement), result)
        print(json.dumps(result, indent=2))
        return 0
    if args.pull or not args.source:
        result = ingest(args.engagement or None, None)
        print(json.dumps(result, indent=2, default=str))
        return 0
    result = ingest(args.engagement or None, args.source)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
