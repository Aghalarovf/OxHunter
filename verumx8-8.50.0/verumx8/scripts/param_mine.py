#!/usr/bin/env python3
"""Parameter mining on live routes: JS names + common params, differential vs baseline.

Any target. Records reflecting/changing params into hunt-state. Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

COMMON = (
    "id",
    "user_id",
    "userId",
    "account_id",
    "order_id",
    "file",
    "path",
    "url",
    "next",
    "redirect",
    "return",
    "callback",
    "dest",
    "host",
    "q",
    "query",
    "search",
    "filter",
    "include",
    "sort",
    "page",
    "token",
    "template",
    "debug",
    "admin",
)
JS_PARAM = re.compile(
    r"""[?&]([A-Za-z_][A-Za-z0-9_]{0,40})=|[\[\{,]\s*["']([A-Za-z_][A-Za-z0-9_]{0,40})["']\s*:""",
)
JSON_BODY_KEY = re.compile(
    r"""(?:["']([A-Za-z_][A-Za-z0-9_]{0,40})["']|[{,]\s*([A-Za-z_][A-Za-z0-9_]{0,40}))\s*:""",
)
CANARY = "vx8canary"
LIVE_POST = {200, 201, 204, 401, 403}
HEADER_CANARIES = ("X-Debug", "X-Original-URL", "X-Forwarded-Host", "X-Custom-Id")


def _request(
    url: str,
    headers: dict[str, str],
    *,
    method: str = "GET",
    data: bytes | None = None,
    timeout: float = 6.0,
) -> dict[str, Any]:
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    if guardian_scope.deny_reason(url, method):
        return {"status": 0, "body": ""}
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        opener = http_choke.build_opener(urllib.request.HTTPSHandler(context=ctx), url=url)
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65536).decode("utf-8", errors="replace")
            out = {"status": int(resp.status), "body": body}
            try:
                import observe

                observe.record_http_once("param_mine", url, method, out["status"], body[:500])
            except Exception:
                pass
            return out
    except urllib.error.HTTPError as exc:
        body = exc.read(65536).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            import observe

            observe.record_http_once("param_mine", url, method, int(exc.code), body[:500])
        except Exception:
            pass
        return {"status": int(exc.code), "body": body}
    except Exception:
        return {"status": 0, "body": ""}


def _get(url: str, headers: dict[str, str], timeout: float = 6.0) -> dict[str, Any]:
    return _request(url, headers, timeout=timeout)


def params_from_js(text: str) -> list[str]:
    found: list[str] = []
    for m in JS_PARAM.finditer(text or ""):
        name = m.group(1) or m.group(2)
        if name and name not in found and name.lower() not in {"function", "return", "window"}:
            found.append(name)
    return found[:80]


def json_keys_from_js(text: str) -> list[str]:
    found: list[str] = []
    skip = {"function", "return", "window", "document", "method", "headers", "body"}
    for m in JSON_BODY_KEY.finditer(text or ""):
        name = m.group(1) or m.group(2)
        if name and name.lower() not in skip and name not in found:
            found.append(name)
    return found[:80]


def mine_required_json_keys(
    url: str,
    params: list[str],
    *,
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Empty {} is not live; {key: canary} is 2xx/401/403 — required body key."""
    headers = dict(headers or {"User-Agent": "verumx8-param-mine"})
    headers["Content-Type"] = "application/json"
    empty = _request(url, headers, method="POST", data=b"{}")
    empty_st = int(empty.get("status") or 0)
    if empty_st in LIVE_POST:
        return []
    hits: list[dict[str, Any]] = []
    for name in params:
        payload = json.dumps({name: CANARY}).encode()
        rec = _request(url, headers, method="POST", data=payload)
        st = int(rec.get("status") or 0)
        if st in LIVE_POST:
            hits.append(
                {
                    "param": name,
                    "method": "POST",
                    "content_type": "application/json",
                    "required_body_key": True,
                    "reflected": CANARY in (rec.get("body") or ""),
                    "status": st,
                    "baseline_status": empty_st,
                }
            )
    return hits


def mine_route(
    url: str,
    params: list[str],
    *,
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    headers = headers or {"User-Agent": "verumx8-param-mine"}
    base = _get(url, headers)
    hits: list[dict[str, Any]] = []
    parsed = urllib.parse.urlsplit(url)
    for name in params:
        q = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        q[name] = CANARY
        probe = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(q), parsed.fragment)
        )
        rec = _get(probe, headers)
        reflected = CANARY in (rec.get("body") or "")
        status_delta = rec.get("status") != base.get("status")
        len_delta = abs(len(rec.get("body") or "") - len(base.get("body") or "")) > 40
        if reflected or status_delta or (len_delta and name.lower() in (rec.get("body") or "").lower()):
            hits.append(
                {
                    "param": name,
                    "method": "GET",
                    "reflected": reflected,
                    "status": rec.get("status"),
                    "baseline_status": base.get("status"),
                }
            )
    return hits


def mine_json_route(
    url: str,
    params: list[str],
    *,
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """POST JSON canary vs empty-object baseline. GET-query mining misses this class."""
    headers = dict(headers or {"User-Agent": "verumx8-param-mine"})
    headers["Content-Type"] = "application/json"
    base = _request(url, headers, method="POST", data=b"{}")
    hits: list[dict[str, Any]] = []
    for name in params:
        payload = json.dumps({name: CANARY}).encode()
        rec = _request(url, headers, method="POST", data=payload)
        reflected = CANARY in (rec.get("body") or "")
        status_delta = rec.get("status") != base.get("status")
        len_delta = abs(len(rec.get("body") or "") - len(base.get("body") or "")) > 20
        if reflected or status_delta or (len_delta and name.lower() in (rec.get("body") or "").lower()):
            hits.append(
                {
                    "param": name,
                    "method": "POST",
                    "content_type": "application/json",
                    "reflected": reflected,
                    "status": rec.get("status"),
                    "baseline_status": base.get("status"),
                }
            )
    return hits


def mine_urlencoded_route(
    url: str,
    params: list[str],
    *,
    method: str = "PUT",
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """PUT/PATCH application/x-www-form-urlencoded — misses GET query and POST JSON."""
    headers = dict(headers or {"User-Agent": "verumx8-param-mine"})
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    base = _request(url, headers, method=method, data=b"")
    hits: list[dict[str, Any]] = []
    for name in params:
        payload = urllib.parse.urlencode({name: CANARY}).encode()
        rec = _request(url, headers, method=method, data=payload)
        reflected = CANARY in (rec.get("body") or "")
        status_delta = rec.get("status") != base.get("status")
        len_delta = abs(len(rec.get("body") or "") - len(base.get("body") or "")) > 20
        if reflected or status_delta or (len_delta and name.lower() in (rec.get("body") or "").lower()):
            hits.append(
                {
                    "param": name,
                    "method": method,
                    "channel": "urlencoded",
                    "content_type": "application/x-www-form-urlencoded",
                    "reflected": reflected,
                    "status": rec.get("status"),
                    "baseline_status": base.get("status"),
                }
            )
    return hits


def mine_header_route(
    url: str,
    header_names: list[str] | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Custom request headers. GET-query and POST-JSON do not send these."""
    headers = dict(headers or {"User-Agent": "verumx8-param-mine"})
    base = _get(url, headers)
    hits: list[dict[str, Any]] = []
    for name in header_names or list(HEADER_CANARIES):
        probe_hdrs = dict(headers)
        probe_hdrs[name] = CANARY
        rec = _get(url, probe_hdrs)
        reflected = CANARY in (rec.get("body") or "")
        status_delta = rec.get("status") != base.get("status")
        if reflected or status_delta:
            hits.append(
                {
                    "param": name,
                    "method": "GET",
                    "channel": "header",
                    "reflected": reflected,
                    "status": rec.get("status"),
                    "baseline_status": base.get("status"),
                }
            )
    return hits


def recon(
    base: str,
    routes: list[str],
    *,
    cookie: str = "",
    bearer: str = "",
    extra_params: list[str] | None = None,
) -> dict[str, Any]:
    headers = {"User-Agent": "verumx8-param-mine"}
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    names = list(COMMON)
    for p in extra_params or []:
        if p not in names:
            names.append(p)
    by_route: dict[str, list[dict[str, Any]]] = {}
    for route in routes[:30]:
        if not route.startswith("/"):
            continue
        url = base.rstrip("/") + route
        found = mine_route(url, names, headers=headers)
        found_json = mine_json_route(url, names, headers=headers)
        found_put = mine_urlencoded_route(url, names, method="PUT", headers=headers)
        found_hdr = mine_header_route(url, headers=headers)
        combined = found + found_json + found_put + found_hdr
        if combined:
            by_route[route] = combined
    return {"base": base.rstrip("/"), "params_by_route": by_route}


def merge_into_state(engagement: Path, result: dict[str, Any]) -> dict[str, Any]:
    engagement = Path(engagement)
    path = engagement / "hunt-state.json"
    state: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except json.JSONDecodeError:
            state = {}
    state.setdefault("params_by_route", {})
    state["param_mine_done"] = True
    for route, hits in (result.get("params_by_route") or {}).items():
        state["params_by_route"].setdefault(route, [])
        have = {
            (h.get("param"), h.get("method"), h.get("channel"))
            for h in state["params_by_route"][route]
            if isinstance(h, dict)
        }
        for h in hits:
            key = (h.get("param"), h.get("method"), h.get("channel"))
            if key not in have:
                state["params_by_route"][route].append(h)
                have.add(key)
    engagement.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mine interesting parameters on live routes")
    ap.add_argument("--base", required=True)
    ap.add_argument("--routes", default="/,/search,/help/search")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--bearer", default="")
    ap.add_argument("--engagement", default="")
    args = ap.parse_args(argv)
    routes = [r.strip() for r in args.routes.split(",") if r.strip()]
    if args.engagement:
        st_path = Path(args.engagement) / "hunt-state.json"
        if st_path.is_file() and args.routes == "/,/search,/help/search":
            try:
                st = json.loads(st_path.read_text(encoding="utf-8"))
                hits = [h.get("path") for h in (st.get("ffuf_hits") or []) if isinstance(h, dict)]
                cols = list(st.get("collection_routes") or [])
                routes = [str(x) for x in (hits + cols) if str(x).startswith("/")][:30] or routes
            except json.JSONDecodeError:
                pass
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    if args.engagement:
        with guardian_scope.using_engagement(args.engagement):
            result = recon(args.base, routes, cookie=args.cookie, bearer=args.bearer)
        merge_into_state(Path(args.engagement), result)
    else:
        result = recon(args.base, routes, cookie=args.cookie, bearer=args.bearer)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
