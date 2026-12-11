#!/usr/bin/env python3
"""One-pass recon: discover + crawl (+ optional ffuf/graphql) with identity maps.

Callers do not order helpers by hand. Writes hunt-state including per-identity
delta and client-router paths. Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

import archive_hints  # noqa: E402
import auth_crawl  # noqa: E402
import discover_surface  # noqa: E402
import ffuf_recon  # noqa: E402
import guardian_scope  # noqa: E402
import param_mine  # noqa: E402
import sinks  # noqa: E402
from harvest_surface import harvest, paths_from_request_urls  # noqa: E402

HASH_ROUTE = re.compile(r"""#/([A-Za-z0-9_./-]*)""")
PUSH_STATE2 = re.compile(
    r"""history\.(?:pushState|replaceState)\s*\(\s*[^,]+,\s*[^,]+,\s*["']([^"']+)["']""",
    re.I,
)
HASH_ASSIGN = re.compile(r"""location\.hash\s*=\s*["'](#/[^"']+)["']""", re.I)
LIVE_OK = {200, 201, 204}
DEFAULT_HASH_VIEWS = ("#/inbox", "#/app", "#/dashboard", "#/home", "#/settings")


def parse_router_paths(text: str) -> list[str]:
    """Hash and pushState routes that are not required to appear as <a href>."""
    found: list[str] = []

    def add(raw: str) -> None:
        raw = (raw or "").strip()
        if not raw:
            return
        if raw.startswith("#/"):
            path = "/#/" + raw[2:].lstrip("/")
        elif raw.startswith("/#/"):
            path = raw
        elif raw.startswith("/"):
            path = raw.split("?")[0]
        else:
            return
        if path not in found:
            found.append(path)

    for m in HASH_ROUTE.finditer(text or ""):
        add("#/" + m.group(1))
    for m in HASH_ASSIGN.finditer(text or ""):
        add(m.group(1))
    for m in PUSH_STATE2.finditer(text or ""):
        add(m.group(1))
    return found


def router_view_http_path(route: str) -> str:
    """Map #/inbox or /#/inbox to HTTP path /inbox for following the view."""
    raw = (route or "").strip()
    if raw.startswith("/#/"):
        raw = "/" + raw[3:]
    elif raw.startswith("#/"):
        raw = "/" + raw[2:]
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw.split("?")[0] or "/"


def hash_view_api_paths(view_http_path: str, prefixes: list[str]) -> list[str]:
    """Join the last view segment onto observed API prefixes: /secret-box → /api/v2/secret-box."""
    parts = [
        p
        for p in view_http_path.strip("/").split("/")
        if p and not p.startswith("{") and not p.startswith(":") and p not in {"#", ""}
    ]
    name = parts[-1] if parts else ""
    if not name or name in {"#", ""}:
        return []
    out: list[str] = []
    prefs = [p for p in prefixes if str(p).startswith("/")] or ["/api", "/api/v1", "/api/v2", "/rest"]
    for pref in prefs:
        pref_n = "/" + str(pref).lstrip("/")
        pref_n = pref_n.rstrip("/") or "/"
        if pref_n in {"/", "/ws", "/sse"}:
            continue
        cand = pref_n + "/" + name
        if cand not in out:
            out.append(cand)
    return out


def follow_router_views(
    base: str,
    router_paths: list[str],
    headers: dict[str, str],
    prefixes: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch the view path; if it 404s, probe {api-prefix}/{view-name} as the SPA API."""
    xhr: list[dict[str, Any]] = []
    origin = base.rstrip("/")
    for route in router_paths:
        view = router_view_http_path(route)
        if view in {"/", ""}:
            continue
        views = [view]
        parent = re.sub(r"/\{[^}/]+\}", "", view)
        parent = re.sub(r"/:[A-Za-z_][A-Za-z0-9_]*", "", parent).rstrip("/") or "/"
        if parent not in views:
            views.append(parent)
        live_view = False
        for v in views:
            rec = discover_surface._fetch(origin + v, headers)
            st = int(rec.get("status") or 0)
            xhr.append(
                {
                    "method": "GET",
                    "url": origin + v,
                    "status": rec.get("status"),
                    "body": rec.get("body") or "",
                }
            )
            if st in {200, 201, 204, 401, 403}:
                live_view = True
            for nxt in auth_crawl.extract_paths(rec.get("body") or "", origin):
                rec2 = discover_surface._fetch(origin + nxt, headers)
                xhr.append(
                    {
                        "method": "GET",
                        "url": origin + nxt,
                        "status": rec2.get("status"),
                        "body": rec2.get("body") or "",
                    }
                )
        if not live_view:
            for cand in hash_view_api_paths(view, prefixes or []):
                rec3 = discover_surface._fetch(origin + cand, headers)
                cst = int(rec3.get("status") or 0)
                if cst in {200, 201, 204, 401, 403}:
                    xhr.append(
                        {
                            "method": "GET",
                            "url": origin + cand,
                            "status": rec3.get("status"),
                            "body": rec3.get("body") or "",
                        }
                    )
    return harvest(xhr)


def probe_non_get(
    base: str,
    prefixes: list[str],
    words: list[str],
    headers: dict[str, str],
) -> list[dict[str, Any]]:
    """GET 404/405 but POST/PUT live."""
    hits: list[dict[str, Any]] = []
    origin = base.rstrip("/")
    for pref in prefixes:
        pref_n = "/" + str(pref).lstrip("/")
        pref_n = pref_n.rstrip("/") or "/"
        for w in words:
            path = pref_n + "/" + str(w).lstrip("/")
            got = discover_surface._fetch(origin + path, headers)
            gst = int(got.get("status") or 0)
            if gst in {200, 201, 204, 401, 403}:
                continue
            if gst not in {404, 405, 501, 0}:
                continue
            for method in ("POST", "PUT"):
                posted = auth_crawl._request(
                    origin + path,
                    {**headers, "Content-Type": "application/json"},
                    method=method,
                    data=b"{}",
                )
                pst = int(posted.get("status") or 0)
                if pst in {200, 201, 204, 401, 403, 415, 422}:
                    hits.append(
                        {
                            "path": path,
                            "status": pst,
                            "method": method,
                            "get_status": gst,
                        }
                    )
                    break
    return hits


def capture_runtime_surface(
    base: str,
    *,
    hash_routes: list[str] | None = None,
    scroll: bool = False,
    click: bool = False,
    shadows: bool = False,
    cookie: str = "",
    timeout_ms: int = 8000,
) -> dict[str, Any]:
    """Optional Playwright: hash/scroll/click/open-shadow then xhr/fetch + shadow HTML."""
    hash_routes = list(hash_routes or [])
    # Default-on: still load the app and capture XHR even without hash/scroll/click/shadow signals.
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception as exc:
        return {"ok": False, "reason": f"TOOL-ABSENT:{exc}", "urls": [], "shadow_html": []}
    captured: list[str] = []
    shadow_html: list[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(ignore_https_errors=True)
            if cookie:
                origin = base.rstrip("/")
                from urllib.parse import urlparse as _up

                host = _up(origin).hostname or "127.0.0.1"
                cookies = []
                for item in cookie.split(";"):
                    if "=" in item:
                        name, val = item.strip().split("=", 1)
                        cookies.append(
                            {"name": name, "value": val, "domain": host, "path": "/"}
                        )
                if cookies:
                    context.add_cookies(cookies)
            page = context.new_page()

            def on_req(req: Any) -> None:
                if req.resource_type in {"xhr", "fetch"}:
                    captured.append(req.url)

            page.on("request", on_req)
            page.goto(base.rstrip("/") + "/", wait_until="domcontentloaded", timeout=timeout_ms)
            if shadows:
                try:
                    got = page.evaluate(
                        """() => {
                          const out = [];
                          const walk = (root) => {
                            for (const n of root.querySelectorAll('*')) {
                              if (n.shadowRoot) {
                                out.push(n.shadowRoot.innerHTML || '');
                                walk(n.shadowRoot);
                              }
                            }
                          };
                          walk(document);
                          return out;
                        }"""
                    )
                    if isinstance(got, list):
                        shadow_html.extend(str(x) for x in got if x)
                except Exception:
                    pass
            for h in hash_routes[:8]:
                frag = str(h)
                if not frag.startswith("#"):
                    frag = "#/" + frag.lstrip("/")
                page.evaluate("(f) => { location.hash = f; }", frag)
                page.wait_for_timeout(400)
            if scroll:
                page.evaluate(
                    "() => { window.scrollTo(0, document.body.scrollHeight || 2000); "
                    "window.dispatchEvent(new Event('scroll')); }"
                )
                page.wait_for_timeout(500)
            if click:
                page.evaluate(
                    """() => {
                      const els = Array.from(document.querySelectorAll(
                        'button, [role=button], [onclick]'
                      )).slice(0, 3);
                      for (const e of els) { try { e.click(); } catch (err) {} }
                    }"""
                )
                page.wait_for_timeout(500)
            browser.close()
        return {"ok": True, "reason": "", "urls": captured, "shadow_html": shadow_html}
    except Exception as exc:
        return {"ok": False, "reason": f"TOOL-ABSENT:{exc}", "urls": [], "shadow_html": []}


def capture_hash_view_requests(
    base: str,
    hash_routes: list[str],
    *,
    cookie: str = "",
    timeout_ms: int = 8000,
) -> dict[str, Any]:
    """Optional Playwright: hash navigation then captured xhr/fetch URLs."""
    return capture_runtime_surface(
        base, hash_routes=hash_routes, cookie=cookie, timeout_ms=timeout_ms
    )


def read_sse_first_frame(url: str, headers: dict[str, str], timeout: float = 4.0) -> str:
    hdrs = dict(headers)
    hdrs.setdefault("Accept", "text/event-stream")
    rec = discover_surface._fetch(url, hdrs, timeout=timeout)
    return rec.get("body") or ""


def read_ws_first_frame(url: str, headers: dict[str, str] | None = None, timeout: float = 4.0) -> str:
    import base64
    import os
    import socket
    from urllib.parse import urlparse as _up

    raw = url.replace("http://", "ws://").replace("https://", "wss://")
    p = _up(raw)
    host = p.hostname or "127.0.0.1"
    port = p.port or (443 if p.scheme == "wss" else 80)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if headers and headers.get("Cookie"):
        lines.append("Cookie: " + headers["Cookie"])
    blob = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(blob)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        rest = buf.split(b"\r\n\r\n", 1)[-1]
        if not rest:
            rest = sock.recv(4096)
    finally:
        sock.close()
    if rest and len(rest) >= 2 and (rest[0] & 0x0F) == 1:
        ln = rest[1] & 0x7F
        off = 2
        if ln == 126:
            ln = int.from_bytes(rest[2:4], "big")
            off = 4
        elif ln == 127:
            ln = int.from_bytes(rest[2:10], "big")
            off = 10
        payload = rest[off : off + ln]
        return payload.decode("utf-8", errors="replace")
    return rest.decode("utf-8", errors="replace")


def probe_js_methods(
    base: str,
    specs: list[dict[str, str]],
    headers: dict[str, str],
) -> list[dict[str, Any]]:
    """GET-dead PATCH/PUT/DELETE with JSON body from JS — not POST `{}`."""
    hits: list[dict[str, Any]] = []
    origin = base.rstrip("/")
    seen: set[str] = set()
    for spec in specs:
        path = str(spec.get("path") or "")
        method = str(spec.get("method") or "PATCH").upper()
        if not path.startswith("/") or method not in {"PATCH", "PUT", "DELETE"}:
            continue
        key = f"{method}:{path}"
        if key in seen:
            continue
        seen.add(key)
        got = discover_surface._fetch(origin + path, headers)
        gst = int(got.get("status") or 0)
        if gst in {200, 201, 204, 401, 403}:
            continue
        if gst not in {404, 405, 501, 0}:
            continue
        payload = b'{"x":1}' if spec.get("body") == "json" or method == "PATCH" else b"{}"
        posted = auth_crawl._request(
            origin + path,
            {**headers, "Content-Type": "application/json"},
            method=method,
            data=payload,
        )
        pst = int(posted.get("status") or 0)
        if pst in {200, 201, 204, 401, 403, 415, 422}:
            hits.append(
                {
                    "path": path,
                    "status": pst,
                    "method": method,
                    "get_status": gst,
                    "source": "js-method",
                }
            )
    return hits


def _paths_from_crawl(result: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for p in result.get("collection_routes") or []:
        out.add(str(p).split("?")[0])
    for item in result.get("instance_routes") or []:
        if isinstance(item, dict):
            out.add(str(item.get("path") or "").split("?")[0])
        else:
            out.add(str(item).split("?")[0])
    return {p for p in out if p.startswith("/")}


def identity_delta(maps: dict[str, set[str]]) -> dict[str, list[str]]:
    unauth = set(maps.get("unauth") or [])
    a = set(maps.get("a") or [])
    b = set(maps.get("b") or [])
    return {
        "only_unauth": sorted(unauth - a - b),
        "only_a": sorted(a - unauth - b),
        "only_b": sorted(b - unauth - a),
        "a_not_b": sorted((a - b) if b else []),
        "b_not_a": sorted((b - a) if b else []),
        "shared_a_b": sorted(a & b) if b else [],
    }


def _one_identity(
    base: str,
    *,
    cookie: str = "",
    bearer: str = "",
    max_pages: int = 20,
) -> dict[str, Any]:
    discovered = discover_surface.discover(base, cookie=cookie, bearer=bearer)
    crawled = auth_crawl.crawl(
        base, cookie=cookie, bearer=bearer, max_pages=max_pages
    )
    router: list[str] = []
    hdrs = {"User-Agent": "verumx8-recon-pass"}
    if cookie:
        hdrs["Cookie"] = cookie
    if bearer:
        hdrs["Authorization"] = f"Bearer {bearer}"
    home = discover_surface._fetch(base.rstrip("/") + "/", hdrs)
    home_body = home.get("body") or ""
    router.extend(parse_router_paths(home_body))
    router.extend(discover_surface.parse_spa_path_configs(home_body))
    router.extend(discover_surface.parse_location_hops(home_body))
    router.extend(discover_surface.parse_router_nav_paths(home_body))
    gql_ops: list[dict[str, Any]] = list(discovered.get("gql_ops") or [])
    gql_ops.extend(discover_surface.parse_gql_documents(home_body))
    for js in (discovered.get("js_urls") or [])[:8]:
        rec = discover_surface._fetch(js, {"User-Agent": "verumx8-recon-pass"})
        js_body = rec.get("body") or ""
        router.extend(parse_router_paths(js_body))
        router.extend(discover_surface.parse_spa_path_configs(js_body))
        router.extend(discover_surface.parse_location_hops(js_body))
        router.extend(discover_surface.parse_router_nav_paths(js_body))
        gql_ops.extend(discover_surface.parse_gql_documents(js_body))
    # unique router
    uniq_r: list[str] = []
    for r in router:
        if r not in uniq_r:
            uniq_r.append(r)
    uniq_gql: list[dict[str, Any]] = []
    seen_g: set[str] = set()
    for op in gql_ops:
        n = str(op.get("name") or "")
        if n and n not in seen_g:
            seen_g.add(n)
            uniq_gql.append(op)
    candidates = _paths_from_crawl(crawled)
    for p in discovered.get("hinted_paths") or []:
        if str(p).startswith("/"):
            candidates.add(str(p).split("?")[0])
    paths: set[str] = set()
    for p in list(candidates)[:40]:
        if p in {"/", ""}:
            continue
        rec = discover_surface._fetch(base.rstrip("/") + p, hdrs)
        if int(rec.get("status") or 0) in LIVE_OK:
            paths.add(p)
    return {
        "discover": discovered,
        "crawl": crawled,
        "paths": paths,
        "router_paths": uniq_r,
        "owned_ids": crawled.get("owned_ids") or {},
        "instance_routes": crawled.get("instance_routes") or [],
        "collection_routes": crawled.get("collection_routes") or [],
        "leaks": crawled.get("leaks") or [],
        "ws_hints": list(discovered.get("ws_hints") or []),
        "gql_ops": uniq_gql,
        "hinted_paths": list(discovered.get("hinted_paths") or []),
        "sinks": list(discovered.get("sinks") or []),
        "mass_keys": list(discovered.get("mass_keys") or []),
        "batch_routes": list(discovered.get("batch_routes") or []),
        "joints": list(discovered.get("joints") or []),
        "upload_routes": list(discovered.get("upload_routes") or []),
        "oob_routes": list(discovered.get("oob_routes") or []),
    }


def recon_pass(
    base: str,
    *,
    cookie_a: str = "",
    cookie_b: str = "",
    bearer_a: str = "",
    bearer_b: str = "",
    skip_ffuf: bool = False,
    max_pages: int = 20,
    wordlist: Path | None = None,
    engine: str = "fallback",
) -> dict[str, Any]:
    """Unauth + actor A (+ optional B) in one call. Authenticated fuzz runs
    unless skip_ffuf. Tests pass a tiny wordlist so discovery stays bounded."""
    identities: dict[str, dict[str, Any]] = {}
    identities["unauth"] = _one_identity(base, max_pages=max_pages)
    if cookie_a or bearer_a:
        identities["a"] = _one_identity(
            base, cookie=cookie_a, bearer=bearer_a, max_pages=max_pages
        )
    if cookie_b or bearer_b:
        identities["b"] = _one_identity(
            base, cookie=cookie_b, bearer=bearer_b, max_pages=max_pages
        )

    path_sets = {k: set(v.get("paths") or []) for k, v in identities.items()}
    delta = identity_delta(path_sets)
    router: list[str] = []
    for v in identities.values():
        for r in v.get("router_paths") or []:
            if r not in router:
                router.append(r)

    # Union for scheduler
    collection: list[str] = []
    instances: list[dict[str, Any]] = []
    leaks: list[dict[str, Any]] = []
    owned: dict[str, list[str]] = {}
    live_prefixes: list[str] = []
    gql_ops: list[dict[str, Any]] = []
    seen_gql: set[str] = set()
    sink_rows: list[dict[str, Any]] = []
    mass_keys: list[dict[str, Any]] = []
    batch_routes: list[str] = []
    joints: list[str] = []
    upload_routes: list[str] = []
    oob_routes: list[Any] = []
    for ident, blob in identities.items():
        for p in blob.get("collection_routes") or []:
            if p not in collection:
                collection.append(p)
        for p in blob.get("hinted_paths") or []:
            if p not in collection and str(p).startswith("/"):
                collection.append(p)
        for s in blob.get("sinks") or []:
            if s not in sink_rows:
                sink_rows.append(s)
        for mk in blob.get("mass_keys") or []:
            if mk not in mass_keys:
                mass_keys.append(mk)
        for br in blob.get("batch_routes") or []:
            if br not in batch_routes:
                batch_routes.append(br)
        for j in blob.get("joints") or []:
            if j not in joints:
                joints.append(j)
        for ur in blob.get("upload_routes") or []:
            if ur not in upload_routes:
                upload_routes.append(ur)
        for ob in blob.get("oob_routes") or []:
            if ob not in oob_routes:
                oob_routes.append(ob)
        for op in blob.get("gql_ops") or []:
            n = str(op.get("name") or "")
            if n and n not in seen_gql:
                seen_gql.add(n)
                gql_ops.append(op)
        for inst in blob.get("instance_routes") or []:
            if isinstance(inst, dict):
                rec = dict(inst)
                rec["identity"] = ident
                instances.append(rec)
        for leak in blob.get("leaks") or []:
            if isinstance(leak, dict):
                rec = dict(leak)
                rec["identity"] = ident
                leaks.append(rec)
        for k, vs in (blob.get("owned_ids") or {}).items():
            owned.setdefault(k, [])
            for x in vs:
                if x not in owned[k]:
                    owned[k].append(x)
        for p in (blob.get("discover") or {}).get("live_prefixes") or []:
            if p not in live_prefixes:
                live_prefixes.append(p)

    maps_serial = {
        k: {
            "paths": sorted(path_sets.get(k) or []),
            "owned_ids": v.get("owned_ids") or {},
        }
        for k, v in identities.items()
    }

    hdrs_a = {"User-Agent": "verumx8-recon-pass"}
    if cookie_a:
        hdrs_a["Cookie"] = cookie_a
    if bearer_a:
        hdrs_a["Authorization"] = f"Bearer {bearer_a}"

    followed = follow_router_views(
        base,
        router,
        hdrs_a if (cookie_a or bearer_a) else {"User-Agent": "verumx8-recon-pass"},
        prefixes=live_prefixes,
    )
    for p in followed.get("collection_routes") or []:
        if p not in collection:
            collection.append(p)
    for inst in followed.get("instance_routes") or []:
        if isinstance(inst, dict):
            rec = dict(inst)
            rec["source"] = rec.get("source") or "router-view"
            instances.append(rec)
    for leak in followed.get("leaks") or []:
        leaks.append(leak)

    ws_sse: list[str] = []
    for blob in identities.values():
        for w in blob.get("ws_hints") or []:
            if w not in ws_sse:
                ws_sse.append(w)

    ffuf_hits: list[dict[str, Any]] = []
    non_get: list[dict[str, Any]] = []
    fuzzed_prefixes: list[str] = []
    prefixes = [p for p in live_prefixes if str(p).startswith("/api") or str(p).startswith("/rest")]
    if not prefixes:
        prefixes = ["/api/v2", "/api"]
    if not skip_ffuf:
        fuzz = ffuf_recon.recon(
            base,
            prefixes[:4],
            cookie=cookie_a,
            bearer=bearer_a,
            engine=engine,
            wordlist=wordlist,
            recurse=False,
            auto_calibrate=False,
            threads=10,
            rate=0,
        )
        ffuf_hits = list(fuzz.get("hits") or [])
        fuzzed_prefixes = list(fuzz.get("prefixes") or [])
        wl_path = wordlist or ffuf_recon.default_wordlist()
        words = ffuf_recon.load_words(wl_path)
        if wordlist:
            non_get = probe_non_get(base, prefixes[:4], words, hdrs_a)
        else:
            # Default list is large: POST/PUT only paths ffuf already saw as GET 404/405/501.
            seen_retry: set[str] = set()
            for h in ffuf_hits:
                st = int(h.get("status") or 0)
                path = str(h.get("path") or "")
                if st not in {404, 405, 501} or not path or path in seen_retry:
                    continue
                seen_retry.add(path)
                pref = "/" + "/".join([p for p in path.split("/") if p][:2])
                word = path.rstrip("/").split("/")[-1]
                non_get.extend(probe_non_get(base, [pref], [word], hdrs_a))
        for hit in non_get:
            ffuf_hits.append(hit)

    js_method_specs: list[dict[str, str]] = []
    home_js_early = discover_surface._fetch(base.rstrip("/") + "/", hdrs_a)
    js_method_specs.extend(
        discover_surface.parse_js_fetch_methods(home_js_early.get("body") or "")
    )
    for ident_blob in identities.values():
        for js_url in (ident_blob.get("discover") or {}).get("js_urls") or []:
            recm = discover_surface._fetch(str(js_url), hdrs_a)
            js_method_specs.extend(
                discover_surface.parse_js_fetch_methods(recm.get("body") or "")
            )
    method_hits = probe_js_methods(base, js_method_specs, hdrs_a)
    for hit in method_hits:
        non_get.append(hit)
        ffuf_hits.append(hit)
        p = str(hit.get("path") or "")
        if p and p not in collection:
            collection.append(p)

    hash_routes = [
        r
        for r in router
        if "#" in str(r) or str(r).startswith("/#")
    ]
    js_blob = home_js_early.get("body") or ""
    for ident_blob in identities.values():
        for js_url in (ident_blob.get("discover") or {}).get("js_urls") or []:
            recm = discover_surface._fetch(str(js_url), hdrs_a)
            js_blob += recm.get("body") or ""
    for mk in sinks.mass_from_text(js_blob):
        if mk not in mass_keys:
            mass_keys.append(mk)
    for br in sinks.batch_from_text(js_blob):
        if br not in batch_routes:
            batch_routes.append(br)
    for ur in sinks.upload_from_text(js_blob):
        if ur not in upload_routes:
            upload_routes.append(ur)
    for ob in sinks.oob_from_text(js_blob):
        if ob not in oob_routes:
            oob_routes.append(ob)
    sinks.merge_into({"sinks": sink_rows}, sinks.from_text(js_blob))
    low_js = js_blob.lower()
    if any(n in low_js for n in ("invite", "invitation", "magic-link", "referral")):
        if "invite" not in joints:
            joints.append("invite")
    needs_hash_nav = bool(hash_routes) or ("hashchange" in js_blob) or (
        "location.hash" in js_blob
    )
    if needs_hash_nav:
        for d in DEFAULT_HASH_VIEWS:
            if d not in hash_routes:
                hash_routes.append(d)
    needs_shadow = ("attachShadow" in js_blob) or ("shadowRoot" in js_blob)
    needs_scroll = ("IntersectionObserver" in js_blob) or (
        "addEventListener('scroll'" in js_blob
    ) or ('addEventListener("scroll"' in js_blob)
    needs_click = bool(
        re.search(
            r"<button\b|role\s*=\s*[\"']button|addEventListener\(\s*['\"]click['\"]",
            js_blob,
            re.I,
        )
    )
    for p in discover_surface.parse_shadow_innerhtml_literals(js_blob):
        if p not in collection:
            collection.append(p)
    hash_cap = capture_runtime_surface(
        base,
        hash_routes=hash_routes,
        scroll=needs_scroll,
        click=needs_click,
        shadows=needs_shadow,
        cookie=cookie_a,
        timeout_ms=8000,
    )
    hash_paths = paths_from_request_urls(list(hash_cap.get("urls") or []))
    for p in hash_paths:
        if p not in collection:
            collection.append(p)
    for markup in hash_cap.get("shadow_html") or []:
        for p in discover_surface.parse_open_shadow_markup(str(markup)):
            if p not in collection:
                collection.append(p)

    ws_frame_paths: list[str] = []
    for w in ws_sse[:6]:
        url = str(w)
        if "://" not in url:
            url = base.rstrip("/") + (url if url.startswith("/") else "/" + url)
        try:
            if url.startswith("ws"):
                frame = read_ws_first_frame(url, hdrs_a)
            else:
                frame = read_sse_first_frame(url, hdrs_a)
        except Exception:
            frame = ""
        parsed = discover_surface.parse_ws_sse_frame(frame)
        for p in parsed.get("paths") or []:
            if p not in ws_frame_paths:
                ws_frame_paths.append(p)
            if p not in collection:
                collection.append(p)
        for op in parsed.get("ops") or []:
            n = str(op.get("name") or "")
            if n and n not in seen_gql:
                seen_gql.add(n)
                gql_ops.append(op)

    graphql_url = ""
    gql_live = any("graphql" in str(p).lower() for p in live_prefixes + collection)
    if gql_live:
        import graphql_recon  # noqa: WPS433

        graphql_url = base.rstrip("/") + "/graphql"
        extra = graphql_recon.recon(graphql_url, cookie=cookie_a, bearer=bearer_a)
        for op in extra.get("operations") or []:
            n = str(op.get("name") or "")
            if n and n not in seen_gql:
                seen_gql.add(n)
                gql_ops.append(op)
        if "/graphql" not in fuzzed_prefixes:
            fuzzed_prefixes.append("/graphql")
    elif gql_ops and "/graphql" not in fuzzed_prefixes:
        fuzzed_prefixes.append("/graphql")

    js_keys: list[str] = []
    home_js = discover_surface._fetch(base.rstrip("/") + "/", hdrs_a)
    js_keys.extend(param_mine.json_keys_from_js(home_js.get("body") or ""))
    post_paths_extra = auth_crawl.extract_paths(home_js.get("body") or "", base)
    for ident_blob in identities.values():
        for js_url in (ident_blob.get("discover") or {}).get("js_urls") or []:
            rec = discover_surface._fetch(str(js_url), hdrs_a)
            js_keys.extend(param_mine.json_keys_from_js(rec.get("body") or ""))
    # unique keys
    seen_k: set[str] = set()
    uniq_keys: list[str] = []
    for k in js_keys:
        if k not in seen_k:
            seen_k.add(k)
            uniq_keys.append(k)

    required_body: dict[str, list[dict[str, Any]]] = {}
    post_paths = list(collection)[:20] + list(post_paths_extra)
    for inst in instances:
        if isinstance(inst, dict) and inst.get("path"):
            post_paths.append(str(inst["path"]))
    for rp in router:
        view = router_view_http_path(rp)
        post_paths.extend(hash_view_api_paths(view, live_prefixes))
    seen_p: set[str] = set()
    if uniq_keys:
        for path in post_paths:
            if not str(path).startswith("/") or path in seen_p:
                continue
            seen_p.add(path)
            mined = param_mine.mine_required_json_keys(
                base.rstrip("/") + path, uniq_keys, headers=hdrs_a
            )
            if mined:
                required_body[path] = mined

    return {
        "base": base.rstrip("/"),
        "identity_maps": maps_serial,
        "identity_delta": delta,
        "router_paths": router,
        "router_view_routes": followed.get("instance_routes") or [],
        "collection_routes": collection,
        "instance_routes": instances,
        "leaks": leaks,
        "owned_ids": owned,
        "live_prefixes": live_prefixes,
        "ffuf_hits": ffuf_hits,
        "non_get_hits": non_get,
        "ws_sse_urls": ws_sse,
        "ws_frame_paths": ws_frame_paths,
        "playwright_hash": hash_cap.get("reason") or ("ok" if hash_cap.get("ok") else ""),
        "fuzzed_prefixes": fuzzed_prefixes,
        "coverage_derived": derive_coverage(
            collection=collection,
            instances=instances,
            ffuf_hits=ffuf_hits,
            live_prefixes=live_prefixes,
            fuzzed_prefixes=fuzzed_prefixes,
            router_paths=router,
            followed_instance_paths=[
                str(i.get("path"))
                for i in instances
                if isinstance(i, dict) and i.get("source") == "router-view"
            ],
            ws_sse=ws_sse,
        ),
        "required_body": required_body,
        "graphql_ops": gql_ops,
        "graphql_url": graphql_url,
        "graphql_done": bool(gql_ops or gql_live),
        "recon_pass_done": True,
        "skip_ffuf": skip_ffuf,
        "sinks": sink_rows,
        "mass_keys": mass_keys,
        "batch_routes": batch_routes,
        "joints": joints,
        "upload_routes": upload_routes,
        "oob_routes": oob_routes,
    }


def derive_coverage(
    *,
    collection: list[str],
    instances: list[Any],
    ffuf_hits: list[dict[str, Any]],
    live_prefixes: list[str],
    fuzzed_prefixes: list[str],
    router_paths: list[str],
    followed_instance_paths: list[str],
    ws_sse: list[str],
) -> dict[str, Any]:
    mapped: set[str] = {str(p) for p in collection if p}
    for inst in instances:
        if isinstance(inst, dict) and inst.get("path"):
            mapped.add(str(inst["path"]))
    for h in ffuf_hits:
        if h.get("path"):
            mapped.add(str(h["path"]))
    unknown: list[str] = []
    fuzzed = {str(x).rstrip("/") or "/" for x in fuzzed_prefixes}
    for pref in live_prefixes:
        key = str(pref).rstrip("/") or "/"
        if key in {"/", ""}:
            continue
        if key not in fuzzed:
            unknown.append(f"unfuzzed:{pref}")
    followed = {str(x) for x in followed_instance_paths}
    for rp in router_paths:
        view = router_view_http_path(rp)
        if view not in mapped and view not in followed:
            unknown.append(f"router:{rp}")
    for w in ws_sse:
        unknown.append(f"ws:{w}")
    return {
        "mapped": len(mapped),
        "unknown": len(unknown),
        "unknown_named": unknown,
        "source": "hunt-state",
    }


def merge_into_state(engagement: Path, result: dict[str, Any]) -> dict[str, Any]:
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
    state["recon_pass_done"] = True
    state["identity_maps"] = result.get("identity_maps") or {}
    state["identity_delta"] = result.get("identity_delta") or {}
    state["router_paths"] = result.get("router_paths") or []
    state.setdefault("collection_routes", [])
    state.setdefault("instance_routes", [])
    state.setdefault("leaks", [])
    state.setdefault("owned_ids", {})
    state.setdefault("live_prefixes", [])
    state.setdefault("ffuf_hits", [])
    state.setdefault("non_get_hits", [])
    state["ffuf_done_prefixes"] = list(
        result.get("fuzzed_prefixes") or state.get("ffuf_done_prefixes") or []
    )
    state["coverage_derived"] = result.get("coverage_derived") or {}
    state["ws_sse_urls"] = list(result.get("ws_sse_urls") or [])
    state.setdefault("worldview", {})
    state["worldview"].setdefault("assignments", [])
    state["worldview"].setdefault("touched_by", {})
    state["worldview"].setdefault("parked_429", [])
    state["ws_frame_paths"] = list(result.get("ws_frame_paths") or [])
    if result.get("playwright_hash"):
        state["playwright_hash"] = result.get("playwright_hash")
    if result.get("graphql_ops") or result.get("graphql_done"):
        state["graphql_done"] = True
    if result.get("graphql_url"):
        state["graphql_url"] = result.get("graphql_url")
    state.setdefault("graphql_ops", [])
    have_gql = {str(o.get("name")) for o in state["graphql_ops"] if isinstance(o, dict)}
    for op in result.get("graphql_ops") or []:
        n = str(op.get("name") or "")
        if n and n not in have_gql:
            state["graphql_ops"].append(op)
            have_gql.add(n)
    state.setdefault("params_by_route", {})
    for route, hits in (result.get("required_body") or {}).items():
        state["params_by_route"].setdefault(route, [])
        have = {
            (h.get("param"), h.get("method"), h.get("channel"))
            for h in state["params_by_route"][route]
            if isinstance(h, dict)
        }
        for h in hits:
            key = (h.get("param"), h.get("method"), h.get("channel"))
            if key not in have:
                rec = dict(h)
                rec["channel"] = rec.get("channel") or "json-required"
                state["params_by_route"][route].append(rec)
                have.add(key)
    sinks.merge_into(state, result.get("sinks"))
    state.setdefault("mass_keys", [])
    have_m = {(str(x.get("route")), str(x.get("param"))) for x in state["mass_keys"] if isinstance(x, dict)}
    for mk in result.get("mass_keys") or []:
        if isinstance(mk, dict) and (str(mk.get("route")), str(mk.get("param"))) not in have_m:
            state["mass_keys"].append(mk)
            have_m.add((str(mk.get("route")), str(mk.get("param"))))
    state.setdefault("batch_routes", [])
    for br in result.get("batch_routes") or []:
        if br not in state["batch_routes"]:
            state["batch_routes"].append(br)
    state.setdefault("joints", [])
    for j in result.get("joints") or []:
        if j not in state["joints"]:
            state["joints"].append(j)
    state.setdefault("upload_routes", [])
    for ur in result.get("upload_routes") or []:
        if ur not in state["upload_routes"]:
            state["upload_routes"].append(ur)
    state.setdefault("oob_routes", [])
    for ob in result.get("oob_routes") or []:
        if ob not in state["oob_routes"]:
            state["oob_routes"].append(ob)
    origin = str(result.get("base") or state.get("base") or "")
    if origin:
        state["base"] = origin
        host = ""
        if "://" in origin:
            from urllib.parse import urlparse as _up

            host = (_up(origin).hostname or "").lower()
        if host and host not in {"localhost", "127.0.0.1", "::1"}:
            try:
                hinted = archive_hints.collect(origin)
                state["archive_hints"] = hinted.get("reason") or "TOOL-ABSENT"
                if hinted.get("ok"):
                    for p in hinted.get("paths") or []:
                        p = str(p)
                        if p.startswith("/") and p not in state["collection_routes"]:
                            state["collection_routes"].append(p)
            except Exception:
                state.setdefault("archive_hints", "TOOL-ABSENT")
        else:
            state.setdefault("archive_hints", "TOOL-ABSENT")
    for p in result.get("collection_routes") or []:
        if p not in state["collection_routes"]:
            state["collection_routes"].append(p)
    have = {
        f"{x.get('method')} {x.get('path')}"
        for x in state["instance_routes"]
        if isinstance(x, dict)
    }
    for inst in result.get("instance_routes") or []:
        if not isinstance(inst, dict):
            continue
        key = f"{inst.get('method')} {inst.get('path')}"
        if key not in have:
            state["instance_routes"].append(inst)
            have.add(key)
    for leak in result.get("leaks") or []:
        if leak not in state["leaks"]:
            state["leaks"].append(leak)
    for k, vs in (result.get("owned_ids") or {}).items():
        state["owned_ids"].setdefault(k, [])
        for x in vs:
            if x not in state["owned_ids"][k]:
                state["owned_ids"][k].append(x)
    for p in result.get("live_prefixes") or []:
        if p not in state["live_prefixes"]:
            state["live_prefixes"].append(p)
    have_f = {
        (str(h.get("method") or "GET").upper(), str(h.get("path")))
        for h in state["ffuf_hits"]
        if isinstance(h, dict)
    }
    for hit in list(result.get("ffuf_hits") or []) + list(result.get("non_get_hits") or []):
        p = str(hit.get("path") or "")
        method = str(hit.get("method") or "GET").upper()
        key = (method, p)
        if p and key not in have_f:
            rec = dict(hit)
            rec["method"] = method
            state["ffuf_hits"].append(rec)
            have_f.add(key)
            if p not in state["collection_routes"]:
                state["collection_routes"].append(p)
    for hit in result.get("non_get_hits") or []:
        if hit not in state["non_get_hits"]:
            state["non_get_hits"].append(hit)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    try:
        from debrief_wave import _write_coverage_md

        _write_coverage_md(engagement, state)
    except Exception:
        pass
    return state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="One-pass recon into hunt-state")
    ap.add_argument("--base", required=True)
    ap.add_argument("--cookie-a", default="")
    ap.add_argument("--cookie-b", default="")
    ap.add_argument("--bearer-a", default="")
    ap.add_argument("--bearer-b", default="")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--skip-ffuf", action="store_true")
    ap.add_argument("--wordlist", default="")
    ap.add_argument("--engine", default="fallback")
    args = ap.parse_args(argv)
    if args.engagement:
        with guardian_scope.using_engagement(args.engagement):
            result = recon_pass(
                args.base,
                cookie_a=args.cookie_a,
                cookie_b=args.cookie_b,
                bearer_a=args.bearer_a,
                bearer_b=args.bearer_b,
                skip_ffuf=bool(args.skip_ffuf),
                wordlist=Path(args.wordlist) if args.wordlist else None,
                engine=args.engine,
            )
        merge_into_state(Path(args.engagement), result)
    else:
        result = recon_pass(
            args.base,
            cookie_a=args.cookie_a,
            cookie_b=args.cookie_b,
            bearer_a=args.bearer_a,
            bearer_b=args.bearer_b,
            skip_ffuf=bool(args.skip_ffuf),
            wordlist=Path(args.wordlist) if args.wordlist else None,
            engine=args.engine,
        )
    print(json.dumps(result, indent=2, default=list))
    return 0


if __name__ == "__main__":
    sys.exit(main())
