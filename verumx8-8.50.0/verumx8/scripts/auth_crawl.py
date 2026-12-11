#!/usr/bin/env python3
"""Authenticated same-origin crawl: HTML links + fetch/XHR URLs, then harvest ids.

Playwright is optional (browser-sensor). Fallback is cookie/bearer HTTP which
tests and any host can run. Authorized testing only.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse, urlencode

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

from harvest_surface import harvest, merge_into_state  # noqa: E402
import discover_surface  # noqa: E402

HREF = re.compile(r"""(?:href|src)\s*=\s*["'](/[^"']+)["']""", re.I)
FETCH = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch)|open)\s*\(\s*["'](/[^"']+)["']""",
    re.I,
)
ABS_API = re.compile(r"""["']((?:https?:)?//[^"']+(/api|/rest|/graphql)[^"']*)["']""", re.I)
FORM_TAG = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
FORM_ATTR = re.compile(r"""\b(action|method)\s*=\s*["']([^"']*)["']""", re.I)
INPUT_TAG = re.compile(
    r"""<input\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>""",
    re.I,
)
INPUT_VAL = re.compile(r"""\bvalue\s*=\s*["']([^"']*)["']""", re.I)
CLICK_DATA = re.compile(
    r"""\bdata-(?:url|href|api|endpoint|path)\s*=\s*["'](/[^"']+)["']""",
    re.I,
)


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

    denied = guardian_scope.deny_reason(url, method)
    if denied:
        return {"status": 0, "body": "", "url": url, "error": f"scope-denied:{denied}", "method": method}
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        opener = http_choke.build_opener(urllib.request.HTTPSHandler(context=ctx), url=url)
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(262144).decode("utf-8", errors="replace")
            out = {"status": int(resp.status), "body": body, "url": resp.geturl(), "method": method}
            try:
                import observe

                observe.record_http_once("auth_crawl", url, method, out["status"], body[:500])
            except Exception:
                pass
            return out
    except urllib.error.HTTPError as exc:
        body = exc.read(262144).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            import observe

            observe.record_http_once("auth_crawl", url, method, int(exc.code), body[:500])
        except Exception:
            pass
        return {"status": int(exc.code), "body": body, "url": url, "method": method}
    except Exception as exc:
        return {"status": 0, "body": "", "url": url, "error": str(exc), "method": method}


def _fetch(url: str, headers: dict[str, str], timeout: float = 6.0) -> dict[str, Any]:
    return _request(url, headers, timeout=timeout)


def parse_forms(html: str) -> list[dict[str, Any]]:
    """Extract same-document forms (action/method/fields) for in-app POST navigation."""
    forms: list[dict[str, Any]] = []
    for m in FORM_TAG.finditer(html or ""):
        attrs = m.group(1) or ""
        inner = m.group(2) or ""
        action = ""
        method = "GET"
        for am in FORM_ATTR.finditer(attrs):
            key = am.group(1).lower()
            val = am.group(2).strip()
            if key == "action":
                action = val
            elif key == "method":
                method = val.upper() or "GET"
        if action.startswith("http") or action.startswith("//"):
            continue
        if not action:
            action = ""
        if not action.startswith("/") and action:
            action = "/" + action
        fields: dict[str, str] = {}
        for im in INPUT_TAG.finditer(inner + " " + attrs):
            name = im.group(1)
            vm = INPUT_VAL.search(im.group(0))
            fields[name] = vm.group(1) if vm else "1"
        forms.append({"action": action or "/", "method": method, "fields": fields})
    return forms
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(262144).decode("utf-8", errors="replace")
            return {"status": int(resp.status), "body": body, "url": resp.geturl()}
    except urllib.error.HTTPError as exc:
        body = exc.read(262144).decode("utf-8", errors="replace") if exc.fp else ""
        return {"status": int(exc.code), "body": body, "url": url}
    except Exception as exc:
        return {"status": 0, "body": "", "url": url, "error": str(exc)}


def extract_paths(html: str, origin: str) -> list[str]:
    found: list[str] = []
    host = urlparse(origin).netloc

    def add(raw: str) -> None:
        raw = raw.split("#")[0]
        if raw.startswith("//"):
            raw = "https:" + raw
        if raw.startswith("http"):
            p = urlparse(raw)
            if p.netloc and p.netloc != host:
                return
            path = p.path or "/"
        else:
            path = raw.split("?")[0]
        if path != "/":
            path = path.rstrip("/")
        if not path.startswith("/"):
            return
        if any(path.endswith(ext) for ext in (".css", ".png", ".jpg", ".ico", ".woff2", ".map")):
            return
        if path not in found:
            found.append(path)

    for rx in (HREF, FETCH):
        for m in rx.finditer(html or ""):
            add(m.group(1))
    for m in ABS_API.finditer(html or ""):
        add(m.group(1))
    for p in discover_surface.parse_xhr_open(html or ""):
        add(p)
    for p in discover_surface.parse_location_hops(html or ""):
        add(p)
    for raw in discover_surface.parse_iframe_srcs(html or ""):
        add(raw if raw.startswith("/") or raw.startswith("http") else "/" + raw.lstrip("./"))
    for raw in discover_surface.parse_preload_hrefs(html or ""):
        add(raw if raw.startswith("/") or raw.startswith("http") else "/" + raw.lstrip("./"))
    for p in discover_surface.parse_json_bootstrap(html or ""):
        add(p)
    for p in discover_surface.resolve_base_relative(html or ""):
        add(p)
    for raw in discover_surface.parse_importmap_urls(html or ""):
        add(raw if raw.startswith("/") or raw.startswith("http") else "/" + raw.lstrip("./"))
    for p in discover_surface.parse_js_escape_paths(html or ""):
        add(p)
    for p in discover_surface.parse_new_url_paths(html or ""):
        add(p)
    for p in discover_surface.parse_meta_refresh_paths(html or ""):
        add(p)
    for p in discover_surface.parse_css_paths(html or ""):
        add(p)
    for p in discover_surface.parse_template_literal_paths(html or ""):
        add(p)
    for p in discover_surface.parse_new_request_paths(html or ""):
        add(p)
    for p in discover_surface.parse_router_nav_paths(html or ""):
        add(p)
    for p in discover_surface.parse_entity_hrefs(html or ""):
        add(p)
    for p in discover_surface.parse_send_beacon_paths(html or ""):
        add(p)
    for inner in discover_surface.parse_template_inners(html or ""):
        decoded = html.unescape(inner)
        for p in discover_surface.parse_entity_hrefs(decoded):
            add(p)
        for p in discover_surface.parse_send_beacon_paths(decoded):
            add(p)
    for inner in discover_surface.parse_srcdoc_docs(html or ""):
        for p in discover_surface.parse_entity_hrefs(inner):
            add(p)
        for p in discover_surface.parse_send_beacon_paths(inner):
            add(p)
        for m in re.finditer(
            r"""(?:fetch|axios\.(?:get|post))\s*\(\s*["'](/[^"']+)["']""",
            inner,
            re.I,
        ):
            add(m.group(1))
    for raw in discover_surface.parse_object_embed_urls(html or ""):
        add(raw if raw.startswith("/") or raw.startswith("http") else "/" + raw.lstrip("./"))
    for raw in discover_surface.parse_stylesheet_hrefs(html or ""):
        add(raw if raw.startswith("/") or raw.startswith("http") else "/" + raw.lstrip("./"))
    return found


def parse_click_targets(html: str) -> list[str]:
    """URLs only reachable via click/data-* handlers — not homepage href or form action."""
    found: list[str] = []
    for m in CLICK_DATA.finditer(html or ""):
        path = m.group(1).split("?")[0]
        if path.startswith("/") and path not in found:
            found.append(path)
    for path in discover_surface.parse_location_hops(html or ""):
        if path not in found:
            found.append(path)
    return found


def crawl(
    base: str,
    *,
    cookie: str = "",
    bearer: str = "",
    seeds: list[str] | None = None,
    max_pages: int = 25,
) -> dict[str, Any]:
    base = base.rstrip("/")
    origin = urlparse(base).scheme + "://" + urlparse(base).netloc
    headers = {"User-Agent": "verumx8-auth-crawl"}
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"

    queue = list(seeds or ["/", "/app", "/dashboard", "/home", "/settings"])
    seen: set[str] = set()
    pages: list[str] = []
    xhr: list[dict[str, Any]] = []

    while queue and len(pages) < max_pages:
        path = queue.pop(0)
        if not path.startswith("/"):
            path = "/" + path
        if path in seen:
            continue
        seen.add(path)
        rec = _fetch(base + path, headers)
        pages.append(path)
        body = rec.get("body") or ""
        xhr.append({"method": "GET", "url": base + path, "status": rec.get("status"), "body": body})
        for nxt in extract_paths(body, origin) + parse_click_targets(body):
            if nxt not in seen and nxt not in queue:
                queue.append(nxt)
        for form in parse_forms(body):
            action = form.get("action") or path
            method = str(form.get("method") or "GET").upper()
            fields = form.get("fields") or {}
            if method == "POST":
                payload = urlencode(fields).encode()
                hdrs = dict(headers)
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                posted = _request(base + action, hdrs, method="POST", data=payload)
                xhr.append(
                    {
                        "method": "POST",
                        "url": base + action,
                        "status": posted.get("status"),
                        "body": posted.get("body") or "",
                    }
                )
                pbody = posted.get("body") or ""
                for nxt in extract_paths(pbody, origin):
                    if nxt not in seen and nxt not in queue:
                        queue.append(nxt)
            elif action not in seen and action not in queue:
                queue.append(action)

    harvested = harvest(xhr)
    return {
        "base": base,
        "pages": pages,
        "xhr_count": len(xhr),
        "instance_routes": harvested.get("instance_routes") or [],
        "collection_routes": harvested.get("collection_routes") or [],
        "owned_ids": harvested.get("owned_ids") or {},
        "leaks": harvested.get("leaks") or [],
        "engine": "http-fallback",
    }


def merge_crawl(engagement: Path, result: dict[str, Any]) -> dict[str, Any]:
    harvested = {
        "collection_routes": result.get("collection_routes") or [],
        "instance_routes": result.get("instance_routes") or [],
        "owned_ids": result.get("owned_ids") or {},
        "leaks": result.get("leaks") or [],
    }
    state = merge_into_state(engagement, harvested)
    path = Path(engagement) / "hunt-state.json"
    state["auth_crawl_done"] = True
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Authenticated SPA/link/XHR crawl")
    ap.add_argument("--base", required=True)
    ap.add_argument("--cookie", default="")
    ap.add_argument("--bearer", default="")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--max-pages", type=int, default=25)
    args = ap.parse_args(argv)
    import guardian_scope  # noqa: WPS433

    if args.engagement:
        with guardian_scope.using_engagement(args.engagement):
            result = crawl(args.base, cookie=args.cookie, bearer=args.bearer, max_pages=args.max_pages)
        merge_crawl(Path(args.engagement), result)
    else:
        result = crawl(args.base, cookie=args.cookie, bearer=args.bearer, max_pages=args.max_pages)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
