#!/usr/bin/env python3
"""Pull compact route-like strings out of JS/HTML text, source maps, and remote URLs. Authorized testing only."""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path

# Prefix families plus any quoted multi-segment path that looks like a route.
PREFIX = re.compile(
    r"""(?P<q>['"`])(?P<p>/(?:api[a-zA-Z0-9_-]*|v\d+|graphql|internal|admin|gateway|rest|rpc|oauth|oidc|saml|auth|billing|account|users?|invoices?|orders?|payments?|refunds?|profiles?|settings?|export|webhook|webhooks|callback|login|logout|reset|invite|upload|download|files?|search|tools|coupons?|checkout|jobs?|workspaces?|events?|share|help|ws)(?:/[^\s'"`?,;}{()<>]+)*(?:\?[^\s'"`<>{}]*)?)(?P=q)""",
    re.I,
)
QUOTED = re.compile(r"""(?P<q>['"`])(?P<p>/(?:[A-Za-z][A-Za-z0-9_-]+)(?:/[A-Za-z0-9._~!$&()*+;=@%/-]{1,160}))(?P=q)""")
FETCH = re.compile(r"""\b(?:fetch|axios|http\.get|http\.post|xhr\.open|EventSource)\s*\(\s*['"`](?P<p>/[^'"`]{1,200})['"`]""", re.I)
TEMPLATE_LITERAL = re.compile(r"""`(?P<p>/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*(?:\$\{[^}]+\}[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)+)`""")
WS = re.compile(r"""(?P<q>['"`])(?P<p>wss?://[^\s'"`]+|/[A-Za-z0-9_.-]*/ws\b[^\s'"`]*)(?P=q)""", re.I)
GQL = re.compile(r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)""", re.I)
ABS = re.compile(r"""https?://[a-z0-9.-]+(?::\d+)?(/[a-z0-9_./?-]{1,160})""", re.I)
SKIP_EXT = ('.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.woff', '.woff2', '.ttf', '.eot', '.svg', '.ico', '.map')
MAX_CHARS = 12_000_000


def clean(p: str) -> str | None:
    p = p.split('#')[0]
    path, _, query = p.partition('?')
    low = path.lower()
    if any(low.endswith(ext) for ext in SKIP_EXT):
        return None
    if path.count('/') < 1:
        return None
    if path.startswith("//"):
        return None
    stripped = path.strip("/")
    if not stripped:
        return None
    norm_path = re.sub(r"\$\{[^}]+\}", "{param}", path)
    return norm_path if not query else f"{norm_path}?{query}"


def scan_text(text: str) -> dict[str, list[str]]:
    found: set[str] = set()
    queries: set[str] = set()
    ws_endpoints: set[str] = set()

    for rx in (PREFIX, QUOTED, FETCH):
        for m in rx.finditer(text):
            c = clean(m.group('p'))
            if not c:
                continue
            path, _, q = c.partition('?')
            found.add(path)
            if q:
                queries.add(c)

    for m in TEMPLATE_LITERAL.finditer(text):
        c = clean(m.group('p'))
        if not c:
            continue
        path, _, q = c.partition('?')
        found.add(path)
        if q:
            queries.add(c)

    for m in WS.finditer(text):
        raw = m.group('p')
        if raw.startswith("ws://") or raw.startswith("wss://") or "/ws" in raw:
            ws_endpoints.add(raw)

    gql = sorted({m.group(2) for m in GQL.finditer(text)})
    absu = sorted({m.group(0) for m in ABS.finditer(text)})
    return {
        "routes": sorted(found),
        "routes_with_query": sorted(queries),
        "graphql_ops": gql,
        "websocket": sorted(ws_endpoints),
        "absolute_urls": absu,
    }


def scan_content(text: str) -> tuple[dict[str, list[str]], bool]:
    truncated = False
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS]
        truncated = True

    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                if "sourcesContent" in data and isinstance(data["sourcesContent"], list):
                    all_text = [text]
                    for sc in data["sourcesContent"]:
                        if isinstance(sc, str):
                            all_text.append(sc)
                    return scan_text("\n".join(all_text)), truncated
                if ("openapi" in data or "swagger" in data) and "paths" in data:
                    res = scan_text(text)
                    if isinstance(data["paths"], dict):
                        routes = set(res["routes"])
                        for p in data["paths"].keys():
                            c = clean(p)
                            if c:
                                routes.add(c.partition("?")[0])
                        res["routes"] = sorted(routes)
                    return res, truncated
        except Exception:
            pass

    return scan_text(text), truncated


def scan_file(path_str: str) -> tuple[dict[str, list[str]], bool]:
    text = Path(path_str).read_text(encoding="utf-8", errors="replace")
    return scan_content(text)


def scan_url(url: str, timeout: float = 15.0) -> tuple[dict[str, list[str]], bool]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "*/*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        content = resp.read()
        text = content.decode("utf-8", errors="replace")
        return scan_content(text)


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract routes, API endpoints, GraphQL queries and websockets from JS/HTML")
    ap.add_argument("files", nargs="*", default=[], help="JS/HTML/map files, or '-' / omit for stdin")
    ap.add_argument("--url", action="append", default=[], help="Remote JS/HTML URL(s) to fetch and scan")
    ap.add_argument("--base-url", default="", help="Base URL to resolve relative routes against")
    ap.add_argument("--json", action="store_true", help="Output results in structured JSON format")
    ap.add_argument("--plain", action="store_true", help="Output plain newline-delimited routes for piping")
    ap.add_argument("--limit", type=int, default=0, help="Max routes to emit (0 = all)")
    args = ap.parse_args()

    merged = {"routes": [], "routes_with_query": [], "graphql_ops": [], "websocket": [], "absolute_urls": []}
    seen = {k: set() for k in merged}
    truncated_input = False
    has_input = False

    if args.files:
        for f in args.files:
            if f == "-":
                text = sys.stdin.read()
                part, trunc = scan_content(text)
                has_input = True
            else:
                part, trunc = scan_file(f)
                has_input = True
            if trunc:
                truncated_input = True
            for k, vals in part.items():
                for v in vals:
                    if v not in seen[k]:
                        seen[k].add(v)
                        merged[k].append(v)

    if args.url:
        for u in args.url:
            try:
                part, trunc = scan_url(u)
                has_input = True
                if trunc:
                    truncated_input = True
                for k, vals in part.items():
                    for v in vals:
                        if v not in seen[k]:
                            seen[k].add(v)
                            merged[k].append(v)
            except Exception as e:
                sys.stderr.write(f"[!] Warning: Failed to fetch {u}: {e}\n")

    if not has_input:
        if not sys.stdin.isatty():
            text = sys.stdin.read()
            if text:
                part, trunc = scan_content(text)
                if trunc:
                    truncated_input = True
                for k, vals in part.items():
                    for v in vals:
                        if v not in seen[k]:
                            seen[k].add(v)
                            merged[k].append(v)

    if args.plain:
        routes_to_emit = merged["routes"]
        if args.limit > 0:
            routes_to_emit = routes_to_emit[:args.limit]
        for r in routes_to_emit:
            if args.base_url:
                full = urllib.parse.urljoin(args.base_url.rstrip("/") + "/", r.lstrip("/"))
                sys.stdout.write(f"{full}\n")
            else:
                sys.stdout.write(f"{r}\n")
        return 0

    if args.json:
        out_routes = merged["routes"]
        if args.limit > 0:
            out_routes = out_routes[:args.limit]
        if args.base_url:
            out_routes = [urllib.parse.urljoin(args.base_url.rstrip("/") + "/", r.lstrip("/")) for r in out_routes]
        result = {
            "routes": out_routes,
            "routes_with_query": merged["routes_with_query"],
            "graphql_ops": merged["graphql_ops"],
            "websocket": merged["websocket"],
            "absolute_urls": merged["absolute_urls"],
            "truncated_input": truncated_input,
            "total_routes": len(out_routes),
        }
        json.dump(result, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    caps = {"routes": 800, "routes_with_query": 400, "graphql_ops": 200, "websocket": 50, "absolute_urls": 200}
    print("## js-extract")
    print(f"truncated_input: {str(truncated_input).lower()}")
    for k, vals in merged.items():
        limit = args.limit if args.limit > 0 else caps.get(k, 800)
        omitted = max(0, len(vals) - limit)
        print(f"### {k} ({min(len(vals), limit)}; omitted {omitted})")
        for v in vals[:limit]:
            if args.base_url and k in {"routes", "routes_with_query"}:
                v = urllib.parse.urljoin(args.base_url.rstrip("/") + "/", v.lstrip("/"))
            print(v)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
