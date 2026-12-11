#!/usr/bin/env python3
"""Live authenticated surface discovery for any target.

OpenAPI/JS are hints. 401/403 means the path exists. One 404 does not kill a
prefix. Writes hunt-state live_prefixes + collection_routes. Authorized testing only.
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

import guardian_scope  # noqa: E402
import sinks  # noqa: E402

DOC_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api/openapi.json",
    "/docs/openapi.json",
    "/v3/api-docs",
    "/api-docs",
    "/.well-known/openid-configuration",
    "/graphql",
    "/graphiql",
)
PREFIX_PATHS = (
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/rest",
    "/graphql",
    "/internal",
    "/admin",
    "/ws",
    "/websocket",
    "/sse",
    "/events",
    "/oauth",
    "/oauth2",
    "/oidc",
    "/saml",
    "/.well-known/jwks.json",
)
LIVE_STATUS = {200, 201, 204, 301, 302, 303, 307, 308, 400, 401, 403, 405, 415, 422, 500}
SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
PATH_IN_TEXT = re.compile(
    r"(/(?:api|rest|graphql|oauth|admin|internal|ops|help|ws|sse|continue|upload|export|invite|auth)[A-Za-z0-9_./{}-]*)",
    re.I,
)
ROBOTS_PATH = re.compile(r"(?im)^(?:allow|disallow)\s*:\s*(\S+)")
SITEMAP_LOC = re.compile(r"<loc>\s*(https?://[^<\s]+|/[^<\s]+)\s*</loc>", re.I)
STATIC_JS = re.compile(r"""["'](/[^"' ]+\.js(?:\?[^"']*)?)["']""", re.I)
WS_HINT = re.compile(r"""["'](wss?://[^"']+|/[A-Za-z0-9_./-]*(?:ws|websocket|sse)[A-Za-z0-9_./-]*)["']""", re.I)
SOURCEMAP = re.compile(r"sourceMappingURL=(\S+)")
CHUNK_IMPORT = re.compile(r"""import\(\s*["']([^"']+\.js)["']\s*\)""", re.I)
ASSIGN_BASE = re.compile(
    r"""(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["'](/[^"']+)["']"""
)
CONCAT_FRAG = re.compile(
    r"""([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*["'`](/[A-Za-z0-9._~/{}$.-]*)["'`]"""
)
LIT_CONCAT = re.compile(
    r"""["'](/[^"']+)["']\s*\+\s*["'](/[A-Za-z0-9._~/{}.-]*)["']"""
)
SPA_PATH = re.compile(
    r"""\bpath\s*[:=]\s*["'](/?[A-Za-z0-9_.:{}/-]*)["']""",
    re.I,
)
GQL_OP = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))?\s*\{""",
    re.I,
)
GQL_SENSITIVE = (
    "email",
    "balance",
    "role",
    "phone",
    "ssn",
    "password",
    "secret",
    "token",
    "salary",
)
GQL_OPNAME = re.compile(
    r"""operationName["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"""
)
_GQL_SKIP = {"introspectionquery", "introspect", "schema"}
WORKER_SRC = re.compile(
    r"""(?:(?:navigator\.)?serviceWorker\.register|new\s+(?:Shared)?Worker|importScripts)\s*\(\s*["']([^"']+)["']""",
    re.I,
)
XHR_OPEN = re.compile(
    r"""(?:\bopen|\.open)\s*\(\s*["'](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*["'](/[^"']+)["']""",
    re.I,
)
AJAX_URL = re.compile(
    r"""\b(?:url|uri)\s*:\s*["'](/[^"']+)["']""",
    re.I,
)
LOCATION_HOP = re.compile(
    r"""(?:(?:window|document|self)\.)?location(?:\.href|\.assign|\.replace)?\s*(?:=\s*|\(\s*)["'](/[^"'#]+)["']""",
    re.I,
)
IFRAME_SRC = re.compile(
    r"""<(?:iframe|frame)\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""",
    re.I,
)
PRELOAD_HREF = re.compile(
    r"""<link\b[^>]*\brel\s*=\s*["'][^"']*\b(?:modulepreload|preload|prefetch)\b[^"']*["'][^>]*\bhref\s*=\s*["']([^"']+)["']""",
    re.I,
)
PRELOAD_HREF2 = re.compile(
    r"""<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["'][^"']*\b(?:modulepreload|preload|prefetch)\b[^"']*["']""",
    re.I,
)
SCRIPT_TAG = re.compile(r"""<script\b([^>]*)>(.*?)</script>""", re.I | re.S)
JSON_ATTR = re.compile(
    r"""(?:type\s*=\s*["']application/(?:ld\+)?json["']|id\s*=\s*["'][^"']*(?:__NEXT_DATA__|__NUXT__|__DATA__|bootstrap|redux-state|apollo-state)[^"']*["'])""",
    re.I,
)
JSON_QUOTED_PATH = re.compile(r"""["'](/[A-Za-z][A-Za-z0-9_./{}-]*)["']""")
MANIFEST_HREF = re.compile(
    r"""<link\b[^>]*\brel\s*=\s*["'][^"']*\bmanifest\b[^"']*["'][^>]*\bhref\s*=\s*["']([^"']+)["']""",
    re.I,
)
MANIFEST_HREF2 = re.compile(
    r"""<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["'][^"']*\bmanifest\b[^"']*["']""",
    re.I,
)
ATOB_CALL = re.compile(r"""\batob\s*\(\s*["']([A-Za-z0-9+/]{8,}={0,2})["']""", re.I)
DEC_URI_CALL = re.compile(r"""\bdecodeURIComponent\s*\(\s*["']([^"']{4,})["']""", re.I)
LINK_ANGLE = re.compile(r"<([^>]+)>")
REFRESH_URL = re.compile(r"""url\s*=\s*['"]?([^'";\s]+)""", re.I)
BASE_HREF = re.compile(r"""<base\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.I)
REL_HREF = re.compile(
    r"""\b(?:href|src)\s*=\s*["'](?!/|#|https?:|javascript:|data:|mailto:)([^"']+)["']""",
    re.I,
)
IMPORTMAP_TYPE = re.compile(r"""type\s*=\s*["']importmap["']""", re.I)
FROMCHAR = re.compile(
    r"""(?:String\.)?fromCharCode\s*\(\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+))*)\s*\)""",
    re.I,
)
ESC_QUOTE = re.compile(
    r"""["']([^"'\\]*(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})[^"'\\]*)+)["']"""
)
NEW_URL = re.compile(
    r"""new\s+URL\s*\(\s*["']([^"']+)["']\s*(?:,\s*["']([^"']+)["'])?""",
    re.I,
)
META_REFRESH = re.compile(
    r"""<meta\b[^>]*\bhttp-equiv\s*=\s*["']refresh["'][^>]*\bcontent\s*=\s*["']([^"']+)["']""",
    re.I,
)
META_REFRESH2 = re.compile(
    r"""<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bhttp-equiv\s*=\s*["']refresh["']""",
    re.I,
)
CSS_URL = re.compile(r"""\burl\(\s*['"]?(/[^'")\s]+)['"]?\s*\)""", re.I)
CSS_IMPORT = re.compile(r"""@import\s+(?:url\(\s*)?['"](/[^'"]+)['"]""", re.I)
STYLE_TAG = re.compile(r"""<style\b[^>]*>(.*?)</style>""", re.I | re.S)
STYLESHEET_HREF = re.compile(
    r"""<link\b[^>]*\brel\s*=\s*["'][^"']*\bstylesheet\b[^"']*["'][^>]*\bhref\s*=\s*["']([^"']+)["']""",
    re.I,
)
STYLESHEET_HREF2 = re.compile(
    r"""<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["'][^"']*\bstylesheet\b[^"']*["']""",
    re.I,
)
TPL_LIT = re.compile(r"""`(/[^`]*)`""")
NEW_REQUEST = re.compile(
    r"""new\s+Request\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.I,
)
ROUTER_NAV = re.compile(
    r"""(?:(?:this\.)?\$?router\.push|navigate)\s*\(\s*["'`]([^"'`#]+)["'`]""",
    re.I,
)
ENTITY_HREF = re.compile(
    r"""\b(?:href|src)\s*=\s*["']([^"']*&#(?:x[0-9a-fA-F]+|[0-9]+);[^"']*)["']""",
    re.I,
)
TEMPLATE_INNER = re.compile(r"""<template\b[^>]*>(.*?)</template>""", re.I | re.S)
SRCDOC_ATTR = re.compile(
    r"""<(?:iframe|frame)\b[^>]*\bsrcdoc\s*=\s*(["'])(.*?)\1""",
    re.I | re.S,
)
OBJECT_DATA = re.compile(r"""<object\b[^>]*\bdata\s*=\s*["']([^"']+)["']""", re.I)
EMBED_SRC = re.compile(r"""<embed\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
SEND_BEACON = re.compile(
    r"""(?:navigator\.)?sendBeacon\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.I,
)
INNERHTML_LIT = re.compile(r"""innerHTML\s*=\s*(["'])(.*?)\1""", re.I | re.S)
MARKUP_HREF = re.compile(r"""\b(?:href|src)\s*=\s*["'](/[^"']+)["']""", re.I)
FETCH_INIT = re.compile(
    r"""fetch\s*\(\s*["'`](/[^"'`]+)["'`]\s*,\s*\{([^}]{0,800})\}""",
    re.I | re.S,
)
AXIOS_VERB = re.compile(
    r"""axios\.(patch|put|delete)\s*\(\s*["'`](/[^"'`]+)["'`]""",
    re.I,
)
_STATIC_SKIP = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".map", ".ico", ".svg", ".woff", ".woff2")


def join_concat_urls(text: str) -> list[str]:
    """Join `API+"/invoices/"+id` into `/…/invoices` when no quoted full path exists."""
    bases: dict[str, str] = {}
    for m in ASSIGN_BASE.finditer(text or ""):
        raw = m.group(2)
        if raw.startswith("http"):
            from urllib.parse import urlparse as _up

            raw = _up(raw).path or raw
        bases[m.group(1)] = raw.rstrip("/")
    found: list[str] = []

    def add_joined(joined: str) -> None:
        joined = re.sub(r"/+", "/", joined.split("?")[0])
        joined = re.sub(r"\$\{[^}]+\}", "", joined).rstrip("/")
        if joined.count("/") >= 2 and joined not in found:
            found.append(joined)

    for m in CONCAT_FRAG.finditer(text or ""):
        name, frag = m.group(1), m.group(2)
        if name not in bases:
            continue
        frag_n = frag.split("+")[0].rstrip("/")
        if not frag_n.startswith("/"):
            frag_n = "/" + frag_n
        add_joined(bases[name] + frag_n)
    for m in LIT_CONCAT.finditer(text or ""):
        add_joined(m.group(1).rstrip("/") + m.group(2).rstrip("/"))
    return found


def parse_spa_path_configs(text: str) -> list[str]:
    """Lift `path: 'invoices/:id'` into route strings (not hash/pushState/href)."""
    found: list[str] = []
    for m in SPA_PATH.finditer(text or ""):
        raw = m.group(1).strip()
        if not raw or raw in {"*", "**", "/"}:
            continue
        if any(raw.lower().endswith(ext) for ext in (".js", ".css", ".png", ".map", ".ico", ".svg")):
            continue
        if not raw.startswith("/"):
            raw = "/" + raw
        # normalize :id → {id}
        norm = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", raw)
        if norm not in found:
            found.append(norm)
        if raw not in found:
            found.append(raw)
    return found


def parse_worker_urls(text: str) -> list[str]:
    """Resolve serviceWorker.register / new Worker / importScripts script URLs (not only .js)."""
    found: list[str] = []
    for m in WORKER_SRC.finditer(text or ""):
        raw = (m.group(1) or "").strip()
        if not raw or raw.startswith("data:") or raw.startswith("blob:"):
            continue
        if raw not in found:
            found.append(raw)
    return found


def parse_xhr_open(text: str) -> list[str]:
    """Two-arg XHR `open(method, path)` plus ajax `url:` keys — not fetch/href/data-url."""
    found: list[str] = []

    def add(raw: str) -> None:
        path = (raw or "").split("?")[0].split("#")[0]
        if not path.startswith("/") or path in {"/", ""}:
            return
        low = path.lower()
        if any(low.endswith(ext) for ext in _STATIC_SKIP):
            return
        if path not in found:
            found.append(path)

    for m in XHR_OPEN.finditer(text or ""):
        add(m.group(1))
    for m in AJAX_URL.finditer(text or ""):
        add(m.group(1))
    return found


def parse_location_hops(text: str) -> list[str]:
    """Click/wizard `location` / `location.href` / `location.assign` hops (not #/ or pushState)."""
    found: list[str] = []
    for m in LOCATION_HOP.finditer(text or ""):
        path = (m.group(1) or "").split("?")[0]
        if not path.startswith("/") or path in {"/", ""}:
            continue
        if path.startswith("/#/"):
            continue
        low = path.lower()
        if any(low.endswith(ext) for ext in _STATIC_SKIP):
            continue
        if path not in found:
            found.append(path)
    return found


def parse_iframe_srcs(html: str) -> list[str]:
    """Same-origin iframe/frame src URLs (relative allowed; not javascript:/data:)."""
    found: list[str] = []
    for m in IFRAME_SRC.finditer(html or ""):
        raw = (m.group(1) or "").strip()
        if not raw or raw.lower().startswith(("javascript:", "data:", "blob:", "about:")):
            continue
        if raw not in found:
            found.append(raw)
    return found


def parse_preload_hrefs(html: str) -> list[str]:
    """`<link rel=modulepreload|preload|prefetch href>` including hrefs that do not end in .js."""
    found: list[str] = []
    for rx in (PRELOAD_HREF, PRELOAD_HREF2):
        for m in rx.finditer(html or ""):
            raw = (m.group(1) or "").strip()
            if not raw or raw.lower().startswith(("javascript:", "data:", "blob:")):
                continue
            low = raw.lower().split("?")[0]
            if any(low.endswith(ext) for ext in _STATIC_SKIP if ext != ".js"):
                continue
            if raw not in found:
                found.append(raw)
    return found


def paths_from_json_blob(text: str) -> list[str]:
    """API/collection-like strings inside a JSON object or quoted JSON text."""
    found: list[str] = []

    def add(raw: str) -> None:
        path = (raw or "").split("?")[0].split("#")[0]
        if not path.startswith("/") or path in {"/", ""}:
            return
        if path.startswith("/_next/") or path.startswith("/static/"):
            return
        low = path.lower()
        if any(low.endswith(ext) for ext in _STATIC_SKIP):
            return
        if path.count("/") < 2 and "{" not in path and ":" not in path:
            return
        if path not in found:
            found.append(path)

    blob = (text or "").strip()
    try:
        data = json.loads(blob)
    except json.JSONDecodeError:
        data = None

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for v in obj.values():
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)
        elif isinstance(obj, str):
            add(obj)

    if data is not None:
        walk(data)
    else:
        for m in JSON_QUOTED_PATH.finditer(blob):
            add(m.group(1))
    return found


def _header_url_to_path(raw: str) -> str:
    raw = (raw or "").strip().strip("<>").split()[0]
    if not raw or raw.startswith("data:") or raw.startswith("javascript:"):
        return ""
    if raw.startswith("//") or raw.startswith("http"):
        raw = urllib.parse.urlparse(raw if "://" in raw else "https:" + raw).path or ""
    if not raw.startswith("/"):
        raw = "/" + raw.lstrip("./")
    return raw.split("?")[0].split("#")[0]


def _keep_hint_path(path: str) -> bool:
    if not path.startswith("/") or path in {"/", ""}:
        return False
    if path.startswith("/_next/") or path.startswith("/static/"):
        return False
    low = path.lower()
    if any(low.endswith(ext) for ext in _STATIC_SKIP):
        return False
    return path.count("/") >= 2 or "{" in path or ":" in path


def parse_header_paths(headers: Any) -> list[str]:
    """Link / Location / Refresh header values → same-origin paths (not HTML/JS body)."""
    found: list[str] = []
    data: dict[str, str] = {}
    if not headers:
        return found
    items = headers.items() if hasattr(headers, "items") else []
    for k, v in items:
        lk = str(k).lower()
        val = str(v)
        data[lk] = (data[lk] + ", " + val) if lk in data else val

    def add(raw: str) -> None:
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)

    for m in LINK_ANGLE.finditer(data.get("link") or ""):
        add(m.group(1))
    loc = (data.get("location") or "").strip()
    if loc:
        add(loc)
    ref = data.get("refresh") or ""
    rm = REFRESH_URL.search(ref)
    if rm:
        add(rm.group(1))
    elif "url=" in ref.lower():
        add(ref.split("=", 1)[-1].strip().strip("'\""))
    return found


def parse_manifest_hrefs(html: str) -> list[str]:
    """`<link rel=manifest href>` plus conventional /manifest.json paths."""
    found: list[str] = []
    for rx in (MANIFEST_HREF, MANIFEST_HREF2):
        for m in rx.finditer(html or ""):
            raw = (m.group(1) or "").strip()
            if raw and raw not in found:
                found.append(raw)
    return found


def parse_manifest_paths(body: str) -> list[str]:
    """start_url / scope / shortcuts[].url from a web-app manifest JSON."""
    found: list[str] = []

    def add(raw: str) -> None:
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)

    try:
        data = json.loads((body or "").strip() or "null")
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        for key in ("start_url", "scope"):
            if isinstance(data.get(key), str):
                add(data[key])
        for sc in data.get("shortcuts") or []:
            if isinstance(sc, dict) and isinstance(sc.get("url"), str):
                add(sc["url"])
    for p in paths_from_json_blob(body or ""):
        if p not in found:
            found.append(p)
    return found


def parse_encoded_paths(text: str) -> list[str]:
    """`atob("…")` and `decodeURIComponent("…")` arguments that decode to `/…` paths."""
    found: list[str] = []

    def add_decoded(decoded: str) -> None:
        path = (decoded or "").strip().split("?")[0].split("#")[0]
        if _keep_hint_path(path) and path not in found:
            found.append(path)

    for m in ATOB_CALL.finditer(text or ""):
        blob = m.group(1)
        pad = "=" * ((4 - len(blob) % 4) % 4)
        try:
            raw = base64.b64decode(blob + pad)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        add_decoded(decoded)
    for m in DEC_URI_CALL.finditer(text or ""):
        try:
            decoded = urllib.parse.unquote(m.group(1))
        except Exception:
            continue
        add_decoded(decoded)
    return found


def parse_base_href(html: str) -> str:
    """First `<base href>` as a path (trailing slash for directory join)."""
    m = BASE_HREF.search(html or "")
    if not m:
        return ""
    raw = (m.group(1) or "").strip()
    if not raw or raw.lower().startswith(("javascript:", "data:")):
        return ""
    if raw.startswith("http") or raw.startswith("//"):
        raw = urllib.parse.urlparse(raw if "://" in raw else "https:" + raw).path or "/"
    if not raw.startswith("/"):
        raw = "/" + raw.lstrip("./")
    return raw.split("?")[0].split("#")[0]


def resolve_base_relative(html: str) -> list[str]:
    """Relative href/src (no leading `/`) resolved against `<base href>`."""
    base = parse_base_href(html)
    if not base:
        return []
    found: list[str] = []
    prefix = base if base.endswith("/") else base.rsplit("/", 1)[0] + "/"
    for m in REL_HREF.finditer(html or ""):
        rel = (m.group(1) or "").strip()
        if not rel or rel.startswith("?"):
            continue
        joined = urllib.parse.urljoin(prefix, rel)
        path = urllib.parse.urlparse(joined).path if "://" in joined else joined.split("?")[0]
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_importmap_urls(html: str) -> list[str]:
    """`<script type=importmap>` JSON `imports` / `scopes` values — not script src / import() / preload."""
    found: list[str] = []
    for m in SCRIPT_TAG.finditer(html or ""):
        attrs, body = m.group(1) or "", m.group(2) or ""
        if not IMPORTMAP_TYPE.search(attrs):
            continue
        try:
            data = json.loads((body or "").strip() or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue

        def walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for v in obj.values():
                    walk(v)
            elif isinstance(obj, str) and obj and not obj.lower().startswith(("data:", "javascript:")):
                if obj not in found:
                    found.append(obj)

        walk(data.get("imports") or {})
        walk(data.get("scopes") or {})
    return found


def decode_js_string_escapes(s: str) -> str:
    def repl(m: re.Match[str]) -> str:
        return chr(int(m.group(1), 16))

    s = re.sub(r"\\x([0-9a-fA-F]{2})", repl, s or "")
    s = re.sub(r"\\u([0-9a-fA-F]{4})", repl, s)
    return s


def parse_js_escape_paths(text: str) -> list[str]:
    """`String.fromCharCode(…)` and quoted `\\x2f` / `\\u002f` sequences → `/…` paths."""
    found: list[str] = []

    def add(decoded: str) -> None:
        decoded = (decoded or "").strip()
        if decoded.startswith("/"):
            path = decoded.split("?")[0].split("#")[0]
            if _keep_hint_path(path) and path not in found:
                found.append(path)
            return
        for m in re.finditer(r"(/[A-Za-z0-9_./{}-]{3,})", decoded):
            path = m.group(1).split("?")[0]
            if _keep_hint_path(path) and path not in found:
                found.append(path)

    for m in FROMCHAR.finditer(text or ""):
        nums = re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1) or "")
        try:
            decoded = "".join(chr(int(n, 0)) for n in nums)
        except Exception:
            continue
        add(decoded)
    for m in ESC_QUOTE.finditer(text or ""):
        add(decode_js_string_escapes(m.group(1)))
    return found


def parse_new_url_paths(text: str) -> list[str]:
    """`new URL("/…")` and `new URL("rel", base)` → same-origin `/…` paths."""
    found: list[str] = []
    for m in NEW_URL.finditer(text or ""):
        first, second = (m.group(1) or "").strip(), (m.group(2) or "").strip()
        if first.lower().startswith(("javascript:", "data:", "blob:")):
            continue
        if first.startswith("/") or first.startswith("http") or first.startswith("//"):
            raw = first
        elif second:
            raw = urllib.parse.urljoin(second if second.endswith("/") else second + "/", first)
        else:
            continue
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_meta_refresh_paths(html: str) -> list[str]:
    """`<meta http-equiv=refresh content="…url=…">` — not HTTP Refresh/Location/Link headers."""
    found: list[str] = []
    blobs: list[str] = []
    for rx in (META_REFRESH, META_REFRESH2):
        for m in rx.finditer(html or ""):
            blobs.append(m.group(1) or "")
    for blob in blobs:
        rm = REFRESH_URL.search(blob)
        raw = rm.group(1) if rm else ""
        if not raw and "url=" in blob.lower():
            raw = blob.split("=", 1)[-1].strip().strip("'\"")
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_stylesheet_hrefs(html: str) -> list[str]:
    found: list[str] = []
    for rx in (STYLESHEET_HREF, STYLESHEET_HREF2):
        for m in rx.finditer(html or ""):
            raw = (m.group(1) or "").strip()
            if raw and raw not in found:
                found.append(raw)
    return found


def parse_css_paths(text: str) -> list[str]:
    """CSS `url()` and `@import` paths that look like collections, not fonts/images."""
    found: list[str] = []

    def add(raw: str) -> None:
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)

    for m in CSS_URL.finditer(text or ""):
        add(m.group(1))
    for m in CSS_IMPORT.finditer(text or ""):
        add(m.group(1))
    return found


def parse_template_literal_paths(text: str) -> list[str]:
    """Backtick `/…` and `/ledger/${id}` template literals — not quoted `"…"`/`'…'`."""
    found: list[str] = []
    for m in TPL_LIT.finditer(text or ""):
        raw = re.sub(r"\$\{[^}]*\}", "{id}", m.group(1) or "")
        path = raw.split("?")[0].split("#")[0]
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_new_request_paths(text: str) -> list[str]:
    """`new Request("/…")` — not `new URL`, not quoted `fetch("/…")` only."""
    found: list[str] = []
    for m in NEW_REQUEST.finditer(text or ""):
        raw = (m.group(1) or "").strip()
        if raw.lower().startswith(("javascript:", "data:", "blob:")):
            continue
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_router_nav_paths(text: str) -> list[str]:
    """`router.push` / `$router.push` / `navigate(` string hops — not pushState/path:/location."""
    found: list[str] = []
    for m in ROUTER_NAV.finditer(text or ""):
        raw = (m.group(1) or "").strip()
        if not raw or raw.startswith("#"):
            continue
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_entity_hrefs(html_text: str) -> list[str]:
    """HTML-entity-encoded href/src (`&#x2f;ledger&#x2f;…`) → decoded `/…` paths."""
    found: list[str] = []
    for m in ENTITY_HREF.finditer(html_text or ""):
        decoded = html.unescape(m.group(1) or "")
        path = _header_url_to_path(decoded)
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_template_inners(html_text: str) -> list[str]:
    return [m.group(1) or "" for m in TEMPLATE_INNER.finditer(html_text or "")]


def parse_srcdoc_docs(html_text: str) -> list[str]:
    return [html.unescape(m.group(2) or "") for m in SRCDOC_ATTR.finditer(html_text or "")]


def parse_object_embed_urls(html_text: str) -> list[str]:
    """`<object data>` / `<embed src>` same-origin documents — not iframe src."""
    found: list[str] = []
    for rx in (OBJECT_DATA, EMBED_SRC):
        for m in rx.finditer(html_text or ""):
            raw = (m.group(1) or "").strip()
            if raw and raw not in found and not raw.lower().startswith(("javascript:", "data:", "about:")):
                found.append(raw)
    return found


def parse_js_fetch_methods(text: str) -> list[dict[str, str]]:
    """`fetch(url,{method:"PATCH",body})` / `axios.patch` — not POST `{}` required-body."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(path: str, method: str, body: str) -> None:
        path = _header_url_to_path(path)
        method = (method or "GET").upper()
        if method not in {"PATCH", "PUT", "DELETE"}:
            return
        if not _keep_hint_path(path):
            return
        key = f"{method}:{path}"
        if key in seen:
            return
        seen.add(key)
        found.append({"path": path, "method": method, "body": body})

    for m in FETCH_INIT.finditer(text or ""):
        blob = m.group(2) or ""
        mm = re.search(r"""method\s*:\s*["'](PATCH|PUT|DELETE)["']""", blob, re.I)
        if not mm:
            continue
        body = "json" if re.search(r"\bbody\s*:", blob) else ""
        add(m.group(1), mm.group(1), body)
    for m in AXIOS_VERB.finditer(text or ""):
        add(m.group(2), m.group(1), "json")
    return found


def parse_ws_sse_frame(text: str) -> dict[str, list]:
    """First WS/SSE text/JSON frame → collection paths and operation names."""
    paths: list[str] = []
    ops: list[dict[str, str]] = []
    blob = (text or "").strip()
    if blob.startswith("data:"):
        blob = re.sub(r"(?m)^data:\s?", "", blob).strip()

    def add_path(raw: str) -> None:
        path = _header_url_to_path(raw)
        if _keep_hint_path(path) and path not in paths:
            paths.append(path)

    try:
        data = json.loads(blob)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        for key in ("path", "url", "channel", "topic", "route", "href"):
            if isinstance(data.get(key), str):
                add_path(data[key])
        for key in ("op", "operation", "subscribe", "type", "event"):
            n = data.get(key)
            if isinstance(n, str) and re.match(r"^[A-Za-z_][A-Za-z0-9_]+$", n):
                ops.append({"name": n, "kind": "subscription", "source": "ws-frame"})
        for p in paths_from_json_blob(json.dumps(data)):
            add_path(p)
    for m in re.finditer(r"""["'](/[A-Za-z][A-Za-z0-9_./{}-]*)["']""", blob):
        add_path(m.group(1))
    for op in parse_gql_documents(blob):
        op = dict(op)
        op["source"] = "ws-frame"
        ops.append(op)
    return {"paths": paths, "ops": ops}


def parse_open_shadow_markup(html: str) -> list[str]:
    """Open-shadow inner HTML href/src/fetch paths (not closed shadow)."""
    found: list[str] = []
    for m in MARKUP_HREF.finditer(html or ""):
        path = _header_url_to_path(m.group(1))
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    for m in re.finditer(
        r"""(?:fetch|axios\.(?:get|post))\s*\(\s*["'](/[^"']+)["']""",
        html or "",
        re.I,
    ):
        path = _header_url_to_path(m.group(1))
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_shadow_innerhtml_literals(text: str) -> list[str]:
    """`attachShadow({mode:'open'}).innerHTML = '…'` string markup."""
    blob = text or ""
    if "attachShadow" not in blob and "shadowRoot" not in blob:
        return []
    found: list[str] = []
    for m in INNERHTML_LIT.finditer(blob):
        for p in parse_open_shadow_markup(m.group(2) or ""):
            if p not in found:
                found.append(p)
    return found


def parse_send_beacon_paths(text: str) -> list[str]:
    """`navigator.sendBeacon("…")` — not fetch / new URL / new Request / XHR open."""
    found: list[str] = []
    for m in SEND_BEACON.finditer(text or ""):
        path = _header_url_to_path(m.group(1) or "")
        if _keep_hint_path(path) and path not in found:
            found.append(path)
    return found


def parse_json_bootstrap(html: str) -> list[str]:
    """`<script type=application/json>` and `__NEXT_DATA__`-style bootstrap blobs — not fetch() JS."""
    found: list[str] = []
    for m in SCRIPT_TAG.finditer(html or ""):
        attrs, body = m.group(1) or "", m.group(2) or ""
        if not JSON_ATTR.search(attrs):
            continue
        for p in paths_from_json_blob(body):
            if p not in found:
                found.append(p)
    return found


def parse_gql_documents(text: str) -> list[dict[str, Any]]:
    """Client gql / query Name / mutation Name documents, plus id args and sensitive fields."""
    ops: list[dict[str, Any]] = []
    seen: set[str] = set()
    blob = text or ""
    for m in GQL_OP.finditer(blob):
        kind = m.group(1).lower()
        name = m.group(2)
        if name.lower() in _GQL_SKIP:
            continue
        key = f"{kind}:{name}"
        if key in seen:
            continue
        seen.add(key)
        args_src = m.group(3) or ""
        body_src = blob[m.end() : m.end() + 400]
        rec: dict[str, Any] = {"name": name, "kind": kind, "source": "js-document"}
        id_args: list[str] = []
        if re.search(r"\$?[A-Za-z_]*id\b", args_src, re.I) or re.search(r"\bid\s*:", body_src, re.I):
            id_args.append("id")
        nested = [f for f in GQL_SENSITIVE if re.search(rf"\b{f}\b", body_src, re.I)]
        if id_args:
            rec["id_args"] = id_args
        if nested:
            rec["nested_fields"] = nested
        ops.append(rec)
    for m in GQL_OPNAME.finditer(text or ""):
        name = m.group(1)
        if name.lower() in _GQL_SKIP:
            continue
        key = f"query:{name}"
        if key in seen:
            continue
        seen.add(key)
        ops.append({"name": name, "kind": "query", "source": "js-document"})
    return ops


def parse_robots(body: str) -> list[str]:
    out: list[str] = []
    for m in ROBOTS_PATH.finditer(body or ""):
        raw = m.group(1).strip().split()[0]
        if raw in {"/", "*"}:
            continue
        path = raw.split("?")[0]
        if not path.startswith("/"):
            path = "/" + path
        if path not in out:
            out.append(path.rstrip("*") or path)
    return out


def parse_sitemap(body: str, base: str = "") -> list[str]:
    out: list[str] = []
    for m in SITEMAP_LOC.finditer(body or ""):
        loc = m.group(1).strip()
        if loc.startswith("http"):
            from urllib.parse import urlparse

            path = urlparse(loc).path or "/"
        else:
            path = loc.split("?")[0]
        if path.startswith("/") and path not in out:
            out.append(path)
    return out


def parse_openapi_paths(body: str) -> list[str]:
    body = (body or "").lstrip()
    if not body.startswith("{") and not body.startswith("paths:"):
        return []
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return []
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return []
    return [str(p) for p in paths.keys() if str(p).startswith("/")]


def paths_from_sourcemap(body: str) -> list[str]:
    """Recover API-like paths from a source map's sourcesContent / sources."""
    found: list[str] = []
    text = body or ""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    blobs: list[str] = [text]
    if isinstance(data, dict):
        for sc in data.get("sourcesContent") or []:
            if isinstance(sc, str):
                blobs.append(sc)
        for src in data.get("sources") or []:
            if isinstance(src, str):
                blobs.append(src)
    for blob in blobs:
        for p in PATH_IN_TEXT.findall(blob):
            p = p.split("?")[0]
            if p not in found:
                found.append(p)
    return found


def _parent_prefix(path: str) -> str:
    parts = [p for p in path.strip("/").split("/") if p]
    if not parts:
        return "/"
    if len(parts) == 1:
        return "/" + parts[0]
    return "/" + "/".join(parts[:2]) if parts[0] in {"api", "rest", "admin", "internal"} else "/" + parts[0]


class _NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _headers_map(resp: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    hdrs = getattr(resp, "headers", None)
    if hdrs is None:
        return out
    try:
        items = hdrs.items()
    except Exception:
        return out
    for k, v in items:
        lk = str(k).lower()
        val = str(v)
        out[lk] = (out[lk] + ", " + val) if lk in out else val
    return out


def _fetch(url: str, headers: dict[str, str], timeout: float = 6.0) -> dict[str, Any]:
    denied = guardian_scope.deny_reason(url, "GET")
    if denied:
        rec = {"status": 0, "body": "", "url": url, "error": f"scope-denied:{denied}", "headers": {}}
        try:
            import observe

            observe.record_http_once("discover_surface", url, "GET", 0, denied)
        except Exception:
            pass
        return rec
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    opener = http_choke.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _NoFollow(),
        url=url,
    )
    req = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(262144).decode("utf-8", errors="replace")
            out = {
                "status": int(resp.status),
                "body": body,
                "url": resp.geturl(),
                "headers": _headers_map(resp),
            }
            try:
                import observe

                observe.record_http_once("discover_surface", url, "GET", out["status"], body[:500])
            except Exception:
                pass
            return out
    except urllib.error.HTTPError as exc:
        body = exc.read(262144).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            import observe

            observe.record_http_once("discover_surface", url, "GET", int(exc.code), body[:500])
        except Exception:
            pass
        return {
            "status": int(exc.code),
            "body": body,
            "url": url,
            "headers": _headers_map(exc),
        }
    except Exception as exc:
        return {"status": 0, "body": "", "url": url, "error": str(exc), "headers": {}}


def discover(base: str, *, cookie: str = "", bearer: str = "") -> dict[str, Any]:
    base = base.rstrip("/")
    headers = {"User-Agent": "verumx8-discover-surface"}
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"

    live_prefixes: list[str] = []
    docs: list[dict[str, Any]] = []
    js_urls: list[str] = []
    iframe_urls: list[str] = []
    manifest_urls: list[str] = []
    css_urls: list[str] = []
    hinted_paths: list[str] = []
    ws_urls: list[str] = []
    gql_ops: list[dict[str, str]] = []
    seen_gql: set[str] = set()
    sink_rows: list[dict[str, str]] = []
    seen_sinks: set[tuple[str, str, str]] = set()
    mass_keys: list[dict[str, str]] = []
    batch_routes: list[str] = []
    upload_routes: list[str] = []
    oob_routes: list[dict[str, str]] = []
    joints: list[str] = []

    def add_sinks_from(text: str) -> None:
        for row in sinks.from_text(text):
            mark = (row["route"], row["param"], row["oracle"])
            if mark in seen_sinks:
                continue
            seen_sinks.add(mark)
            sink_rows.append(row)
        for mk in sinks.mass_from_text(text):
            mark = (mk["route"], mk["param"])
            if any(x.get("route") == mk["route"] and x.get("param") == mk["param"] for x in mass_keys):
                continue
            mass_keys.append(mk)
        for br in sinks.batch_from_text(text):
            if br not in batch_routes:
                batch_routes.append(br)
        low = (text or "").lower()
        if any(n in low for n in ("invite", "invitation", "magic-link", "referral")):
            if "invite" not in joints:
                joints.append("invite")
        for ur in sinks.upload_from_text(text):
            if ur not in upload_routes:
                upload_routes.append(ur)
        for ob in sinks.oob_from_text(text):
            if ob not in oob_routes:
                oob_routes.append(ob)

    def add_hint(p: str) -> None:
        p = (p or "").split("?")[0]
        if not p.startswith("/") or len(p) > 120:
            return
        if p != "/":
            p = p.rstrip("/")
        if p not in hinted_paths:
            hinted_paths.append(p)
        pref = _parent_prefix(p)
        if pref not in live_prefixes and pref != "/":
            # robots/sitemap/openapi parents become fuzz prefixes
            live_prefixes.append(pref)

    def add_js(src: str) -> None:
        abs_u = urljoin(base + "/", src)
        if abs_u not in js_urls:
            js_urls.append(abs_u)

    def add_iframe(src: str) -> None:
        abs_u = urljoin(base + "/", src)
        if abs_u not in iframe_urls and abs_u.rstrip("/") != base:
            iframe_urls.append(abs_u)

    def add_manifest(src: str) -> None:
        abs_u = urljoin(base + "/", src)
        if abs_u not in manifest_urls:
            manifest_urls.append(abs_u)

    def add_css(src: str) -> None:
        abs_u = urljoin(base + "/", src)
        if abs_u not in css_urls:
            css_urls.append(abs_u)

    def harvest_headers(rec: dict[str, Any]) -> None:
        for p in parse_header_paths(rec.get("headers") or {}):
            add_hint(p)

    def add_gql(text: str) -> None:
        for op in parse_gql_documents(text):
            key = f"{op.get('kind')}:{op.get('name')}"
            if key not in seen_gql:
                seen_gql.add(key)
                gql_ops.append(op)

    def harvest_html(text: str, depth: int = 0) -> None:
        add_sinks_from(text)
        for src in SCRIPT_SRC.findall(text):
            add_js(src)
        for src in STATIC_JS.findall(text):
            add_js(src)
        for src in parse_worker_urls(text):
            add_js(src)
        for src in parse_preload_hrefs(text):
            add_js(src)
        for src in parse_iframe_srcs(text):
            add_iframe(src)
        for src in parse_object_embed_urls(text):
            add_iframe(src)
        for p in PATH_IN_TEXT.findall(text):
            add_hint(p)
        for w in WS_HINT.findall(text):
            if w not in ws_urls:
                ws_urls.append(w)
        for p in join_concat_urls(text):
            add_hint(p)
        for p in parse_spa_path_configs(text):
            add_hint(p)
        for p in parse_xhr_open(text):
            add_hint(p)
        for p in parse_location_hops(text):
            add_hint(p)
        for p in parse_json_bootstrap(text):
            add_hint(p)
        for p in parse_encoded_paths(text):
            add_hint(p)
        for p in resolve_base_relative(text):
            add_hint(p)
        for p in parse_js_escape_paths(text):
            add_hint(p)
        for p in parse_new_url_paths(text):
            add_hint(p)
        for p in parse_meta_refresh_paths(text):
            add_hint(p)
        for p in parse_css_paths(text):
            add_hint(p)
        for p in parse_template_literal_paths(text):
            add_hint(p)
        for p in parse_new_request_paths(text):
            add_hint(p)
        for p in parse_router_nav_paths(text):
            add_hint(p)
        for src in parse_importmap_urls(text):
            add_js(src)
        for src in parse_manifest_hrefs(text):
            add_manifest(src)
        for src in parse_stylesheet_hrefs(text):
            add_css(src)
        for p in parse_entity_hrefs(text):
            add_hint(p)
        for p in parse_send_beacon_paths(text):
            add_hint(p)
        for p in parse_shadow_innerhtml_literals(text):
            add_hint(p)
        for m in re.finditer(
            r"""(?:fetch|axios\.(?:get|post|put|patch))\s*\(\s*["'](/[^"']+)["']""",
            text,
            re.I,
        ):
            add_hint(m.group(1))
        if depth < 2:
            for inner in parse_template_inners(text):
                harvest_html(html.unescape(inner), depth + 1)
            for inner in parse_srcdoc_docs(text):
                harvest_html(inner, depth + 1)
        add_gql(text)

    for default_mf in ("/manifest.json", "/manifest.webmanifest", "/site.webmanifest"):
        add_manifest(default_mf)

    home = _fetch(base + "/", headers)
    harvest_headers(home)
    if home.get("status") in LIVE_STATUS:
        if "/" not in live_prefixes:
            live_prefixes.append("/")
        harvest_html(home.get("body") or "")

    for extra in ("/app", "/dashboard", "/home", "/login"):
        rec = _fetch(base + extra, headers)
        harvest_headers(rec)
        if int(rec.get("status") or 0) in LIVE_STATUS:
            add_hint(extra)
            harvest_html(rec.get("body") or "")

    for path in DOC_PATHS + PREFIX_PATHS:
        rec = _fetch(base + path, headers)
        harvest_headers(rec)
        st = int(rec.get("status") or 0)
        body = rec.get("body") or ""
        if st in LIVE_STATUS:
            if path not in live_prefixes:
                live_prefixes.append(path)
            docs.append({"path": path, "status": st})
            if path.endswith(".js"):
                add_js(base + path)
            if path.endswith("robots.txt") or path == "/robots.txt":
                for p in parse_robots(body):
                    add_hint(p)
            if "sitemap" in path:
                for p in parse_sitemap(body, base):
                    add_hint(p)
            if "openapi" in path or "swagger" in path or "api-docs" in path:
                for p in parse_openapi_paths(body):
                    add_hint(p)
            for p in PATH_IN_TEXT.findall(body):
                add_hint(p)

    for frame in iframe_urls[:12]:
        rec = _fetch(frame, headers)
        harvest_headers(rec)
        if int(rec.get("status") or 0) in LIVE_STATUS:
            harvest_html(rec.get("body") or "")

    for mf in manifest_urls[:8]:
        rec = _fetch(mf, headers)
        harvest_headers(rec)
        if int(rec.get("status") or 0) in LIVE_STATUS:
            for p in parse_manifest_paths(rec.get("body") or ""):
                add_hint(p)

    for sheet in css_urls[:8]:
        rec = _fetch(sheet, headers)
        harvest_headers(rec)
        if int(rec.get("status") or 0) in LIVE_STATUS:
            for p in parse_css_paths(rec.get("body") or ""):
                add_hint(p)

    i = 0
    while i < len(js_urls) and i < 40:
        js = js_urls[i]
        i += 1
        rec = _fetch(js, headers)
        harvest_headers(rec)
        body = rec.get("body") or ""
        add_sinks_from(body)
        for p in PATH_IN_TEXT.findall(body):
            add_hint(p)
        for p in join_concat_urls(body):
            add_hint(p)
        for p in parse_spa_path_configs(body):
            add_hint(p)
        for p in parse_xhr_open(body):
            add_hint(p)
        for p in parse_location_hops(body):
            add_hint(p)
        for p in parse_encoded_paths(body):
            add_hint(p)
        for p in parse_js_escape_paths(body):
            add_hint(p)
        for p in parse_new_url_paths(body):
            add_hint(p)
        for p in parse_template_literal_paths(body):
            add_hint(p)
        for p in parse_new_request_paths(body):
            add_hint(p)
        for p in parse_router_nav_paths(body):
            add_hint(p)
        for p in parse_send_beacon_paths(body):
            add_hint(p)
        for p in parse_entity_hrefs(body):
            add_hint(p)
        for p in parse_css_paths(body):
            add_hint(p)
        for m in re.finditer(
            r"""(?:fetch|axios\.(?:get|post|put|patch))\s*\(\s*["'](/[^"']+)["']""",
            body,
            re.I,
        ):
            add_hint(m.group(1))
        add_gql(body)
        for src in STATIC_JS.findall(body):
            add_js(src)
        for src in parse_worker_urls(body):
            add_js(urljoin(js, src))
        for rel in CHUNK_IMPORT.findall(body):
            add_js(urljoin(js, rel))
        for w in WS_HINT.findall(body):
            if w not in ws_urls:
                ws_urls.append(w)
        for sm in SOURCEMAP.findall(body):
            sm_url = urljoin(js, sm.strip())
            mapped = _fetch(sm_url, headers)
            if int(mapped.get("status") or 0) in LIVE_STATUS:
                for p in paths_from_sourcemap(mapped.get("body") or ""):
                    add_hint(p)

    return {
        "base": base,
        "live_prefixes": live_prefixes,
        "docs": docs,
        "js_urls": js_urls[:40],
        "hinted_paths": hinted_paths[:400],
        "ws_hints": ws_urls[:40],
        "gql_ops": gql_ops[:80],
        "sinks": sink_rows[:200],
        "mass_keys": mass_keys[:80],
        "batch_routes": batch_routes[:80],
        "upload_routes": upload_routes[:80],
        "oob_routes": oob_routes[:80],
        "joints": joints,
        "note": "401/403 count as live. robots/sitemap/OpenAPI paths are hints to fuzz, not the full surface.",
    }


def merge_into_state(engagement: Path, discovered: dict[str, Any]) -> dict[str, Any]:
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
    state.setdefault("live_prefixes", [])
    state.setdefault("collection_routes", [])
    state.setdefault("schema_hint_only", True)
    for pref in discovered.get("live_prefixes") or []:
        if pref not in state["live_prefixes"]:
            state["live_prefixes"].append(pref)
        if pref not in state["collection_routes"] and pref not in {"/"}:
            state["collection_routes"].append(pref)
    for hinted in discovered.get("hinted_paths") or []:
        if hinted not in state["collection_routes"] and hinted.count("/") >= 1:
            state["collection_routes"].append(hinted)
    state.setdefault("graphql_ops", [])
    have_g = {str(o.get("name")) for o in state["graphql_ops"] if isinstance(o, dict)}
    for op in discovered.get("gql_ops") or []:
        n = str(op.get("name") or "")
        if n and n not in have_g:
            state["graphql_ops"].append(op)
            have_g.add(n)
            state["graphql_done"] = True
    sinks.merge_into(state, discovered.get("sinks"))
    state.setdefault("mass_keys", [])
    have_m = {(str(x.get("route")), str(x.get("param"))) for x in state["mass_keys"] if isinstance(x, dict)}
    for mk in discovered.get("mass_keys") or []:
        if isinstance(mk, dict) and (str(mk.get("route")), str(mk.get("param"))) not in have_m:
            state["mass_keys"].append(mk)
            have_m.add((str(mk.get("route")), str(mk.get("param"))))
    state.setdefault("batch_routes", [])
    for br in discovered.get("batch_routes") or []:
        if br not in state["batch_routes"]:
            state["batch_routes"].append(br)
    state.setdefault("upload_routes", [])
    for ur in discovered.get("upload_routes") or []:
        if ur not in state["upload_routes"]:
            state["upload_routes"].append(ur)
    state.setdefault("oob_routes", [])
    for ob in discovered.get("oob_routes") or []:
        if ob not in state["oob_routes"]:
            state["oob_routes"].append(ob)
    state.setdefault("joints", [])
    for j in discovered.get("joints") or []:
        if j not in state["joints"]:
            state["joints"].append(j)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Discover live authenticated surface (not OpenAPI-only)")
    ap.add_argument("--base", required=True)
    ap.add_argument("--cookie", default="")
    ap.add_argument("--bearer", default="")
    ap.add_argument("--engagement", default="")
    args = ap.parse_args(argv)
    if args.engagement:
        with guardian_scope.using_engagement(args.engagement):
            result = discover(args.base, cookie=args.cookie, bearer=args.bearer)
        merge_into_state(Path(args.engagement), result)
    else:
        result = discover(args.base, cookie=args.cookie, bearer=args.bearer)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
