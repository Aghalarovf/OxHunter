#!/usr/bin/env python3
"""Grounded XSS/injection sink names harvested from JS/HAR/URLs.

Does not probe. Writes structured {route, param, oracle} rows for next_action.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

XSS_SINK_PARAMS = {
    "q",
    "search",
    "query",
    "s",
    "keyword",
    "term",
    "html",
    "content",
    "message",
    "comment",
    "name",
    "title",
    "text",
}
SQL_SINK_PARAMS = {"order", "sort", "filter", "where"}

_PATH_QUERY = re.compile(
    r"""['"`](/[^'"`\s?]{0,120})\?([A-Za-z_][A-Za-z0-9_]*)=""",
)
_ABS_URL = re.compile(r"https?://[^\s'\"<>]+", re.I)
_SEARCH_SET = re.compile(
    r"""(?:URLSearchParams|searchParams)\s*(?:\.\s*set)?\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]""",
    re.I,
)
_DOM_ASSIGN = (
    re.compile(r"""(?:\w+\.)?innerHTML\s*=\s*([A-Za-z_][\w]*)""", re.I),
    re.compile(r"""document\.write\s*\(\s*([A-Za-z_][\w]*)""", re.I),
    re.compile(r"""postMessage\s*\(\s*([A-Za-z_][\w]*)""", re.I),
    re.compile(r"""location(?:\.href)?\s*=\s*([A-Za-z_][\w]*)""", re.I),
)
_DOM_SKIP = {"window", "document", "this", "null", "undefined", "location", "href"}
MASS_KEYS = {
    "role",
    "roles",
    "price",
    "isadmin",
    "is_admin",
    "admin",
    "plan",
    "balance",
    "amount",
    "discount",
    "credit",
}
_BATCH_QS = re.compile(r"(?:[?&]ids\[\]=|[?&]ids=|[?&]id=\d+,\d+)", re.I)
_NEAR_PATH = re.compile(r"""['"`](/[^'"`\s?]{1,120})""")
OOB_PARAMS = {
    "url",
    "webhook",
    "redirect",
    "callback",
    "next",
    "return",
    "dest",
    "hook",
}


def classify(param: str) -> str:
    name = (param or "").strip().lower()
    if name in XSS_SINK_PARAMS:
        return "xss"
    if name in SQL_SINK_PARAMS:
        return "injection"
    return ""


def _row(route: str, param: str) -> dict[str, str] | None:
    oracle = classify(param)
    if not oracle:
        return None
    path = (route or "").split("?")[0]
    if not path.startswith("/"):
        return None
    return {"route": path or "/", "param": param, "oracle": oracle}


def from_url(url: str) -> list[dict[str, str]]:
    raw = str(url or "").strip()
    if not raw:
        return []
    if raw.startswith("/") and "?" not in raw:
        return []
    if "://" in raw:
        parsed = urlparse(raw)
        path = parsed.path or "/"
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
    else:
        path = raw.split("?")[0]
        query = raw.split("?", 1)[1] if "?" in raw else ""
        if "://" in path:
            path = urlparse(path).path or "/"
        pairs = parse_qsl(query, keep_blank_values=True)
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for key, _val in pairs:
        row = _row(path, key)
        if not row:
            continue
        mark = (row["route"], row["param"])
        if mark in seen:
            continue
        seen.add(mark)
        out.append(row)
    return out


def post_body_keys(route: str, body: Any) -> list[dict[str, str]]:
    """All JSON object keys on a POST/PUT/PATCH body (join with DOM sinks)."""
    blob = body
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            import json

            blob = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return []
    if not isinstance(blob, dict):
        return []
    path = (route or "").split("?")[0]
    if not path.startswith("/"):
        return []
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for key in blob:
        name = str(key)
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append({"route": path, "param": name, "method": "POST"})
    return out


def from_json_keys(route: str, body: Any) -> list[dict[str, str]]:
    blob = body
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            import json

            blob = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return []
    if not isinstance(blob, dict):
        return []
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for key in blob:
        row = _row(route, str(key))
        if not row:
            continue
        mark = (row["route"], row["param"])
        if mark in seen:
            continue
        seen.add(mark)
        out.append(row)
    return out


def _nearby_route(blob: str) -> str:
    m = _NEAR_PATH.search(blob or "")
    if m:
        return m.group(1).split("?")[0] or "/"
    return "/"


def mass_from_text(text: str) -> list[dict[str, str]]:
    blob = text or ""
    route = _nearby_route(blob)
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rx in (
        re.compile(
            r"""['"](role|roles|price|isAdmin|is_admin|admin|plan|balance|amount|discount|credit)['"]\s*:""",
            re.I,
        ),
        re.compile(
            r"""\b(role|roles|price|isAdmin|is_admin|plan|balance|amount|discount|credit)\s*:""",
            re.I,
        ),
    ):
        for m in rx.finditer(blob):
            param = m.group(1)
            mark = (route, param)
            if mark in seen:
                continue
            seen.add(mark)
            out.append({"route": route, "param": param})
    return out


def upload_from_text(text: str) -> list[str]:
    blob = text or ""
    out: list[str] = []
    if not re.search(r"multipart|FormData|/upload|type\s*=\s*['\"]file['\"]", blob, re.I):
        return out
    for m in re.finditer(r"""['"`](/[^'"`\s?]{0,80}(?:upload|attachment|files?)[^'"`\s?]*)['"`]""", blob, re.I):
        p = m.group(1).split("?")[0]
        if p not in out:
            out.append(p)
    if not out:
        near = _nearby_route(blob)
        if near != "/" and any(n in near.lower() for n in ("upload", "file", "attach")):
            out.append(near)
        elif re.search(r"multipart|FormData|type\s*=\s*['\"]file['\"]", blob, re.I):
            p = _nearby_route(blob)
            if p.startswith("/"):
                out.append(p if p != "/" else "/upload")
    return out


def oob_from_url(url: str) -> list[dict[str, str]]:
    raw = str(url or "").strip()
    if not raw or ("?" not in raw and "://" not in raw):
        if raw.startswith("/") and "?" in raw:
            path = raw.split("?")[0]
            query = raw.split("?", 1)[1]
        else:
            return []
    if "://" in raw:
        parsed = urlparse(raw)
        path = parsed.path or "/"
        query = parsed.query
    elif "?" in raw:
        path = raw.split("?")[0]
        query = raw.split("?", 1)[1]
        if not path.startswith("/"):
            return []
    else:
        return []
    out: list[dict[str, str]] = []
    for key, _val in parse_qsl(query, keep_blank_values=True):
        if str(key).lower() in OOB_PARAMS and path.startswith("/"):
            out.append({"route": path, "param": str(key)})
    return out


def oob_from_text(text: str) -> list[dict[str, str]]:
    blob = text or ""
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(route: str, param: str) -> None:
        route = (route or "").split("?")[0]
        if not route.startswith("/") or route == "/" or not param:
            return
        mark = (route, param.lower())
        if mark in seen:
            return
        seen.add(mark)
        out.append({"route": route, "param": param})

    for m in re.finditer(r"""['"`](/[^'"`\s]{1,160})['"`]""", blob):
        for row in oob_from_url(m.group(1)):
            add(row["route"], row["param"])
    for m in _ABS_URL.finditer(blob):
        for row in oob_from_url(m.group(0).rstrip(").,;")):
            add(row["route"], row["param"])
    for m in _PATH_QUERY.finditer(blob):
        if str(m.group(2)).lower() in OOB_PARAMS:
            add(m.group(1), m.group(2))
    for m in re.finditer(
        r"""[?&](url|webhook|redirect|callback|next|return|dest|hook)=""",
        blob,
        re.I,
    ):
        window = blob[max(0, m.start() - 120) : m.end() + 1]
        route = _nearby_route(window)
        if route == "/":
            route = _nearby_route(blob)
        add(route, m.group(1))
    for m in re.finditer(
        r"""['"](url|webhook|redirect|callback|hook)['"]\s*:""",
        blob,
        re.I,
    ):
        add(_nearby_route(blob), m.group(1))
    return out


def batch_from_text(text: str) -> list[str]:
    blob = text or ""
    out: list[str] = []
    for m in _BATCH_QS.finditer(blob):
        start = max(0, m.start() - 80)
        window = blob[start : m.end()]
        route = _nearby_route(window) if "/" in window else _nearby_route(blob)
        if route not in out:
            out.append(route)
    for m in re.finditer(r"""['"`](/[^'"`\s?]{0,80})\?ids""", blob, re.I):
        p = m.group(1)
        if p not in out:
            out.append(p)
    return out


def from_dom(text: str) -> list[dict[str, str]]:
    blob = text or ""
    route = _nearby_route(blob)
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rx in _DOM_ASSIGN:
        for m in rx.finditer(blob):
            param = m.group(1)
            if param.lower() in _DOM_SKIP:
                continue
            mark = (route, param)
            if mark in seen:
                continue
            seen.add(mark)
            out.append({"route": route, "param": param, "oracle": "xss"})
    return out


def mass_from_json_keys(route: str, body: Any) -> list[dict[str, str]]:
    blob = body
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            import json

            blob = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return []
    if not isinstance(blob, dict):
        return []
    path = (route or "").split("?")[0]
    if not path.startswith("/"):
        return []
    out: list[dict[str, str]] = []
    for key in blob:
        if str(key).lower() in MASS_KEYS or str(key).lower().replace("_", "") in MASS_KEYS:
            out.append({"route": path, "param": str(key)})
    return out


def batch_from_url(url: str) -> list[str]:
    raw = str(url or "")
    if not _BATCH_QS.search(raw):
        return []
    if "://" in raw:
        path = urlparse(raw).path or "/"
    else:
        path = raw.split("?")[0]
        if not path.startswith("/"):
            return []
    return [path or "/"]


def from_text(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(row: dict[str, str] | None) -> None:
        if not row:
            return
        mark = (row["route"], row["param"])
        if mark in seen:
            return
        seen.add(mark)
        out.append(row)

    blob = text or ""
    for m in _PATH_QUERY.finditer(blob):
        add(_row(m.group(1), m.group(2)))
    for m in _ABS_URL.finditer(blob):
        for row in from_url(m.group(0).rstrip(").,;")):
            add(row)
    for row in from_dom(blob):
        add(row)
    return out


def merge_into(state: dict[str, Any], extra: list[Any] | None) -> dict[str, Any]:
    state.setdefault("sinks", [])
    have = {
        (str(s.get("route")), str(s.get("param")), str(s.get("oracle")))
        for s in state["sinks"]
        if isinstance(s, dict)
    }
    for item in extra or []:
        if not isinstance(item, dict):
            continue
        route = str(item.get("route") or "")
        param = str(item.get("param") or "")
        row = _row(route, param)
        if not row and item.get("oracle") in {"xss", "injection"} and route.startswith("/") and param:
            row = {"route": route.split("?")[0], "param": param, "oracle": str(item["oracle"])}
        if not row:
            continue
        if item.get("oracle") in {"xss", "injection"}:
            row["oracle"] = str(item["oracle"])
        mark = (row["route"], row["param"], row["oracle"])
        if mark in have:
            continue
        state["sinks"].append(row)
        have.add(mark)
    return state
