#!/usr/bin/env python3
"""GraphQL recon for any live /graphql: introspection + suggestion brute.

Writes operations into hunt-state so next_action can hunt them. Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

from graphql_harvester import harvest_field_suggestions  # noqa: E402

INTROSPECTION = """
query Introspect {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      kind
      fields {
        name
        args {
          name
          type { name kind ofType { name kind ofType { name kind ofType { name kind } } } }
        }
      }
      inputFields {
        name
        type { name kind ofType { name kind ofType { name kind } } }
      }
    }
  }
}
"""


def _unwrap_gql_type(t: Any) -> dict[str, Any]:
    cur = t if isinstance(t, dict) else {}
    while cur.get("kind") in {"NON_NULL", "LIST"}:
        nxt = cur.get("ofType")
        cur = nxt if isinstance(nxt, dict) else {}
    return cur


def nested_input_fields(schema: dict[str, Any], field: dict[str, Any]) -> list[str]:
    """Walk INPUT_OBJECT args (and one nested INPUT) — not only top-level op names."""
    types = schema.get("types") or []
    by_name = {str(t.get("name")): t for t in types if isinstance(t, dict) and t.get("name")}
    names: list[str] = []

    def walk_input(type_name: str, depth: int) -> None:
        if depth > 2 or not type_name:
            return
        inp = by_name.get(type_name) or {}
        if str(inp.get("kind")) != "INPUT_OBJECT":
            return
        for inf in inp.get("inputFields") or []:
            if not isinstance(inf, dict) or not inf.get("name"):
                continue
            n = str(inf["name"])
            if n not in names:
                names.append(n)
            inner = _unwrap_gql_type(inf.get("type"))
            if str(inner.get("kind")) == "INPUT_OBJECT":
                walk_input(str(inner.get("name") or ""), depth + 1)

    for arg in field.get("args") or []:
        if not isinstance(arg, dict):
            continue
        t = _unwrap_gql_type(arg.get("type"))
        kind = str(t.get("kind") or "")
        tname = str(t.get("name") or "")
        if kind == "INPUT_OBJECT" or (tname in by_name and str(by_name[tname].get("kind")) == "INPUT_OBJECT"):
            walk_input(tname, 0)
    return names


def gql_post(url: str, query: str, headers: dict[str, str], timeout: float = 8.0) -> dict[str, Any]:
    payload = json.dumps({"query": query}).encode()
    hdrs = dict(headers)
    hdrs.setdefault("Content-Type", "application/json")
    hdrs.setdefault("User-Agent", "verumx8-graphql-recon")
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    req = urllib.request.Request(url, data=payload, headers=hdrs, method="POST")
    try:
        opener = http_choke.build_opener(urllib.request.HTTPSHandler(context=ctx), url=url)
        with opener.open(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            raw = json.loads(exc.read().decode("utf-8", errors="replace") or "{}")
        except json.JSONDecodeError:
            raw = {"errors": [{"message": f"http {exc.code}"}]}
    except Exception as exc:
        return {"gql_errors": [{"message": str(exc)}], "data": None}
    if not isinstance(raw, dict):
        return {"gql_errors": [{"message": "non-object"}], "data": None}
    return {"gql_errors": raw.get("errors") or [], "data": raw.get("data")}


def ops_from_introspection(data: Any) -> list[dict[str, Any]]:
    ops: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return ops
    schema = (data.get("__schema") or {}) if isinstance(data.get("__schema"), dict) else {}
    types = schema.get("types") or []
    qname = ((schema.get("queryType") or {}) or {}).get("name")
    mname = ((schema.get("mutationType") or {}) or {}).get("name")
    want = {qname, mname} - {None}
    for t in types:
        if not isinstance(t, dict) or t.get("name") not in want:
            continue
        kind = "mutation" if t.get("name") == mname else "query"
        for f in t.get("fields") or []:
            if isinstance(f, dict) and f.get("name"):
                nested = nested_input_fields(schema, f)
                rec: dict[str, Any] = {"name": f["name"], "kind": kind, "source": "introspection"}
                if nested:
                    rec["nested_fields"] = nested
                    rec["input_fields"] = nested
                ops.append(rec)
    return ops


def ops_from_js(text: str) -> list[dict[str, Any]]:
    from discover_surface import parse_gql_documents

    return list(parse_gql_documents(text or ""))


def _js_from_origin(origin: str, headers: dict[str, str]) -> str:
    from discover_surface import SCRIPT_SRC, STATIC_JS, _fetch

    blobs: list[str] = []
    home = _fetch(origin.rstrip("/") + "/", headers)
    blobs.append(home.get("body") or "")
    srcs: list[str] = []
    for src in list(SCRIPT_SRC.findall(home.get("body") or "")) + list(
        STATIC_JS.findall(home.get("body") or "")
    ):
        if src not in srcs:
            srcs.append(src)
    for src in srcs[:16]:
        if src.startswith("http") or src.startswith("/"):
            u = src if src.startswith("http") else origin.rstrip("/") + src
        else:
            u = origin.rstrip("/") + "/" + src
        blobs.append(_fetch(u, headers).get("body") or "")
    return "\n".join(blobs)


def recon(url: str, *, cookie: str = "", bearer: str = "") -> dict[str, Any]:
    headers: dict[str, str] = {}
    if cookie:
        headers["Cookie"] = cookie
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"

    intro = gql_post(url, INTROSPECTION, headers)
    ops = ops_from_introspection(intro.get("data"))

    def sender(endpoint: str, query: str) -> dict[str, Any]:
        return gql_post(endpoint, query, headers)

    suggestions = harvest_field_suggestions(url, sender)
    have = {o["name"] for o in ops}
    for sug in suggestions:
        name = str(sug.get("name") or sug.get("field") or "")
        if name and name not in have:
            ops.append(
                {
                    "name": name,
                    "kind": str(sug.get("kind") or "query"),
                    "source": "suggestion",
                    "id_args": sug.get("id_args") or [],
                }
            )
            have.add(name)
    origin = url
    if "/graphql" in url:
        origin = url.split("/graphql")[0] or url
    js_blob = _js_from_origin(origin, headers)
    for op in ops_from_js(js_blob):
        n = str(op.get("name") or "")
        if n and n not in have:
            ops.append(op)
            have.add(n)
    return {"url": url, "operations": ops, "introspection_ok": bool(intro.get("data"))}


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
    state["graphql_done"] = True
    state["graphql_url"] = result.get("url")
    state.setdefault("graphql_ops", [])
    have = {str(o.get("name")) for o in state["graphql_ops"] if isinstance(o, dict)}
    for op in result.get("operations") or []:
        n = str(op.get("name") or "")
        if n and n not in have:
            state["graphql_ops"].append(op)
            have.add(n)
    engagement.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="GraphQL introspection + suggestion harvest")
    ap.add_argument("--url", required=True)
    ap.add_argument("--cookie", default="")
    ap.add_argument("--bearer", default="")
    ap.add_argument("--engagement", default="")
    args = ap.parse_args(argv)
    result = recon(args.url, cookie=args.cookie, bearer=args.bearer)
    if args.engagement:
        merge_into_state(Path(args.engagement), result)
        try:
            import observe

            rec = observe.record_cli(
                args.engagement,
                tool="graphql_recon",
                url=args.url,
                method="POST",
                status=200 if result.get("introspection_ok") else 0,
                body=json.dumps({"operations": len(result.get("operations") or [])})[:500],
            )
            if rec:
                result["observation_id"] = rec.get("id")
        except Exception:
            pass
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
