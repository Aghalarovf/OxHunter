#!/usr/bin/env python3
"""Harvest authenticated HAR / XHR logs into instance routes and owned ids.

Collection roots (/api/Users) stay listed. Instance paths (/api/Users/24,
/rest/basket/6) and owned ids are first-class hunt state so next-action can
select them. Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

import sinks  # noqa: E402

INSTANCE_SEG = re.compile(
    r"/("
    r"\d+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{24}"
    r"|[A-Za-z]+[_-]\d+"
    r")(?=/|$)"
)

ID_KEYS = (
    "id",
    "userId",
    "user_id",
    "uid",
    "basketId",
    "basket_id",
    "orderId",
    "order_id",
    "accountId",
    "account_id",
    "orgId",
    "org_id",
    "fileId",
    "file_id",
)


def _load_source(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    path = Path(str(raw))
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    return json.loads(str(raw))


def _path_of_url(url: str) -> str:
    p = urlparse(url)
    path = p.path or url
    if not path.startswith("/"):
        # already a path
        if "://" in url:
            path = urlparse(url).path or "/"
        elif not path.startswith("/"):
            path = "/" + path.lstrip()
    return path.split("?")[0] or "/"


def _family(path: str) -> str:
    return INSTANCE_SEG.sub("/{id}", path)


def _ids_in_path(path: str) -> list[str]:
    return [m.group(1) for m in INSTANCE_SEG.finditer(path)]


def _iter_entries(data: Any) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if isinstance(data, dict):
        log = data.get("log") if isinstance(data.get("log"), dict) else data
        raw_entries = log.get("entries") if isinstance(log, dict) else None
        if isinstance(raw_entries, list):
            for ent in raw_entries:
                if not isinstance(ent, dict):
                    continue
                req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
                resp = ent.get("response") if isinstance(ent.get("response"), dict) else {}
                content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
                entries.append(
                    {
                        "method": str(req.get("method") or ent.get("method") or "GET"),
                        "url": str(req.get("url") or ent.get("url") or ""),
                        "status": resp.get("status") or ent.get("status"),
                        "body": content.get("text") or ent.get("response_body") or ent.get("body") or "",
                    }
                )
            return entries
        for key in ("requests", "data", "items"):
            blob = data.get(key)
            if isinstance(blob, list) and blob and isinstance(blob[0], dict) and (
                blob[0].get("url") or blob[0].get("path") or isinstance(blob[0].get("request"), dict)
            ):
                for ent in blob:
                    if not isinstance(ent, dict):
                        continue
                    req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
                    entries.append(
                        {
                            "method": str(ent.get("method") or req.get("method") or "GET"),
                            "url": str(ent.get("url") or req.get("url") or ent.get("path") or ""),
                            "status": ent.get("status"),
                            "body": ent.get("body") or ent.get("response_body") or "",
                        }
                    )
                return entries
        # already a harvest-like dict
        if "requests" in data and isinstance(data["requests"], list):
            for ent in data["requests"]:
                if isinstance(ent, dict):
                    entries.append(
                        {
                            "method": str(ent.get("method") or "GET"),
                            "url": str(ent.get("url") or ent.get("path") or ""),
                            "status": ent.get("status"),
                            "body": ent.get("body") or ent.get("response_body") or "",
                        }
                    )
            return entries
    if isinstance(data, list):
        for ent in data:
            if not isinstance(ent, dict):
                continue
            req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
            entries.append(
                {
                    "method": str(ent.get("method") or req.get("method") or "GET"),
                    "url": str(ent.get("url") or req.get("url") or ent.get("path") or ""),
                    "status": ent.get("status"),
                    "body": ent.get("response_body") or ent.get("body") or "",
                }
            )
    return entries


def _ids_from_body(body: Any) -> dict[str, list[str]]:
    owned: dict[str, list[str]] = {}
    blob: Any = body
    if isinstance(body, str) and body.strip():
        try:
            blob = json.loads(body)
        except json.JSONDecodeError:
            return owned
    if not isinstance(blob, dict):
        if isinstance(blob, list) and blob and isinstance(blob[0], dict):
            blob = blob[0]
        else:
            return owned

    def add(kind: str, value: Any) -> None:
        if value is None or isinstance(value, (dict, list, bool)):
            return
        s = str(value)
        if not s or s.lower() in {"none", "null"}:
            return
        owned.setdefault(kind, [])
        if s not in owned[kind]:
            owned[kind].append(s)

    for key in ID_KEYS:
        if key in blob:
            kind = re.sub(r"Id$|_id$", "", key, flags=re.I).lower() or "id"
            if kind == "id":
                kind = "object"
            add(kind, blob[key])
    data = blob.get("data") if isinstance(blob.get("data"), dict) else None
    if data:
        nested = _ids_from_body(data)
        for k, vs in nested.items():
            for v in vs:
                add(k, v)
    return owned


def paths_from_request_urls(urls: list[str]) -> list[str]:
    """Captured same-origin request URLs (hash-view XHR) → collection/instance paths."""
    entries: list[dict[str, Any]] = []
    for raw in urls or []:
        u = str(raw or "").strip()
        if not u:
            continue
        entries.append({"url": u, "method": "GET"})
    if not entries:
        return []
    harvested = harvest(entries)
    out: list[str] = []
    for p in harvested.get("collection_routes") or []:
        if p and p not in out:
            out.append(str(p))
    for inst in harvested.get("instance_routes") or []:
        if isinstance(inst, dict) and inst.get("path"):
            p = str(inst["path"])
            if p not in out:
                out.append(p)
    return out


def harvest(source: Any) -> dict[str, Any]:
    data = _load_source(source)
    collection: list[str] = []
    instances: list[dict[str, Any]] = []
    owned: dict[str, list[str]] = {}
    seen_inst: set[str] = set()
    seen_col: set[str] = set()
    leaks: list[dict[str, Any]] = []
    sink_rows: list[dict[str, str]] = []
    mass_keys: list[dict[str, str]] = []
    batch_routes: list[str] = []
    upload_routes: list[str] = []
    oob_routes: list[dict[str, str]] = []
    post_body_keys: list[dict[str, str]] = []

    for ent in _iter_entries(data):
        url = ent.get("url") or ""
        if not url:
            continue
        sink_rows.extend(sinks.from_url(str(url)))
        batch_routes.extend(sinks.batch_from_url(str(url)))
        oob_routes.extend(sinks.oob_from_url(str(url)))
        path = _path_of_url(str(url))
        if any(n in path.lower() for n in ("/upload", "/attachments", "/files")):
            if path not in upload_routes:
                upload_routes.append(path)
        method = str(ent.get("method") or "GET").upper()
        ids = _ids_in_path(path)
        if ids:
            key = f"{method} {path}"
            if key not in seen_inst:
                seen_inst.add(key)
                rec = {
                    "method": method,
                    "path": path,
                    "id": ids[-1],
                    "ids": ids,
                    "family": _family(path),
                }
                instances.append(rec)
            for oid in ids:
                kind = path.strip("/").split("/")[0] if False else "object"
                segs = [s for s in path.split("/") if s]
                kind = segs[-2] if len(segs) >= 2 else "object"
                kind = re.sub(r"s$", "", kind.lower()) if kind.lower().endswith("s") and len(kind) > 3 else kind.lower()
                owned.setdefault(kind, [])
                if oid not in owned[kind]:
                    owned[kind].append(oid)
                leaks.append(
                    {
                        "field": f"{kind}_id",
                        "id": oid,
                        "source": f"{method} {path}",
                        "unlocks_route": path,
                    }
                )
        else:
            if path not in seen_col and path not in {"/", ""}:
                seen_col.add(path)
                collection.append(path)
        sink_rows.extend(sinks.from_json_keys(path, ent.get("body")))
        mass_keys.extend(sinks.mass_from_json_keys(path, ent.get("body")))
        if method in {"POST", "PUT", "PATCH"}:
            post_body_keys.extend(sinks.post_body_keys(path, ent.get("body")))
        body_ids = _ids_from_body(ent.get("body"))
        for kind, vs in body_ids.items():
            owned.setdefault(kind, [])
            for v in vs:
                if v not in owned[kind]:
                    owned[kind].append(v)
                # body id that matches a later/known instance family
                unlock = ""
                for inst in instances:
                    if inst.get("id") == v:
                        unlock = inst["path"]
                        break
                if not unlock:
                    if ids:
                        unlock = path
                    elif path not in {"/", ""}:
                        unlock = path.rstrip("/") + "/" + v
                leaks.append(
                    {
                        "field": f"{kind}_id" if not str(kind).endswith("_id") else str(kind),
                        "id": v,
                        "source": f"{method} {path} body",
                        "unlocks_route": unlock,
                    }
                )

    # Dedup leaks by field+id
    uniq_leaks: list[dict[str, Any]] = []
    seen_l: set[tuple[str, str]] = set()
    for leak in leaks:
        key = (str(leak.get("field")), str(leak.get("id")))
        if key in seen_l:
            continue
        seen_l.add(key)
        uniq_leaks.append(leak)

    inst_by_id: dict[str, str] = {}
    for inst in instances:
        inst_by_id.setdefault(str(inst.get("id")), str(inst.get("path")))
    for leak in uniq_leaks:
        lid = str(leak.get("id") or "")
        if lid in inst_by_id:
            leak["unlocks_route"] = inst_by_id[lid]

    return {
        "collection_routes": collection,
        "instance_routes": instances,
        "owned_ids": owned,
        "leaks": uniq_leaks,
        "sinks": sink_rows,
        "mass_keys": mass_keys,
        "batch_routes": list(dict.fromkeys(batch_routes)),
        "upload_routes": list(dict.fromkeys(upload_routes)),
        "oob_routes": oob_routes,
        "post_body_keys": post_body_keys,
    }


def merge_into_state(engagement: Path, harvested: dict[str, Any]) -> dict[str, Any]:
    engagement = Path(engagement)
    engagement.mkdir(parents=True, exist_ok=True)
    state_path = engagement / "hunt-state.json"
    state: dict[str, Any] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except json.JSONDecodeError:
            state = {}
    state.setdefault("collection_routes", [])
    state.setdefault("instance_routes", [])
    state.setdefault("owned_ids", {})
    state.setdefault("leaks", [])

    for path in harvested.get("collection_routes") or []:
        if path not in state["collection_routes"]:
            state["collection_routes"].append(path)

    have = {f"{x.get('method')} {x.get('path')}" for x in state["instance_routes"] if isinstance(x, dict)}
    for inst in harvested.get("instance_routes") or []:
        key = f"{inst.get('method')} {inst.get('path')}"
        if key not in have:
            state["instance_routes"].append(inst)
            have.add(key)

    for kind, vs in (harvested.get("owned_ids") or {}).items():
        state["owned_ids"].setdefault(kind, [])
        for v in vs:
            if v not in state["owned_ids"][kind]:
                state["owned_ids"][kind].append(v)

    have_l = {(str(x.get("field")), str(x.get("id"))) for x in state["leaks"] if isinstance(x, dict)}
    for leak in harvested.get("leaks") or []:
        key = (str(leak.get("field")), str(leak.get("id")))
        if key not in have_l:
            state["leaks"].append(leak)
            have_l.add(key)

    sinks.merge_into(state, harvested.get("sinks"))
    state.setdefault("mass_keys", [])
    have_m = {(str(x.get("route")), str(x.get("param"))) for x in state["mass_keys"] if isinstance(x, dict)}
    for mk in harvested.get("mass_keys") or []:
        if not isinstance(mk, dict):
            continue
        mark = (str(mk.get("route")), str(mk.get("param")))
        if mark in have_m:
            continue
        state["mass_keys"].append(mk)
        have_m.add(mark)
    state.setdefault("batch_routes", [])
    for br in harvested.get("batch_routes") or []:
        if br not in state["batch_routes"]:
            state["batch_routes"].append(br)
    state.setdefault("upload_routes", [])
    for ur in harvested.get("upload_routes") or []:
        if ur not in state["upload_routes"]:
            state["upload_routes"].append(ur)
    state.setdefault("oob_routes", [])
    have_o = set()
    for existing in state["oob_routes"]:
        if isinstance(existing, dict):
            have_o.add((str(existing.get("route")), str(existing.get("param") or "").lower()))
        else:
            have_o.add((str(existing), ""))
    for ob in harvested.get("oob_routes") or []:
        if isinstance(ob, dict):
            mark = (str(ob.get("route")), str(ob.get("param") or "").lower())
            if mark in have_o:
                continue
            state["oob_routes"].append(ob)
            have_o.add(mark)
        else:
            s = str(ob)
            if (s, "") not in have_o:
                state["oob_routes"].append(s)
                have_o.add((s, ""))
    state.setdefault("post_body_keys", [])
    have_p = {(str(x.get("route")), str(x.get("param")).lower()) for x in state["post_body_keys"] if isinstance(x, dict)}
    for pk in harvested.get("post_body_keys") or []:
        if not isinstance(pk, dict):
            continue
        mark = (str(pk.get("route")), str(pk.get("param") or "").lower())
        if mark in have_p:
            continue
        state["post_body_keys"].append(pk)
        have_p.add(mark)
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    assets = engagement / "ASSETS.md"
    lines = ["# harvested instance routes", ""]
    for inst in state["instance_routes"]:
        if isinstance(inst, dict):
            lines.append(f"- `{inst.get('method', 'GET')} {inst.get('path')}` id={inst.get('id')} family={inst.get('family')}")
    existing = assets.read_text(encoding="utf-8", errors="replace") if assets.is_file() else ""
    if "# harvested instance routes" not in existing:
        with assets.open("a", encoding="utf-8") as fh:
            fh.write("\n" + "\n".join(lines) + "\n")
    return state


def ingest_har(engagement: Path, source: Any) -> dict[str, Any]:
    """Merge HAR/XHR into hunt-state without running recon_pass."""
    return merge_into_state(Path(engagement), harvest(source))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Harvest HAR/XHR into instance routes and owned ids")
    ap.add_argument("source", help="HAR JSON file, XHR JSON array, or - for stdin")
    ap.add_argument("--engagement", default="", help="optional engagement dir to write hunt-state.json")
    args = ap.parse_args(argv)
    raw: Any
    if args.source == "-":
        raw = json.loads(sys.stdin.read())
    else:
        raw = Path(args.source)
    result = harvest(raw)
    if args.engagement:
        merge_into_state(Path(args.engagement), result)
        # re-read merged so CLI shows what next-action will see
        merged = json.loads((Path(args.engagement) / "hunt-state.json").read_text(encoding="utf-8"))
        result = {
            "collection_routes": merged.get("collection_routes") or result["collection_routes"],
            "instance_routes": merged.get("instance_routes") or result["instance_routes"],
            "owned_ids": merged.get("owned_ids") or result["owned_ids"],
            "leaks": merged.get("leaks") or result["leaks"],
        }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
