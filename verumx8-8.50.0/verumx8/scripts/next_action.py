#!/usr/bin/env python3
"""Select exactly one next hunt action from engagement state.

Prefers Intensify hops (leaked ids, instance routes, siblings) over
class-tourism probes (jwt/protocol/race/auth-lifecycle) unless a matching
product joint is present. Authorized testing only.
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

import shutil

from sinks import SQL_SINK_PARAMS, XSS_SINK_PARAMS  # noqa: E402


def _sqlmap_fields(param: str) -> dict[str, Any]:
    """sqlmap only if on PATH and only this param — not a host catalog."""
    if not shutil.which("sqlmap"):
        return {}
    return {
        "sqlmap": True,
        "sqlmap_param": param,
        "sqlmap_note": f"sqlmap -p {param} on this route only — not host-wide",
    }

TOURISM_PROBES = ("jwt-probe", "protocol-probe", "race-probe", "auth-lifecycle")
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
GQL_SENSITIVE = {
    "email",
    "balance",
    "role",
    "phone",
    "ssn",
    "password",
    "secret",
    "token",
    "salary",
    "ssn",
}
INVITE_NEEDLES = (
    "invite",
    "invitation",
    "share-link",
    "magic-link",
    "referral",
    "accept-invite",
    "invite_token",
)
TENANT_SEG = re.compile(
    r"/(orgs|organizations|tenants|accounts)/([^/]+)",
    re.I,
)
LIVENESS_RE = re.compile(
    r"(?im)^\s*liveness(?:_url)?\s*:\s*(\S+)",
)
TOURISM_CLASSES = {"jwt", "protocol", "race", "auth-lifecycle", "cors", "xxe"}
OPEN_COVERAGE = {
    "unknown",
    "discovered",
    "enumerated",
    "touched",
    "untested",
    "shape-missing",
}
# Kind → resource path segments. Joined with *observed* API prefixes on the
# target (never a single product's routes). Fallback prefixes are generic SaaS.
RESOURCE_BY_KIND: dict[str, tuple[str, ...]] = {
    "job": ("jobs", "export/jobs", "exports", "tasks"),
    "usr": ("users", "accounts", "profiles", "members"),
    "user": ("users", "accounts", "profiles", "members"),
    "inv": ("invoices", "bills", "ledger"),
    "invoice": ("invoices", "bills"),
    "prj": ("projects", "workspaces", "orgs"),
    "project": ("projects", "workspaces"),
    "file": ("files", "uploads", "attachments"),
    "ord": ("orders", "checkouts"),
    "order": ("orders", "checkouts"),
}
FALLBACK_PREFIXES = ("/api", "/api/v1", "/api/v2", "/rest")

JOINT_FOR_PROBE = {
    "jwt-probe": ("jwt", "jwks", "jwk", "bearer-jwt", "alg"),
    "protocol-probe": ("xml", "xxe", "cors", "redirect", "host-header", "host header"),
    "race-probe": ("coupon", "voucher", "single-use", "race", "idempotency"),
    "auth-lifecycle": ("oauth", "refresh", "session-rotation", "pkce", "logout"),
}

INSTANCE_SEG = re.compile(
    r"/("
    r"\d+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{24}"
    r"|[A-Za-z]+[_-]\d+"
    r")(?=/|$)"
)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _norm_probe(value: str | None) -> str:
    raw = (value or "").strip().lower()
    raw = raw.replace("_", "-")
    if raw.endswith(".py"):
        raw = raw[:-3]
    return raw


def joint_present(state: dict[str, Any], probe: str) -> bool:
    """True when PRODUCT/harvest shows a joint that justifies this probe."""
    probe = _norm_probe(probe)
    needles = JOINT_FOR_PROBE.get(probe)
    if not needles:
        return False
    blob_parts: list[str] = []
    for key in ("joints", "seen_tokens", "seen_signals"):
        blob_parts.extend(str(x).lower() for x in _as_list(state.get(key)))
    product = str(state.get("product_text") or "").lower()
    blob = " ".join(blob_parts) + " " + product
    return any(n in blob for n in needles)


def is_tourism(item: dict[str, Any], state: dict[str, Any]) -> bool:
    probe = _norm_probe(item.get("probe") or item.get("helper") or "")
    cls = str(item.get("class") or "").strip().lower()
    if probe in TOURISM_PROBES or cls in TOURISM_CLASSES:
        return not joint_present(state, probe or cls)
    return False


def _instance_path(path: str) -> bool:
    return bool(INSTANCE_SEG.search(path or ""))


def _route_of(item: Any) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        return str(item.get("path") or item.get("route") or item.get("url") or "")
    return ""


def parse_markdown_leaks(text: str) -> list[dict[str, Any]]:
    leaks: list[dict[str, Any]] = []
    for m in re.finditer(
        r"leak(?:ed)?\s+([A-Za-z0-9_]+)=([A-Za-z0-9_-]+)",
        text,
        re.I,
    ):
        leaks.append(
            {
                "field": m.group(1),
                "id": m.group(2),
                "source": "markdown",
            }
        )
    for m in re.finditer(
        r"(?:leaked|extra field|object id)\s+([A-Za-z0-9_]+)",
        text,
        re.I,
    ):
        field = m.group(1)
        if not any(x.get("field") == field for x in leaks):
            leaks.append({"field": field, "source": "markdown"})
    return leaks


def parse_coverage(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    blocks = re.split(r"\n(?=id:\s*)", text)
    for block in blocks:
        mid = re.search(r"^id:\s*(\S+)", block, re.M)
        if not mid:
            continue
        row: dict[str, Any] = {"id": mid.group(1)}
        for key in ("node", "status", "reason"):
            km = re.search(rf"^{key}:\s*(.+)$", block, re.M | re.I)
            if km:
                row[key.lower()] = km.group(1).strip()
        rows.append(row)
    return rows


def _kind_for_id(oid: str, field: str = "") -> str:
    blob = f"{field} {oid}".lower()
    if oid.startswith("job_") or "job" in blob or "export" in blob:
        return "job"
    if oid.startswith("usr_") or re.search(r"\buser", blob):
        return "usr"
    if oid.startswith("inv_") or "invoice" in blob:
        return "inv"
    if oid.startswith("prj_") or "project" in blob:
        return "prj"
    if oid.startswith("ord_") or "order" in blob:
        return "ord"
    if "file" in blob:
        return "file"
    return ""


def observed_api_prefixes(state: dict[str, Any] | None) -> list[str]:
    """API prefixes already seen on THIS target (JS/HAR/live), plus generic fallbacks."""
    found: list[str] = []

    def add(path: str) -> None:
        path = (path or "").split("?")[0]
        if not path.startswith("/"):
            return
        parts = [p for p in path.split("/") if p]
        if not parts:
            return
        if parts[0].lower() in {"api", "rest", "graphql", "internal", "admin", "mobile"}:
            pref = "/" + parts[0]
            if pref not in found:
                found.append(pref)
            if len(parts) > 1 and re.match(r"v\d+$", parts[1], re.I):
                pref2 = pref + "/" + parts[1]
                if pref2 not in found:
                    found.append(pref2)

    if state:
        for item in list(state.get("collection_routes") or []) + list(state.get("instance_routes") or []):
            add(_route_of(item) if not isinstance(item, str) else item)
        for pref in _as_list(state.get("live_prefixes")):
            add(str(pref))
    for pref in FALLBACK_PREFIXES:
        if pref not in found:
            found.append(pref)
    return found


def routes_for_leaked_id(oid: str, field: str = "", state: dict[str, Any] | None = None) -> list[str]:
    kind = _kind_for_id(oid, field)
    resources = RESOURCE_BY_KIND.get(kind) or ((kind,) if kind else ())
    if not oid:
        return []
    out: list[str] = []
    for pref in observed_api_prefixes(state):
        if resources:
            for res in resources:
                for suffix in ("", "/download", "/run"):
                    cand = f"{pref}/{res}/{oid}{suffix}"
                    if cand not in out:
                        out.append(cand)
        else:
            cand = f"{pref}/{oid}"
            if cand not in out:
                out.append(cand)
    return out


def parse_hypotheses(text: str) -> list[dict[str, Any]]:
    cards: list[dict[str, Any]] = []
    blocks = re.split(r"\n(?=id:\s*)", text)
    for block in blocks:
        mid = re.search(r"^id:\s*(\S+)", block, re.M)
        if not mid:
            continue
        card: dict[str, Any] = {"id": mid.group(1)}
        for key in ("class", "asset", "status", "evidence_span", "probe", "helper", "ev"):
            km = re.search(rf"^{key}:\s*(.+)$", block, re.M | re.I)
            if km:
                card[key.lower()] = km.group(1).strip()
        cards.append(card)
    return cards


def load_state(engagement: Path) -> dict[str, Any]:
    engagement = Path(engagement)
    state = _load_json(engagement / "hunt-state.json")
    state.setdefault("leaks", [])
    state.setdefault("instance_routes", [])
    state.setdefault("collection_routes", [])
    state.setdefault("owned_ids", {})
    state.setdefault("joints", [])
    state.setdefault("seen_tokens", [])
    state.setdefault("hypotheses", [])
    state.setdefault("queue", [])
    state.setdefault("deep_routes", [])
    state.setdefault("actors", 0)
    state.setdefault("harvested_ids", {})
    state.setdefault("coverage", [])
    state.setdefault("matrix_untested", [])

    product = _read(engagement / "PRODUCT.md")
    state["product_text"] = product
    low_prod = product.lower()
    if any(n in low_prod for n in INVITE_NEEDLES):
        state.setdefault("joints", [])
        if "invite" not in [str(x).lower() for x in state["joints"]]:
            state["joints"].append("invite")
    taint = _read(engagement / "TAINT.md")
    hyps_text = _read(engagement / "HYPOTHESES.md")
    queue_text = _read(engagement / "QUEUE.md")
    assets = _read(engagement / "ASSETS.md")
    state["product_text"] = product

    md_leaks = parse_markdown_leaks(taint + "\n" + hyps_text + "\n" + product)
    existing_fields = {str(x.get("field")) for x in state["leaks"] if isinstance(x, dict)}
    for leak in md_leaks:
        if leak.get("field") not in existing_fields:
            state["leaks"].append(leak)
            existing_fields.add(leak.get("field"))

    parsed_hyps = parse_hypotheses(hyps_text)
    have = {str(h.get("id")) for h in state["hypotheses"] if isinstance(h, dict)}
    for card in parsed_hyps:
        if card["id"] not in have:
            state["hypotheses"].append(card)

    parsed_queue = parse_hypotheses(queue_text)
    have_q = {str(h.get("id")) for h in state["queue"] if isinstance(h, dict)}
    for card in parsed_queue:
        if card["id"] not in have_q:
            state["queue"].append(card)

    for m in re.finditer(r"(/(?:api|rest|graphql)[^\s`'\"]+)", assets, re.I):
        path = m.group(1).split("?")[0]
        if _instance_path(path):
            routes = [_route_of(x) for x in state["instance_routes"]]
            if path not in routes:
                state["instance_routes"].append({"path": path})
        else:
            cols = [str(x) if not isinstance(x, dict) else _route_of(x) for x in state["collection_routes"]]
            if path not in cols and path.count("/") >= 2:
                state["collection_routes"].append(path)

    cov_rows = parse_coverage(_read(engagement / "COVERAGE.md"))
    have_c = {str(r.get("id")) for r in state["coverage"] if isinstance(r, dict)}
    for row in cov_rows:
        if row["id"] not in have_c:
            state["coverage"].append(row)

    matrix_text = _read(engagement / "MATRIX.md")
    for m in re.finditer(r"`(/[^`]+)`[^\n]*untested", matrix_text, re.I):
        path = m.group(1)
        if path not in state["matrix_untested"]:
            state["matrix_untested"].append(path)
    if "untested" in matrix_text.lower():
        for m in re.finditer(r"(/(?:api|rest|graphql)[^\s|`]+)", matrix_text, re.I):
            path = m.group(1).split("?")[0]
            if path not in state["matrix_untested"]:
                state["matrix_untested"].append(path)

    auth = _read(engagement / "AUTH.md")
    state["auth_text"] = auth
    actor_hits = re.findall(r"^\s*-\s*id:\s*", auth, re.M)
    if actor_hits and not state.get("actors"):
        state["actors"] = len(actor_hits)
    state.setdefault("sinks", [])
    lm = LIVENESS_RE.search(auth)
    if lm and not state.get("liveness_url"):
        state["liveness_url"] = lm.group(1).strip().strip("`")
    oob_text = _read(engagement / "OOB.md")
    state["oob_text"] = oob_text
    om = re.search(r"(?im)^\s*(?:url|oob|callback)\s*:\s*(\S+)", oob_text)
    if om:
        state["oob_url"] = om.group(1).strip().strip("`")
    elif re.search(r"https?://", oob_text):
        hm = re.search(r"https?://\S+", oob_text)
        if hm:
            state["oob_url"] = hm.group(0)
    graph_text = _read(engagement / "GRAPH.md")
    edges: list[str] = []
    for gm in re.finditer(r"(/(?:api|rest|graphql|export|jobs)[A-Za-z0-9_./{}-]*)", graph_text, re.I):
        p = gm.group(1).split("?")[0]
        if p not in edges and p.count("/") >= 2:
            edges.append(p)
    if edges:
        state.setdefault("graph_edges", [])
        for p in edges:
            if p not in state["graph_edges"]:
                state["graph_edges"].append(p)
    return state


def _unlock_route(leak: dict[str, Any], state: dict[str, Any]) -> str:
    lid = str(leak.get("id") or leak.get("value") or "")
    field = str(leak.get("field") or "").lower()
    explicit = str(leak.get("unlocks_route") or leak.get("unlocks") or leak.get("route") or "")
    if explicit and lid:
        exp = explicit.rstrip("/")
        # Slug ids (aa, me) are not INSTANCE_SEG; never append if already the last segment.
        if exp == lid or exp.endswith("/" + lid):
            return exp
    for item in state.get("instance_routes") or []:
        path = _route_of(item)
        if lid and lid in INSTANCE_SEG.findall(path):
            return path
        if lid and re.search(rf"/{re.escape(lid)}(?:/|$)", path):
            return path
        family = str(item.get("family") if isinstance(item, dict) else "")
        if family and lid:
            built = family.replace("{id}", lid).replace("{uuid}", lid)
            if built == path:
                return path
    if explicit and _instance_path(explicit):
        return explicit
    if explicit and lid and not _instance_path(explicit):
        return explicit.rstrip("/") + "/" + lid
    if lid:
        token = field.replace("_id", "").replace("id", "").strip("_") or "objects"
        return f"/api/{token}/{lid}"
    return explicit


def _is_deep(route: str, deep: set[str]) -> bool:
    """Exact path only. A deep parent must not hide sibling/version routes."""
    if not route:
        return False
    norm = route.rstrip("/") or "/"
    for d in deep:
        if not d:
            continue
        dn = str(d).rstrip("/") or "/"
        if norm == dn:
            return True
    return False


def _done_status(card: dict[str, Any]) -> bool:
    status = str(card.get("status") or "").upper()
    return any(s in status for s in ("CONFIRMED", "SURVIVES", "REFUTED", "DONE", "CLOSED"))


def _obs_path(obs: dict[str, Any]) -> str:
    req = obs.get("request") if isinstance(obs.get("request"), dict) else {}
    url = str(req.get("url") or "")
    if not url:
        return ""
    if "://" in url:
        from urllib.parse import urlparse as _up

        return (_up(url).path or "").split("?")[0]
    return url.split("?")[0]


def pending_replays(engagement: Path) -> list[dict[str, Any]]:
    """Hunt-role observations that have no replay OBS on the same route.

    Does not replay. Forces a Replay *agent* hop so skip is not idle/tourism.
    """
    try:
        from observe import load_observations
    except Exception:
        return []
    recs = load_observations(Path(engagement))
    replay_paths: set[str] = set()
    replay_hyps: set[str] = set()
    for rec in recs:
        if str(rec.get("role") or "").lower() != "replay":
            continue
        p = _obs_path(rec)
        if p:
            replay_paths.add(p)
        hid = str(rec.get("hypothesis_id") or "")
        if hid:
            replay_hyps.add(hid)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rec in recs:
        if str(rec.get("role") or "").lower() != "hunt":
            continue
        p = _obs_path(rec)
        hid = str(rec.get("hypothesis_id") or "")
        if p and p in replay_paths:
            continue
        if hid and hid in replay_hyps:
            continue
        key = p or str(rec.get("id"))
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "id": f"REPLAY-{rec.get('id')}",
                "action": "GET",
                "route": p or "/",
                "reason": (
                    "isolated Replay agent must re-exploit hunt "
                    f"{rec.get('id')} — Python does not replay; skip is not allowed"
                ),
                "kind": "replay-validate",
                "probe": None,
                "priority": 99,
                "observation_id": rec.get("id"),
            }
        )
    return out


def _owner_witness_paths(engagement: Path) -> set[str]:
    try:
        from observe import load_observations
    except Exception:
        return set()
    out: set[str] = set()
    for rec in load_observations(Path(engagement)):
        if str(rec.get("role") or "").lower() != "hunt":
            continue
        w = rec.get("class_witness") if isinstance(rec.get("class_witness"), dict) else {}
        if not (w.get("owner_witness") or w.get("owner") or w.get("semantic_witness")):
            continue
        p = _obs_path(rec)
        if p:
            out.add(p)
    return out


def identity_four_leftovers(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Force an identity-four agent hop. Does not send A-B-A itself."""
    try:
        actors = int(state.get("actors") or 0)
    except (TypeError, ValueError):
        actors = 0
    if actors < 2:
        return []
    wv = state.get("worldview") or {}
    done = {str(x) for x in (wv.get("identity_four_done") or [])}
    owner_paths: set[str] = set()
    eng_raw = state.get("_engagement")
    if eng_raw:
        owner_paths = _owner_witness_paths(Path(str(eng_raw)))
    by_path: dict[str, set[str]] = {}
    for item in state.get("instance_routes") or []:
        path = _route_of(item)
        if not path.startswith("/"):
            continue
        method = "GET"
        if isinstance(item, dict):
            method = str(item.get("method") or "GET").upper() or "GET"
        by_path.setdefault(path, set()).add(method)
    auth_blob = str(state.get("auth_text") or "").lower()
    stale = any(w in auth_blob for w in ("stale", "revoked", "expired"))
    feet = "unauth/A/B/stale" if stale else "unauth/A/B"
    out: list[dict[str, Any]] = []
    for path, methods in by_path.items():
        if path in done or path in owner_paths:
            continue
        mutating = [m for m in ("POST", "PUT", "PATCH") if m in methods]
        action = mutating[0] if mutating else "GET"
        out.append(
            {
                "id": f"ID4-{path}",
                "action": action,
                "route": path,
                "reason": (
                    f"identity-four on instance ({feet}) — "
                    "Python does not send A-B-A; skip is not jwt/idle"
                ),
                "kind": "identity-four",
                "probe": None,
                "priority": 97,
            }
        )
    return out


def _hop_key(hop: dict[str, Any]) -> str:
    route = str(hop.get("route") or "").split("?")[0]
    kind = str(hop.get("kind") or "recon-hit")
    return f"{route}|{kind}"


def _assigned_keys(state: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for item in _as_list(state.get("wave_assigned")):
        if isinstance(item, str) and item:
            out.add(item)
        elif isinstance(item, dict):
            out.add(_hop_key(item))
    return out


def grounded_leftovers(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Mass-assign, GQL field, batch-id, invite/token, tenant, liveness hops.

    Does not send A-B-A or tamper bodies.
    """
    deep = {_route_of(x) for x in _as_list(state.get("deep_routes"))}
    out: list[dict[str, Any]] = []

    for item in state.get("mass_keys") or []:
        if not isinstance(item, dict):
            continue
        route = str(item.get("route") or "")
        param = str(item.get("param") or item.get("key") or "")
        if not route.startswith("/") or not param or _is_deep(route, deep):
            continue
        out.append(
            {
                "id": f"MASS-{route}-{param}",
                "action": "PATCH",
                "route": route,
                "reason": (
                    f"harvested privilege/price key {param} on {route} — "
                    "agent hunts mass-assignment; Python does not tamper"
                ),
                "kind": "mass-assign",
                "probe": None,
                "priority": 97,
            }
        )

    for op in state.get("graphql_ops") or []:
        if not isinstance(op, dict):
            continue
        name = str(op.get("name") or "")
        args = [str(x).lower() for x in _as_list(op.get("id_args") or op.get("args"))]
        fields = [
            str(x).lower()
            for x in _as_list(op.get("nested_fields") or op.get("subfields") or op.get("input_fields"))
        ]
        has_id = any("id" in a for a in args) or "id" in args
        sensitive = [f for f in fields if f in GQL_SENSITIVE]
        if not name or not has_id or not sensitive:
            continue
        if _is_deep("/graphql", deep):
            continue
        out.append(
            {
                "id": f"GQLFIELD-{name}",
                "action": "POST",
                "route": "/graphql",
                "reason": (
                    f"GraphQL {name} has id arg plus sensitive field {sensitive[0]} — "
                    "field-level leftover; skip jwt"
                ),
                "kind": "gql-field",
                "probe": None,
                "priority": 97,
            }
        )

    batch_routes = [str(x) for x in _as_list(state.get("batch_routes"))]
    for item in state.get("instance_routes") or []:
        path = _route_of(item)
        if "ids[]" in path or "ids=" in path:
            batch_routes.append(path)
    for route in batch_routes:
        route = str(route).split("?")[0]
        if not route.startswith("/") or _is_deep(route, deep):
            continue
        out.append(
            {
                "id": f"BATCH-{route}",
                "action": "GET",
                "route": route,
                "reason": "batch-id shape (ids[] / id=1,2) — family not closed by a single-id deny",
                "kind": "batch-id",
                "probe": None,
                "priority": 97,
            }
        )

    blob_parts = [str(x).lower() for x in _as_list(state.get("joints"))]
    blob_parts.append(str(state.get("product_text") or "").lower())
    blob_parts.append(str(state.get("auth_text") or "").lower())
    joint_blob = " ".join(blob_parts)
    if any(n in joint_blob for n in INVITE_NEEDLES):
        invite_route = "/invite"
        for path in list(state.get("collection_routes") or []) + [
            _route_of(x) for x in (state.get("instance_routes") or [])
        ]:
            pl = str(path).lower()
            if any(n in pl for n in ("invite", "share", "referral")):
                invite_route = str(path).split("?")[0]
                break
        if invite_route.startswith("/") and not _is_deep(invite_route, deep):
            out.append(
                {
                    "id": f"INVITE-{invite_route}",
                    "action": "GET",
                    "route": invite_route,
                    "reason": "invite/token joint — token aimed at you; intensify, do not jwt",
                    "kind": "invite-token",
                    "probe": None,
                    "priority": 97,
                }
            )

    tenant_ids: dict[str, set[str]] = {}
    tenant_paths: list[str] = []
    for item in state.get("instance_routes") or []:
        path = _route_of(item)
        m = TENANT_SEG.search(path)
        if not m:
            continue
        tenant_ids.setdefault(m.group(1).lower(), set()).add(m.group(2))
        tenant_paths.append(path)
    for ident, routes in (state.get("identity_delta") or {}).items():
        if ident not in {"a_not_b", "b_not_a", "only_a", "only_b"}:
            continue
        for path in _as_list(routes):
            if TENANT_SEG.search(str(path)):
                tenant_paths.append(str(path))
    multi = any(len(v) >= 2 for v in tenant_ids.values())
    if multi or (len({TENANT_SEG.search(p).group(2) for p in tenant_paths if TENANT_SEG.search(p)}) >= 2):
        for path in tenant_paths:
            path = str(path).split("?")[0]
            if not path.startswith("/") or _is_deep(path, deep):
                continue
            out.append(
                {
                    "id": f"TENANT-{path}",
                    "action": "GET",
                    "route": path,
                    "reason": "tenant prefix mismatch — same object, other tenant; Python does not swap",
                    "kind": "tenant-escape",
                    "probe": None,
                    "priority": 97,
                }
            )
            break

    oob = str(state.get("oob_url") or "").strip()
    oob_routes = []
    for x in _as_list(state.get("oob_routes")):
        if isinstance(x, dict):
            r = str(x.get("route") or "")
        else:
            r = str(x)
        if r.startswith("/") and r not in oob_routes:
            oob_routes.append(r)
    if oob:
        for item in list(state.get("sinks") or []) + list(state.get("mass_keys") or []):
            if not isinstance(item, dict):
                continue
            p = str(item.get("param") or "").lower()
            if p in {"url", "webhook", "redirect", "callback", "next", "return", "dest", "hook"}:
                r = str(item.get("route") or "")
                if r.startswith("/") and r not in oob_routes:
                    oob_routes.append(r)
        for path in list(state.get("collection_routes") or []):
            pl = str(path).lower()
            if any(n in pl for n in ("webhook", "callback", "redirect", "oob")):
                p = str(path).split("?")[0]
                if p not in oob_routes:
                    oob_routes.append(p)
    if oob:
        for route in oob_routes:
            route = str(route).split("?")[0]
            if not route.startswith("/") or route == "/" or _is_deep(route, deep):
                continue
            out.append(
                {
                    "id": f"OOB-{route}",
                    "action": "GET",
                    "route": route,
                    "reason": "OOB.md set and url/webhook/redirect sink grounded — agent hunts; Python does not fire OOB",
                    "kind": "oob-sink",
                    "probe": None,
                    "priority": 97,
                }
            )

    upload_routes = [str(x) for x in _as_list(state.get("upload_routes"))]
    for path in list(state.get("collection_routes") or []) + [
        _route_of(x) for x in (state.get("instance_routes") or [])
    ]:
        pl = str(path).lower()
        if any(n in pl for n in ("upload", "multipart", "attachment", "/file")):
            p = str(path).split("?")[0]
            if p not in upload_routes:
                upload_routes.append(p)
    for route in upload_routes:
        route = str(route).split("?")[0]
        if not route.startswith("/") or _is_deep(route, deep):
            continue
        out.append(
            {
                "id": f"UPLOAD-{route}",
                "action": "POST",
                "route": route,
                "reason": "upload/multipart joint — leftover; Python does not post files",
                "kind": "upload",
                "probe": None,
                "priority": 97,
            }
        )

    auth_blob = str(state.get("auth_text") or "").lower()
    cookie_sess = "cookie" in auth_blob
    csrf_seen = any("csrf" in str(x).lower() for x in _as_list(state.get("seen_tokens")))
    csrf_seen = csrf_seen or "csrf" in auth_blob
    if cookie_sess and not csrf_seen:
        for item in state.get("instance_routes") or []:
            method = str(item.get("method") or "GET").upper() if isinstance(item, dict) else "GET"
            path = _route_of(item)
            if method not in {"POST", "PUT", "PATCH", "DELETE"} or not path.startswith("/"):
                continue
            if _is_deep(path, deep):
                continue
            out.append(
                {
                    "id": f"CSRF-{path}",
                    "action": method,
                    "route": path,
                    "reason": "cookie session + mutating method, no CSRF token harvested — leftover",
                    "kind": "csrf",
                    "probe": None,
                    "priority": 97,
                }
            )
            break
        if not any(x.get("kind") == "csrf" for x in out):
            for path in state.get("collection_routes") or []:
                pl = str(path).lower()
                if any(n in pl for n in ("/update", "/save", "/create", "/delete", "/edit")):
                    p = str(path).split("?")[0]
                    if p.startswith("/") and not _is_deep(p, deep):
                        out.append(
                            {
                                "id": f"CSRF-{p}",
                                "action": "POST",
                                "route": p,
                                "reason": "cookie session + mutating collection, no CSRF token harvested — leftover",
                                "kind": "csrf",
                                "probe": None,
                                "priority": 97,
                            }
                        )
                        break

    post_params = {
        str(x.get("param") or "").lower()
        for x in (state.get("mass_keys") or [])
        if isinstance(x, dict)
    }
    for item in state.get("post_body_keys") or []:
        if isinstance(item, dict):
            post_params.add(str(item.get("param") or "").lower())
    for route, hits in (state.get("params_by_route") or {}).items():
        for h in hits or []:
            if isinstance(h, dict) and str(h.get("method") or "GET").upper() in {"POST", "PUT", "PATCH"}:
                post_params.add(str(h.get("param") or "").lower())
    for sink in state.get("sinks") or []:
        if not isinstance(sink, dict):
            continue
        if str(sink.get("oracle") or "") != "xss":
            continue
        param = str(sink.get("param") or "").lower()
        route = str(sink.get("route") or "").split("?")[0]
        if param and param in post_params and route.startswith("/") and not _is_deep(route, deep):
            out.append(
                {
                    "id": f"STORED-{route}-{param}",
                    "action": "POST",
                    "route": route,
                    "reason": (
                        f"same input {param} POSTed and assigned to a DOM sink — "
                        "stored-xss leftover; Python does not fire XSS"
                    ),
                    "kind": "stored-xss",
                    "probe": "xss_oracle",
                    "priority": 98,
                }
            )

    for edge in _as_list(state.get("graph_edges")):
        dest = ""
        if isinstance(edge, dict):
            dest = str(edge.get("to") or edge.get("route") or edge.get("unlocks") or "")
        else:
            dest = str(edge)
        dest = dest.split("?")[0]
        if dest.startswith("/") and not _is_deep(dest, deep):
            out.append(
                {
                    "id": f"CHAIN-{dest}",
                    "action": "GET",
                    "route": dest,
                    "reason": "GRAPH/leak sibling-path chain — intensify leftover; Python does not chain",
                    "kind": "chain",
                    "probe": None,
                    "priority": 96,
                }
            )
            break
    for leak in state.get("leaks") or []:
        if not isinstance(leak, dict):
            continue
        dest = str(leak.get("unlocks_route") or leak.get("unlocks") or "").split("?")[0]
        src = str(leak.get("source") or "")
        if dest.startswith("/") and src and dest not in src and not _is_deep(dest, deep):
            out.append(
                {
                    "id": f"CHAIN-{dest}",
                    "action": "GET",
                    "route": dest,
                    "reason": "leak unlocks sibling path — chain leftover",
                    "kind": "chain",
                    "probe": None,
                    "priority": 96,
                }
            )
            break

    live = str(state.get("liveness_url") or "").strip()
    wv = state.get("worldview") or {}
    if live and not wv.get("session_health_done"):
        route = live
        if "://" in live:
            from urllib.parse import urlparse as _up

            route = _up(live).path or "/me"
        if not route.startswith("/"):
            route = "/" + route
        out.append(
            {
                "id": "SESSION-HEALTH",
                "action": "GET",
                "route": route,
                "reason": "AUTH liveness URL — dead session is not a deny; check before authz deep",
                "kind": "session-health",
                "probe": None,
                "priority": 96,
            }
        )
    return out


def _unfinished_leftovers(state: dict[str, Any]) -> bool:
    """True when hunt-state still has grounded work (not jwt tourism)."""
    if identity_four_leftovers(state) or grounded_leftovers(state):
        return True
    deep = {_route_of(x) for x in _as_list(state.get("deep_routes"))}
    for sink in state.get("sinks") or []:
        if isinstance(sink, dict) and str(sink.get("route") or "").startswith("/") and not _is_deep(str(sink.get("route")), deep):
            return True
    for item in state.get("instance_routes") or []:
        path = _route_of(item)
        if path.startswith("/") and not _is_deep(path, deep):
            return True
    return False


def select_next_action(state: dict[str, Any]) -> dict[str, Any]:
    """Return exactly one next action.

    Hunt is not done because findings exist. Remaining coverage / leaked ids
    without a route beat jwt/protocol/race tourism. Never a tourism probe
    without a joint. Unfinished one-pass recon cannot idle.
    Pending hunt OBS without replay OBS cannot idle.
    """
    if not state.get("recon_pass_done"):
        return {
            "id": "RECON-PASS",
            "action": "map",
            "route": "/",
            "reason": "one-pass live recon has not run — recon_pass.py before hunt or Step 2",
            "kind": "map-gap",
            "probe": "recon_pass",
        }

    candidates: list[dict[str, Any]] = []
    deep = {_route_of(x) for x in _as_list(state.get("deep_routes"))}
    eng_raw = state.get("_engagement")
    if eng_raw:
        candidates.extend(pending_replays(Path(str(eng_raw))))
    wv = state.get("worldview") or {}
    sl_done = {str(x) for x in (wv.get("second_look_done") or [])}
    for route in wv.get("second_look_pending") or []:
        route = str(route)
        if not route.startswith("/") or route in sl_done or _is_deep(route, deep):
            continue
        candidates.append(
            {
                "id": f"SECOND-{route}",
                "action": "GET",
                "route": route,
                "reason": "second isolated hunter on high-EV touched route — not a third clone",
                "kind": "second-look",
                "probe": None,
                "priority": 96,
            }
        )
    import time as _time

    now = _time.time()
    parked_at = wv.get("parked_at") or {}
    for route in wv.get("parked_429") or []:
        route = str(route)
        if not route.startswith("/") or _is_deep(route, deep):
            continue
        try:
            ts = float(parked_at.get(route) or parked_at.get(str(route)) or 0)
        except (TypeError, ValueError):
            ts = 0
        if ts and (now - ts) < 60:
            continue
        candidates.append(
            {
                "id": f"PARK-{route}",
                "action": "GET",
                "route": route,
                "reason": "429 park elapsed — leftover returns; not marked deep",
                "kind": "recon-hit",
                "probe": None,
                "priority": 95,
            }
        )

    candidates.extend(identity_four_leftovers(state))
    candidates.extend(grounded_leftovers(state))
    wv = state.get("worldview") or {}
    attempts_map = wv.get("solver_attempts") or {}
    touched_map = wv.get("touched_by") or {}
    for key, _jid in list(touched_map.items()) if isinstance(touched_map, dict) else []:
        route = str(key).split("|")[0]
        if not route.startswith("/") or _is_deep(route, deep):
            continue
        try:
            n = int(attempts_map.get(route) or 0)
        except (TypeError, ValueError):
            n = 0
        if n >= 8:
            continue
        candidates.append(
            {
                "id": f"SOLVER-{route}",
                "action": "GET",
                "route": route,
                "reason": (
                    f"solver under-min ({n}/8 attempts) — continue leftover, then retire; "
                    "not jwt"
                ),
                "kind": "solver-continue",
                "probe": None,
                "priority": 96,
            }
        )

    for i, leak in enumerate(state.get("leaks") or []):
        if not isinstance(leak, dict):
            continue
        route = _unlock_route(leak, state)
        extra = routes_for_leaked_id(str(leak.get("id") or ""), str(leak.get("field") or ""), state)
        routes = []
        if route:
            routes.append(route)
        for r in extra:
            if r not in routes:
                routes.append(r)
        for route in routes:
            if _is_deep(route, deep):
                continue
            candidates.append(
                {
                    "id": str(leak.get("hypothesis_id") or leak.get("id") or f"LEAK-{i+1}"),
                    "action": "GET",
                    "route": route,
                    "reason": "intensify leaked {field} from {source}".format(
                        field=leak.get("field") or "id",
                        source=leak.get("source") or "response",
                    ),
                    "kind": "intensify-instance",
                    "probe": None,
                    "priority": 100 if route == routes[0] else 96,
                }
            )

    harvested = state.get("harvested_ids") or {}
    if isinstance(harvested, dict):
        for kind, ids in harvested.items():
            for oid in _as_list(ids):
                oid_s = str(oid)
                for route in routes_for_leaked_id(oid_s, str(kind), state):
                    if _is_deep(route, deep):
                        continue
                    candidates.append(
                        {
                            "id": f"HID-{oid_s}",
                            "action": "GET",
                            "route": route,
                            "reason": f"harvested {kind} id has no deep instance route — try sibling path",
                            "kind": "harvested-id-hop",
                            "probe": None,
                            "priority": 95,
                        }
                    )

    for item in state.get("instance_routes") or []:
        path = _route_of(item)
        if not path or _is_deep(path, deep):
            continue
        oid = ""
        if isinstance(item, dict):
            oid = str(item.get("id") or "")
        candidates.append(
            {
                "id": f"INST-{oid or path}",
                "action": str(item.get("method") if isinstance(item, dict) else "GET") or "GET",
                "route": path,
                "reason": "instance route from authenticated harvest (not collection root)",
                "kind": "harvest-instance",
                "probe": None,
                "priority": 90,
            }
        )

    done_fuzz = {str(x).rstrip("/") or "/" for x in _as_list(state.get("ffuf_done_prefixes"))}
    live_prefs = [str(x) for x in _as_list(state.get("live_prefixes")) if str(x).startswith("/")]
    for pref in live_prefs:
        key = pref.rstrip("/") or "/"
        if key in done_fuzz:
            continue
        candidates.append(
            {
                "id": f"FFUF-PRE-{pref}",
                "action": "map",
                "route": pref,
                "reason": "live prefix not content-discovered yet — ffuf_recon (auth)",
                "kind": "map-gap",
                "probe": "ffuf_recon",
                "priority": 91,
            }
        )

    for named in _as_list((state.get("coverage_derived") or {}).get("unknown_named")):
        named_s = str(named)
        if named_s.startswith("unfuzzed:"):
            continue  # already scheduled via live_prefixes
        route = named_s.split(":", 1)[-1] if ":" in named_s else named_s
        if not route or _is_deep(route, deep):
            continue
        probe = "recon_pass"
        if named_s.startswith("ws:") or named_s.startswith("sse:"):
            probe = None
        candidates.append(
            {
                "id": f"COV-{named_s}",
                "action": "GET",
                "route": route if route.startswith("/") or route.startswith("ws") else "/" + route,
                "reason": f"derived coverage leftover {named_s}",
                "kind": "recon-hit" if probe is None else "map-gap",
                "probe": probe,
                "priority": 90,
            }
        )

    frame_paths = [str(p) for p in _as_list(state.get("ws_frame_paths")) if str(p).startswith("/")]
    for path in frame_paths:
        if _is_deep(path, deep):
            continue
        candidates.append(
            {
                "id": f"WSFRAME-{path}",
                "action": "GET",
                "route": path,
                "reason": "first WS/SSE message-frame path — not merely the socket URL",
                "kind": "recon-hit",
                "probe": None,
                "priority": 97,
            }
        )
    if not frame_paths:
        for url in _as_list(state.get("ws_sse_urls")):
            url_s = str(url)
            if not url_s or _is_deep(url_s, deep):
                continue
            path = url_s
            if "://" in url_s:
                from urllib.parse import urlparse as _up

                path = _up(url_s).path or url_s
            candidates.append(
                {
                    "id": f"WS-{path}",
                    "action": "GET",
                    "route": path,
                    "reason": "JS-only WebSocket/SSE surface — not a homepage href",
                    "kind": "recon-hit",
                    "probe": None,
                    "priority": 95,
                }
            )

    fuzz_rows = [
        h
        for h in list(state.get("ffuf_hits") or []) + list(state.get("non_get_hits") or [])
        if isinstance(h, dict)
    ]
    post_paths = {
        str(h.get("path") or "")
        for h in fuzz_rows
        if str(h.get("method") or "GET").upper() in {"POST", "PUT", "PATCH"}
    }
    for hit in fuzz_rows:
        path = str(hit.get("path") or "")
        method = str(hit.get("method") or "GET").upper()
        if not path or _is_deep(path, deep):
            continue
        if method == "GET" and path in post_paths:
            continue
        candidates.append(
            {
                "id": f"FFUF-{method}-{path}",
                "action": method,
                "route": path,
                "reason": f"ffuf live hit status={hit.get('status')} method={method} — hunt this path",
                "kind": "recon-hit",
                "probe": None,
                "priority": 96 if method in {"POST", "PUT", "PATCH"} else 89,
            }
        )

    for ident, routes in (state.get("identity_delta") or {}).items():
        if ident not in {"only_a", "only_b", "only_unauth", "a_not_b", "b_not_a"}:
            continue
        for path in _as_list(routes):
            path = str(path)
            if not path.startswith("/") or _is_deep(path, deep):
                continue
            candidates.append(
                {
                    "id": f"IDMAP-{ident}-{path}",
                    "action": "GET",
                    "route": path,
                    "reason": f"identity-delta {ident} — surface not shared across actors",
                    "kind": "recon-hit",
                    "probe": None,
                    "priority": 93,
                }
            )
    for path in _as_list(state.get("router_paths")):
        path = str(path)
        if not path or _is_deep(path, deep):
            continue
        spa = "{" in path or "/:" in path or path.count(":") >= 1
        candidates.append(
            {
                "id": f"ROUTER-{path}",
                "action": "GET",
                "route": path if path.startswith("/") else "/" + path,
                "reason": (
                    "SPA path: config route — not hash/pushState/href"
                    if spa
                    else "client-router hash/pushState path — not a static href"
                ),
                "kind": "recon-hit",
                "probe": None,
                "priority": 92,
            }
        )

    generic_col = {
        "/api",
        "/api/v1",
        "/api/v2",
        "/api/v3",
        "/rest",
        "/graphql",
        "/admin",
        "/internal",
        "/oauth",
        "/oauth2",
        "/",
    }
    for path in _as_list(state.get("collection_routes")):
        path = str(path).split("?")[0]
        if not path.startswith("/") or _is_deep(path, deep):
            continue
        key = path.rstrip("/") or "/"
        if key in generic_col or path in generic_col:
            continue
        low = key.lower()
        if "/chunks/" in low or "/static/" in low or "/_next/" in low or low.endswith(".js"):
            continue
        if key.count("/") < 2 and "{" not in path and ":" not in path:
            continue
        candidates.append(
            {
                "id": f"COL-{path}",
                "action": "GET",
                "route": path,
                "reason": "JS/worker/XHR/SPA hinted collection leftover — hunt this path",
                "kind": "recon-hit",
                "probe": None,
                "priority": 94,
            }
        )

    if not state.get("auth_crawl_done") and (
        state.get("live_prefixes") or state.get("ffuf_hits") or state.get("collection_routes")
    ):
        candidates.append(
            {
                "id": "CRAWL-1",
                "action": "map",
                "route": "/",
                "reason": "authenticated SPA/link/XHR crawl not run — instance URLs live in the app, not OpenAPI",
                "kind": "map-gap",
                "probe": "auth_crawl",
                "priority": 88,
            }
        )

    gql_live = any(
        "graphql" in str(x).lower()
        for x in list(state.get("live_prefixes") or [])
        + list(state.get("collection_routes") or [])
        + [str(h.get("path") or "") for h in (state.get("ffuf_hits") or []) if isinstance(h, dict)]
    )
    if gql_live and not state.get("graphql_done"):
        candidates.append(
            {
                "id": "GQL-RECON",
                "action": "map",
                "route": "/graphql",
                "reason": "live GraphQL — introspection + field-suggestion brute",
                "kind": "map-gap",
                "probe": "graphql_recon",
                "priority": 87,
            }
        )
    for op in state.get("graphql_ops") or []:
        if not isinstance(op, dict):
            continue
        name = str(op.get("name") or "")
        if not name:
            continue
        nested = op.get("nested_fields") or op.get("input_fields") or []
        nested_s = ",".join(str(x) for x in nested[:8]) if nested else ""
        src = str(op.get("source") or "recon")
        reason = f"GraphQL {op.get('kind', 'op')} {name} from {src}"
        if nested_s:
            reason += f" nested_fields={nested_s}"
        pri = 86
        if nested_s:
            pri = 88
        if src in {"js-document", "client_js_block", "client_js_op_name"}:
            pri = 95
        candidates.append(
            {
                "id": f"GQL-{name}",
                "action": "POST",
                "route": "/graphql",
                "reason": reason,
                "kind": "recon-hit",
                "probe": None,
                "priority": pri,
            }
        )

    if (state.get("ffuf_hits") or state.get("collection_routes")) and not state.get("param_mine_done"):
        candidates.append(
            {
                "id": "PARAM-1",
                "action": "map",
                "route": "/",
                "reason": "parameter mine live routes (redirect/file/q/id) — hidden params are not in OpenAPI",
                "kind": "map-gap",
                "probe": "param_mine",
                "priority": 83,
            }
        )
    for route, hits in (state.get("params_by_route") or {}).items():
        if not str(route).startswith("/"):
            continue
        if _is_deep(str(route), deep):
            continue
        methods = {
            str(h.get("method") or "GET").upper()
            for h in (hits or [])
            if isinstance(h, dict)
        }
        method = "POST" if "POST" in methods else "GET"
        params = [str(h.get("param")) for h in (hits or []) if isinstance(h, dict) and h.get("param")]
        required = any(
            isinstance(h, dict) and h.get("required_body_key") for h in (hits or [])
        )
        candidates.append(
            {
                "id": f"PARAM-{route}",
                "action": method,
                "route": str(route),
                "reason": f"mined {method} params {','.join(params[:6])} — hunt this input",
                "kind": "recon-hit",
                "probe": None,
                "priority": 97 if required else 89,
            }
        )
        sink_params = [p.lower() for p in params]
        xss = [p for p in sink_params if p in XSS_SINK_PARAMS]
        sql = [p for p in sink_params if p in SQL_SINK_PARAMS]
        if xss:
            hop_route = str(route)
            if method == "GET" and xss[0]:
                hop_route = f"{route}?{xss[0]}="
            candidates.append(
                {
                    "id": f"ORACLE-XSS-{route}",
                    "action": method,
                    "route": hop_route,
                    "reason": (
                        f"grounded XSS sink param {xss[0]} on {route} — "
                        "run xss_oracle on this input; catalog skip not allowed"
                    ),
                    "kind": "oracle-sink",
                    "probe": "xss_oracle",
                    "priority": 98,
                }
            )
        elif sql:
            candidates.append(
                {
                    "id": f"ORACLE-INJ-{route}",
                    "action": method,
                    "route": str(route),
                    "reason": (
                        f"grounded injection sink param {sql[0]} on {route} — "
                        "run injection_oracle on this input; catalog skip not allowed"
                        + (
                            f"; sqlmap -p {sql[0]} this route only"
                            if shutil.which("sqlmap")
                            else ""
                        )
                    ),
                    "kind": "oracle-sink",
                    "probe": "injection_oracle",
                    "priority": 98,
                    **_sqlmap_fields(sql[0]),
                }
            )

    for sink in state.get("sinks") or []:
        if not isinstance(sink, dict):
            continue
        route = str(sink.get("route") or "")
        if not route.startswith("/") or _is_deep(route, deep):
            continue
        oracle = str(sink.get("oracle") or sink.get("class") or "xss").lower()
        param = str(sink.get("param") or "q")
        probe = "injection_oracle" if oracle in {"injection", "sqli", "sql"} else "xss_oracle"
        extra = _sqlmap_fields(param) if probe == "injection_oracle" else {}
        note = extra.get("sqlmap_note") or ""
        candidates.append(
            {
                "id": f"ORACLE-{probe}-{route}",
                "action": "GET",
                "route": f"{route}?{param}=" if "?" not in route else route,
                "reason": (
                    f"grounded {oracle} sink {param} on {route} — "
                    f"run {probe}; skip is not allowed"
                    + (f"; {note}" if note else "")
                ),
                "kind": "oracle-sink",
                "probe": probe,
                "priority": 98,
                **extra,
            }
        )

    for row in state.get("coverage") or []:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "").strip().lower()
        if status not in OPEN_COVERAGE:
            continue
        node = str(row.get("node") or row.get("route") or "")
        path_m = re.search(
            r"(/(?:api|rest|graphql|graphiql|help|ws|sse|oauth|admin|internal)[^\s`]*)",
            node,
            re.I,
        )
        route = path_m.group(1) if path_m else node
        oid_m = re.search(
            r"\b((?:job|usr|inv|prj|ord)_[A-Za-z0-9-]+)\b",
            node,
        )
        if oid_m and not path_m:
            for cand in routes_for_leaked_id(oid_m.group(1), node, state):
                if _is_deep(cand, deep):
                    continue
                candidates.append(
                    {
                        "id": str(row.get("id") or "C-?"),
                        "action": "GET",
                        "route": cand,
                        "reason": f"coverage {status}: {node}",
                        "kind": "coverage-gap",
                        "probe": None,
                        "priority": 88,
                    }
                )
            continue
        if route.startswith("/") and not _is_deep(route, deep):
            candidates.append(
                {
                    "id": str(row.get("id") or "C-?"),
                    "action": "GET",
                    "route": route,
                    "reason": f"coverage {status}: {node}",
                    "kind": "coverage-gap",
                    "probe": None,
                    "priority": 88,
                }
            )
        else:
            # Prose gap (invite/webhook/wallet) — keep mapping the live app, do not idle.
            candidates.append(
                {
                    "id": str(row.get("id") or "C-?"),
                    "action": "map",
                    "route": observed_api_prefixes(state)[0] if observed_api_prefixes(state) else "/api",
                    "reason": f"coverage {status} has no URL yet ({node}) — discover live surface, do not stop",
                    "kind": "map-gap",
                    "probe": "ffuf_recon",
                    "priority": 87,
                }
            )

    for path in state.get("matrix_untested") or []:
        if _is_deep(str(path), deep):
            continue
        candidates.append(
            {
                "id": f"MX-{path}",
                "action": "GET",
                "route": str(path),
                "reason": "MATRIX cell untested — coverage hunt continues",
                "kind": "matrix-untested",
                "probe": None,
                "priority": 86,
            }
        )

    for card in list(state.get("hypotheses") or []) + list(state.get("queue") or []):
        if not isinstance(card, dict):
            continue
        if _done_status(card):
            continue
        item = {
            "id": str(card.get("id") or "H-?"),
            "action": "GET",
            "route": str(card.get("asset") or card.get("route") or ""),
            "reason": str(card.get("evidence_span") or card.get("why_possible") or "grounded card"),
            "kind": "hypothesis",
            "probe": card.get("probe") or card.get("helper"),
            "class": card.get("class"),
            "priority": 40,
        }
        status = str(card.get("status") or "").upper()
        if "GROUNDED" in status or "TESTABLE" in status:
            item["priority"] = 70
        if is_tourism(item, state) or is_tourism(card, state):
            continue
        if "jwt" in str(card.get("class") or "").lower() and not joint_present(state, "jwt-probe"):
            continue
        candidates.append(item)

    # Sibling: grounded IDOR prefix → other method on same family
    for card in state.get("hypotheses") or []:
        if not isinstance(card, dict):
            continue
        cls = str(card.get("class") or "").lower()
        asset = str(card.get("asset") or "")
        if cls in {"idor", "bola", "bfla", "write-idor"} and asset:
            prefix = re.sub(INSTANCE_SEG, "/{id}", asset)
            candidates.append(
                {
                    "id": f"{card.get('id')}-SIB",
                    "action": "PATCH",
                    "route": asset,
                    "reason": f"sibling hop on {prefix} after grounded {cls}",
                    "kind": "sibling",
                    "probe": None,
                    "priority": 80,
                }
            )
            break

    assigned = _assigned_keys(state)
    if assigned:
        candidates = [c for c in candidates if _hop_key(c) not in assigned]
    candidates.sort(key=lambda c: (-int(c.get("priority") or 0), str(c.get("route") or "")))
    open_cov = [
        r
        for r in (state.get("coverage") or [])
        if isinstance(r, dict) and str(r.get("status") or "").lower() in OPEN_COVERAGE
    ]
    if not candidates and open_cov:
        return {
            "id": str(open_cov[0].get("id") or "MAP"),
            "action": "map",
            "route": observed_api_prefixes(state)[0] if observed_api_prefixes(state) else "/api",
            "reason": "open coverage remains — ffuf_recon + discover_surface on live prefixes (OpenAPI is not the surface)",
            "kind": "map-gap",
            "probe": "ffuf_recon",
        }
    if not candidates:
        if not state.get("_partitioning") and _unfinished_leftovers(state):
            return {
                "id": "WAVE-REQUIRED",
                "action": "map",
                "route": "",
                "reason": "leftovers remain — run coordinate_wave; skip is not jwt/idle",
                "kind": "wave-required",
                "probe": "coordinate_wave",
            }
        return {
            "id": "NONE",
            "action": "map",
            "route": "",
            "reason": "named coverage/MATRIX/harvested ids are deep or blocked — only then is hunt complete",
            "kind": "idle-map",
            "probe": None,
        }
    chosen = candidates[0]
    if (
        not state.get("_partitioning")
        and _unfinished_leftovers(state)
        and (is_tourism(chosen, state) or str(chosen.get("probe") or "") in TOURISM_PROBES)
    ):
        return {
            "id": "WAVE-REQUIRED",
            "action": "map",
            "route": "",
            "reason": "leftovers remain — run coordinate_wave; a tourism hop cannot satisfy Step 1",
            "kind": "wave-required",
            "probe": "coordinate_wave",
        }
    out = {
        "id": chosen["id"],
        "action": chosen.get("action") or "GET",
        "route": chosen.get("route") or "",
        "reason": chosen.get("reason") or "",
        "kind": chosen.get("kind") or "hypothesis",
        "probe": chosen.get("probe"),
    }
    if chosen.get("sqlmap"):
        out["sqlmap"] = True
        out["sqlmap_param"] = chosen.get("sqlmap_param")
        out["sqlmap_note"] = chosen.get("sqlmap_note")
    return out


def _wave_in_progress(state: dict[str, Any]) -> bool:
    wv = state.get("worldview") or {}
    if not wv.get("wave_id"):
        return False
    return str(wv.get("last_debrief") or "") != "ok"


def compute(engagement: Path) -> dict[str, Any]:
    engagement = Path(engagement)
    state = load_state(engagement)
    state["_engagement"] = str(engagement.resolve())
    return select_next_action(state)


def compute_step1(engagement: Path) -> dict[str, Any]:
    """Step-1 entry: leftover wave or wave-required — never a lone hop that skips siblings."""
    engagement = Path(engagement)
    state = load_state(engagement)
    state["_engagement"] = str(engagement.resolve())
    hop = select_next_action(state)
    if str(hop.get("kind") or "") == "replay-validate":
        return hop
    if str(hop.get("probe") or "") == "recon_pass" or not state.get("recon_pass_done"):
        return hop
    if _wave_in_progress(state) or state.get("_partitioning"):
        return hop
    import coordinate_wave  # noqa: WPS433

    part = coordinate_wave.partition_jobs(dict(state))
    jobs = part.get("jobs") or []
    if str(part.get("kind") or "") == "wave" and len(jobs) >= 2:
        return {
            "id": "WAVE-REQUIRED",
            "action": "map",
            "route": "",
            "reason": (
                "Step 1 leftover wave required — run coordinate_wave; "
                "a lone hop skips sibling leftover kinds"
            ),
            "kind": "wave-required",
            "probe": "coordinate_wave",
        }
    return hop


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Emit exactly one next hunt action")
    ap.add_argument("--engagement", required=True, help="engagements/<slug> directory")
    ap.add_argument("--json", action="store_true", help="JSON only (default)")
    ap.add_argument(
        "--wave",
        action="store_true",
        help="Step 1: emit disjoint leftover wave (coordinate_wave)",
    )
    args = ap.parse_args(argv)
    if args.wave:
        import coordinate_wave  # noqa: WPS433

        st = load_state(Path(args.engagement))
        st["_engagement"] = str(Path(args.engagement).resolve())
        result = coordinate_wave.partition_jobs(st, cap=coordinate_wave._cap(None))
        if result.get("kind") == "wave":
            result = coordinate_wave.write_wave(Path(args.engagement), result)
    else:
        result = compute_step1(Path(args.engagement))
    print(json.dumps(result, indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
