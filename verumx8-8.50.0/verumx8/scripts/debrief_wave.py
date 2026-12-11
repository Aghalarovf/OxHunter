#!/usr/bin/env python3
"""Merge wave hunter results into hunt-state. Fail-closed on duplicate routes."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_HIGH_EV = (
    "invoice",
    "export",
    "ledger",
    "order",
    "basket",
    "user",
    "admin",
    "graphql",
    "refund",
    "invite",
    "webhook",
)


def _write_coverage_md(eng: Path, state: dict[str, Any]) -> None:
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for row in state.get("coverage") or []:
        if isinstance(row, dict):
            r = str(row.get("route") or row.get("node") or "")
            st = str(row.get("status") or "unknown")
            if r and r not in seen:
                rows.append((r, st))
                seen.add(r)
    wv = state.get("worldview") or {}
    for r in wv.get("parked_429") or []:
        r = str(r)
        if r not in seen:
            rows.append((r, "parked_429"))
            seen.add(r)
    for r in state.get("deep_routes") or []:
        r = str(r)
        if r not in seen:
            rows.append((r, "deep"))
            seen.add(r)
    for r in state.get("collection_routes") or []:
        r = str(r)
        if r not in seen:
            rows.append((r, "unknown"))
            seen.add(r)
    lines = [
        "# Coverage",
        "",
        "| route | status |",
        "|---|---|",
    ]
    for r, st in rows:
        lines.append(f"| `{r}` | {st} |")
    (eng / "COVERAGE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _load(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _norm_route(route: str) -> str:
    return str(route or "").split("?")[0]


def _obs_path(rec: dict[str, Any]) -> str:
    req = rec.get("request") if isinstance(rec.get("request"), dict) else {}
    url = str(req.get("url") or "")
    if not url:
        return ""
    if "://" in url:
        from urllib.parse import urlparse as _up

        return (_up(url).path or "").split("?")[0]
    return url.split("?")[0]


def _load_observations(eng: Path) -> list[dict[str, Any]]:
    path = eng / "evidence" / "observations.jsonl"
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def _obs_on_path(
    recs: list[dict[str, Any]],
    route: str,
    *,
    role: str | None = None,
    tools: set[str] | None = None,
    owner: bool = False,
) -> bool:
    want = _norm_route(route)
    for rec in recs:
        if role and str(rec.get("role") or "").lower() != role:
            continue
        if tools and str(rec.get("tool") or "") not in tools:
            continue
        if owner:
            w = rec.get("class_witness") if isinstance(rec.get("class_witness"), dict) else {}
            if not (w.get("owner_witness") or w.get("owner") or w.get("semantic_witness")):
                continue
        if _obs_path(rec) == want:
            return True
    return False


def _allow_deep(
    kind: str,
    route: str,
    recs: list[dict[str, Any]],
    blob: dict[str, Any],
) -> bool:
    kind = str(kind or "")
    excerpt = str(blob.get("hypothesis_excerpt") or "").lower()
    if kind == "replay-validate":
        return _obs_on_path(recs, route, role="replay")
    if kind == "oracle-sink":
        return _obs_on_path(recs, route, tools={"xss_oracle", "injection_oracle"})
    if kind == "identity-four":
        return _obs_on_path(recs, route, role="hunt", owner=True)
    obs_ids = {str(x) for x in (blob.get("observation_ids") or []) if x}
    if obs_ids:
        have = {str(r.get("id")) for r in recs}
        if obs_ids & have:
            return True
    if _obs_on_path(recs, route):
        return True
    if "blocked" in excerpt or "untestable" in excerpt:
        return False
    return False


def debrief(eng: Path, wave_id: str) -> dict[str, Any]:
    root = eng / "waves" / wave_id
    res_dir = root / "results"
    jobs_dir = root / "jobs"
    if not jobs_dir.is_dir():
        return {"ok": False, "reason": "no-wave-jobs", "merged": 0, "conflicts": []}
    hs_path = eng / "hunt-state.json"
    state = _load(hs_path)
    deep = [str(x) for x in (state.get("deep_routes") or [])]
    wv0 = state.get("worldview") or {}
    parked = list(wv0.get("parked_429") or [])
    coverage = list(state.get("coverage") or [])
    touched = dict(wv0.get("touched_by") or {})
    sl_pending = [str(x) for x in (wv0.get("second_look_pending") or [])]
    sl_done = [str(x) for x in (wv0.get("second_look_done") or [])]
    id4_done = [str(x) for x in (wv0.get("identity_four_done") or [])]
    solver_attempts = dict(wv0.get("solver_attempts") or {})
    recs = _load_observations(eng)
    conflicts: list[str] = []
    merged = 0
    seen_route: set[str] = set()
    results = sorted(res_dir.glob("*.json")) if res_dir.is_dir() else []
    excerpts: list[str] = []
    for rp in results:
        blob = _load(rp)
        jid = str(blob.get("job_id") or rp.stem)
        job = _load(jobs_dir / f"{jid}.json") if (jobs_dir / f"{jid}.json").is_file() else {}
        job_route = _norm_route(str(job.get("route") or ""))
        route = _norm_route(str(blob.get("route") or job_route))
        if not route:
            continue
        if job_route and route != job_route:
            continue
        kind = str(job.get("kind") or blob.get("kind") or "")
        seen_key = f"{route}|{kind}"
        if seen_key in seen_route:
            conflicts.append(route)
            continue
        seen_route.add(seen_key)
        st = str(blob.get("status") or "touched").lower()
        try:
            add_n = int(blob.get("attempts") or 1)
        except (TypeError, ValueError):
            add_n = 1
        solver_attempts[route] = int(solver_attempts.get(route) or 0) + max(0, add_n)
        need = 8
        try:
            need = int(job.get("solver_min") or 8)
        except (TypeError, ValueError):
            need = 8
        if st == "deep" and int(solver_attempts.get(route) or 0) < need and not _allow_deep(kind, route, recs, blob):
            st = "touched"
        if st == "deep" and not _allow_deep(kind, route, recs, blob):
            st = "touched"
        if kind == "identity-four" and (
            st in {"blocked", "blocked-prereq"} or "blocked-prereq" in str(blob.get("hypothesis_excerpt") or "").lower()
        ):
            if route not in id4_done:
                id4_done.append(route)
        if st == "parked_429":
            if route not in parked:
                parked.append(route)
        elif st == "deep":
            if route not in deep:
                deep.append(route)
        else:
            if route not in deep:
                coverage.append({"id": jid, "route": route, "status": "touched"})
            low = route.lower()
            if route in sl_pending:
                if route not in sl_done:
                    sl_done.append(route)
                sl_pending = [x for x in sl_pending if x != route]
            elif any(k in low for k in _HIGH_EV) and route not in sl_done:
                sl_pending.append(route)
        prev = touched.get(seen_key)
        if prev and prev != jid:
            conflicts.append(route)
            continue
        touched[seen_key] = jid
        merged += 1
        ex = str(blob.get("hypothesis_excerpt") or "").strip()
        if ex:
            excerpts.append(f"- [{jid} {route}] {ex}")
            hid = f"H-{wave_id}-{jid}"
            state.setdefault("hypotheses", [])
            if not any(str(h.get("id")) == hid for h in state["hypotheses"] if isinstance(h, dict)):
                state["hypotheses"].append(
                    {
                        "id": hid,
                        "class": "logic",
                        "asset": route,
                        "status": "GROUNDED",
                        "evidence_span": ex[:240],
                    }
                )
    if conflicts:
        return {
            "ok": False,
            "reason": "duplicate-route-debrief",
            "merged": merged,
            "conflicts": conflicts,
        }
    wv = state.setdefault("worldview", {})
    parked_at = dict(wv.get("parked_at") or {})
    now = str(int(time.time()))
    for r in parked:
        parked_at.setdefault(str(r), now)
    wv["parked_429"] = parked
    wv["parked_at"] = parked_at
    wv["touched_by"] = touched
    wv["second_look_pending"] = sl_pending
    wv["second_look_done"] = sl_done
    wv["identity_four_done"] = id4_done
    wv["solver_attempts"] = solver_attempts
    wv["wave_id"] = wave_id
    wv["last_debrief"] = "ok"
    state["deep_routes"] = deep
    state["coverage"] = coverage
    hs_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    _write_coverage_md(eng, state)
    if excerpts:
        hyp = eng / "HYPOTHESES.md"
        prev = hyp.read_text(encoding="utf-8") if hyp.is_file() else "# Hypotheses\n"
        cards: list[str] = []
        for h in state.get("hypotheses") or []:
            if not isinstance(h, dict):
                continue
            hid = str(h.get("id") or "")
            if hid.startswith(f"H-{wave_id}-"):
                cards.append(
                    f"id: {hid}\nclass: {h.get('class') or 'logic'}\n"
                    f"asset: {h.get('asset') or ''}\nstatus: GROUNDED\n"
                    f"evidence_span: {h.get('evidence_span') or ''}\n"
                )
        extra = "\n".join(cards) if cards else "\n".join(excerpts)
        hyp.write_text(prev.rstrip() + "\n\n## Wave " + wave_id + "\n" + extra + "\n", encoding="utf-8")
    return {"ok": True, "reason": "merged", "merged": merged, "conflicts": []}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Merge wave results into hunt-state")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--wave", required=True)
    args = ap.parse_args(argv)
    result = debrief(Path(args.engagement), args.wave)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
