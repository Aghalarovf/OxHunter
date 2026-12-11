#!/usr/bin/env python3
"""Partition hunt leftovers into disjoint wave jobs (XBOW coordinator, one model).

Does not hunt. Jobs are disjoint per (path, kind) so identity-four and
oracle-sink on the same route can coexist. Tourism probes are skipped
unless next_action already attached a product joint.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import next_action  # noqa: E402

# No strength cap. Optional VERUMX8_WAVE_CAP / --cap is debug-only.
UNBOUNDED = 1_000_000
TOURISM = set(next_action.TOURISM_PROBES)


def _cap(raw: str | int | None) -> int:
    src = raw if raw is not None else os.environ.get("VERUMX8_WAVE_CAP")
    if src is None or src == "":
        return UNBOUNDED
    try:
        n = int(src)
    except (TypeError, ValueError):
        return UNBOUNDED
    return max(1, n)


def _route_key(hop: dict[str, Any]) -> str:
    return str(hop.get("route") or hop.get("id") or "").split("?")[0]


def _job_key(hop: dict[str, Any]) -> str:
    route = _route_key(hop)
    kind = str(hop.get("kind") or "recon-hit")
    return f"{route}|{kind}"


def partition_jobs(state: dict[str, Any], *, cap: int | None = None) -> dict[str, Any]:
    """Return a wave of disjoint hops. Mutates only a shallow copy."""
    cap = _cap(cap)
    if not state.get("recon_pass_done"):
        hop = next_action.select_next_action(state)
        return {
            "kind": "map-gap",
            "wave_id": "",
            "jobs": [hop],
            "cap": cap,
            "reason": hop.get("reason") or "recon_pass first",
        }
    work = json.loads(json.dumps(state))
    work.setdefault("deep_routes", [])
    work["_partitioning"] = True
    jobs: list[dict[str, Any]] = []
    seen: set[str] = set()
    guard = 0
    while len(jobs) < cap and guard < cap * 8:
        guard += 1
        hop = next_action.select_next_action(work)
        kind = str(hop.get("kind") or "")
        if kind in {"idle-map", "wave-required"}:
            break
        if hop.get("probe") == "recon_pass":
            return {
                "kind": "map-gap",
                "wave_id": "",
                "jobs": [hop],
                "cap": cap,
                "reason": hop.get("reason") or "",
            }
        probe = str(hop.get("probe") or "")
        if probe in TOURISM:
            rk = _route_key(hop) or probe
            work["deep_routes"] = list(work.get("deep_routes") or []) + [rk]
            continue
        key = _job_key(hop)
        assigned = list(work.get("wave_assigned") or [])
        if not _route_key(hop) or key in seen:
            assigned.append(key or str(hop.get("id") or "x"))
            work["wave_assigned"] = assigned
            continue
        seen.add(key)
        assigned.append(key)
        work["wave_assigned"] = assigned
        job = {
            "id": hop.get("id"),
            "action": hop.get("action") or "GET",
            "route": hop.get("route") or "",
            "reason": hop.get("reason") or "",
            "kind": hop.get("kind") or "recon-hit",
            "probe": hop.get("probe"),
            "solver_min": 8,
        }
        if hop.get("sqlmap"):
            job["sqlmap"] = True
            job["sqlmap_param"] = hop.get("sqlmap_param")
            job["sqlmap_note"] = hop.get("sqlmap_note")
        jobs.append(job)
    if not jobs:
        idle = next_action.select_next_action(state)
        return {
            "kind": idle.get("kind") or "idle-map",
            "wave_id": "",
            "jobs": [],
            "cap": cap,
            "reason": idle.get("reason") or "no disjoint leftovers",
        }
    return {"kind": "wave", "wave_id": "", "jobs": jobs, "cap": cap, "reason": "disjoint leftovers"}


def _next_wave_id(eng: Path) -> str:
    root = eng / "waves"
    root.mkdir(parents=True, exist_ok=True)
    n = 1
    while (root / f"w-{n:04d}").exists():
        n += 1
    return f"w-{n:04d}"


def write_wave(eng: Path, result: dict[str, Any]) -> dict[str, Any]:
    if result.get("kind") != "wave":
        return result
    wid = _next_wave_id(eng)
    result["wave_id"] = wid
    job_dir = eng / "waves" / wid / "jobs"
    job_dir.mkdir(parents=True, exist_ok=True)
    (eng / "waves" / wid / "results").mkdir(parents=True, exist_ok=True)
    written = []
    for i, job in enumerate(result["jobs"]):
        jid = f"j{i:02d}"
        card = dict(job)
        card["wave_id"] = wid
        card["job_id"] = jid
        path = job_dir / f"{jid}.json"
        path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
        written.append(card)
    result["jobs"] = written
    hs = eng / "hunt-state.json"
    state: dict[str, Any] = {}
    if hs.is_file():
        state = json.loads(hs.read_text(encoding="utf-8"))
    wv = state.setdefault("worldview", {})
    wv["wave_id"] = wid
    assigns = []
    for card in written:
        assigns.append(
            {
                "job_id": card["job_id"],
                "route": card.get("route"),
                "status": "assigned",
            }
        )
    wv["assignments"] = assigns
    hs.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Emit a disjoint leftover wave (does not hunt)")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--cap", type=int, default=None)
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    try:
        import intercept_history  # noqa: WPS433

        intercept_history.ingest(eng, None)
    except Exception:
        pass
    state = next_action.load_state(eng)
    state["_engagement"] = str(eng.resolve())
    result = partition_jobs(state, cap=_cap(args.cap))
    if result.get("kind") == "wave":
        result = write_wave(eng, result)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
