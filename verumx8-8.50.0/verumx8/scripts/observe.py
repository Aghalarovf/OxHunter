#!/usr/bin/env python3
"""Append tool-written observations. The model does not mint observation ids.

Each record gets a stable OBS-NNN id, request/response or oracle payload, and
optional class_witness. Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def observations_path(engagement: Path) -> Path:
    ev = Path(engagement) / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    return ev / "observations.jsonl"


def load_observations(engagement: Path) -> list[dict[str, Any]]:
    path = observations_path(engagement)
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


def get_observation(engagement: Path, obs_id: str) -> dict[str, Any] | None:
    for rec in load_observations(engagement):
        if str(rec.get("id")) == str(obs_id):
            return rec
    return None


def _next_id(existing: list[dict[str, Any]]) -> str:
    n = 0
    for rec in existing:
        raw = str(rec.get("id") or "")
        if raw.upper().startswith("OBS-"):
            try:
                n = max(n, int(raw.split("-", 1)[1]))
            except ValueError:
                continue
    return f"OBS-{n + 1:03d}"


def write_observation(engagement: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Persist a tool record. Refuses empty prose-only payloads."""
    engagement = Path(engagement)
    if not isinstance(record, dict):
        raise ValueError("observation must be an object")
    # Prose journal sentences are not observations.
    if record.get("prose") and not any(
        record.get(k) for k in ("request", "response", "oracle", "class_witness", "tool")
    ):
        raise ValueError("refusing prose-only observation")
    if not any(
        record.get(k) is not None
        for k in ("request", "response", "oracle", "class_witness", "status", "body")
    ) and not record.get("tool"):
        raise ValueError("observation needs tool output (request/response/oracle/witness)")

    existing = load_observations(engagement)
    obs_id = str(record.get("id") or _next_id(existing))
    cw = record.get("class_witness") or {}
    if not isinstance(cw, dict):
        cw = {}
    role = str(record.get("role") or "").strip()
    if not role and cw:
        role = "hunt"
    rec = {
        "id": obs_id,
        "tool": record.get("tool") or "unknown",
        "created_at": record.get("created_at")
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "request": record.get("request"),
        "response": record.get("response"),
        "oracle": record.get("oracle"),
        "class_witness": cw,
        "hypothesis_id": record.get("hypothesis_id"),
        "role": role,
    }
    # Drop Nones for compactness
    rec = {k: v for k, v in rec.items() if v is not None}
    path = observations_path(engagement)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return rec


_http_once: set[tuple[str, str]] = set()


def record_cli(
    engagement: Path | str | None,
    *,
    tool: str,
    url: str,
    method: str = "GET",
    status: Any = None,
    body: str = "",
) -> dict[str, Any] | None:
    if not engagement:
        return None
    return record_http(Path(engagement), tool=tool, url=url, method=method, status=status, body=body)


def record_http(
    engagement: Path,
    *,
    tool: str,
    url: str,
    method: str = "GET",
    status: Any = None,
    body: str = "",
) -> dict[str, Any]:
    """Record a helper's own request/response. Does not hunt or write FINDINGS."""
    rec: dict[str, Any] = {
        "tool": tool,
        "request": {"method": method, "url": url},
        "response": {"status": status, "body": str(body or "")[:2000]},
    }
    return write_observation(Path(engagement), rec)


def record_http_once(
    tool: str,
    url: str,
    method: str = "GET",
    status: Any = None,
    body: str = "",
) -> dict[str, Any] | None:
    """First fetch per (engagement, tool) while guardian engagement is bound."""
    try:
        import guardian_scope
    except Exception:
        return None
    eng = guardian_scope.current_engagement()
    if not eng:
        return None
    key = (str(eng), tool)
    if key in _http_once:
        return None
    _http_once.add(key)
    return record_http(eng, tool=tool, url=url, method=method, status=status, body=body)


def record_oracle(
    engagement: Path,
    *,
    tool: str,
    result: dict[str, Any],
    url: str = "",
    role: str = "",
) -> dict[str, Any]:
    """Persist an oracle's own JSON as an observation. Does not hunt."""
    rec: dict[str, Any] = {
        "tool": tool,
        "role": role,
        "oracle": result,
        "class_witness": result.get("class_witness") or {},
    }
    if url:
        rec["request"] = {"method": "GET", "url": url}
    return write_observation(Path(engagement), rec)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write a tool observation to evidence/observations.jsonl")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--from-json", dest="from_json", default="", help="JSON file or - for stdin")
    ap.add_argument("--tool", default="")
    args = ap.parse_args(argv)
    if not args.from_json:
        print("observe.py: --from-json is required", file=sys.stderr)
        return 2
    if args.from_json == "-":
        payload = json.loads(sys.stdin.read())
    else:
        payload = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        print("observe.py: JSON object required", file=sys.stderr)
        return 2
    if args.tool:
        payload.setdefault("tool", args.tool)
    try:
        rec = write_observation(Path(args.engagement), payload)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps({"ok": True, "id": rec["id"], "observation": rec}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
