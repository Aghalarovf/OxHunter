#!/usr/bin/env python3
"""Optional Wayback/gau in-scope path hints. Missing binary is TOOL-ABSENT.

Does not hunt. Does not widen scope. Fail-open: hunt continues without it.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

import guardian_scope  # noqa: E402

_TOOLS = ("waybackurls", "wayback", "gau")


def _which() -> str | None:
    for name in _TOOLS:
        hit = shutil.which(name)
        if hit:
            return hit
    return None


def _paths_from_stdout(blob: str, origin_host: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for line in (blob or "").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        if "://" in raw:
            parsed = urlparse(raw)
            host = (parsed.hostname or "").lower()
            if origin_host and host and host != origin_host and not host.endswith("." + origin_host):
                continue
            path = parsed.path or "/"
        else:
            path = raw.split("?")[0]
        if not path.startswith("/"):
            continue
        path = path.split("?")[0] or "/"
        if path in seen or path in {"/", ""}:
            continue
        seen.add(path)
        out.append(path)
    return out


def collect(origin: str, *, timeout: float = 12.0, binary: str | None = None) -> dict[str, Any]:
    host = (urlparse(origin).hostname or "").lower() if origin else ""
    tool = binary or _which()
    if not tool:
        return {"ok": False, "reason": "TOOL-ABSENT", "tool": None, "paths": []}
    url = origin if origin.startswith("http") else (origin or "")
    try:
        proc = subprocess.run(
            [tool, url] if url else [tool],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=dict(os.environ),
        )
    except FileNotFoundError:
        return {"ok": False, "reason": "TOOL-ABSENT", "tool": tool, "paths": []}
    except subprocess.TimeoutExpired:
        return {"ok": False, "reason": "TOOL-ABSENT", "tool": tool, "paths": [], "detail": "timeout"}
    paths = _paths_from_stdout(proc.stdout or "", host)
    return {
        "ok": True,
        "reason": "hinted",
        "tool": Path(tool).name,
        "paths": paths[:400],
    }


def merge_into_state(engagement: Path, origin: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
    engagement = Path(engagement)
    result = result if result is not None else collect(origin)
    path = engagement / "hunt-state.json"
    state: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except json.JSONDecodeError:
            state = {}
    state["archive_hints"] = result.get("reason") or "TOOL-ABSENT"
    if result.get("ok"):
        state.setdefault("collection_routes", [])
        for p in result.get("paths") or []:
            p = str(p)
            if p.startswith("/") and p not in state["collection_routes"]:
                if engagement and origin and origin.startswith("http"):
                    gate = guardian_scope.allowed(engagement, origin.rstrip("/") + p)
                    if not gate.get("allowed"):
                        continue
                state["collection_routes"].append(p)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Optional archive path hints (TOOL-ABSENT if missing)")
    ap.add_argument("--origin", default="")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--binary", default="")
    args = ap.parse_args(argv)
    result = collect(args.origin, binary=args.binary or None)
    if args.engagement:
        merge_into_state(Path(args.engagement), args.origin, result)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
