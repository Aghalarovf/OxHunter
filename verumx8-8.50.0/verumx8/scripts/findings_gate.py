#!/usr/bin/env python3
"""FINDINGS.md may only list CONFIRMED rows that promote.py journaled.

Does not hunt. Does not write FINDINGS. Scribe copies only when this returns ok.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

OBS_RE = re.compile(r"OBS-\d+", re.I)
CONFIRMED_RE = re.compile(r"\bCONFIRMED\b")


def promotions_path(engagement: Path) -> Path:
    return Path(engagement) / "evidence" / "promotions.jsonl"


def load_promotions(engagement: Path) -> list[dict[str, Any]]:
    path = promotions_path(engagement)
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


def parse_confirmed_blocks(text: str) -> list[dict[str, Any]]:
    raw = text or ""
    if not CONFIRMED_RE.search(raw):
        return []
    chunks = re.split(r"\n(?=#{1,3}\s)", raw)
    blocks: list[dict[str, Any]] = []
    for chunk in chunks:
        if not CONFIRMED_RE.search(chunk):
            continue
        ids = [m.group(0).upper() for m in OBS_RE.finditer(chunk)]
        blocks.append({"obs_ids": ids, "excerpt": chunk.strip()[:240]})
    if not blocks:
        ids = [m.group(0).upper() for m in OBS_RE.finditer(raw)]
        blocks.append({"obs_ids": ids, "excerpt": "CONFIRMED"})
    return blocks


def check(engagement: Path) -> dict[str, Any]:
    engagement = Path(engagement)
    findings = engagement / "FINDINGS.md"
    text = findings.read_text(encoding="utf-8", errors="replace") if findings.is_file() else ""
    blocks = parse_confirmed_blocks(text)
    if not blocks:
        return {"ok": True, "reason": "no-confirmed-rows", "rows": 0, "denied": []}
    promos = load_promotions(engagement)
    pairs: list[tuple[str, str]] = []
    for rec in promos:
        hunt = str(rec.get("observation_id") or "").upper()
        replay = str(rec.get("replay_observation_id") or "").upper()
        if hunt and replay:
            pairs.append((hunt, replay))
    denied: list[str] = []
    for i, block in enumerate(blocks):
        ids = set(block.get("obs_ids") or [])
        matched = any(h in ids and r in ids for h, r in pairs)
        if not matched:
            denied.append(f"block-{i+1}: CONFIRMED without hunt+replay promotion pair")
    if denied:
        return {
            "ok": False,
            "reason": "ungated-confirmed",
            "rows": len(blocks),
            "denied": denied,
        }
    return {"ok": True, "reason": "all-confirmed-promoted", "rows": len(blocks), "denied": []}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Refuse FINDINGS CONFIRMED rows not in promotions.jsonl")
    ap.add_argument("--engagement", required=True)
    args = ap.parse_args(argv)
    result = check(Path(args.engagement))
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
