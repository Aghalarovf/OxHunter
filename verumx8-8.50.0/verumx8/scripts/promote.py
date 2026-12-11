#!/usr/bin/env python3
"""Promotion / Critic gate: hunt OBS + replay OBS. No Hunter essay.

XBOW-style: a finding does not SURVIVE on the hunter's observation alone.
A second tool-written replay observation (fresh validator pass) must also
class-fit. Rejects prose-only claims. Class-fit checks:
  IDOR/BOLA — owner/state witness
  XSS — execution witness
  injection — baseline/anomalous/control differential
  write/mass-assignment — persisted readback (existing write-tamper bars)
Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_scripts = Path(__file__).resolve().parent
if str(_scripts) not in sys.path:
    sys.path.insert(0, str(_scripts))

from urllib.parse import urlparse

from observe import get_observation  # noqa: E402


def promotions_path(engagement: Path) -> Path:
    return Path(engagement) / "evidence" / "promotions.jsonl"


def append_promotion(engagement: Path, row: dict[str, Any]) -> None:
    path = promotions_path(engagement)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, separators=(",", ":")) + "\n")

AUTHZ = {"idor", "bola", "bfla", "write-idor", "write_idor", "missing-auth", "missing_auth"}
XSS = {"xss", "reflected-xss", "dom-xss", "stored-xss"}
INJECTION = {"sqli", "nosqli", "ssti", "injection", "command", "command-injection"}
WRITE = {"mass-assignment", "mass_assignment", "write-idor", "write_idor"}


def _cls(name: str) -> str:
    return (name or "").strip().lower().replace("_", "-")


def _witness(obs: dict[str, Any]) -> dict[str, Any]:
    w = obs.get("class_witness")
    if isinstance(w, dict):
        return w
    oracle = obs.get("oracle")
    if isinstance(oracle, dict):
        inner = oracle.get("class_witness")
        if isinstance(inner, dict):
            return inner
        return oracle
    return {}


def class_fit(vuln_class: str, obs: dict[str, Any]) -> tuple[bool, str]:
    c = _cls(vuln_class)
    w = _witness(obs)
    if c in AUTHZ or c in {"idor", "bola"}:
        owner = w.get("owner_witness") or w.get("owner") or w.get("semantic_witness")
        state_rb = w.get("state_readback") or w.get("readback")
        differential = w.get("differential") or w.get("semantic_verdict")
        if owner or state_rb:
            if str(differential).upper() in {"IDENTICAL_DATA", "ACCESS_DENIED_SEMANTIC", "SPA_FALLBACK_LIKELY"}:
                return False, "authz differential is benign (identical/denied/spa)"
            return True, "owner/state witness present"
        return False, "IDOR/BOLA requires owner_witness or state_readback"
    if c in XSS:
        if w.get("execution_witness") is True or w.get("executed") is True:
            return True, "XSS execution witness present"
        return False, "XSS requires execution_witness (string echo is not enough)"
    if c in INJECTION:
        base = w.get("baseline")
        anom = w.get("anomalous")
        ctrl = w.get("control")
        if w.get("differential") is True or w.get("verdict") in {"CONFIRMED", "SURVIVES", "DIFFERENTIAL"}:
            if w.get("control_matches_baseline", True) is False:
                return False, "injection control does not match baseline"
            return True, "injection baseline/anomalous/control differential"
        if isinstance(base, dict) and isinstance(anom, dict) and isinstance(ctrl, dict):
            if base.get("signature") == anom.get("signature"):
                return False, "anomalous matches baseline (no injection signal)"
            if ctrl.get("signature") != base.get("signature") and ctrl.get("clean") is not True:
                return False, "control diverges from baseline"
            return True, "injection triple present"
        return False, "injection requires baseline/anomalous/control differential"
    if c in WRITE:
        if w.get("persisted") is True or w.get("readback_hit") is True:
            return True, "persisted readback"
        return False, "write/mass-assignment requires persisted readback"
    # Unknown class: still require *some* structured witness, not prose.
    if w:
        return True, "structured witness present"
    return False, "no class_witness on observation"


def _req_path(obs: dict[str, Any]) -> str:
    req = obs.get("request") if isinstance(obs.get("request"), dict) else {}
    url = str(req.get("url") or "")
    if not url:
        return ""
    if url.startswith("/"):
        return url.split("?")[0]
    return (urlparse(url).path or "").split("?")[0]


def _obs_pair(claim: dict[str, Any]) -> tuple[Any, Any]:
    hunt = claim.get("observation_id") or claim.get("observation")
    replay = (
        claim.get("replay_observation_id")
        or claim.get("replay_observation")
        or claim.get("validator_observation_id")
    )
    return hunt, replay


def critic_pass(claim: dict[str, Any], observation: dict[str, Any] | None) -> dict[str, Any]:
    """Critic sees claim sentence + observation only (no hunter essay)."""
    sentence = str(claim.get("claim") or claim.get("sentence") or claim.get("impact_sentence") or "").strip()
    essay = str(claim.get("hunter_essay") or claim.get("essay") or "")
    # Essay is ignored even if present.
    _ = essay
    if not observation:
        return {
            "verdict": "DENIED",
            "reasons": ["no observation id / observation missing"],
            "claim": sentence,
        }
    ok, reason = class_fit(str(claim.get("class") or ""), observation)
    if not ok:
        return {
            "verdict": "REFUTED",
            "reasons": [reason],
            "claim": sentence,
            "observation_id": observation.get("id"),
        }
    return {
        "verdict": "SURVIVES",
        "reasons": [reason],
        "claim": sentence,
        "observation_id": observation.get("id"),
    }


def promote(engagement: Path, claim: dict[str, Any]) -> dict[str, Any]:
    hunt_id, replay_id = _obs_pair(claim)
    if not hunt_id:
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": ["prose-only claim: observation_id is required"],
            "promoted": False,
        }
    if not replay_id:
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": [
                "replay_observation_id is required — hunter OBS alone is not a finding "
                "(isolated replay validator, XBOW-style)"
            ],
            "promoted": False,
        }
    if str(hunt_id) == str(replay_id):
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": ["replay_observation_id must be a second observation, not the hunter OBS reused"],
            "promoted": False,
        }
    hunt = get_observation(Path(engagement), str(hunt_id))
    if hunt is None:
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": [f"observation {hunt_id} not in evidence/observations.jsonl"],
            "promoted": False,
        }
    replay = get_observation(Path(engagement), str(replay_id))
    if replay is None:
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": [f"replay observation {replay_id} not in evidence/observations.jsonl"],
            "promoted": False,
        }
    if str(hunt.get("role") or "").lower() != "hunt":
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": ["hunt observation role must be hunt"],
            "promoted": False,
            "observation_id": hunt.get("id"),
            "replay_observation_id": replay.get("id"),
        }
    if str(replay.get("role") or "").lower() != "replay":
        return {
            "ok": False,
            "verdict": "DENIED",
            "reasons": ["replay observation role must be replay — two hunt OBS is not isolated replay"],
            "promoted": False,
            "observation_id": hunt.get("id"),
            "replay_observation_id": replay.get("id"),
        }
    hp = _req_path(hunt)
    rp = _req_path(replay)
    if hp and rp and hp != rp:
        return {
            "ok": False,
            "verdict": "REFUTED",
            "reasons": [f"replay targeted a different route ({rp} vs hunt {hp})"],
            "promoted": False,
            "observation_id": hunt.get("id"),
            "replay_observation_id": replay.get("id"),
        }
    hunt_r = critic_pass(claim, hunt)
    if hunt_r.get("verdict") != "SURVIVES":
        hunt_r["ok"] = False
        hunt_r["promoted"] = False
        hunt_r["replay_observation_id"] = replay.get("id")
        return hunt_r
    replay_r = critic_pass(claim, replay)
    if replay_r.get("verdict") != "SURVIVES":
        return {
            "ok": False,
            "verdict": "REFUTED",
            "reasons": ["isolated replay did not class-fit: " + "; ".join(replay_r.get("reasons") or [])],
            "claim": hunt_r.get("claim"),
            "observation_id": hunt.get("id"),
            "replay_observation_id": replay.get("id"),
            "promoted": False,
        }
    out = {
        "ok": True,
        "verdict": "SURVIVES",
        "reasons": list(hunt_r.get("reasons") or []) + ["replay class-fit " + str(replay.get("id"))],
        "claim": hunt_r.get("claim"),
        "observation_id": hunt.get("id"),
        "replay_observation_id": replay.get("id"),
        "promoted": True,
        "finding": {
            "hypothesis_id": claim.get("hypothesis_id") or claim.get("id"),
            "class": claim.get("class"),
            "observation_id": hunt.get("id"),
            "replay_observation_id": replay.get("id"),
            "claim": hunt_r.get("claim"),
        },
    }
    append_promotion(
        Path(engagement),
        {
            "observation_id": hunt.get("id"),
            "replay_observation_id": replay.get("id"),
            "class": claim.get("class"),
            "claim": hunt_r.get("claim"),
            "hypothesis_id": claim.get("hypothesis_id") or claim.get("id"),
            "verdict": "SURVIVES",
        },
    )
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Promote a claim only with observation + class-fit critic")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--claim-json", dest="claim_json", default="", help="claim object file or -")
    ap.add_argument("--class", dest="vuln_class", default="")
    ap.add_argument("--observation-id", dest="observation_id", default="")
    ap.add_argument("--replay-observation-id", dest="replay_observation_id", default="")
    ap.add_argument("--claim", dest="claim_text", default="")
    ap.add_argument("--hypothesis-id", dest="hypothesis_id", default="")
    args = ap.parse_args(argv)
    if args.claim_json:
        raw = sys.stdin.read() if args.claim_json == "-" else Path(args.claim_json).read_text(encoding="utf-8")
        claim = json.loads(raw)
        if not isinstance(claim, dict):
            print(json.dumps({"ok": False, "verdict": "DENIED", "reasons": ["claim JSON must be an object"]}))
            return 2
    else:
        claim = {
            "class": args.vuln_class,
            "observation_id": args.observation_id or None,
            "replay_observation_id": args.replay_observation_id or None,
            "claim": args.claim_text,
            "hypothesis_id": args.hypothesis_id,
        }
    result = promote(Path(args.engagement), claim)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
