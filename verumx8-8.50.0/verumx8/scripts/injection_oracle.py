#!/usr/bin/env python3
"""Injection differential oracle: baseline / anomalous / control.

Joint-triggered. SAFE payloads only (no stacked dumps). A finding needs the
anomalous response to diverge from baseline while the control matches baseline.
Authorized testing only.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ERROR_SIGNATURES = (
    "sqlite_error",
    "sql syntax",
    "sqlstate",
    "ora-0",
    "psycopg2",
    "mysql",
    "unrecognized token",
    "syntax error",
    "unterminated quoted",
    "you have an error in your sql",
    "mongodb.driver",
    "bson",
    "jinja2.exceptions",
    "twig_error",
    "freemarker",
    "el100",
    "undefined variable",  # weak; needs control
)


def _fetch(url: str, timeout: float = 8.0) -> dict[str, Any]:
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    denied = guardian_scope.deny_reason(url, "GET")
    if denied:
        return {"status": 0, "body": f"scope-denied:{denied}"}
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    req = urllib.request.Request(url, headers={"User-Agent": "verumx8-injection-oracle"})
    try:
        opener = http_choke.build_opener(urllib.request.HTTPSHandler(context=ctx), url=url)
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return {"status": int(resp.status), "body": body}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return {"status": int(exc.code), "body": body}


def signature(body: str, status: int) -> dict[str, Any]:
    low = (body or "").lower()
    # HTML-escaped quotes still match sqlite_error
    hits = [sig for sig in ERROR_SIGNATURES if sig in low]
    return {
        "status": status,
        "error_hits": hits,
        "signature": ",".join(hits) if hits else f"status:{status}|len:{len(body or '')}",
        "clean": not hits and status < 500,
    }


def injection_differential(
    baseline: dict[str, Any],
    anomalous: dict[str, Any],
    control: dict[str, Any],
) -> dict[str, Any]:
    b = signature(str(baseline.get("body") or ""), int(baseline.get("status") or 0))
    a = signature(str(anomalous.get("body") or ""), int(anomalous.get("status") or 0))
    c = signature(str(control.get("body") or ""), int(control.get("status") or 0))

    control_matches = c["signature"] == b["signature"] or (c["clean"] and b["clean"] and c["status"] == b["status"])
    diverges = a["signature"] != b["signature"]
    confirmed = bool(diverges and control_matches and (a["error_hits"] or a["status"] != b["status"]))

    verdict = "CONFIRMED" if confirmed else "REFUTED"
    reason = (
        "anomalous diverges from baseline; control matches baseline"
        if confirmed
        else (
            "control does not match baseline"
            if not control_matches
            else "anomalous matches baseline (no injection signal)"
        )
    )
    witness = {
        "baseline": b,
        "anomalous": a,
        "control": c,
        "differential": confirmed,
        "control_matches_baseline": control_matches,
        "verdict": verdict,
    }
    return {
        "verdict": verdict,
        "reason": reason,
        "class_witness": witness,
        "confirmed": confirmed,
    }


def _with_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q), parts.fragment))


def run_oracle(
    *,
    url: str = "",
    param: str = "q",
    baseline_value: str = "apple",
    payload: str = "'",
    control_value: str = "banana",
    baseline: dict[str, Any] | None = None,
    anomalous: dict[str, Any] | None = None,
    control: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if baseline is not None and anomalous is not None and control is not None:
        return injection_differential(baseline, anomalous, control)
    if not url:
        raise ValueError("url or baseline/anomalous/control triples required")
    base = _fetch(_with_param(url, param, baseline_value))
    anom = _fetch(_with_param(url, param, payload))
    ctrl = _fetch(_with_param(url, param, control_value))
    result = injection_differential(base, anom, ctrl)
    result["samples"] = {"baseline": base, "anomalous": anom, "control": ctrl}
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Injection baseline/anomalous/control oracle")
    ap.add_argument("--url", default="")
    ap.add_argument("--param", default="q")
    ap.add_argument("--baseline", default="apple")
    ap.add_argument("--payload", default="'")
    ap.add_argument("--control", default="banana")
    ap.add_argument("--from-json", dest="from_json", default="", help="JSON with baseline/anomalous/control")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--role", default="")
    args = ap.parse_args(argv)
    def _compute() -> dict[str, Any]:
        if args.from_json:
            data = json.loads(_read_json_arg(args.from_json))
            return injection_differential(data["baseline"], data["anomalous"], data["control"])
        return run_oracle(
            url=args.url,
            param=args.param,
            baseline_value=args.baseline,
            payload=args.payload,
            control_value=args.control,
        )

    if args.engagement:
        _scripts = Path(__file__).resolve().parent
        if str(_scripts) not in sys.path:
            sys.path.insert(0, str(_scripts))
        import guardian_scope  # noqa: WPS433
        import observe  # noqa: WPS433

        with guardian_scope.using_engagement(args.engagement):
            result = _compute()
        rec = observe.record_oracle(
            Path(args.engagement),
            tool="injection_oracle",
            result=result,
            url=args.url,
            role=args.role,
        )
        result["observation_id"] = rec.get("id")
    else:
        result = _compute()
    print(json.dumps(result, indent=2))
    return 0 if result.get("confirmed") else 1


def _read_json_arg(src: str) -> str:
    from pathlib import Path

    if src == "-":
        return sys.stdin.read()
    return Path(src).read_text(encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
