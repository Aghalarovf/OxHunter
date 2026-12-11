#!/usr/bin/env python3
"""XSS oracle: execution witness, not string echo.

Joint-triggered. Accepts a browser-sensor report, a fetched HTML body, or a
local URL. Escaped reflections are echo-only. Authorized testing only.
"""
from __future__ import annotations

import argparse
import html as htmlmod
import json
import re
import ssl
import sys
import urllib.request
from pathlib import Path
from typing import Any


def _as_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (str, Path)):
        p = Path(str(raw))
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
        try:
            data = json.loads(str(raw))
            return data if isinstance(data, dict) else {"html": str(raw)}
        except json.JSONDecodeError:
            return {"html": str(raw)}
    return {}


def execution_witness(evidence: dict[str, Any], marker: str) -> dict[str, Any]:
    """Return executed=True only when the marker ran, not when it was echoed escaped."""
    marker = str(marker or "")
    if not marker:
        return {"executed": False, "reason": "empty marker", "execution_witness": False}

    if evidence.get("execution_witness") is True or evidence.get("executed") is True:
        blob = json.dumps(evidence)
        if marker in blob:
            return {
                "executed": True,
                "reason": "browser/oracle report flags execution with marker",
                "execution_witness": True,
                "marker": marker,
            }

    title = str(evidence.get("title") or "")
    if marker in title:
        return {
            "executed": True,
            "reason": "marker in document title (typical onerror/script sink)",
            "execution_witness": True,
            "marker": marker,
        }

    for item in evidence.get("console") or evidence.get("dialogs") or []:
        text = item if isinstance(item, str) else json.dumps(item)
        if marker in text:
            return {
                "executed": True,
                "reason": "marker in console/dialog (execution)",
                "execution_witness": True,
                "marker": marker,
            }

    page_html = str(evidence.get("html") or evidence.get("body") or "")
    if not page_html:
        return {"executed": False, "reason": "no html/report", "execution_witness": False, "marker": marker}

    escaped = htmlmod.escape(marker)
    # Escaped echo only
    if escaped in page_html and marker not in page_html.replace(escaped, ""):
        if marker not in page_html:
            return {
                "executed": False,
                "reason": "escaped echo only (not execution)",
                "execution_witness": False,
                "echo_only": True,
                "marker": marker,
            }

    script_hit = re.search(
        rf"<script\b[^>]*>[^<]*{re.escape(marker)}",
        page_html,
        re.I | re.S,
    )
    handler_hit = re.search(
        rf"\son\w+\s*=\s*(['\"])[^'\"]*{re.escape(marker)}",
        page_html,
        re.I,
    )
    if script_hit or handler_hit:
        return {
            "executed": True,
            "reason": "marker in raw script or event-handler context",
            "execution_witness": True,
            "marker": marker,
        }

    if marker in page_html:
        return {
            "executed": False,
            "reason": "marker reflected outside an execution sink",
            "execution_witness": False,
            "echo_only": True,
            "marker": marker,
        }
    return {"executed": False, "reason": "marker absent", "execution_witness": False, "marker": marker}


def fetch_html(url: str, timeout: float = 8.0) -> str:
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    denied = guardian_scope.deny_reason(url, "GET")
    if denied:
        raise RuntimeError(f"scope-denied:{denied}")
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    req = urllib.request.Request(url, headers={"User-Agent": "verumx8-xss-oracle"})
    opener = http_choke.build_opener(urllib.request.HTTPSHandler(context=ctx), url=url)
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def run_oracle(*, marker: str, report: dict[str, Any] | None = None, html: str = "", url: str = "") -> dict[str, Any]:
    evidence: dict[str, Any] = dict(report or {})
    if html:
        evidence.setdefault("html", html)
    if url and "html" not in evidence and not report:
        try:
            evidence["html"] = fetch_html(url)
            evidence["url"] = url
        except Exception as exc:  # network failure is not execution
            return {
                "verdict": "ERROR",
                "executed": False,
                "execution_witness": False,
                "reason": f"fetch failed: {exc}",
                "marker": marker,
                "class_witness": {"execution_witness": False},
            }
    result = execution_witness(evidence, marker)
    result["verdict"] = "CONFIRMED" if result.get("executed") else "REFUTED"
    result["class_witness"] = {
        "execution_witness": bool(result.get("executed")),
        "echo_only": bool(result.get("echo_only")),
        "marker": marker,
    }
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="XSS execution-witness oracle")
    ap.add_argument("--marker", required=True)
    ap.add_argument("--from-report", dest="from_report", default="")
    ap.add_argument("--html-file", dest="html_file", default="")
    ap.add_argument("--url", default="")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--role", default="")
    args = ap.parse_args(argv)
    report = _as_dict(args.from_report) if args.from_report else None
    html = Path(args.html_file).read_text(encoding="utf-8", errors="replace") if args.html_file else ""
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))

    def _run() -> dict[str, Any]:
        return run_oracle(marker=args.marker, report=report, html=html, url=args.url)

    if args.engagement:
        import guardian_scope  # noqa: WPS433
        import observe  # noqa: WPS433

        with guardian_scope.using_engagement(args.engagement):
            result = _run()
        rec = observe.record_oracle(
            Path(args.engagement),
            tool="xss_oracle",
            result=result,
            url=args.url,
            role=args.role,
        )
        result["observation_id"] = rec.get("id")
    else:
        result = _run()
    print(json.dumps(result, indent=2))
    return 0 if result.get("executed") else 1


if __name__ == "__main__":
    sys.exit(main())
