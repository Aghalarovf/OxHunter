#!/usr/bin/env python3
"""Deterministic URL allowlist. Not an LLM. Solver does not self-approve."""
from __future__ import annotations

import argparse
import json
import re
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Iterator
from urllib.parse import urlparse

_eng_var: ContextVar[Path | None] = ContextVar("verumx8_engagement", default=None)


def _hosts_from_text(text: str) -> set[str]:
    found: set[str] = set()
    for m in re.finditer(r"https?://([A-Za-z0-9.-]+)", text or ""):
        found.add(m.group(1).lower().rstrip("."))
    for m in re.finditer(r"\b([A-Za-z0-9-]+\.[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", text or ""):
        found.add(m.group(1).lower())
    return found


def allowed(eng: Path, url: str, method: str = "GET") -> dict:
    raw = (url or "").strip()
    if not raw:
        return {"allowed": False, "reason": "empty-url"}
    meth = (method or "GET").upper()
    path_only = raw.split("?")[0]
    if meth == "DELETE" and path_only.rstrip("/").count("/") < 2:
        return {"allowed": False, "reason": "destructive-collection-delete"}
    if raw.startswith("/"):
        out_txt = ""
        sp_out = eng / "SCOPE.out.md"
        if sp_out.is_file():
            out_txt = sp_out.read_text(encoding="utf-8")
        for line in out_txt.splitlines():
            line = line.strip()
            if line.startswith("/") and path_only.startswith(line.split()[0]):
                return {"allowed": False, "reason": "scope-out-path"}
        return {"allowed": True, "reason": "relative-path"}
    host = (urlparse(raw).hostname or "").lower()
    if not host:
        return {"allowed": False, "reason": "no-host"}
    out_txt = ""
    in_txt = ""
    sp_out = eng / "SCOPE.out.md"
    sp_in = eng / "SCOPE.in.md"
    if sp_out.is_file():
        out_txt = sp_out.read_text(encoding="utf-8")
    if sp_in.is_file():
        in_txt = sp_in.read_text(encoding="utf-8")
    out_hosts = _hosts_from_text(out_txt)
    in_hosts = _hosts_from_text(in_txt)
    hs = eng / "hunt-state.json"
    if hs.is_file():
        st = json.loads(hs.read_text(encoding="utf-8"))
        for key in ("base", "target", "origin"):
            v = st.get(key)
            if isinstance(v, str) and "://" in v:
                h = urlparse(v).hostname
                if h:
                    in_hosts.add(h.lower())
    if host in out_hosts and host not in in_hosts:
        return {"allowed": False, "reason": "scope-out"}
    if in_hosts and host not in in_hosts and not any(host.endswith("." + h) for h in in_hosts):
        return {"allowed": False, "reason": "not-in-scope"}
    return {"allowed": True, "reason": "in-scope"}


def current_engagement() -> Path | None:
    return _eng_var.get()


@contextmanager
def using_engagement(eng: Path | str | None) -> Iterator[None]:
    token = _eng_var.set(Path(eng) if eng else None)
    try:
        yield
    finally:
        _eng_var.reset(token)


def deny_reason(url: str, method: str = "GET") -> str | None:
    """None when no engagement is bound or the URL is allowed."""
    eng = _eng_var.get()
    if not eng:
        return None
    gate = allowed(eng, url, method)
    if gate.get("allowed"):
        return None
    return str(gate.get("reason") or "scope-denied")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Allow or block a URL against engagement scope")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--method", default="GET")
    args = ap.parse_args(argv)
    result = allowed(Path(args.engagement), args.url, method=args.method)
    print(json.dumps(result))
    return 0 if result.get("allowed") else 1


if __name__ == "__main__":
    sys.exit(main())
