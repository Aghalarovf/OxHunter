#!/usr/bin/env python3
"""Collapse a URL list or relative routes into unique route+param shapes. No network."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from urllib.parse import parse_qsl, urljoin, urlparse

METHOD_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", re.I)

SKIP_EXT = (
    ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".css", ".mp4", ".mp3",
)
# .png/.svg/.map/.pdf kept — may be access-control objects

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.I,
)
HEXISH = re.compile(r"^[A-Fa-f0-9]{16,}$")
SELECT = {"action", "op", "operation", "cmd", "do", "method", "type"}


def norm_seg(seg: str) -> str:
    if not seg:
        return seg
    if seg.isdigit():
        return "{id}"
    if UUID_RE.match(seg):
        return "{uuid}"
    if HEXISH.match(seg):
        return "{token}"
    # long random tokens: mix of classes, no hyphenated words
    if len(seg) >= 20 and re.fullmatch(r"[A-Za-z0-9]+", seg):
        return "{token}"
    # Prefixed numeric/hex IDs like usr_123, order-456, acct_101
    if re.fullmatch(r"[A-Za-z]+[_-]\d+", seg):
        return "{id}"
    return seg


def shape(url: str, base_url: str = ""):
    raw = url.strip()
    method = ""
    m = METHOD_RE.match(raw)
    if m:
        method = m.group(1).upper()
        raw = raw[m.end():].strip()

    if not raw or raw.startswith("#"):
        return None

    # URLs and routes never have raw whitespace
    if " " in raw:
        return None

    # Key-value lines or headers (e.g. 'truncated_input: false') are not routes
    if ":" in raw and not raw.startswith("http://") and not raw.startswith("https://"):
        return None

    # If base_url is provided, resolve relative paths against it
    if base_url:
        bp = urlparse(base_url.strip())
        if not raw.startswith("http://") and not raw.startswith("https://"):
            full = urljoin(base_url.rstrip("/") + "/", raw.lstrip("/"))
            p = urlparse(full)
        else:
            p = urlparse(raw)
        scheme = p.scheme.lower() or bp.scheme.lower() or "https"
        host = p.netloc.lower() or bp.netloc.lower() or "*"
    else:
        p = urlparse(raw)
        scheme = p.scheme.lower() if p.scheme else "*"
        host = p.netloc.lower() if p.netloc else "*"

    path = p.path or "/"
    # If path is relative without leading slash and no scheme/host
    if scheme == "*" and host == "*" and not path.startswith("/"):
        # If it contains spaces or isn't a path/word, drop
        if " " in raw or ":" in raw:
            return None
        path = "/" + path

    # Check if raw input was non-route junk (no slash and no scheme/host)
    if scheme == "*" and host == "*" and path == "/":
        if raw != "/":
            return None

    low = path.lower()
    if any(low.endswith(ext) for ext in SKIP_EXT):
        return None

    parts = [norm_seg(s) for s in path.split("/")]
    npath = "/".join(parts) or "/"
    pairs = parse_qsl(p.query, keep_blank_values=True)
    keys = sorted({k for k, _ in pairs})
    selectors = []
    for k, v in pairs:
        if k.lower() in SELECT and v:
            selectors.append(f"{k}={v}")
    return method or "*", scheme, host, npath, ",".join(keys), ",".join(sorted(set(selectors)))


def main() -> int:
    ap = argparse.ArgumentParser(description="Compact recon URL dumps")
    ap.add_argument("files", nargs="*", help="text files of URLs, or stdin")
    ap.add_argument("--base-url", default="", help="Base URL to resolve relative paths against (e.g. https://target.com)")
    ap.add_argument("--limit", type=int, default=0, help="0 = emit all shapes")
    ap.add_argument("--plain", action="store_true", help="Emit plain canonical route list instead of JSON")
    args = ap.parse_args()

    lines: list[str] = []
    if args.files:
        for f in args.files:
            if f == "-":
                lines.extend(sys.stdin.readlines())
            else:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    lines.extend(fh)
    else:
        lines = sys.stdin.readlines()

    # Transparently unwrap JSON input if piped from js-extract --json or similar
    raw_content = "".join(lines)
    if raw_content.strip().startswith("{") and raw_content.strip().endswith("}"):
        try:
            data = json.loads(raw_content)
            if isinstance(data, dict):
                extracted = []
                for key in ("routes", "routes_with_query", "absolute_urls", "urls", "paths"):
                    if key in data and isinstance(data[key], list):
                        extracted.extend(str(u) for u in data[key])
                if extracted:
                    lines = extracted
        except Exception:
            pass

    buckets: dict[tuple, int] = defaultdict(int)
    dropped = 0
    for raw in lines:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        s = shape(raw, base_url=args.base_url)
        if s is None:
            dropped += 1
            continue
        buckets[s] += 1

    ranked = sorted(buckets.items(), key=lambda kv: (-kv[1], kv[0]))
    limit = args.limit if args.limit > 0 else len(ranked)
    out = []
    omitted = max(0, len(ranked) - limit)

    if args.plain:
        for (method, scheme, host, path, params, selectors), _ in ranked[:limit]:
            prefix = f"{method} " if method != "*" else ""
            if host != "*":
                u = f"{scheme}://{host}{path}"
            else:
                u = path
            if params:
                u = f"{u}?{params}"
            sys.stdout.write(f"{prefix}{u}\n")
        return 0

    for (method, scheme, host, path, params, selectors), n in ranked[:limit]:
        out.append({
            "method": method,
            "scheme": scheme,
            "host": host,
            "path": path,
            "params": params,
            "selectors": selectors,
            "count": n,
        })
    json.dump(
        {
            "unique_shapes": len(buckets),
            "emitted": len(out),
            "omitted": omitted,
            "dropped_static": dropped,
            "routes": out,
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
