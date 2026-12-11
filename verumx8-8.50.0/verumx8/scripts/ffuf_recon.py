#!/usr/bin/env python3
"""Authenticated prefix fuzz for any target.

Prefers ffuf on PATH; falls back to the same wordlist over HTTP if ffuf is
absent. 401/403/405 count as live. Results merge into hunt-state so next_action
can see them. Authorized testing only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

LIVE_STATUS = {200, 201, 202, 204, 301, 302, 303, 307, 308, 400, 401, 403, 405, 415, 422, 500}

_SKILL = Path(__file__).resolve().parent.parent
DEFAULT_WORDLIST = _SKILL / "assets" / "wordlists" / "api-recon.txt"
SECLIST_HINTS = (
    Path("/usr/share/seclists/Discovery/Web-Content/common-api-endpoints-mazen160.txt"),
    Path("/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt"),
)


def default_wordlist() -> Path:
    if DEFAULT_WORDLIST.is_file():
        return DEFAULT_WORDLIST
    for p in SECLIST_HINTS:
        if p.is_file():
            return p
    raise FileNotFoundError("no api recon wordlist (assets/wordlists/api-recon.txt)")


def load_words(path: Path) -> list[str]:
    out: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        w = line.strip()
        if not w or w.startswith("#"):
            continue
        out.append(w.lstrip("/"))
    # unique, stable
    seen: set[str] = set()
    uniq: list[str] = []
    for w in out:
        if w not in seen:
            seen.add(w)
            uniq.append(w)
    return uniq


def parse_ffuf_json(data: Any) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if isinstance(data, dict):
        rows = data.get("results") or []
    elif isinstance(data, list):
        rows = data
    else:
        return hits
    for row in rows:
        if not isinstance(row, dict):
            continue
        status = int(row.get("status") or row.get("status_code") or 0)
        if status not in LIVE_STATUS:
            continue
        url = str(row.get("url") or "")
        path = urlparse(url).path or ""
        word = ""
        inp = row.get("input")
        if isinstance(inp, dict):
            word = str(inp.get("FUZZ") or next(iter(inp.values()), "") or "")
        if not path and word:
            path = "/" + word.lstrip("/")
        length = int(row.get("length") or row.get("content_length") or 0)
        body = row.get("body") or row.get("data") or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        hits.append(
            {
                "path": path or ("/" + word.lstrip("/")),
                "status": status,
                "length": length,
                "url": url,
                "word": word,
                "body": body if isinstance(body, str) else "",
            }
        )
    return hits


def _body_bytes(hit: dict[str, Any]) -> bytes:
    body = hit.get("body")
    if isinstance(body, bytes):
        return body[:8192]
    if isinstance(body, str) and body:
        return body.encode("utf-8", errors="replace")[:8192]
    return b""


def hit_signature(hit: dict[str, Any]) -> tuple[int, int]:
    """Always status+length so ffuf JSON (no body) matches fallback baseline (has body)."""
    status = int(hit.get("status") or 0)
    raw = _body_bytes(hit)
    length = int(hit.get("length") or len(raw) or 0)
    return (status, length)


def matches_baseline(hit: dict[str, Any], baseline: dict[str, Any]) -> bool:
    """True when probe matches the miss on the unified signature (status+length).

    If both sides have a body and they differ, it is not a wall even if lengths match.
    """
    if hit_signature(hit) != hit_signature(baseline):
        return False
    hraw = _body_bytes(hit)
    braw = _body_bytes(baseline)
    if hraw and braw:
        return hraw == braw
    return True


def filter_wall_hits(
    hits: list[dict[str, Any]],
    baseline: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], int]:
    """Drop probes that match the baseline miss only. Live 401s that differ from the miss stay."""
    if not baseline:
        return list(hits), 0
    unique: list[dict[str, Any]] = []
    wall_n = 0
    for h in hits:
        if matches_baseline(h, baseline):
            wall_n += 1
            continue
        unique.append(h)
    return unique, wall_n


def _join(base: str, prefix: str) -> str:
    base = base.rstrip("/") + "/"
    prefix = "/" + str(prefix).lstrip("/")
    if prefix == "/":
        return base.rstrip("/")
    return urljoin(base, prefix.lstrip("/"))


def _ffuf_cmd(
    *,
    target: str,
    wordlist: Path,
    headers: list[tuple[str, str]],
    out_json: Path,
    threads: int,
    rate: int,
    timeout: int,
    auto_calibrate: bool = True,
) -> list[str]:
    cmd = [
        "ffuf",
        "-u",
        target,
        "-w",
        str(wordlist),
        "-mc",
        ",".join(str(s) for s in sorted(LIVE_STATUS)),
        "-t",
        str(threads),
        "-timeout",
        str(timeout),
        "-o",
        str(out_json),
        "-of",
        "json",
        "-noninteractive",
        "-s",
    ]
    if auto_calibrate:
        cmd.append("-ac")
    if rate > 0:
        cmd.extend(["-rate", str(rate)])
    for k, v in headers:
        cmd.extend(["-H", f"{k}: {v}"])
    try:
        _scripts = Path(__file__).resolve().parent
        if str(_scripts) not in sys.path:
            sys.path.insert(0, str(_scripts))
        import http_choke  # noqa: WPS433

        px = http_choke.proxy_for_request(target)
        if px:
            cmd.extend(["-x", px])
    except Exception:
        pass
    return cmd


def _fallback_probe(url: str, headers: dict[str, str], timeout: float) -> dict[str, Any] | None:
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    if guardian_scope.deny_reason(url, "GET"):
        return None
    ctx = ssl.create_default_context()
    import http_choke  # noqa: WPS433

    req = urllib.request.Request(url, headers=headers)
    try:
        opener = http_choke.build_opener(urllib.request.HTTPSHandler(context=ctx), url=url)
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(8192)
            return {
                "status": int(resp.status),
                "length": len(body),
                "url": resp.geturl(),
                "body": body.decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(8192) if exc.fp else b""
        if int(exc.code) in LIVE_STATUS:
            return {
                "status": int(exc.code),
                "length": len(body),
                "url": url,
                "body": body.decode("utf-8", errors="replace") if body else "",
            }
        return None
    except Exception:
        return None


def fuzz_prefix(
    base: str,
    prefix: str,
    words: list[str],
    *,
    cookie: str = "",
    bearer: str = "",
    engine: str = "auto",
    threads: int = 20,
    rate: int = 40,
    timeout: int = 4,
    wordlist_path: Path | None = None,
    auto_calibrate: bool = True,
) -> dict[str, Any]:
    headers_list: list[tuple[str, str]] = [("User-Agent", "verumx8-ffuf-recon")]
    header_map = {"User-Agent": "verumx8-ffuf-recon"}
    if cookie:
        headers_list.append(("Cookie", cookie))
        header_map["Cookie"] = cookie
    if bearer:
        headers_list.append(("Authorization", f"Bearer {bearer}"))
        header_map["Authorization"] = f"Bearer {bearer}"

    root = _join(base, prefix)
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    if guardian_scope.deny_reason(root, "GET"):
        return {"prefix": prefix, "engine": "blocked", "hits": [], "error": "scope-denied"}
    target = root.rstrip("/") + "/FUZZ"
    use_ffuf = engine == "ffuf" or (engine == "auto" and shutil.which("ffuf"))
    hits: list[dict[str, Any]] = []
    used = "ffuf" if use_ffuf else "fallback"

    if use_ffuf:
        wl = wordlist_path or default_wordlist()
        with tempfile.NamedTemporaryFile(prefix="vx8-ffuf-", suffix=".json", delete=False) as tmp:
            outp = Path(tmp.name)
        try:
            cmd = _ffuf_cmd(
                target=target,
                wordlist=wl,
                headers=headers_list,
                out_json=outp,
                threads=threads,
                rate=rate,
                timeout=timeout,
                auto_calibrate=auto_calibrate,
            )
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(60, timeout * 20))
            if outp.is_file() and outp.stat().st_size > 2:
                try:
                    hits = parse_ffuf_json(json.loads(outp.read_text(encoding="utf-8", errors="replace")))
                except json.JSONDecodeError:
                    hits = []
            if proc.returncode not in {0, 1} and not hits:
                used = "fallback"
        except (subprocess.TimeoutExpired, OSError):
            used = "fallback"
        finally:
            try:
                outp.unlink(missing_ok=True)
            except OSError:
                pass

    if used == "fallback":
        hits = []
        for w in words:
            url = root.rstrip("/") + "/" + w.lstrip("/")
            rec = _fallback_probe(url, header_map, timeout=float(timeout))
            if not rec:
                continue
            path = urlparse(rec["url"]).path or ("/" + w.lstrip("/"))
            hits.append(
                {
                    "path": path,
                    "status": rec["status"],
                    "length": rec.get("length") or 0,
                    "url": rec["url"],
                    "word": w,
                    "body": rec.get("body") or "",
                }
            )

    miss_url = root.rstrip("/") + "/__vx8_absent_9f3c"
    baseline = _fallback_probe(miss_url, header_map, timeout=float(timeout))

    # Dedup by path
    uniq: list[dict[str, Any]] = []
    seen: set[str] = set()
    for h in hits:
        p = h.get("path") or ""
        if p in seen:
            continue
        seen.add(p)
        uniq.append(h)
    uniq, wall_n = filter_wall_hits(uniq, baseline)
    return {
        "prefix": prefix,
        "engine": used,
        "target": target,
        "hits": uniq,
        "wall_count": wall_n,
    }


def _is_dir_hit(hit: dict[str, Any]) -> bool:
    """Recurse into 200/403/405 dirs. Do not recurse generic 401 (auth-wall on every path)."""
    path = str(hit.get("path") or "")
    if not path or path == "/":
        return False
    last = path.rstrip("/").split("/")[-1]
    if "." in last:
        return False
    return int(hit.get("status") or 0) in {200, 201, 204, 301, 302, 307, 403, 405}


def _merged_words(wl: Path) -> list[str]:
    words = load_words(wl)
    seen = set(words)
    for extra in SECLIST_HINTS:
        if not extra.is_file() or extra.resolve() == wl.resolve():
            continue
        for w in load_words(extra)[:2000]:
            if w not in seen and not w.isdigit():
                seen.add(w)
                words.append(w)
        break
    return words


def recon(
    base: str,
    prefixes: list[str],
    *,
    cookie: str = "",
    bearer: str = "",
    engine: str = "auto",
    wordlist: Path | None = None,
    threads: int = 20,
    rate: int = 40,
    auto_calibrate: bool = True,
    recurse: bool = True,
    max_depth: int = 2,
    max_dirs: int = 40,
) -> dict[str, Any]:
    wl = wordlist or default_wordlist()
    words = _merged_words(wl) if wordlist is None else load_words(wl)
    all_hits: list[dict[str, Any]] = []
    per: list[dict[str, Any]] = []
    done: list[str] = []
    depth_of: dict[str, int] = {}
    queue: list[str] = []
    for pref in prefixes:
        pref_n = "/" + str(pref).lstrip("/")
        if pref_n != "/":
            pref_n = pref_n.rstrip("/") or "/"
        queue.append(pref_n)
        depth_of[pref_n] = 0

    while queue and len(done) < max_dirs:
        pref_n = queue.pop(0)
        if pref_n in done:
            continue
        result = fuzz_prefix(
            base,
            pref_n,
            words,
            cookie=cookie,
            bearer=bearer,
            engine=engine,
            threads=threads,
            rate=rate,
            wordlist_path=wl,
            auto_calibrate=auto_calibrate,
        )
        per.append({"prefix": pref_n, "engine": result["engine"], "hit_count": len(result["hits"])})
        done.append(pref_n)
        all_hits.extend(result["hits"])
        d = depth_of.get(pref_n, 0)
        if recurse and d < max_depth:
            for hit in result["hits"]:
                if not _is_dir_hit(hit):
                    continue
                child = str(hit.get("path") or "").rstrip("/")
                if not child or child in done or child in queue:
                    continue
                if len(done) + len(queue) >= max_dirs:
                    break
                queue.append(child)
                depth_of[child] = d + 1

    return {
        "base": base.rstrip("/"),
        "wordlist": str(wl),
        "prefixes": done,
        "hits": all_hits,
        "per_prefix": per,
        "engine": per[0]["engine"] if per else engine,
        "recurse": recurse,
    }


def merge_into_state(engagement: Path, result: dict[str, Any]) -> dict[str, Any]:
    engagement = Path(engagement)
    engagement.mkdir(parents=True, exist_ok=True)
    path = engagement / "hunt-state.json"
    state: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except json.JSONDecodeError:
            state = {}
    state.setdefault("ffuf_hits", [])
    state.setdefault("ffuf_done_prefixes", [])
    state.setdefault("collection_routes", [])
    state.setdefault("live_prefixes", [])
    have = {str(h.get("path")) for h in state["ffuf_hits"] if isinstance(h, dict)}
    for hit in result.get("hits") or []:
        p = str(hit.get("path") or "")
        if not p or p in have:
            continue
        state["ffuf_hits"].append(hit)
        have.add(p)
        if p not in state["collection_routes"]:
            state["collection_routes"].append(p)
    for pref in result.get("prefixes") or []:
        if pref not in state["ffuf_done_prefixes"]:
            state["ffuf_done_prefixes"].append(pref)
        if pref not in state["live_prefixes"] and pref != "/":
            state["live_prefixes"].append(pref)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def _prefixes_from_engagement(engagement: Path) -> list[str]:
    st_path = Path(engagement) / "hunt-state.json"
    if not st_path.is_file():
        return []
    try:
        st = json.loads(st_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    if not isinstance(st, dict):
        return []
    out = [str(x) for x in (st.get("live_prefixes") or []) if str(x).startswith("/")]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Authenticated ffuf recon on live API prefixes")
    ap.add_argument("--base", required=True)
    ap.add_argument("--prefixes", default="", help="comma-separated; default: hunt-state live_prefixes or /api,/api/v1,/api/v2,/rest,/admin")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--bearer", default="")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--wordlist", default="")
    ap.add_argument("--engine", choices=("auto", "ffuf", "fallback"), default="auto")
    ap.add_argument("--threads", type=int, default=20)
    ap.add_argument("--rate", type=int, default=40)
    args = ap.parse_args(argv)
    if args.prefixes.strip():
        prefixes = [p.strip() for p in args.prefixes.split(",") if p.strip()]
    elif args.engagement:
        prefixes = _prefixes_from_engagement(Path(args.engagement))
        if not prefixes:
            prefixes = ["/api", "/api/v1", "/api/v2", "/rest", "/admin"]
    else:
        prefixes = ["/api", "/api/v1", "/api/v2", "/rest", "/admin"]
    wl = Path(args.wordlist) if args.wordlist else None
    _scripts = Path(__file__).resolve().parent
    if str(_scripts) not in sys.path:
        sys.path.insert(0, str(_scripts))
    import guardian_scope  # noqa: WPS433

    def _run() -> dict[str, Any]:
        return recon(
            args.base,
            prefixes,
            cookie=args.cookie,
            bearer=args.bearer,
            engine=args.engine,
            wordlist=wl,
            threads=args.threads,
            rate=args.rate,
        )

    if args.engagement:
        with guardian_scope.using_engagement(args.engagement):
            result = _run()
        merge_into_state(Path(args.engagement), result)
    else:
        result = _run()
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
