from __future__ import annotations

import difflib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

SCAN_DEPTH_PROFILES: Dict[str, Dict[str, Any]] = {
    "fast": {
        "label": "Fast Surface",
        "wave_slices": 5,
        "wave_turns": 2,
        "autonomous_turns": 3,
        "dom_inspect": False,
    },
    "standard": {
        "label": "Standard Audit",
        "wave_slices": 10,
        "wave_turns": 4,
        "autonomous_turns": 6,
        "dom_inspect": True,
    },
    "deep": {
        "label": "Deep Research",
        "wave_slices": 16,
        "wave_turns": 6,
        "autonomous_turns": 12,
        "dom_inspect": True,
    },
}

WAF_SIGNATURES = (
    "attention required! | cloudflare",
    "cf-chl-bypass",
    "cloudflare ray id",
    "akamai ghost",
    "access denied - sucuri",
    "mod_security",
    "incapsula incident id",
    "request blocked by aws waf",
)

SOFT_404_PATTERNS = (
    "404 not found",
    "page not found",
    "the page you requested could not be found",
    "cannot get /",
    "resource not found",
)

JS_ROUTE_RE = re.compile(r"""["'`](\/(?:api|rest|graphql|v[1-9]|admin|auth|account|catalog|cart|order|user)[A-Za-z0-9_\-\/\?=&.]*)["'`]""")
DOM_SINK_PATTERNS = (
    "innerHTML",
    "outerHTML",
    "document.write",
    "insertAdjacentHTML",
    "dangerouslySetInnerHTML",
    "eval(",
    "new Function",
    "setTimeout(",
    "location.search",
    "location.hash",
    "location.href",
    "location.assign",
    "postMessage",
    "deparam",
    "ng-app",
    "XMLHttpRequest",
    "DOMParser",
    "jQuery.globalEval",
)

SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
FORM_BLOCK_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.IGNORECASE | re.DOTALL)
SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL)
CONTENT_TYPE_HINT_RE = re.compile(
    r"""(application/xml|text/xml|application/json|application/x-www-form-urlencoded|multipart/form-data)""",
    re.IGNORECASE,
)
CUSTOM_HEADER_HINT_RE = re.compile(
    r"""['"](X-[A-Za-z0-9-]{2,40}|Authorization|Content-Type)['"]""",
    re.IGNORECASE,
)


def detect_vulnerable_js_libraries(
    script_urls: List[str],
    body: str = "",
) -> List[Dict[str, str]]:
    """Deterministically flag known legacy/EOL client-side JS dependencies observed in script URLs or HTML."""
    candidates = list(script_urls or [])
    if body:
        candidates.extend(SCRIPT_SRC_RE.findall(body[:120000]))

    findings: List[Dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(lib: str, ver: str, advisory: str, cwe: str, src: str) -> None:
        key = (lib.lower(), ver.lower())
        if key in seen:
            return
        seen.add(key)
        findings.append(
            {
                "library": lib,
                "version": ver,
                "advisory": advisory,
                "cwe_id": cwe,
                "script_url": src[:240],
            }
        )

    for raw in candidates:
        s = str(raw or "").strip()
        if not s:
            continue
        low = s.lower()
        m_ng = re.search(r"angular(?:js)?[._/-]+(1[._-]\d+[._-]\d+)", low)
        if m_ng:
            ver = m_ng.group(1).replace("_", ".").replace("-", ".")
            _add(
                "AngularJS",
                ver,
                "End-of-life AngularJS 1.x dependency detected (legacy template-injection & XSS risk surface).",
                "CWE-1104",
                s,
            )
        m_jq = re.search(r"jquery[._/-]+((?:1|2)[._-]\d+[._-]\d+|3[._-][0-4][._-]\d+)", low)
        if m_jq:
            ver = m_jq.group(1).replace("_", ".").replace("-", ".")
            _add(
                "jQuery",
                ver,
                "Outdated jQuery <3.5.0 dependency detected (known HTML-prefilter XSS CVEs).",
                "CWE-1104",
                s,
            )
        m_lo = re.search(r"lodash[._/-]+(3[._-]\d+[._-]\d+|4[._-](?:[0-9]|1[0-6])[._-]\d+|4[._-]17[._-](?:[0-9]|1\d|20))", low)
        if m_lo:
            ver = m_lo.group(1).replace("_", ".").replace("-", ".")
            _add(
                "Lodash",
                ver,
                "Outdated Lodash <4.17.21 dependency detected (prototype pollution advisory).",
                "CWE-1104",
                s,
            )
        if "deparam" in low:
            _add(
                "deparam.js",
                "legacy",
                "Legacy query-string deparam parser detected (review for client-side prototype pollution).",
                "CWE-1321",
                s,
            )
        if "react.development.js" in low or "react-dom.development.js" in low:
            _add(
                "React (development build)",
                "development",
                "Non-production React development bundle exposed on target.",
                "CWE-489",
                s,
            )
    return findings


def extract_js_client_intelligence(js_body: str, script_url: str = "") -> Dict[str, Any]:
    """Extract API routes, Content-Type expectations (e.g. XML/JSON), headers, and DOM sinks from a JS file."""
    sample = (js_body or "")[:80000]
    routes = sorted(set(JS_ROUTE_RE.findall(sample)))[:30]
    content_types = sorted({m.lower() for m in CONTENT_TYPE_HINT_RE.findall(sample)})
    sinks = [sink for sink in DOM_SINK_PATTERNS if sink in sample]
    headers = sorted({m for m in CUSTOM_HEADER_HINT_RE.findall(sample)})[:15]
    xml_hint = (
        any("xml" in ct for ct in content_types)
        or "<?xml" in sample.lower()
        or "stockcheck" in sample.lower()
        or "xml" in (script_url or "").lower()
    )
    return {
        "script_url": script_url[:240],
        "api_routes": routes,
        "content_types": content_types,
        "custom_headers": headers,
        "dom_sinks": sinks,
        "uses_xml_payload": xml_hint,
    }


def extract_smart_body_excerpt(raw_output: str, max_chars: int = 4500) -> str:
    """Build a compact, security-rich HTTP excerpt preserving headers, forms, scripts, and diagnostic lines."""
    if not raw_output:
        return ""
    if len(raw_output) <= max_chars:
        return raw_output

    text = raw_output.replace("\r\n", "\n")
    parts = text.split("\n\n", 1)
    head_block = parts[0][:1200]
    body = parts[1] if len(parts) == 2 else text

    sections: List[str] = [head_block]

    forms = FORM_BLOCK_RE.findall(body[:120000])
    if forms:
        compact_forms = [re.sub(r"\s+", " ", f).strip()[:500] for f in forms[:8]]
        sections.append("--- EXTRACTED FORMS ---\n" + "\n".join(compact_forms))

    scripts = SCRIPT_TAG_RE.findall(body[:120000])
    if scripts:
        compact_scripts = [re.sub(r"\s+", " ", s).strip()[:320] for s in scripts[:10]]
        sections.append("--- EXTRACTED SCRIPTS ---\n" + "\n".join(compact_scripts))

    diag_lines: List[str] = []
    for line in body[:120000].splitlines():
        low = line.lower()
        if any(
            kw in low
            for kw in ("xml", "sql", "syntax", "error", "exception", "ng-app", "csrf", "jwks", "oauth", "token", "search")
        ):
            cleaned = line.strip()
            if cleaned and len(cleaned) <= 260:
                diag_lines.append(cleaned)
                if len(diag_lines) >= 12:
                    break
    if diag_lines:
        sections.append("--- KEY BODY LINES ---\n" + "\n".join(diag_lines))

    assembled = "\n\n".join(sections)
    remaining = max_chars - len(assembled) - 40
    if remaining > 300:
        assembled += "\n\n--- BODY PREVIEW ---\n" + body[:remaining]
    return assembled[:max_chars]

REQUIRED_SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
)

DYNAMIC_TOKEN_RE = re.compile(
    r"\b([0-9a-f]{24,64}|\d{10,13}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    re.IGNORECASE,
)


class _FormAndLinkHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self.links: List[str] = []
        self.scripts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "form" and len(self.forms) < 25:
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method") or "GET").upper(),
                "inputs": [],
            }
            self.forms.append(self._current_form)
        elif t in ("input", "textarea", "select") and self._current_form is not None:
            name = attr_map.get("name") or attr_map.get("id") or ""
            if name and len(self._current_form["inputs"]) < 30:
                self._current_form["inputs"].append(
                    {
                        "name": name,
                        "type": (attr_map.get("type") or t).lower(),
                        "csrf_like": any(tok in name.lower() for tok in ("csrf", "xsrf", "token", "nonce")),
                    }
                )
        elif t == "a" and attr_map.get("href") and len(self.links) < 80:
            self.links.append(attr_map["href"])
        elif t == "script" and attr_map.get("src") and len(self.scripts) < 40:
            self.scripts.append(attr_map["src"])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current_form = None


def split_raw_http_response(raw_output: str) -> Tuple[int, Dict[str, List[str]], str]:
    """Parse `curl -i` output (including redirect chains) into (status_code, headers_multi, body)."""
    text = (raw_output or "").replace("\r\n", "\n")
    if not text.strip():
        return 0, {}, ""

    if not text.lstrip().startswith("HTTP/"):
        return 0, {}, text

    blocks = text.split("\n\n")
    idx = 0
    last_status = 0
    headers: Dict[str, List[str]] = {}
    while idx < len(blocks) and blocks[idx].lstrip().startswith("HTTP/"):
        hdr_lines = blocks[idx].lstrip().splitlines()
        if hdr_lines:
            parts = hdr_lines[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                last_status = int(parts[1])
            headers = {}
            for hline in hdr_lines[1:]:
                if ":" in hline:
                    k, v = hline.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
        idx += 1

    body = "\n\n".join(blocks[idx:]) if idx < len(blocks) else ""
    return last_status, headers, body


def _collect_json_keys(obj: Any, prefix: str = "", out: Optional[set[str]] = None) -> set[str]:
    if out is None:
        out = set()
    if len(out) >= 60:
        return out
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:40]:
            full = f"{prefix}.{k}" if prefix else str(k)
            out.add(full)
            _collect_json_keys(v, full, out)
    elif isinstance(obj, list) and obj:
        _collect_json_keys(obj[0], f"{prefix}[]", out)
    return out


def extract_http_surface_profile(raw_output: str, endpoint: str = "") -> Dict[str, Any]:
    """Extract compact, structured parameter/form/header/WAF/JS intelligence from raw HTTP output."""
    status_code, headers, body = split_raw_http_response(raw_output)
    content_type = (headers.get("content-type") or [""])[0]
    low_body = body[:12000].lower()

    # 1. Security headers & CORS audit
    missing_sec_headers = [h for h in REQUIRED_SECURITY_HEADERS if h not in headers]
    acao = (headers.get("access-control-allow-origin") or [""])[0]
    acac = (headers.get("access-control-allow-credentials") or [""])[0].lower() == "true"

    # 2. Cookie flags audit (names & flags only — never store raw secret values)
    cookie_issues: List[str] = []
    for raw_cookie in headers.get("set-cookie", [])[:15]:
        c_parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not c_parts:
            continue
        c_name = c_parts[0].split("=", 1)[0].strip()
        attrs_low = " ; ".join(c_parts[1:]).lower()
        missing_flags = []
        if "httponly" not in attrs_low:
            missing_flags.append("HttpOnly")
        if "secure" not in attrs_low:
            missing_flags.append("Secure")
        if "samesite" not in attrs_low:
            missing_flags.append("SameSite")
        if missing_flags:
            cookie_issues.append(f"{c_name} missing {','.join(missing_flags)}")

    # 3. Forms, query params, JSON schema keys, JS routes & DOM sinks
    forms: List[Dict[str, Any]] = []
    query_params: set[str] = set()
    if endpoint:
        query_params.update(parse_qs(urlparse(endpoint).query, keep_blank_values=True).keys())

    if "<html" in low_body or "<form" in low_body or "<input" in low_body or "<script" in low_body:
        parser = _FormAndLinkHTMLParser()
        try:
            parser.feed(body[:80000])
            forms = parser.forms
            for href in parser.links:
                query_params.update(parse_qs(urlparse(href).query, keep_blank_values=True).keys())
        except Exception:
            pass

    json_keys: List[str] = []
    stripped_body = body.strip()
    if stripped_body.startswith(("{", "[")) or "json" in content_type.lower():
        try:
            parsed_json = json.loads(stripped_body)
            json_keys = sorted(_collect_json_keys(parsed_json))
        except Exception:
            pass

    js_routes = sorted(set(JS_ROUTE_RE.findall(body[:80000])))[:25]
    dom_sinks = [sink for sink in DOM_SINK_PATTERNS if sink in body[:80000]]

    # 4. WAF & Soft-404 false-positive detectors
    waf_detected = any(sig in low_body for sig in WAF_SIGNATURES) or (
        status_code in (403, 406, 429, 503) and "cloudflare" in (headers.get("server") or [""])[0].lower()
    )
    soft_404 = status_code == 200 and any(pat in low_body for pat in SOFT_404_PATTERNS)

    return {
        "endpoint": endpoint,
        "status_code": status_code,
        "content_type": content_type,
        "body_length": len(body),
        "word_count": len(body.split()),
        "missing_security_headers": missing_sec_headers,
        "cors": {"allow_origin": acao, "allow_credentials": acac} if acao else None,
        "cookie_flag_issues": cookie_issues,
        "forms": forms,
        "query_params": sorted(query_params)[:30],
        "json_keys": json_keys[:40],
        "js_api_routes": js_routes,
        "dom_sink_indicators": dom_sinks,
        "waf_detected": waf_detected,
        "soft_404_detected": soft_404,
        "_normalized_body_sample": DYNAMIC_TOKEN_RE.sub("<DYN>", body[:4000]),
    }


def compute_differential_verdict(
    baseline: Dict[str, Any],
    probe: Dict[str, Any],
) -> Dict[str, Any]:
    """Deterministically compare baseline vs probe HTTP profiles to highlight real deltas and flag false positives."""
    base_sample = str(baseline.get("_normalized_body_sample") or "")
    probe_sample = str(probe.get("_normalized_body_sample") or "")
    similarity = round(difflib.SequenceMatcher(None, base_sample, probe_sample).ratio(), 3)

    base_keys = set(baseline.get("json_keys") or [])
    probe_keys = set(probe.get("json_keys") or [])
    new_json_keys = sorted(probe_keys - base_keys)[:20]

    fp_warnings: List[str] = []
    if probe.get("waf_detected"):
        fp_warnings.append("WAF block/challenge detected — do NOT treat block page as application vulnerability.")
    if probe.get("soft_404_detected"):
        fp_warnings.append("Soft-404 template detected inside HTTP 200 — likely missing route, not valid data.")

    return {
        "baseline_status": baseline.get("status_code"),
        "probe_status": probe.get("status_code"),
        "status_changed": baseline.get("status_code") != probe.get("status_code"),
        "length_delta": int(probe.get("body_length") or 0) - int(baseline.get("body_length") or 0),
        "body_similarity": similarity,
        "new_json_keys": new_json_keys,
        "waf_detected": bool(probe.get("waf_detected")),
        "soft_404_detected": bool(probe.get("soft_404_detected")),
        "false_positive_warnings": fp_warnings,
    }


def compare_actor_authorization(
    unauth_raw: str,
    actor_a_raw: str,
    actor_b_raw: str,
    endpoint: str = "",
) -> Dict[str, Any]:
    """Compare Unauthenticated vs Actor A vs Actor B responses for access-control matrix auditing."""
    p_unauth = extract_http_surface_profile(unauth_raw, endpoint)
    p_a = extract_http_surface_profile(actor_a_raw, endpoint)
    p_b = extract_http_surface_profile(actor_b_raw, endpoint)

    sim_a_b = round(
        difflib.SequenceMatcher(
            None,
            str(p_a.get("_normalized_body_sample") or ""),
            str(p_b.get("_normalized_body_sample") or ""),
        ).ratio(),
        3,
    )
    sim_a_unauth = round(
        difflib.SequenceMatcher(
            None,
            str(p_a.get("_normalized_body_sample") or ""),
            str(p_unauth.get("_normalized_body_sample") or ""),
        ).ratio(),
        3,
    )

    potential_bac = (
        p_a.get("status_code") == 200
        and p_b.get("status_code") == 200
        and not p_b.get("soft_404_detected")
        and not p_b.get("waf_detected")
        and sim_a_b >= 0.85
        and p_unauth.get("status_code") in (401, 403, 302)
    )
    return {
        "endpoint": endpoint,
        "unauth_status": p_unauth.get("status_code"),
        "actor_a_status": p_a.get("status_code"),
        "actor_b_status": p_b.get("status_code"),
        "actor_a_vs_b_similarity": sim_a_b,
        "actor_a_vs_unauth_similarity": sim_a_unauth,
        "requires_manual_or_critic_review": potential_bac,
    }


def _public_profile(profile: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in profile.items() if not k.startswith("_")}


def save_scan_depth_profile(workspace_path: str, scan_depth: str) -> str:
    depth = (scan_depth or "standard").strip().lower()
    if depth not in SCAN_DEPTH_PROFILES:
        depth = "standard"
    if workspace_path:
        target = Path(workspace_path) / "scan_profile.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps({"scan_depth": depth, **SCAN_DEPTH_PROFILES[depth]}, indent=2),
            encoding="utf-8",
        )
    return depth


def load_scan_depth_config(workspace_path: str) -> Dict[str, Any]:
    depth = "standard"
    if workspace_path:
        p = Path(workspace_path) / "scan_profile.json"
        if p.exists():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                cand = str(raw.get("scan_depth") or "standard").lower()
                if cand in SCAN_DEPTH_PROFILES:
                    depth = cand
            except Exception:
                pass
    return {"scan_depth": depth, **SCAN_DEPTH_PROFILES[depth]}


def update_surface_memory(
    workspace_path: str,
    endpoint: str,
    profile: Optional[Dict[str, Any]] = None,
    dom_snapshot: Optional[Dict[str, Any]] = None,
    js_intel: Optional[Dict[str, Any]] = None,
    vulnerable_libs: Optional[List[Dict[str, str]]] = None,
    well_known: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Atomically persist structured parameter, form, header, JS schema, library, and metadata intelligence to surface_memory.json."""
    if not workspace_path:
        return {}
    mem_path = Path(workspace_path) / "surface_memory.json"
    mem_path.parent.mkdir(parents=True, exist_ok=True)
    data: Dict[str, Any] = {
        "endpoints": {},
        "dom_snapshots": [],
        "all_js_routes": [],
        "all_params": [],
        "js_intelligence": {},
        "vulnerable_libraries": [],
        "well_known_metadata": {},
    }
    if mem_path.exists():
        try:
            loaded = json.loads(mem_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data.update(loaded)
        except Exception:
            pass

    if profile is not None and endpoint:
        pub = _public_profile(profile)
        data.setdefault("endpoints", {})[endpoint] = pub
        params = set(data.get("all_params") or [])
        params.update(pub.get("query_params") or [])
        for f in pub.get("forms") or []:
            for inp in f.get("inputs") or []:
                if inp.get("name"):
                    params.add(str(inp["name"]))
        data["all_params"] = sorted(params)[:120]

        routes = set(data.get("all_js_routes") or [])
        routes.update(pub.get("js_api_routes") or [])
        for f in pub.get("forms") or []:
            act = str(f.get("action") or "").strip()
            if act.startswith("/"):
                routes.add(act)
        data["all_js_routes"] = sorted(routes)[:150]

    if dom_snapshot is not None and dom_snapshot.get("ok"):
        snaps = list(data.get("dom_snapshots") or [])
        snaps.append(
            {
                "url": dom_snapshot.get("final_url") or dom_snapshot.get("requested_url"),
                "status_code": dom_snapshot.get("status_code"),
                "title": dom_snapshot.get("title"),
                "forms": dom_snapshot.get("forms", [])[:15],
                "script_urls": dom_snapshot.get("script_urls", [])[:30],
                "framework_signals": dom_snapshot.get("framework_signals", [])[:15],
                "xhr_and_fetch": dom_snapshot.get("xhr_and_fetch", [])[:25],
                "security_headers": dom_snapshot.get("security_headers", {}),
                "cookies_meta": dom_snapshot.get("cookies_meta", [])[:20],
                "console_messages": dom_snapshot.get("console_messages", [])[:15],
            }
        )
        data["dom_snapshots"] = snaps[-10:]
        routes = set(data.get("all_js_routes") or [])
        routes.update(dom_snapshot.get("same_origin_routes") or [])
        for f in dom_snapshot.get("forms") or []:
            act = str(f.get("action") or "").strip()
            if act.startswith("/"):
                routes.add(act)
        for s_url in dom_snapshot.get("script_urls") or []:
            sp = urlparse(str(s_url))
            if sp.path:
                routes.add(sp.path)
        data["all_js_routes"] = sorted(routes)[:150]
        auto_libs = detect_vulnerable_js_libraries(dom_snapshot.get("script_urls") or [])
        if auto_libs:
            vulnerable_libs = list(vulnerable_libs or []) + auto_libs

    if js_intel and js_intel.get("script_url"):
        js_map = dict(data.get("js_intelligence") or {})
        js_map[str(js_intel["script_url"])] = js_intel
        data["js_intelligence"] = js_map
        routes = set(data.get("all_js_routes") or [])
        routes.update(js_intel.get("api_routes") or [])
        data["all_js_routes"] = sorted(routes)[:150]

    if vulnerable_libs:
        existing_libs = list(data.get("vulnerable_libraries") or [])
        seen_k = {(str(x.get("library", "")).lower(), str(x.get("version", "")).lower()) for x in existing_libs}
        for lib in vulnerable_libs:
            k = (str(lib.get("library", "")).lower(), str(lib.get("version", "")).lower())
            if k not in seen_k:
                seen_k.add(k)
                existing_libs.append(lib)
        data["vulnerable_libraries"] = existing_libs[:30]

    if well_known:
        wk = dict(data.get("well_known_metadata") or {})
        wk.update(well_known)
        data["well_known_metadata"] = wk

    fd, tmp_name = tempfile.mkstemp(prefix=".surface_mem.", suffix=".tmp", dir=str(mem_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_name, mem_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
    return data


def load_compact_surface_memory(workspace_path: str) -> Dict[str, Any]:
    """Return a token-efficient summary of surface_memory.json for LLM prompts."""
    if not workspace_path:
        return {}
    mem_path = Path(workspace_path) / "surface_memory.json"
    if not mem_path.exists():
        return {}
    try:
        data = json.loads(mem_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    endpoints_map = data.get("endpoints") or {}
    compact_eps = {}
    for ep, prof in list(endpoints_map.items())[:20]:
        compact_eps[ep] = {
            "status": prof.get("status_code"),
            "forms": prof.get("forms", [])[:5],
            "params": prof.get("query_params", [])[:15],
            "json_keys": prof.get("json_keys", [])[:20],
            "cookie_issues": prof.get("cookie_flag_issues", [])[:6],
            "dom_sinks": prof.get("dom_sink_indicators", []),
            "waf": prof.get("waf_detected", False),
            "soft_404": prof.get("soft_404_detected", False),
        }
    return {
        "all_discovered_params": (data.get("all_params") or [])[:60],
        "all_js_and_spa_routes": (data.get("all_js_routes") or [])[:60],
        "vulnerable_libraries": (data.get("vulnerable_libraries") or [])[:15],
        "js_intelligence": dict(list((data.get("js_intelligence") or {}).items())[:12]),
        "well_known_metadata": data.get("well_known_metadata") or {},
        "dom_snapshots": (data.get("dom_snapshots") or [])[-3:],
        "endpoint_profiles": compact_eps,
    }
