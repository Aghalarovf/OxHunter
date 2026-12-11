#!/usr/bin/env python3
"""
Export executable reproduction scripts (poc.sh), raw HTTP dumps, and cURL commands
from finding markdown reports and scanner JSON outputs.
Authorized security audit reproduction only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SECRET_SUB_RE = re.compile(
    r"(?i)(cookie|authorization|bearer|session|token|secret|password|api[_-]?key)\s*[:=]\s*.*"
)


def redact(line: str) -> str:
    """Redact raw credentials in commented excerpts."""
    return SECRET_SUB_RE.sub(lambda m: m.group(1) + "=REDACTED", line)


def redact_curl_tokens(curl_cmd: str) -> str:
    """Parameterize raw secrets in curl commands to use environment variables."""
    # Replace literal Bearer tokens (not starting with $)
    res = re.sub(
        r'(?i)(-H\s+["\']Authorization:\s*Bearer\s+)(?!\$)[^\r\n"\']+(["\'])',
        r'\1$TOKEN_B\2',
        curl_cmd,
    )
    # Replace literal Cookie session values (not starting with $)
    res = re.sub(
        r'(?i)(-H\s+["\']Cookie:\s*)(?!\$)[^\r\n"\']+(["\'])',
        r'\1$SESSION_B\2',
        res,
    )
    return res


def build_curl(
    method: str,
    url: str,
    bearer_var: Optional[str] = None,
    cookie_var: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
) -> str:
    """Generate clean, copy-pasteable curl command with environment placeholders."""
    parts = ["curl -sS -i"]
    m = (method or "GET").upper()
    if m != "GET":
        parts.append(f"-X {m}")
    parts.append(f'"{url}"')

    has_ct = False
    if headers:
        for k, v in headers.items():
            kl = k.lower()
            if kl == "content-type":
                has_ct = True
            if kl in {"authorization", "cookie"}:
                continue
            parts.append(f'-H "{k}: {v}"')

    if body and not has_ct:
        parts.append('-H "Content-Type: application/json"')

    if bearer_var:
        parts.append(f'-H "Authorization: Bearer ${bearer_var}"')
    elif cookie_var:
        parts.append(f'-H "Cookie: ${cookie_var}"')

    if body:
        escaped_body = body.replace("'", "'\\''")
        parts.append(f"-d '{escaped_body}'")

    return " \\\n     ".join(parts)


def build_raw_http(
    method: str,
    url: str,
    bearer_var: Optional[str] = None,
    cookie_var: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
) -> str:
    """Construct raw HTTP/1.1 request dump for Burp Suite and Caido Replay tab."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc or "localhost"
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"

    m = (method or "GET").upper()
    lines = [
        f"{m} {path} HTTP/1.1",
        f"Host: {host}",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    ]
    has_ct = False
    if headers:
        for k, v in headers.items():
            kl = k.lower()
            if kl == "content-type":
                has_ct = True
            if kl in {"authorization", "cookie"}:
                continue
            lines.append(f"{k}: {v}")

    if body and not has_ct:
        lines.append("Content-Type: application/json")

    if bearer_var:
        lines.append(f"Authorization: Bearer <{bearer_var}>")
    elif cookie_var:
        lines.append(f"Cookie: <{cookie_var}>")

    lines.append("Accept: application/json, text/plain, */*")
    lines.append("Connection: close")

    if body:
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
        lines.append("")
        lines.append(body)
    else:
        lines.append("")

    return "\n".join(lines)


def parse_markdown_findings(text: str, default_base_url: str = "") -> Dict[str, Any]:
    """Extract reproduction curls, endpoints, methods, and steps from markdown text."""
    curl_blocks = []
    cb_re = re.compile(r"```(?:bash|sh)?\s*\n(curl .*?)```", re.DOTALL | re.IGNORECASE)
    for m in cb_re.finditer(text):
        content = m.group(1).strip()
        if "curl " in content:
            curl_blocks.append(content)

    http_blocks = []
    hb_re = re.compile(r"```http\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
    for m in hb_re.finditer(text):
        http_blocks.append(m.group(1).strip())

    title = "Security Finding Reproduction"
    title_m = re.search(r"^#\s+(.+)$", text, re.MULTILINE)
    if title_m:
        title = title_m.group(1).strip()

    detected_urls = re.findall(r"https?://[^\s\"'`<>]+", text)
    primary_url = detected_urls[0] if detected_urls else default_base_url
    if not primary_url and default_base_url:
        primary_url = default_base_url

    method = "GET"
    method_m = re.search(r"\b(GET|POST|PUT|PATCH|DELETE)\b", text)
    if method_m:
        method = method_m.group(1).upper()

    id_a = None
    id_b = None
    ida_m = re.search(r"(?:Actor A|User A|Victim)[^:\n]*:\s*[`'\"]?([A-Za-z0-9_\-]+)", text, re.IGNORECASE)
    if ida_m:
        id_a = ida_m.group(1)
    idb_m = re.search(r"(?:Actor B|User B|Attacker)[^:\n]*:\s*[`'\"]?([A-Za-z0-9_\-]+)", text, re.IGNORECASE)
    if idb_m:
        id_b = idb_m.group(1)

    auth_type = "bearer"
    if "cookie" in text.lower() and "bearer" not in text.lower():
        auth_type = "cookie"

    return {
        "title": title,
        "primary_url": primary_url,
        "method": method,
        "curl_blocks": curl_blocks,
        "http_blocks": http_blocks,
        "id_a": id_a,
        "id_b": id_b,
        "auth_type": auth_type,
        "source_text": text,
    }


def parse_json_findings(data: Any, default_base_url: str = "") -> Dict[str, Any]:
    """Parse structured JSON finding from scanner tools."""
    title = "Security Finding Reproduction"
    url = default_base_url or ""
    method = "GET"
    body = None
    id_a = None
    id_b = None
    auth_type = "bearer"
    witness = None
    finding_type = "IDOR"

    if isinstance(data, dict):
        if data.get("survives") and data.get("evidence"):
            ev = data["evidence"]
            url = ev.get("verified_url") or ev.get("target_url") or url
            method = ev.get("method", "GET")
            id_a = ev.get("id_a")
            id_b = ev.get("id_b")
            witness = ev.get("witness")
            finding_type = "WRITE_IDOR" if method in {"PUT", "POST", "PATCH", "DELETE"} else "IDOR"
            title = f"[{finding_type}] Authorization Bypass on {method} {url}"
        elif "write_idor" in data and isinstance(data["write_idor"], dict):
            wi = data["write_idor"]
            url = wi.get("target_url") or url
            method = wi.get("method", "PUT")
            id_a = wi.get("id_a")
            id_b = wi.get("id_b")
            body = wi.get("body")
            witness = wi.get("witness")
            finding_type = "WRITE_IDOR"
            title = f"[WRITE_IDOR] State Alteration on {method} {url}"
        elif "mass_assignment" in data and isinstance(data["mass_assignment"], dict):
            ma = data["mass_assignment"]
            url = ma.get("target_url") or url
            method = ma.get("method", "PATCH")
            findings = ma.get("findings", [])
            field = findings[0].get("field") if findings else "role"
            val = findings[0].get("persisted_value") if findings else "admin"
            body = json.dumps({field: val})
            finding_type = "MASS_ASSIGNMENT"
            title = f"[MASS_ASSIGNMENT] Over-Posting on {method} {url}"
        elif "findings" in data and isinstance(data["findings"], list) and len(data["findings"]) > 0:
            first = data["findings"][0]
            url = first.get("tested_url") or first.get("target_url") or url
            method = first.get("method", "GET")
            body = first.get("body")
            id_a = first.get("id_a")
            id_b = first.get("id_b")
            v = first.get("verdict", "IDOR")
            finding_type = v
            title = f"[{v}] Security Finding on {method} {url}"
        elif "unexpected_reads" in data and isinstance(data["unexpected_reads"], list) and len(data["unexpected_reads"]) > 0:
            first = data["unexpected_reads"][0]
            url = first.get("tested_url") or first.get("raw_url") or url
            method = first.get("method", "GET")
            id_a = first.get("id_a")
            id_b = first.get("id_b")
            title = f"[IDOR] Broken Object Level Authorization on {method} {url}"
        elif data.get("vulnerable") and data.get("attacks"):
            url = data.get("target_url") or url
            method = data.get("method", "GET")
            atk = data["attacks"][0]
            finding_type = "JWT_BYPASS"
            title = f"[JWT_BYPASS] {atk.get('name', 'Signature Bypass')} on {url}"
        else:
            url = data.get("target_url") or data.get("url") or url
            method = data.get("method", "GET")
            title = f"[Finding] Access Control Violation on {method} {url}"
    elif isinstance(data, list) and len(data) > 0:
        return parse_json_findings(data[0], default_base_url)

    if isinstance(body, dict):
        body = json.dumps(body)

    return {
        "title": title,
        "primary_url": url,
        "method": method,
        "body": body,
        "id_a": id_a,
        "id_b": id_b,
        "witness": witness,
        "finding_type": finding_type,
        "auth_type": auth_type,
        "curl_blocks": [],
        "http_blocks": [],
        "source_text": json.dumps(data, indent=2),
    }


def parse_input_content(raw_text: str, default_base_url: str = "") -> Dict[str, Any]:
    """Automatically determine if input is JSON or Markdown and parse accordingly."""
    stripped = raw_text.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")):
        try:
            data = json.loads(stripped)
            return parse_json_findings(data, default_base_url)
        except Exception:
            pass
    return parse_markdown_findings(raw_text, default_base_url)


def generate_poc_sh(parsed: Dict[str, Any], base_url_override: str = "") -> str:
    """Generate complete, runnable reproduction bash script."""
    title = parsed.get("title", "Security Finding Reproduction")
    primary_url = base_url_override or parsed.get("primary_url", "")
    method = parsed.get("method", "GET")
    auth_type = parsed.get("auth_type", "bearer")
    body = parsed.get("body")
    curl_blocks = parsed.get("curl_blocks", [])

    token_a_var = "SESSION_A" if auth_type == "cookie" else "TOKEN_A"
    token_b_var = "SESSION_B" if auth_type == "cookie" else "TOKEN_B"

    p = urllib.parse.urlparse(primary_url)
    default_asset = f"{p.scheme}://{p.netloc}" if (p.scheme and p.netloc) else "https://target.local"
    path = p.path or "/"
    if p.query:
        path += f"?{p.query}"

    lines = [
        "#!/usr/bin/env bash",
        "# ==============================================================================",
        "# VerumX8 Automated Reproduction Script",
        f"# Finding : {title}",
        f"# Endpoint: {method} {primary_url}",
        "# Authorized security testing and reproduction only.",
        "# ==============================================================================",
        "set -euo pipefail",
        "",
        f'BASE="${{BASE:-{default_asset}}}"',
        f'{token_a_var}="${{{token_a_var}:-}}"',
        f'{token_b_var}="${{{token_b_var}:-}}"',
        "",
        f'if [[ -z "${token_b_var}" ]]; then',
        f'  echo "[!] WARNING: {token_b_var} environment variable is not set." >&2',
        f'  echo "[*] Usage: export {token_a_var}=\'...\' {token_b_var}=\'...\' && bash $0" >&2',
        "fi",
        "",
        'echo "======================================================================"',
        f'echo "⚡ Reproducing: {title}"',
        f'echo "🎯 Target URL : ${{BASE}}{path}"',
        'echo "======================================================================"',
        "",
    ]

    if curl_blocks:
        for idx, block in enumerate(curl_blocks, 1):
            redacted_curl = redact_curl_tokens(block)
            if default_asset and default_asset in redacted_curl:
                redacted_curl = redacted_curl.replace(default_asset, "$BASE")
            lines.append(f'echo "[*] Step {idx}: Executing reproduction request..."')
            lines.append(redacted_curl)
            lines.append('echo -e "\\n"')
    else:
        url_expr = f'"$BASE{path}"' if (default_asset and primary_url.startswith(default_asset)) else f'"{primary_url}"'
        is_write = method in {"POST", "PUT", "PATCH", "DELETE"}

        curl_a = build_curl(
            "GET" if is_write else method,
            url_expr.strip('"'),
            bearer_var=token_a_var if auth_type == "bearer" else None,
            cookie_var=token_a_var if auth_type == "cookie" else None,
        )
        curl_u = build_curl(
            method,
            url_expr.strip('"'),
            body=body,
        )
        curl_b = build_curl(
            method,
            url_expr.strip('"'),
            bearer_var=token_b_var if auth_type == "bearer" else None,
            cookie_var=token_b_var if auth_type == "cookie" else None,
            body=body,
        )

        if is_write:
            lines.append("echo \"[*] Step 1: Baseline read of User A's resource before mutation...\"")
            lines.append(curl_a)
            lines.append('echo -e "\\n"')
            lines.append('echo "[*] Step 2: Executing unauthorized mutation as User B targeting User A..."')
            lines.append(curl_b)
            lines.append('echo -e "\\n"')
            lines.append("echo \"[*] Step 3: Independent readback verification as User A to verify alteration...\"")
            lines.append(curl_a)
            lines.append('echo -e "\\n"')
        else:
            lines.append('echo "[*] Step 1: Baseline request as legitimate resource owner (User A)..."')
            lines.append(curl_a)
            lines.append('echo -e "\\n"')
            lines.append('echo "[*] Step 2: Negative control request without authentication..."')
            lines.append(curl_u)
            lines.append('echo -e "\\n"')
            lines.append("echo \"[*] Step 3: Cross-tenant unauthorized access using User B's session...\"")
            lines.append(curl_b)
            lines.append('echo -e "\\n"')

    lines.append('echo "[+] Reproduction script completed. Verify response status and evidence above."')
    lines.append("")

    source_text = parsed.get("source_text", "")
    if source_text:
        lines.append("# --- source excerpt (secrets redacted) ---")
        for sline in source_text.splitlines():
            lines.append(f"# {redact(sline)}")

    return "\n".join(lines) + "\n"


def generate_raw_http(parsed: Dict[str, Any], base_url_override: str = "") -> str:
    """Generate RFC 7230 HTTP/1.1 request dump for Burp/Caido."""
    http_blocks = parsed.get("http_blocks", [])
    if http_blocks:
        return "\n\n### Next Request\n\n".join(http_blocks)

    primary_url = base_url_override or parsed.get("primary_url", "http://localhost/")
    method = parsed.get("method", "GET")
    auth_type = parsed.get("auth_type", "bearer")
    token_b_var = "SESSION_B" if auth_type == "cookie" else "TOKEN_B"
    body = parsed.get("body")

    return build_raw_http(
        method=method,
        url=primary_url,
        bearer_var=token_b_var if auth_type == "bearer" else None,
        cookie_var=token_b_var if auth_type == "cookie" else None,
        body=body,
    )


def generate_curl_only(parsed: Dict[str, Any], base_url_override: str = "") -> str:
    """Generate standalone copy-pasteable curl commands."""
    curl_blocks = parsed.get("curl_blocks", [])
    if curl_blocks:
        return "\n\n".join(redact_curl_tokens(b) for b in curl_blocks)
    primary_url = base_url_override or parsed.get("primary_url", "http://localhost/")
    method = parsed.get("method", "GET")
    auth_type = parsed.get("auth_type", "bearer")
    token_b_var = "SESSION_B" if auth_type == "cookie" else "TOKEN_B"
    body = parsed.get("body")
    return build_curl(
        method=method,
        url=primary_url,
        bearer_var=token_b_var if auth_type == "bearer" else None,
        cookie_var=token_b_var if auth_type == "cookie" else None,
        body=body,
    )


def export_poc(
    finding_input: str,
    out_path: str,
    fmt: str = "bash",
    base_url: str = "",
) -> str:
    """High-level export function callable by python scripts."""
    if finding_input == "-":
        raw_text = sys.stdin.read()
    elif os.path.isfile(finding_input):
        raw_text = Path(finding_input).read_text(encoding="utf-8", errors="replace")
    else:
        raw_text = finding_input

    parsed = parse_input_content(raw_text, default_base_url=base_url)

    if fmt == "raw-http":
        content = generate_raw_http(parsed, base_url_override=base_url)
    elif fmt == "curl":
        content = generate_curl_only(parsed, base_url_override=base_url)
    else:
        content = generate_poc_sh(parsed, base_url_override=base_url)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    if fmt == "bash":
        out.chmod(0o755)
    return content


def main() -> int:
    ap = argparse.ArgumentParser(description="Export executable reproduction scripts (poc.sh) and HTTP dumps from findings")
    ap.add_argument("finding_input", help="Finding markdown file, JSON results file, or '-' for stdin")
    ap.add_argument("-o", "--out", required=True, help="Output destination file path (e.g. poc.sh, poc.http)")
    ap.add_argument("--format", choices=["bash", "curl", "raw-http"], default="bash", help="Output format (default: bash script)")
    ap.add_argument("--base-url", default="", help="Override target base URL")
    args = ap.parse_args()

    export_poc(
        finding_input=args.finding_input,
        out_path=args.out,
        fmt=args.format,
        base_url=args.base_url,
    )
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

