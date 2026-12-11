from __future__ import annotations

import hashlib
import io
import json
import re
import shlex
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from models.entities import Engagement, Finding


SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

TOKEN_REDACT_RE = re.compile(
    r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._\-~+/]+=*)"
)


def redact_sensitive_text(text: str) -> str:
    """Mask live JWTs, Bearer tokens, and API keys in exported triage evidence."""
    if not text:
        return ""
    return TOKEN_REDACT_RE.sub("[REDACTED_TOKEN]", text)


def _redact_cookie_header(raw_cookie: str, is_set_cookie: bool = False) -> str:
    """Preserve cookie names and security attributes (HttpOnly, Secure, SameSite) while masking secret values."""
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return "[REDACTED]"
    if is_set_cookie:
        first = parts[0]
        c_name = first.split("=", 1)[0].strip()
        flags = [p for p in parts[1:]]
        return "; ".join([f"{c_name}=[REDACTED]", *flags])
    redacted_pairs = []
    for pair in parts:
        c_name = pair.split("=", 1)[0].strip()
        redacted_pairs.append(f"{c_name}=[REDACTED]")
    return "; ".join(redacted_pairs)


class MultiFormatExporter:
    """Exports verified OxHunter findings to HackerOne/Bugcrowd/Intigriti Markdown, PDF, curl/Python PoC, and Evidence ZIP."""

    @staticmethod
    def _format_http_block(req_or_resp: Dict[str, Any], is_request: bool = True) -> str:
        if not req_or_resp:
            return "(not recorded)"
        lines: List[str] = []
        if is_request:
            method = req_or_resp.get("method", "GET")
            url = req_or_resp.get("url", "/")
            lines.append(f"{method} {redact_sensitive_text(str(url))} HTTP/1.1")
        else:
            code = req_or_resp.get("status_code", 200)
            lines.append(f"HTTP/1.1 {code}")
        for k, v in (req_or_resp.get("headers") or {}).items():
            k_low = str(k).lower().strip()
            v_str = str(v)
            if k_low == "set-cookie":
                safe_v = _redact_cookie_header(v_str, is_set_cookie=True)
            elif k_low == "cookie":
                safe_v = _redact_cookie_header(v_str, is_set_cookie=False)
            elif k_low in SENSITIVE_HEADER_NAMES:
                safe_v = "[REDACTED]"
            else:
                safe_v = redact_sensitive_text(v_str)
            lines.append(f"{k}: {safe_v}")
        body = req_or_resp.get("body") or req_or_resp.get("body_preview") or ""
        if body:
            lines.append("")
            lines.append(redact_sensitive_text(str(body)))
        return "\n".join(lines)

    def render_markdown(
        self,
        engagement: Engagement,
        findings: List[Finding],
        platform: str = "hackerone",
    ) -> str:
        plat = (platform or engagement.platform or "hackerone").lower()
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        header_label = {
            "hackerone": "HackerOne Triager Report",
            "bugcrowd": "Bugcrowd VRT Submission Report",
            "intigriti": "Intigriti Security Assessment Report",
        }.get(plat, "OxHunter Verified Security Report")

        lines: List[str] = [
            f"# {header_label} — {engagement.name}",
            "",
            f"- **Engagement:** `{engagement.slug}`",
            f"- **Target:** `{engagement.target_url}`",
            f"- **Format:** `{plat}`",
            f"- **Generated:** {now}",
            f"- **Verified Findings:** {len(findings)}",
            "",
            "## Executive Summary",
            "",
            "| # | Title | Severity | CVSS | CWE | Verdict | Hunt OBS | Replay OBS |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for idx, f in enumerate(findings, start=1):
            lines.append(
                f"| {idx} | {f.title} | **{f.severity.upper()}** | {f.cvss_score:.1f} | "
                f"{f.cwe_id} | `{f.critic_verdict}` | `{f.hunt_observation_id or '-'}` | `{f.replay_observation_id or '-'}` |"
            )

        if not findings:
            lines.append("| - | No verified findings in this export scope | - | - | - | - | - | - |")

        for idx, f in enumerate(findings, start=1):
            lines.extend(
                [
                    "",
                    "---",
                    "",
                    f"## {idx}. {f.title}",
                    "",
                    f"- **Vulnerability Class:** {f.vulnerability_class}",
                    f"- **Severity:** {f.severity.upper()} (`CVSS {f.cvss_score:.1f}` — `{f.cvss_vector}`)",
                    f"- **CWE:** `{f.cwe_id}`",
                    f"- **Affected Endpoint:** `{f.http_method} {f.endpoint}`",
                    f"- **Verification Gate:** `Critic={f.critic_verdict}` | `Hunt OBS={f.hunt_observation_id}` | `Replay OBS={f.replay_observation_id}`",
                    "",
                    "### Summary",
                    f.description or "No description provided.",
                    "",
                    "### Steps to Reproduce",
                ]
            )
            steps = f.reproduction_steps or [
                f"Send authenticated request to `{f.http_method} {f.endpoint}` with Actor A and Actor B authorized test accounts.",
                "Compare HTTP responses to confirm the authorization boundary discrepancy.",
            ]
            for s_idx, step in enumerate(steps, start=1):
                lines.append(f"{s_idx}. {step}")

            lines.extend(
                [
                    "",
                    "### Evidence — Actor A vs Actor B HTTP Diff",
                    "",
                    "**Actor A Request:**",
                    "```http",
                    self._format_http_block(f.actor_a_request, is_request=True),
                    "```",
                    "",
                    "**Actor A Response:**",
                    "```http",
                    self._format_http_block(f.actor_a_response, is_request=False),
                    "```",
                    "",
                    "**Actor B Request:**",
                    "```http",
                    self._format_http_block(f.actor_b_request, is_request=True),
                    "```",
                    "",
                    "**Actor B Response:**",
                    "```http",
                    self._format_http_block(f.actor_b_response, is_request=False),
                    "```",
                    "",
                    "### Security Impact",
                    f.impact or "Unauthorized access or state modification across security boundaries.",
                    "",
                    "### Recommended Remediation",
                    f.remediation or "Enforce server-side authorization and strict ownership validation.",
                ]
            )

        return "\n".join(lines) + "\n"

    def render_poc_script(self, engagement: Engagement, findings: List[Finding]) -> str:
        """Generate reproducible curl commands and a Python requests verification script from recorded findings."""
        lines: List[str] = [
            "#!/usr/bin/env python3",
            '"""',
            f"OxHunter Reproducible Verification Script — {engagement.name}",
            "Generated strictly from verified Dual-Actor finding metadata.",
            "Set ACTOR_A_TOKEN and ACTOR_B_TOKEN environment variables for authorized test accounts.",
            '"""',
            "import os",
            "import requests",
            "",
            'ACTOR_A_TOKEN = os.getenv("ACTOR_A_TOKEN", "<SET_AUTHORIZED_ACTOR_A_TOKEN>")',
            'ACTOR_B_TOKEN = os.getenv("ACTOR_B_TOKEN", "<SET_AUTHORIZED_ACTOR_B_TOKEN>")',
            "",
        ]

        if not findings:
            lines.append('print("No verified findings to replay.")')
            return "\n".join(lines) + "\n"

        for idx, f in enumerate(findings, start=1):
            req_b = f.actor_b_request or f.actor_a_request or {
                "method": f.http_method or "GET",
                "url": f.endpoint or engagement.target_url or "https://target.local/",
                "headers": {"Accept": "application/json"},
                "body": "",
            }
            method = str(req_b.get("method") or f.http_method or "GET").upper()
            url = str(req_b.get("url") or f.endpoint or engagement.target_url or "https://target.local/")
            headers = dict(req_b.get("headers") or {})
            body = str(req_b.get("body") or "")

            # Build equivalent curl command comment
            curl_parts = ["curl", "-i", "-sS", "-X", shlex.quote(method)]
            for hk, hv in headers.items():
                hk_low = hk.lower().strip()
                if hk_low == "authorization":
                    hv_safe = "Bearer $ACTOR_B_TOKEN"
                elif hk_low in SENSITIVE_HEADER_NAMES:
                    hv_safe = "<REDACTED_SESSION_SECRET>"
                else:
                    hv_safe = redact_sensitive_text(str(hv))
                curl_parts.extend(["-H", shlex.quote(f"{hk}: {hv_safe}")])
            if body:
                curl_parts.extend(["--data-raw", shlex.quote(body)])
            curl_parts.append(shlex.quote(url))
            curl_cmd = " ".join(curl_parts)

            safe_headers = {
                k: ("Bearer " + "{ACTOR_B_TOKEN}" if k.lower() == "authorization" else v)
                for k, v in headers.items()
            }

            lines.extend(
                [
                    f"# === Finding {idx}: {f.title} ({f.severity.upper()}, {f.cwe_id}) ===",
                    f"# Equivalent curl:",
                    f"# {curl_cmd}",
                    f"def verify_finding_{idx}() -> None:",
                    f"    url = {json.dumps(url)}",
                    f"    headers = {json.dumps(safe_headers, indent=4)}",
                    '    for k, v in list(headers.items()):',
                    '        if isinstance(v, str) and "{ACTOR_B_TOKEN}" in v:',
                    '            headers[k] = v.replace("{ACTOR_B_TOKEN}", ACTOR_B_TOKEN)',
                    f"    resp = requests.request(",
                    f"        method={json.dumps(method)},",
                    "        url=url,",
                    "        headers=headers,",
                    f"        data={json.dumps(body) if body else 'None'},",
                    "        timeout=15,",
                    "    )",
                    f'    print(f"[Finding {idx}] HTTP {{resp.status_code}} ({f.title})")',
                    "    print(resp.text[:500])",
                    "",
                ]
            )

        lines.append('if __name__ == "__main__":')
        for idx in range(1, len(findings) + 1):
            lines.append(f"    verify_finding_{idx}()")
        return "\n".join(lines) + "\n"

    def render_pdf(
        self,
        engagement: Engagement,
        findings: List[Finding],
        platform: str = "hackerone",
    ) -> bytes:
        """Generate a clean executive PDF report via ReportLab with pure-Python PDF 1.4 fallback."""
        try:
            return self._render_pdf_reportlab(engagement, findings, platform)
        except Exception:
            return self._render_pdf_pure_python(engagement, findings)

    @staticmethod
    def _render_pdf_reportlab(
        engagement: Engagement,
        findings: List[Finding],
        platform: str,
    ) -> bytes:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=letter,
            rightMargin=0.7 * inch,
            leftMargin=0.7 * inch,
            topMargin=0.7 * inch,
            bottomMargin=0.7 * inch,
            title=f"OxHunter Report - {engagement.name}",
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "OxTitle",
            parent=styles["Title"],
            textColor=colors.HexColor("#0F172A"),
            fontSize=18,
            spaceAfter=10,
        )
        h2_style = ParagraphStyle(
            "OxH2",
            parent=styles["Heading2"],
            textColor=colors.HexColor("#0E7490"),
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = styles["BodyText"]

        def _esc(val: str) -> str:
            return (
                (val or "")
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )

        story: List[Any] = [
            Paragraph(f"OxHunter Security Assessment Report — {_esc(engagement.name)}", title_style),
            Paragraph(
                f"<b>Target:</b> {_esc(engagement.target_url)} &nbsp;|&nbsp; "
                f"<b>Platform:</b> {_esc(platform)} &nbsp;|&nbsp; "
                f"<b>Verified Findings:</b> {len(findings)}",
                body_style,
            ),
            Spacer(1, 12),
        ]

        table_data = [["#", "Finding", "Severity", "CVSS", "CWE", "Critic"]]
        for idx, f in enumerate(findings, start=1):
            table_data.append(
                [
                    str(idx),
                    f.title[:48],
                    f.severity.upper(),
                    f"{f.cvss_score:.1f}",
                    f.cwe_id,
                    f.critic_verdict,
                ]
            )
        if len(table_data) == 1:
            table_data.append(["-", "No verified findings recorded", "-", "-", "-", "-"])

        tbl = Table(table_data, colWidths=[30, 220, 65, 45, 65, 65])
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )
        story.append(tbl)
        story.append(Spacer(1, 14))

        for idx, f in enumerate(findings, start=1):
            story.append(Paragraph(f"{idx}. {_esc(f.title)}", h2_style))
            story.append(
                Paragraph(
                    f"<b>Class:</b> {_esc(f.vulnerability_class)} | "
                    f"<b>Severity:</b> {_esc(f.severity.upper())} ({f.cvss_score:.1f}) | "
                    f"<b>Endpoint:</b> {_esc(f.http_method)} {_esc(f.endpoint)}",
                    body_style,
                )
            )
            story.append(
                Paragraph(
                    f"<b>Observations:</b> Hunt={_esc(f.hunt_observation_id)} | "
                    f"Replay={_esc(f.replay_observation_id)} | Critic={_esc(f.critic_verdict)}",
                    body_style,
                )
            )
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>Description:</b> {_esc(f.description)}", body_style))
            story.append(Paragraph(f"<b>Impact:</b> {_esc(f.impact)}", body_style))
            story.append(Paragraph(f"<b>Remediation:</b> {_esc(f.remediation)}", body_style))
            story.append(Spacer(1, 8))

        doc.build(story)
        return buf.getvalue()

    @staticmethod
    def _render_pdf_pure_python(engagement: Engagement, findings: List[Finding]) -> bytes:
        """Minimal standards-compliant PDF 1.4 fallback with zero external dependencies."""
        text_lines = [
            f"OxHunter Security Report - {engagement.name}",
            f"Target: {engagement.target_url}",
            f"Verified Findings: {len(findings)}",
            "",
        ]
        for idx, f in enumerate(findings, start=1):
            text_lines.append(f"{idx}. [{f.severity.upper()}] {f.title} ({f.cwe_id}, CVSS {f.cvss_score:.1f})")
            text_lines.append(f"   Endpoint: {f.http_method} {f.endpoint}")
            text_lines.append(f"   OBS: {f.hunt_observation_id} / {f.replay_observation_id} ({f.critic_verdict})")

        def _pdf_escape(s: str) -> str:
            return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

        stream_lines = ["BT", "/F1 11 Tf", "50 750 Td", "15 TL"]
        for line in text_lines[:45]:
            stream_lines.append(f"({_pdf_escape(line[:95])}) Tj T*")
        stream_lines.append("ET")
        stream_bytes = "\n".join(stream_lines).encode("latin-1", errors="replace")

        objects = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
            b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
            f"5 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream endobj\n",
        ]

        out = bytearray(b"%PDF-1.4\n")
        offsets: List[int] = [0]
        for obj in objects:
            offsets.append(len(out))
            out.extend(obj)
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)

    def render_evidence_zip(
        self,
        engagement: Engagement,
        findings: List[Finding],
        platform: str = "hackerone",
    ) -> bytes:
        """Build a complete Evidence .zip package with Markdown report, PDF, PoC script, HTTP diffs, and observations.jsonl."""
        md_content = self.render_markdown(engagement, findings, platform=platform).encode("utf-8")
        pdf_content = self.render_pdf(engagement, findings, platform=platform)
        poc_content = self.render_poc_script(engagement, findings).encode("utf-8")

        http_diffs = [
            {
                "finding_id": f.id,
                "title": f.title,
                "severity": f.severity,
                "cwe_id": f.cwe_id,
                "hunt_observation_id": f.hunt_observation_id,
                "replay_observation_id": f.replay_observation_id,
                "critic_verdict": f.critic_verdict,
                "actor_a": {"request": f.actor_a_request, "response": f.actor_a_response},
                "actor_b": {"request": f.actor_b_request, "response": f.actor_b_response},
            }
            for f in findings
        ]
        diffs_bytes = json.dumps(http_diffs, indent=2).encode("utf-8")

        obs_lines: List[str] = []
        if engagement.workspace_path:
            obs_file = Path(engagement.workspace_path) / "evidence" / "observations.jsonl"
            if obs_file.exists():
                raw_obs = obs_file.read_text(encoding="utf-8", errors="ignore").strip()
                if raw_obs:
                    obs_lines.extend(raw_obs.splitlines())
        for f in findings:
            obs_lines.append(
                json.dumps(
                    {
                        "finding_id": f.id,
                        "hunt_observation_id": f.hunt_observation_id,
                        "replay_observation_id": f.replay_observation_id,
                        "critic_verdict": f.critic_verdict,
                        "endpoint": f.endpoint,
                    }
                )
            )
        obs_bytes = ("\n".join(obs_lines) + "\n").encode("utf-8")

        entries: Dict[str, bytes] = {
            "report.md": md_content,
            "report.pdf": pdf_content,
            "poc_replay.py": poc_content,
            "evidence/http_diffs.json": diffs_bytes,
            "evidence/observations.jsonl": obs_bytes,
        }

        manifest = {
            "engagement_id": engagement.id,
            "slug": engagement.slug,
            "name": engagement.name,
            "platform": platform,
            "findings_count": len(findings),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "files": {
                name: {
                    "size_bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                for name, data in entries.items()
            },
        }
        entries["manifest.json"] = json.dumps(manifest, indent=2).encode("utf-8")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        return buf.getvalue()


exporter = MultiFormatExporter()
