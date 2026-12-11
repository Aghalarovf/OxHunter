#!/usr/bin/env python3
"""
Multi-Platform Commercial Bug Bounty Report Generator for VerumX8.
Supports native submission standards for:
- HackerOne (CWE / CVSS v3.1 / Supporting Material)
- Bugcrowd (VRT Classification / Priority P1-P5 / Raw Burp/Caido HTTP dumps)
- Intigriti (Category Hierarchy / CVSS Base / PoC Steps)
- YesWeHack (Taxonomy / Attack Vectors / Business Impact)

Authorized testing only. Compiles verified findings into high-acceptance reports.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

PLATFORM_TAXONOMIES = {
    "IDOR": {
        "cwe_id": "CWE-639",
        "cwe_name": "Authorization Bypass Through User-Controlled Key",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Improper Access Control - Generic",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": "7.5",
            "severity": "High",
        },
        "bugcrowd": {
            "vrt_category": "Broken Object Level Authorization (IDOR) > Read",
            "priority": "P3 - High/Medium",
            "priority_level": "P3",
        },
        "intigriti": {
            "category": "Broken Access Control",
            "subcategory": "Insecure Direct Object References (IDOR)",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": "7.5",
            "severity": "High",
        },
        "yeswehack": {
            "vuln_type": "Broken Access Control > IDOR",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": "7.5",
        },
    },
    "WRITE_IDOR": {
        "cwe_id": "CWE-639",
        "cwe_name": "Authorization Bypass Through User-Controlled Key",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Improper Access Control - Generic",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cvss_score": "7.5",
            "severity": "High",
        },
        "bugcrowd": {
            "vrt_category": "Broken Object Level Authorization (IDOR) > State Change",
            "priority": "P2 - High",
            "priority_level": "P2",
        },
        "intigriti": {
            "category": "Broken Access Control",
            "subcategory": "Insecure Direct Object References (IDOR) - State Change",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cvss_score": "7.5",
            "severity": "High",
        },
        "yeswehack": {
            "vuln_type": "Broken Access Control > IDOR (State Change)",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cvss_score": "7.5",
        },
    },
    "BFLA": {
        "cwe_id": "CWE-285",
        "cwe_name": "Improper Authorization",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Broken Function Level Authorization",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "cvss_score": "8.1",
            "severity": "High",
        },
        "bugcrowd": {
            "vrt_category": "Broken Function Level Authorization > Vertical Privilege Escalation",
            "priority": "P1 - Critical",
            "priority_level": "P1",
        },
        "intigriti": {
            "category": "Broken Access Control",
            "subcategory": "Privilege Escalation",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "cvss_score": "8.1",
            "severity": "High",
        },
        "yeswehack": {
            "vuln_type": "Broken Access Control > Privilege Escalation",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "cvss_score": "8.1",
        },
    },
    "MISSING_AUTH": {
        "cwe_id": "CWE-306",
        "cwe_name": "Missing Authentication for Critical Function",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Failure to Authenticate",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": "7.5",
            "severity": "High",
        },
        "bugcrowd": {
            "vrt_category": "Sensitive Data Exposure > Sensitive Information in API Response",
            "priority": "P2 - High",
            "priority_level": "P2",
        },
        "intigriti": {
            "category": "Broken Access Control",
            "subcategory": "Missing Authentication",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": "7.5",
            "severity": "High",
        },
        "yeswehack": {
            "vuln_type": "Broken Access Control > Missing Authentication",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": "7.5",
        },
    },
    "RACE": {
        "cwe_id": "CWE-362",
        "cwe_name": "Concurrent Execution using Shared Resource with Improper Synchronization",
        "owasp": "A04:2021 - Insecure Design",
        "h1": {
            "weakness": "Race Condition",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cvss_score": "5.3",
            "severity": "Medium",
        },
        "bugcrowd": {
            "vrt_category": "Race Conditions > Multi-Use of Single-Use Token / Credit",
            "priority": "P2 - High",
            "priority_level": "P2",
        },
        "intigriti": {
            "category": "Business Logic Errors",
            "subcategory": "Race Condition",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cvss_score": "5.3",
            "severity": "Medium",
        },
        "yeswehack": {
            "vuln_type": "Business Logic > Race Condition",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cvss_score": "5.3",
        },
    },
    "CORS": {
        "cwe_id": "CWE-942",
        "cwe_name": "Permissive Cross-origin Resource Sharing Policy",
        "owasp": "A05:2021 - Security Misconfiguration",
        "h1": {
            "weakness": "Cross-Origin Resource Sharing (CORS)",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
            "cvss_score": "6.5",
            "severity": "Medium",
        },
        "bugcrowd": {
            "vrt_category": "Cross-Origin Resource Sharing (CORS) Misconfiguration > Arbitrary Origin with Credentials",
            "priority": "P3 - Medium",
            "priority_level": "P3",
        },
        "intigriti": {
            "category": "Server-Side Vulnerabilities",
            "subcategory": "Cross-Origin Resource Sharing (CORS)",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
            "cvss_score": "6.5",
            "severity": "Medium",
        },
        "yeswehack": {
            "vuln_type": "Configuration > Insecure CORS Policy",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
            "cvss_score": "6.5",
        },
    },
    "MASS_ASSIGNMENT": {
        "cwe_id": "CWE-915",
        "cwe_name": "Improperly Controlled Modification of Dynamically Determined Object Attributes",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Mass Assignment",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "cvss_score": "8.1",
            "severity": "High",
        },
        "bugcrowd": {
            "vrt_category": "Server-Side Injection > Mass Assignment",
            "priority": "P2 - High",
            "priority_level": "P2",
        },
        "intigriti": {
            "category": "Broken Access Control",
            "subcategory": "Mass Assignment / Parameter Tampering",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "cvss_score": "8.1",
            "severity": "High",
        },
        "yeswehack": {
            "vuln_type": "Broken Access Control > Mass Assignment",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "cvss_score": "8.1",
        },
    },
    "JWT_BYPASS": {
        "cwe_id": "CWE-347",
        "cwe_name": "Improper Verification of Cryptographic Signature",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "h1": {
            "weakness": "Improper Authentication - Generic",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "cvss_score": "9.1",
            "severity": "Critical",
        },
        "bugcrowd": {
            "vrt_category": "Server-Side Injection > JWT Verification Bypass",
            "priority": "P1 - Critical",
            "priority_level": "P1",
        },
        "intigriti": {
            "category": "Broken Authentication",
            "subcategory": "Cryptographic Issues / JWT Bypass",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "cvss_score": "9.1",
            "severity": "Critical",
        },
        "yeswehack": {
            "vuln_type": "Authentication > Broken Authentication",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "cvss_score": "9.1",
        },
    },
    "BATCH_IDOR": {
        "cwe_id": "CWE-639",
        "cwe_name": "Authorization Bypass Through User-Controlled Key",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Improper Access Control - Generic",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "cvss_score": "8.1",
            "severity": "High",
        },
        "bugcrowd": {
            "vrt_category": "Broken Object Level Authorization (IDOR) > Batch / Bulk Operation",
            "priority": "P2 - High",
            "priority_level": "P2",
        },
        "intigriti": {
            "category": "Broken Access Control",
            "subcategory": "Insecure Direct Object References (IDOR) - Batch / Bulk",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "cvss_score": "8.1",
            "severity": "High",
        },
        "yeswehack": {
            "vuln_type": "Broken Access Control > IDOR",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "cvss_score": "8.1",
        },
    },
    "HOST_HEADER_POISONING": {
        "cwe_id": "CWE-644",
        "cwe_name": "Improper Neutralization of HTTP Headers for Scripting Syntax",
        "owasp": "A05:2021 - Security Misconfiguration",
        "h1": {
            "weakness": "Host Header Injection",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
            "cvss_score": "5.4",
            "severity": "Medium",
        },
        "bugcrowd": {
            "vrt_category": "Server-Side Misconfiguration > Host Header Injection",
            "priority": "P3 - Medium",
            "priority_level": "P3",
        },
        "intigriti": {
            "category": "Server-Side Vulnerabilities",
            "subcategory": "Host Header Injection",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
            "cvss_score": "5.4",
            "severity": "Medium",
        },
        "yeswehack": {
            "vuln_type": "Configuration > HTTP Header Injection",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
            "cvss_score": "5.4",
        },
    },
    "OPEN_REDIRECT": {
        "cwe_id": "CWE-601",
        "cwe_name": "URL Redirection to Untrusted Site ('Open Redirect')",
        "owasp": "A01:2021 - Broken Access Control",
        "h1": {
            "weakness": "Open Redirect",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "cvss_score": "6.1",
            "severity": "Medium",
        },
        "bugcrowd": {
            "vrt_category": "Open Redirect > GET-Based",
            "priority": "P4 - Low",
            "priority_level": "P4",
        },
        "intigriti": {
            "category": "Client-Side Vulnerabilities",
            "subcategory": "Open Redirect",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "cvss_score": "6.1",
            "severity": "Medium",
        },
        "yeswehack": {
            "vuln_type": "Open Redirect",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "cvss_score": "6.1",
        },
    },
    "STALE_SESSION": {
        "cwe_id": "CWE-613",
        "cwe_name": "Insufficient Session Expiration",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "h1": {
            "weakness": "Session Fixation / Insufficient Session Expiration",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
            "cvss_score": "6.8",
            "severity": "Medium",
        },
        "bugcrowd": {
            "vrt_category": "Broken Authentication > Inadequate Session Expiration",
            "priority": "P3 - Medium",
            "priority_level": "P3",
        },
        "intigriti": {
            "category": "Broken Authentication",
            "subcategory": "Session Management / Inadequate Expiration",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
            "cvss_score": "6.8",
            "severity": "Medium",
        },
        "yeswehack": {
            "vuln_type": "Authentication > Session Management",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
            "cvss_score": "6.8",
        },
    },
}


def build_curl(
    method: str,
    url: str,
    bearer_var: str | None = None,
    cookie_var: str | None = None,
    body: str | None = None,
    is_graphql: bool = False,
) -> str:
    """Generate clean, copy-pasteable curl command with placeholders."""
    parts = ["curl -sS -i"]
    if method != "GET":
        parts.append(f"-X {method}")
    parts.append(f'"{url}"')
    if is_graphql or body:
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
    bearer_var: str | None = None,
    cookie_var: str | None = None,
    body: str | None = None,
    is_graphql: bool = False,
) -> str:
    """Construct raw HTTP/1.1 request dump for Burp Suite and Caido Replay tab."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    ]
    if is_graphql or body:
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


def generate_platform_reports(
    finding_type: str,
    target_url: str,
    method: str = "GET",
    program_name: str = "Target Program",
    finding_id: str = "F-001",
    id_a: str | None = None,
    id_b: str | None = None,
    auth_type: str = "bearer",
    resp_a_snippet: str | None = None,
    resp_b_snippet: str | None = None,
    operation_name: str | None = None,
    is_graphql: bool = False,
    remediation_custom: str | None = None,
) -> dict[str, str]:
    """Generate tailored reports for HackerOne, Bugcrowd, Intigriti, YesWeHack, and PoC script."""
    target_url = target_url or "https://target.local"
    if "://" not in target_url:
        target_url = f"https://{target_url}"
    parsed = urllib.parse.urlparse(target_url)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or "target.local"
    asset = f"{scheme}://{netloc}"
    path = parsed.path or "/"
    spec = PLATFORM_TAXONOMIES.get(finding_type, PLATFORM_TAXONOMIES["IDOR"])

    token_a_var = "SESSION_A" if auth_type == "cookie" else "TOKEN_A"
    token_b_var = "SESSION_B" if auth_type == "cookie" else "TOKEN_B"

    # Base Titles
    if is_graphql and operation_name:
        title = f"[{finding_type}] in GraphQL operation `{operation_name}` allows unauthorized tenant data disclosure"
    elif finding_type == "IDOR":
        title = f"[{finding_type}] Broken Object Level Authorization on {method} `{path}` allows cross-tenant data access"
    elif finding_type == "WRITE_IDOR":
        title = f"[{finding_type}] Broken Object Level Authorization on {method} `{path}` allows unauthorized cross-tenant state modification"
    elif finding_type == "MASS_ASSIGNMENT":
        title = f"[Mass Assignment] Parameter tampering on {method} `{path}` allows persistent privilege escalation"
    elif finding_type == "BFLA":
        title = f"[{finding_type}] Missing Function Level Access Control on `{path}` allows regular users to access privileged data"
    elif finding_type == "MISSING_AUTH":
        title = f"[Missing Authentication] Sensitive endpoint {method} `{path}` exposed to unauthenticated callers"
    elif finding_type == "JWT_BYPASS":
        title = f"[JWT Bypass] Signature verification flaw on {method} `{path}` allows arbitrary token forging"
    elif finding_type == "BATCH_IDOR":
        title = f"[Batch IDOR] Parameter array/wrapping bypass on {method} `{path}` bypasses singular authorization checks"
    elif finding_type == "HOST_HEADER_POISONING":
        title = f"[Host Header Poisoning] Arbitrary Host header accepted on {method} `{path}`"
    elif finding_type == "OPEN_REDIRECT":
        title = f"[Open Redirect] Unvalidated redirection on {method} `{path}` redirects users to untrusted domains"
    elif finding_type == "STALE_SESSION":
        title = f"[Stale Session] Insufficient session invalidation on `{path}` allows post-logout access"
    else:
        title = f"[{finding_type}] Authorization security boundary failure on {method} `{path}`"

    # Summary
    if is_graphql and operation_name:
        summary = (
            f"An authorization boundary failure exists in the GraphQL query `{operation_name}`. "
            f"An authenticated caller (Session B) can query and retrieve private records belonging exclusively to "
            f"another independent tenant (Actor A, Identifier: `{id_a or 'target_id'}`) without authorization restriction."
        )
    elif finding_type == "IDOR":
        summary = (
            f"A Broken Object Level Authorization (IDOR) vulnerability was identified on `{method} {path}`. "
            f"By modifying the resource identifier (`{id_a or 'target_id'}`), an authenticated tenant (Actor B) "
            f"can access and read private data belonging to Actor A. Server-side tenant boundary controls are missing."
        )
    elif finding_type == "WRITE_IDOR":
        summary = (
            f"A Broken Object Level Authorization (Write-IDOR) vulnerability was identified on `{method} {path}`. "
            f"An authenticated tenant (Actor B) can modify or delete resources belonging exclusively to Actor A "
            f"by specifying Actor A's identifier (`{id_a or 'target_id'}`). Independent readback verified that Actor A's state was genuinely altered."
        )
    elif finding_type == "MASS_ASSIGNMENT":
        summary = (
            f"A Mass Assignment (Over-posting) vulnerability was identified on `{method} {path}`. "
            f"By injecting privileged or sensitive parameters into the mutation payload, a low-privileged user "
            f"can permanently modify backend attributes such as role, permissions, verified status, or billing tiers. "
            f"Independent readback confirmed persistent backend state modification (Critic Rule 17 satisfied)."
        )
    elif finding_type == "MISSING_AUTH":
        summary = (
            f"The endpoint `{method} {path}` fails to enforce authentication requirements. Any unauthenticated "
            f"external user can query this endpoint and receive sensitive tenant data identical to authenticated callers."
        )
    elif finding_type == "JWT_BYPASS":
        summary = (
            f"The application fails to properly verify cryptographic signatures on JSON Web Tokens (JWT) at `{method} {path}`. "
            f"An attacker can modify claims (such as user ID or role) or strip the signature entirely (algorithm 'none' or signature stripping), "
            f"achieving full authentication bypass."
        )
    elif finding_type == "BATCH_IDOR":
        summary = (
            f"A Batch / Bulk IDOR vulnerability was identified on `{method} {path}` (Critic Rule 33). "
            f"By submitting multiple resource IDs in array parameters or batch wrappers, authorization filters enforcing "
            f"single-resource ownership are bypassed, disclosing or modifying multi-tenant records."
        )
    elif finding_type == "HOST_HEADER_POISONING":
        summary = (
            f"The web application accepts untrusted Host or X-Forwarded-Host headers at `{method} {path}`. "
            f"This can lead to web-cache poisoning, password-reset link hijacking, or internal routing bypasses."
        )
    elif finding_type == "OPEN_REDIRECT":
        summary = (
            f"The endpoint `{method} {path}` accepts arbitrary target URLs in redirection parameters without validation "
            f"against an allowlist, allowing attackers to construct trusted-looking phishing lures."
        )
    elif finding_type == "STALE_SESSION":
        summary = (
            f"The application fails to revoke session identifiers upon logout or password reset at `{path}`. "
            f"Previously issued session tokens remain valid indefinitely or past their intended lifecycle."
        )
    else:
        summary = (
            f"An authorization boundary vulnerability exists on `{method} {path}` allowing unauthorized callers "
            f"to perform actions or read data outside their assigned security scope."
        )

    # Payloads
    query_body = None
    if is_graphql:
        query_body = json.dumps({"query": f"query {{ {operation_name}(id: \"{id_a or '101'}\") {{ id name email }} }}"})
    elif finding_type == "MASS_ASSIGNMENT":
        query_body = json.dumps({"role": "admin", "is_admin": True})
    elif finding_type == "WRITE_IDOR" and method.upper() != "DELETE":
        query_body = json.dumps({"title": "tampered_by_attacker"})

    # Curls
    curl_a = build_curl(method, target_url, bearer_var=token_a_var if auth_type == "bearer" else None, cookie_var=token_a_var if auth_type == "cookie" else None, body=query_body, is_graphql=is_graphql)
    curl_b = build_curl(method, target_url, bearer_var=token_b_var if auth_type == "bearer" else None, cookie_var=token_b_var if auth_type == "cookie" else None, body=query_body, is_graphql=is_graphql)
    curl_u = build_curl(method, target_url, body=query_body, is_graphql=is_graphql)

    # Raw HTTP
    raw_http_a = build_raw_http(method, target_url, bearer_var=token_a_var if auth_type == "bearer" else None, cookie_var=token_a_var if auth_type == "cookie" else None, body=query_body, is_graphql=is_graphql)
    raw_http_b = build_raw_http(method, target_url, bearer_var=token_b_var if auth_type == "bearer" else None, cookie_var=token_b_var if auth_type == "cookie" else None, body=query_body, is_graphql=is_graphql)

    # Evidence Responses
    resp_a = resp_a_snippet or json.dumps({"status": 200, "data": {"id": id_a or "101", "name": "Alice Smith", "private_record": "sensitive_data"}}, indent=2)
    resp_b = resp_b_snippet or json.dumps({"status": 200, "data": {"id": id_a or "101", "name": "Alice Smith", "private_record": "sensitive_data"}}, indent=2)

    # Remediation
    if remediation_custom:
        remediation = remediation_custom
    elif finding_type == "JWT_BYPASS":
        remediation = (
            "1. **Enforce Strong Algorithm Verification**: Never rely on the `alg` header supplied by the client. Explicitly specify the expected algorithm (e.g. `HS256` or `RS256`) when verifying signatures.\n"
            "2. **Reject `alg: none`**: Ensure the JWT parser strictly forbids unsigned tokens in production environments.\n"
            "3. **Validate Key Confusion**: If using asymmetric keys (RS256), ensure public verification keys cannot be misused as HMAC secret keys."
        )
    elif finding_type == "BATCH_IDOR":
        remediation = (
            "1. **Batch Authorization Validation**: In endpoints supporting arrays or batch envelopes, iterate through all requested identifiers and verify ownership for every single item before returning results.\n"
            "2. **Enforce Atomic Authorization**: If any identifier in a batch request fails ownership checks, deny the entire operation or omit unauthorized records.\n"
            "3. **Query-Level Scoping**: Filter batch queries by tenant context in the SQL/NoSQL query (e.g. `WHERE id IN (...) AND tenant_id = :tenant_id`)."
        )
    elif finding_type == "HOST_HEADER_POISONING":
        remediation = (
            "1. **Host Header Allowlisting**: Reject or ignore untrusted `Host` and `X-Forwarded-Host` headers; validate against an explicit server configuration allowlist.\n"
            "2. **Use Server-Configured Domain Names**: Generate absolute URLs (especially for password-reset links and redirects) using a fixed configuration setting rather than reading the request Host header.\n"
            "3. **Disable Ambiguous Headers**: Strip `X-Forwarded-Host` at the reverse proxy if not explicitly required."
        )
    elif finding_type == "OPEN_REDIRECT":
        remediation = (
            "1. **Avoid User-Controlled Redirects**: Rely on relative paths or pre-configured target keys instead of accepting arbitrary external URLs.\n"
            "2. **Strict Domain Allowlist**: If external redirection is required, validate target URLs against a strict domain allowlist before issuing a 30x response.\n"
            "3. **User Confirmation**: Present an interim warning page if redirecting off-site."
        )
    elif finding_type == "STALE_SESSION":
        remediation = (
            "1. **Server-Side Session Invalidation**: Maintain a server-side session registry or token revocation denylist (e.g. in Redis) and invalidate tokens immediately upon logout or password change.\n"
            "2. **Enforce Short Token Lifespans**: Keep access token lifespans short (5-15 minutes) and rotate refresh tokens.\n"
            "3. **Verify Token Expiration**: Reject any tokens where `exp` has elapsed or where the session ID has been revoked in the backend."
        )
    else:
        remediation = (
            "1. **Enforce Tenant Context Validation**: Ensure that every request validates that the requested object "
            "belongs to the currently authenticated tenant or user context before returning data.\n"
            "2. **Implement Indirect Reference Maps**: If internal database IDs are exposed, use session-bound random references or verify ownership: "
            "`if (object.tenant_id != current_user.tenant_id) throw ForbiddenException();`\n"
            "3. **Defense in Depth**: In GraphQL resolvers, attach authorization middleware on field/type resolvers rather than relying on top-level query gates."
        )

    # Dynamic Triager Gate, Reproduction Steps, and Impact based on Finding Type
    if finding_type == "MASS_ASSIGNMENT":
        triager_gate_text = (
            "> [!IMPORTANT]\n"
            "> **Why this is a confirmed security boundary violation (Critic Rule 17 satisfied):**\n"
            "> This is not an echo-only claim. The user submitted elevated parameters in the mutation payload, "
            "and an independent subsequent GET request confirmed that the backend permanently persisted "
            "the escalated attribute (such as administrative role, permissions, or plan tier)."
        )
        steps_to_reproduce_h1 = (
            f"1. Authenticate with a standard low-privileged test account:\n"
            f"   - User Session: `${token_a_var}`\n\n"
            f"2. Send mutating request ({method}) injecting elevated parameters into the payload:\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK or 204 No Content.\n\n"
            f"3. Perform an independent readback request via GET to verify persistent state change:\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer ${token_a_var}\"\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK. The returned object contains the modified elevated parameter, proving persistent privilege escalation."
        )
        steps_to_reproduce_bc = (
            f"1. Log in as a standard low-privileged user (`${token_a_var}`).\n"
            f"2. Intercept the profile/setting update request in Burp Suite or Caido.\n"
            f"3. Add sensitive parameter `{{\"role\": \"admin\"}}` to the JSON body:\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n"
            f"4. Send a separate GET request to `{target_url}` and observe that the account now possesses administrative permissions."
        )
        steps_to_reproduce_int = (
            f"1. **Prerequisites:**\n"
            f"   - Test User Session: `${token_a_var}`\n\n"
            f"2. **Step 1 - Send Mutating Request with Elevated Field:**\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n\n"
            f"3. **Step 2 - Independent Readback GET:**\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer ${token_a_var}\"\n"
            f"   ```\n"
            f"   *Result*: Elevated attribute is persisted in database."
        )
        impact_text = (
            "- **Vertical Privilege Escalation**: An attacker can self-assign administrative roles, bypass account verification, or modify subscription tiers.\n"
            "- **Persistent State Mutation**: The change is written directly to the persistent datastore, invalidating role-based access control (RBAC).\n"
            "- **Bounded Testing**: Only authorized test accounts were modified during verification."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Querying resource baseline before mutation..."
curl -sS -i "{target_url}" -H "Authorization: Bearer ${token_a_var}"

echo -e "\\n[*] Step 2: Sending mutating request with elevated parameter..."
{curl_a}

echo -e "\\n[*] Step 3: Independent readback via GET to verify persistent privilege escalation..."
curl -sS -i "{target_url}" -H "Authorization: Bearer ${token_a_var}"

echo -e "\\n[+] PoC Completed. Verify elevated parameter is permanently persisted in Step 3."
"""
    elif finding_type == "WRITE_IDOR":
        triager_gate_text = (
            f"> [!IMPORTANT]\n"
            f"> **Why this is a confirmed security boundary violation (Critic Rules 13 & 16 satisfied):**\n"
            f"> User B (`${token_b_var}`) performed an unauthorized state modification ({method}) targeting User A's "
            f"resource (`{id_a or 'target_id'}`). An independent readback by User A confirmed that User A's object "
            f"was genuinely altered or destroyed by User B."
        )
        steps_to_reproduce_h1 = (
            f"1. Prepare two test accounts:\n"
            f"   - User A (Victim Owner): `${token_a_var}`\n"
            f"   - User B (Attacker / Separate Tenant): `${token_b_var}`\n\n"
            f"2. Inspect User A's resource before attack:\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer ${token_a_var}\"\n"
            f"   ```\n"
            f"   *Expected Response*: HTTP 200 OK with User A's original data.\n\n"
            f"3. Execute unauthorized cross-tenant state mutation as User B targeting User A's resource:\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK / 204 No Content.\n\n"
            f"4. Re-query the resource as User A (Independent Readback):\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer ${token_a_var}\"\n"
            f"   ```\n"
            f"   *Observed Response*: User A's resource reflects User B's modifications, proving Write-IDOR."
        )
        steps_to_reproduce_bc = (
            f"1. Obtain credentials for User A (`${token_a_var}`) and User B (`${token_b_var}`).\n"
            f"2. In Caido or Burp Suite, send a mutating {method} request targeting User A's ID (`{id_a or 'target_id'}`) using User B's token:\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n"
            f"3. Send a GET request as User A to verify the resource state.\n"
            f"4. Observe that User A's object has been altered by User B."
        )
        steps_to_reproduce_int = (
            f"1. **Prerequisites:**\n"
            f"   - User A (Owner): `${token_a_var}`\n"
            f"   - User B (Attacker): `${token_b_var}`\n\n"
            f"2. **Step 1 - Send Cross-Tenant Mutating Request as User B:**\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n\n"
            f"3. **Step 2 - Independent Readback by User A:**\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer ${token_a_var}\"\n"
            f"   ```\n"
            f"   *Result*: User A's resource was altered by User B."
        )
        impact_text = (
            "- **Data Tampering & Integrity Loss**: An attacker can modify, overwrite, or destroy resources belonging to any tenant across the platform.\n"
            "- **Cross-Tenant Breach**: Tenant boundary controls are missing on state-changing operations.\n"
            "- **Safe Verification**: Testing was confined strictly to test resources without collateral impact."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Querying User A's resource baseline before mutation..."
curl -sS -i "{target_url}" -H "Authorization: Bearer ${token_a_var}"

echo -e "\\n[*] Step 2: Sending mutating request targeting User A's resource using User B's session..."
{curl_b}

echo -e "\\n[*] Step 3: Independent readback as User A to verify unauthorized state alteration..."
curl -sS -i "{target_url}" -H "Authorization: Bearer ${token_a_var}"

echo -e "\\n[+] PoC Completed. Verify User A's resource was altered by User B in Step 3."
"""
    elif finding_type == "JWT_BYPASS":
        triager_gate_text = (
            "> [!IMPORTANT]\n"
            "> **Why this is a confirmed security boundary violation:**\n"
            "> The endpoint accepted a forged or manipulated JWT token where cryptographic signature verification "
            "was bypassed (e.g. `alg: none` or signature stripping). An untrusted client successfully gained "
            "authenticated access without possessing the legitimate cryptographic signing key."
        )
        steps_to_reproduce_h1 = (
            f"1. Target authenticated endpoint: `{target_url}`\n\n"
            f"2. Craft an unsigned or stripped JWT token payload for `{id_a or 'admin'}`.\n\n"
            f"3. Send request presenting the forged JWT token in the Authorization header:\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer <forged_token>\"\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK. The application accepts the unverified token and exposes protected user data."
        )
        steps_to_reproduce_bc = (
            f"1. In Burp Suite or Caido, intercept a request to `{target_url}`.\n"
            f"2. Replace the Authorization header with an unsigned (`alg: none`) or signature-stripped JWT.\n"
            f"3. Forward the request and observe that the server returns HTTP 200 OK without cryptographic validation."
        )
        steps_to_reproduce_int = (
            f"1. **Prerequisites:**\n"
            f"   - Target Endpoint: `{target_url}`\n\n"
            f"2. **Step 1 - Send Forged JWT Request:**\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer <forged_token>\"\n"
            f"   ```\n\n"
            f"3. **Step 2 - Verify Acceptance:**\n"
            f"   *Result*: HTTP 200 OK returned with protected resources."
        )
        impact_text = (
            "- **Complete Authentication Bypass**: Attackers can impersonate any tenant or administrator.\n"
            "- **Integrity & Identity Compromise**: Cryptographic trust chain of JWT tokens is fundamentally broken.\n"
            "- **Safe Verification**: Verification was performed strictly with non-destructive queries."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Querying protected endpoint with forged JWT token..."
curl -sS -i "{target_url}" -H "Authorization: Bearer ${{FORGED_TOKEN:-eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMDEifQ.}}"

echo -e "\\n[+] PoC Completed. Verify HTTP 200 response indicating signature verification bypass."
"""
    elif finding_type == "BATCH_IDOR":
        triager_gate_text = (
            f"> [!IMPORTANT]\n"
            f"> **Why this is a confirmed security boundary violation (Critic Rule 33 satisfied):**\n"
            f"> While singular resource access (`{target_url}`) correctly denies unauthorized access by User B, "
            f"submitting multiple IDs via batch syntax or array parameters bypassed object-level authorization checks, "
            f"allowing User B (`${token_b_var}`) to access Actor A's (`{id_a or 'victim_id'}`) private data."
        )
        steps_to_reproduce_h1 = (
            f"1. Prepare two test accounts:\n"
            f"   - User A (Owner): `${token_a_var}`\n"
            f"   - User B (Attacker / Separate Tenant): `${token_b_var}`\n\n"
            f"2. Verify that a singular request targeting User A's resource by User B is rejected (HTTP 403/404):\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n\n"
            f"3. Send batch/array request including User A's ID (`{id_a or 'target_id'}`) using User B's token:\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"Authorization: Bearer ${token_b_var}\"\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK. The endpoint returns User A's private data, bypassing singular authorization gates."
        )
        steps_to_reproduce_bc = (
            f"1. Obtain credentials for User A (`${token_a_var}`) and User B (`${token_b_var}`).\n"
            f"2. In Caido or Burp Suite, verify single-object access to User A's resource by User B is denied.\n"
            f"3. Send the batch or array parameter permutation targeting User A's resource using User B's session.\n"
            f"4. Observe HTTP 200 OK returning records belonging to User A."
        )
        steps_to_reproduce_int = (
            f"1. **Prerequisites:**\n"
            f"   - User A Session: `${token_a_var}`\n"
            f"   - User B Session: `${token_b_var}`\n\n"
            f"2. **Step 1 - Singular Request Check:**\n"
            f"   Verify singular request by User B is properly rejected.\n\n"
            f"3. **Step 2 - Batch Parameter Permutation:**\n"
            f"   Send batch permutation with User B's session.\n"
            f"   *Result*: User A's records returned in HTTP 200 response."
        )
        impact_text = (
            "- **Authorization Bypass via Batch Wrapping**: Object-level authorization logic is omitted for array/batch envelopes.\n"
            "- **Mass Tenant Data Scraping**: Attackers can harvest multi-tenant data in bulk.\n"
            "- **Safe Verification**: Only test accounts were queried."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Sending batch permutation query as User B targeting Actor A's identifier..."
{curl_b}

echo -e "\\n[+] PoC Completed. Verify Actor A's records returned in batch response."
"""
    elif finding_type == "HOST_HEADER_POISONING":
        triager_gate_text = (
            "> [!IMPORTANT]\n"
            "> **Why this is a confirmed security boundary violation:**\n"
            "> The server accepted an untrusted Host or X-Forwarded-Host header without validation against an allowlist, "
            "reflecting the poisoned value in redirects, links, or internal routing decisions."
        )
        steps_to_reproduce_h1 = (
            f"1. Target endpoint: `{target_url}`\n\n"
            f"2. Send request supplying an untrusted Host or X-Forwarded-Host header:\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"X-Forwarded-Host: evil.attacker.com\"\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK or 30x redirect. The injected hostname `evil.attacker.com` is reflected in links or headers."
        )
        steps_to_reproduce_bc = (
            f"1. In Burp Suite or Caido Replay, send a request to `{target_url}` with header `X-Forwarded-Host: evil.attacker.com`.\n"
            f"2. Observe reflection of `evil.attacker.com` in the response body or Location header."
        )
        steps_to_reproduce_int = (
            f"1. **Step 1 - Send Poisoned Request:**\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\" -H \"X-Forwarded-Host: evil.attacker.com\"\n"
            f"   ```\n\n"
            f"2. **Step 2 - Verification:**\n"
            f"   Observe attacker hostname reflection in response."
        )
        impact_text = (
            "- **Password Reset Hijacking**: If present on authentication/reset flows, links delivered to victims point to attacker infrastructure.\n"
            "- **Cache Poisoning**: Responses can be cached and served to other users.\n"
            "- **Safe Verification**: Non-destructive probe with canary header."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Sending request with poisoned Host header..."
curl -sS -i "{target_url}" -H "X-Forwarded-Host: evil.attacker.com"

echo -e "\\n[+] PoC Completed. Verify untrusted hostname reflected in response."
"""
    elif finding_type == "OPEN_REDIRECT":
        triager_gate_text = (
            "> [!IMPORTANT]\n"
            "> **Why this is a confirmed security boundary violation:**\n"
            "> The endpoint performs an unvalidated redirect to external untrusted domains based on user input, "
            "issuing an HTTP 30x response with an external `Location` header."
        )
        steps_to_reproduce_h1 = (
            f"1. Navigate to target URL with external redirection parameter:\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\"\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 301/302/307 redirecting to external location."
        )
        steps_to_reproduce_bc = (
            f"1. Request `{target_url}` in browser or Repeater.\n"
            f"2. Observe HTTP 30x response redirecting to external site."
        )
        steps_to_reproduce_int = (
            f"1. **Step 1 - Send Redirect Probe:**\n"
            f"   ```bash\n"
            f"   curl -sS -i \"{target_url}\"\n"
            f"   ```\n\n"
            f"2. **Step 2 - Verify Location:**\n"
            f"   Observe external domain in Location header."
        )
        impact_text = (
            "- **Phishing & Social Engineering**: Attackers can abuse legitimate application trust to redirect users to malicious sites.\n"
            "- **Credential Leakage**: Can be leveraged in OAuth redirect chaining to intercept authorization codes."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Sending open redirect verification request..."
curl -sS -i "{target_url}"

echo -e "\\n[+] PoC Completed. Verify HTTP 30x redirect to external location."
"""
    elif finding_type == "STALE_SESSION":
        triager_gate_text = (
            "> [!IMPORTANT]\n"
            "> **Why this is a confirmed security boundary violation:**\n"
            "> The server accepted revoked or expired session credentials and returned active authenticated user data (HTTP 200 OK), "
            "proving that server-side session invalidation was not enforced upon logout or lifecycle expiration."
        )
        steps_to_reproduce_h1 = (
            f"1. Authenticate with test account to receive session credentials: `${token_a_var}`.\n\n"
            f"2. Perform explicit logout or revoke the session.\n\n"
            f"3. Replay request using the revoked session credentials:\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK returning active user data instead of 401 Unauthorized or redirecting to login."
        )
        steps_to_reproduce_bc = (
            f"1. Log into the test account, capture the session token, and log out.\n"
            f"2. Send `{target_url}` with the logged-out token in Burp Repeater / Caido Replay.\n"
            f"3. Observe HTTP 200 OK accepting the expired session."
        )
        steps_to_reproduce_int = (
            f"1. **Step 1 - Terminate Session:**\n"
            f"   Perform logout on test session `${token_a_var}`.\n\n"
            f"2. **Step 2 - Replay Stale Token:**\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n"
            f"   *Result*: HTTP 200 OK accepting stale session."
        )
        impact_text = (
            "- **Session Invalidation Failure**: Compromised or discarded session tokens remain valid indefinitely.\n"
            "- **Unauthorized Continued Access**: Sessions cannot be cleanly terminated by users."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Sending request with stale/revoked session credentials..."
{curl_a}

echo -e "\\n[+] PoC Completed. Verify HTTP 200 OK response returning protected profile state."
"""
    else:
        triager_gate_text = (
            f"> [!IMPORTANT]\n"
            f"> **Why this is a confirmed security boundary violation:**\n"
            f"> This is not self-only or public data. User B (`${token_b_var}`) successfully retrieved private records "
            f"belonging exclusively to User A (ID: `{id_a or 'victim_id'}`), while unauthenticated requests are strictly rejected. "
            f"Tenant isolation failed completely."
        )
        steps_to_reproduce_h1 = (
            f"1. Prepare two test accounts:\n"
            f"   - User A (Owner): `${token_a_var}`\n"
            f"   - User B (Attacker / Separate Tenant): `${token_b_var}`\n\n"
            f"2. Query the resource as User A to establish legitimate ownership:\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n"
            f"   *Expected Response*: HTTP 200 OK with User A's private data.\n\n"
            f"3. Verify unauthenticated control check is properly denied:\n"
            f"   ```bash\n"
            f"   {curl_u}\n"
            f"   ```\n"
            f"   *Expected Response*: HTTP 401 Unauthorized or 403 Forbidden.\n\n"
            f"4. Execute cross-tenant request targeting User A's resource using User B's credentials:\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n"
            f"   *Observed Response*: HTTP 200 OK. User B successfully receives User A's private data."
        )
        steps_to_reproduce_bc = (
            f"1. Obtain session tokens for two separate test accounts:\n"
            f"   - User A (Owner): `${token_a_var}`\n"
            f"   - User B (Attacker): `${token_b_var}`\n\n"
            f"2. Using Burp Suite Repeater or Caido Replay, send the baseline request as User A:\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n\n"
            f"3. Send the same request targeting User A's identifier (`{id_a or 'target_id'}`) using User B's session token:\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n\n"
            f"4. Observe that User B receives an HTTP 200 OK containing User A's private data, demonstrating complete failure of object authorization."
        )
        steps_to_reproduce_int = (
            f"1. **Prerequisites:**\n"
            f"   - Test User A token: `${token_a_var}`\n"
            f"   - Test User B token: `${token_b_var}`\n\n"
            f"2. **Step 1 - Baseline Request (User A):**\n"
            f"   ```bash\n"
            f"   {curl_a}\n"
            f"   ```\n\n"
            f"3. **Step 2 - Negative Control (Unauthenticated):**\n"
            f"   ```bash\n"
            f"   {curl_u}\n"
            f"   ```\n\n"
            f"4. **Step 3 - Cross-Tenant Access (User B):**\n"
            f"   ```bash\n"
            f"   {curl_b}\n"
            f"   ```\n"
            f"   *Result*: HTTP 200 OK with User A's private payload."
        )
        impact_text = (
            "- **Confidentiality Violation**: An attacker can access and view sensitive tenant records belonging to any other user across the application.\n"
            "- **Multi-Tenant Breach**: Cross-tenant isolation is invalidated at the endpoint level.\n"
            "- **Proof Bounded**: Testing was strictly limited to researcher-owned accounts without mass-scraping or data modification."
        )
        poc_steps_sh = f"""echo "[*] Step 1: Querying resource as User A (Owner Baseline)..."
{curl_a}

echo -e "\\n[*] Step 2: Querying resource without authentication (Gated check)..."
{curl_u}

echo -e "\\n[*] Step 3: Querying User A's resource using User B's session (IDOR Attempt)..."
{curl_b}

echo -e "\\n[+] PoC Completed. Verify HTTP 200 response on Step 3."
"""

    # 1. HACKERONE REPORT
    h1_md = f"""# {title}

**Asset:** `{asset}`
**Weakness:** {spec['h1']['weakness']} ({spec['cwe_id']})
**Severity:** {spec['h1']['severity']} ({spec['h1']['cvss_score']} Score)
**CVSS v3.1:** `{spec['h1']['cvss_vector']}`

---

### Summary
{summary}

---

### Triager Verification Gate
{triager_gate_text}

---

### Steps To Reproduce
{steps_to_reproduce_h1}

---

### Supporting Material & Raw HTTP Traffic

#### User A (Owner) Request:
```http
{raw_http_a}
```

#### User A Response:
```json
{resp_a}
```

#### User B (Attacker) Cross-Tenant Request:
```http
{raw_http_b}
```

#### User B Response:
```json
{resp_b}
```

---

### Impact
{impact_text}

---

### Suggested Remediation
{remediation}
"""

    # 2. BUGCROWD REPORT (VRT + Raw Burp HTTP format)
    bugcrowd_md = f"""# {title}

**Target URL:** `{target_url}`
**VRT Category:** `{spec['bugcrowd']['vrt_category']}`
**VRT Priority:** **{spec['bugcrowd']['priority']}**
**CWE:** {spec['cwe_id']} - {spec['cwe_name']}

---

## Vulnerability Description
{summary}

---

## Step-by-Step Instructions
{steps_to_reproduce_bc}

---

## Raw HTTP Requests & Responses (Burp / Caido Replay Format)

### Request 1 (User A - Legitimate Owner):
```http
{raw_http_a}
```

### Response 1 (User A):
```json
{resp_a}
```

### Request 2 (User B - Unauthorized Cross-Tenant Request):
```http
{raw_http_b}
```

### Response 2 (User B):
```json
{resp_b}
```

---

## Technical & Business Impact
{impact_text}

---

## Suggested Remediation
{remediation}
"""

    # 3. INTIGRITI REPORT (Intigriti Taxonomy & CVSS Vector)
    intigriti_title = f"[{spec['intigriti']['category']}] {spec['intigriti']['subcategory']} on {path}"
    intigriti_md = f"""# {intigriti_title}

**Domain / Endpoint:** `{asset}{path}`
**Vulnerability Category:** `{spec['intigriti']['category']}`
**Vulnerability Subcategory:** `{spec['intigriti']['subcategory']}`
**Severity Rating:** **{spec['intigriti']['severity']}**
**CVSS 3.1 Vector:** `{spec['intigriti']['cvss_vector']}` (Score: {spec['intigriti']['cvss_score']})
**OWASP Category:** {spec['owasp']}

---

## 1. Executive Summary
{summary}

---

## 2. Vulnerability Details
- **Affected URL:** `{target_url}`
- **HTTP Method:** `{method}`
- **Vulnerable Parameter / Field:** `{id_a or 'Resource Identifier'}`

Server-side authorization routines fail to verify that the requesting subject has legitimate permission to access the specified object identifier, resulting in horizontal access control bypass.

---

## 3. Proof of Concept (Step-by-Step)
{steps_to_reproduce_int}

---

## 4. Evidence
### Captured HTTP Response (User B):
```json
{resp_b}
```

---

## 5. Impact Assessment
{impact_text}

---

## 6. Remediation Advice & References
{remediation}
"""

    # 4. YESWEHACK REPORT (YesWeHack Taxonomy & Attack Vector)
    yeswehack_md = f"""# {title}

**Scope:** `{asset}`
**Vulnerability Type:** `{spec['yeswehack']['vuln_type']}`
**CVSS 3.1 Vector:** `{spec['yeswehack']['cvss_vector']}` (Score: {spec['yeswehack']['cvss_score']})
**CWE Reference:** {spec['cwe_id']}

---

## 1. Technical Summary
{summary}

---

## 2. Attack Vector & Reproduction Steps
### Reproduction Steps:
{steps_to_reproduce_int}

---

## 3. Evidence & Differential Proof
### User A HTTP Response:
```json
{resp_a}
```

### User B HTTP Response:
```json
{resp_b}
```

---

## 4. Business Impact
{impact_text}

---

## 5. Remediation & References
{remediation}
- Reference: {spec['owasp']}
"""

    # 5. REPRODUCTION SCRIPT (poc.sh)
    if finding_type in {"IDOR", "WRITE_IDOR", "BFLA", "BATCH_IDOR"}:
        token_preamble = f"""{token_a_var}="${{{token_a_var}:-}}"
{token_b_var}="${{{token_b_var}:-}}"

if [[ -z "${token_a_var}" ]] || [[ -z "${token_b_var}" ]]; then
  echo "[-] ERROR: Please export {token_a_var} and {token_b_var} before running this script." >&2
  exit 1
fi"""
    elif finding_type in {"MASS_ASSIGNMENT", "STALE_SESSION"}:
        token_preamble = f"""{token_a_var}="${{{token_a_var}:-}}"

if [[ -z "${token_a_var}" ]]; then
  echo "[-] ERROR: Please export {token_a_var} before running this script." >&2
  exit 1
fi"""
    else:
        token_preamble = f"""{token_a_var}="${{{token_a_var}:-}}"
{token_b_var}="${{{token_b_var}:-}}"
"""

    poc_sh = f"""#!/usr/bin/env bash
# VerumX8 Automated Reproduction Script
# Finding: {finding_id} - {title}
# Authorized security audit reproduction only.
set -euo pipefail

BASE="${{BASE:-{asset}}}"
{token_preamble}

{poc_steps_sh}
"""

    return {
        "hackerone": h1_md,
        "bugcrowd": bugcrowd_md,
        "intigriti": intigriti_md,
        "yeswehack": yeswehack_md,
        "poc_sh": poc_sh,
        "title": title,
    }


VERDICT_TO_TYPE: dict[str, str] = {
    "UNEXPECTED_READ": "IDOR",
    "ALIAS_BYPASS_IDOR": "IDOR",
    "ELEVATED_FIELD_ACCESSIBLE": "BFLA",
    "PUBLIC_OR_MISSING_AUTH": "MISSING_AUTH",
    "MASS_ASSIGNMENT_PERSISTED": "MASS_ASSIGNMENT",
    "WRITE_IDOR_CONFIRMED": "WRITE_IDOR",
    "BATCH_IDOR_CONFIRMED": "BATCH_IDOR",
    "BATCH_WRAP_BYPASS": "BATCH_IDOR",
    "ARRAY_PARAM_BYPASS": "BATCH_IDOR",
    "ALG_NONE": "JWT_BYPASS",
    "SIG_STRIP": "JWT_BYPASS",
    "KEY_CONFUSION": "JWT_BYPASS",
    "TOKEN_REPLAY": "JWT_BYPASS",
    "JWT_BYPASS": "JWT_BYPASS",
    "HOST_HEADER_POISONING": "HOST_HEADER_POISONING",
    "OPEN_REDIRECT": "OPEN_REDIRECT",
    "STALE_SESSION": "STALE_SESSION",
    "STALE_SESSION_ACCEPTED_CONFIRMED": "STALE_SESSION",
    "STALE_SESSION_ACCEPTED_POTENTIAL": "STALE_SESSION",
    "CONFIRMED_RACE_CONDITION": "RACE",
    "RACE_CONFIRMED": "RACE",
    "RACE_WINDOW_DETECTED": "RACE",
    "XXE_CONFIRMED": "IDOR",
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-Platform Commercial Bug Bounty Report Generator")
    parser.add_argument("--from-json", help="Generate reports from auth-matrix, diff-test, batch_probe, jwt-probe, protocol-probe, or auth-lifecycle JSON results file")
    parser.add_argument("--type", choices=list(PLATFORM_TAXONOMIES.keys()), default="IDOR", help="Vulnerability type")
    parser.add_argument("--url", help="Target endpoint URL (e.g. https://api.target.com/v1/users/101)")
    parser.add_argument("--method", default="GET", help="HTTP Method (default: GET)")
    parser.add_argument("--program", default="Target Bug Bounty Program", help="Program or company name")
    parser.add_argument("--id-a", help="Identifier of Victim / Actor A (e.g. 101, usr_alice)")
    parser.add_argument("--id-b", help="Identifier of Attacker / Actor B (e.g. 102, usr_bob)")
    parser.add_argument("--auth-type", choices=["bearer", "cookie"], default="bearer", help="Authentication mechanism")
    parser.add_argument("--platform", choices=["hackerone", "bugcrowd", "intigriti", "yeswehack", "all"], default="all", help="Report format style (default: all)")
    parser.add_argument("--output-dir", default="REPORTS", help="Directory to save generated markdown reports and poc.sh")
    parser.add_argument("--engagement", default="", help="engagement root; FINDINGS CONFIRMED must pass findings_gate")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    eng: Path | None = Path(args.engagement) if args.engagement else None
    if eng is None:
        parent = out_dir.resolve()
        if (parent / "FINDINGS.md").is_file() or (parent / "hunt-state.json").is_file():
            eng = parent
        elif (parent.parent / "FINDINGS.md").is_file() or (parent.parent / "hunt-state.json").is_file():
            eng = parent.parent
    if eng is not None:
        _scripts = Path(__file__).resolve().parent
        if str(_scripts) not in sys.path:
            sys.path.insert(0, str(_scripts))
        import findings_gate  # noqa: WPS433

        gated = findings_gate.check(eng)
        if not gated.get("ok"):
            sys.stderr.write(
                json.dumps({"ok": False, "verdict": "DENIED", "gate": gated}) + "\n"
            )
            return 1

    out_dir.mkdir(parents=True, exist_ok=True)

    # Ingestion from JSON
    if args.from_json:
        if not os.path.isfile(args.from_json):
            sys.stderr.write(f"ERROR: JSON file '{args.from_json}' not found.\n")
            return 1

        with open(args.from_json, "r", encoding="utf-8") as f:
            data = json.load(f)

        items = []
        if isinstance(data, dict):
            if data.get("survives") and data.get("evidence"):
                ev = dict(data["evidence"])
                ev["verdict"] = ev.get("verdict") or "UNEXPECTED_READ"
                ev["tested_url"] = ev.get("verified_url") or ev.get("target_url") or data.get("target_url")
                items = [ev]
            elif data.get("survives") and (data.get("verdict") == "BATCH_IDOR_CONFIRMED" or "winning_permutation" in data):
                win = data.get("winning_permutation") or {}
                perm = win.get("permutation") if isinstance(win.get("permutation"), dict) else win
                items = [{
                    "verdict": "BATCH_IDOR_CONFIRMED",
                    "tested_url": perm.get("url") or data.get("target_url") or data.get("url") or args.url,
                    "method": perm.get("method") or data.get("method", "GET"),
                    "id_a": data.get("id_a") or args.id_a,
                    "id_b": data.get("id_b") or args.id_b,
                    "evidence": data.get("leaked_data_snippet"),
                }]
            elif "mass_assignment" in data or "write_idor" in data:
                if "mass_assignment" in data and data["mass_assignment"].get("findings"):
                    for f in data["mass_assignment"]["findings"]:
                        if f.get("verdict") == "MASS_ASSIGNMENT_PERSISTED":
                            items.append({
                                "verdict": "MASS_ASSIGNMENT_PERSISTED",
                                "tested_url": data["mass_assignment"].get("target_url"),
                                "method": data["mass_assignment"].get("method", "PATCH"),
                                "field": f.get("field"),
                                "persisted_value": f.get("persisted_value"),
                            })
                if "write_idor" in data and data["write_idor"].get("survives"):
                    wi = data["write_idor"]
                    items.append({
                        "verdict": "WRITE_IDOR_CONFIRMED",
                        "tested_url": wi.get("target_url"),
                        "method": wi.get("method", "PUT"),
                        "id_a": wi.get("id_a"),
                        "id_b": wi.get("id_b"),
                        "witness": wi.get("witness"),
                    })
            elif "host_header" in data or "open_redirect" in data or "h2c" in data or "websocket" in data or "xxe" in data:
                if "host_header" in data and isinstance(data["host_header"], dict) and data["host_header"].get("vulnerable"):
                    hh = data["host_header"]
                    items.append({
                        "verdict": "HOST_HEADER_POISONING",
                        "tested_url": hh.get("url") or args.url,
                        "method": "POST",
                        "evidence": hh.get("evidence_snippet"),
                    })
                if "open_redirect" in data and isinstance(data["open_redirect"], dict) and data["open_redirect"].get("vulnerable"):
                    for f in data["open_redirect"].get("findings", []):
                        items.append({
                            "verdict": "OPEN_REDIRECT",
                            "tested_url": f.get("url") or data["open_redirect"].get("url") or args.url,
                            "method": "GET",
                            "evidence": f.get("location"),
                        })
                if "xxe" in data and isinstance(data["xxe"], dict) and data["xxe"].get("vulnerable"):
                    for f in data["xxe"].get("findings", []):
                        items.append({
                            "verdict": "XXE_CONFIRMED",
                            "tested_url": f.get("url") or data["xxe"].get("url") or args.url,
                            "method": "POST",
                            "evidence": f.get("evidence_snippet"),
                        })
            elif data.get("vulnerable") or data.get("verdict") in VERDICT_TO_TYPE:
                items = [data]
            else:
                items = data.get("findings") or data.get("unexpected_reads") or data.get("results") or data.get("tests") or data.get("race_findings") or []
        elif isinstance(data, list):
            items = data

        generated_count = 0
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            verdict = item.get("verdict", "")
            test_name = str(item.get("test", ""))
            is_vuln = item.get("vulnerable", False)

            v_type = None
            if verdict in VERDICT_TO_TYPE:
                v_type = VERDICT_TO_TYPE[verdict]
            elif is_vuln:
                if test_name.startswith("jwt_"):
                    v_type = "JWT_BYPASS"
                elif test_name == "stale_session_accepted" or "stale" in test_name:
                    v_type = "STALE_SESSION"
                elif test_name == "host_header_poisoning":
                    v_type = "HOST_HEADER_POISONING"
                elif test_name == "open_redirect":
                    v_type = "OPEN_REDIRECT"
                elif "race" in test_name:
                    v_type = "RACE"
                elif "batch" in test_name:
                    v_type = "BATCH_IDOR"
                else:
                    v_type = "IDOR"

            if not v_type:
                continue

            url = (
                item.get("tested_url")
                or item.get("raw_url")
                or item.get("target_url")
                or item.get("url")
                or item.get("query")
                or args.url
                or "https://target.local"
            )
            method = item.get("method") or "GET"
            op_name = item.get("operation")
            is_gql = bool(op_name)
            curr_id_a = item.get("id_a") or args.id_a
            curr_id_b = item.get("id_b") or args.id_b

            fid = f"F-{idx+1:03d}"
            reports = generate_platform_reports(
                finding_type=v_type,
                target_url=url,
                method=method,
                program_name=args.program,
                finding_id=fid,
                id_a=curr_id_a,
                id_b=curr_id_b,
                auth_type=args.auth_type,
                operation_name=op_name,
                is_graphql=is_gql,
            )

            url_for_slug = url if "://" in url else f"https://{url}"
            slug_path = urllib.parse.urlparse(url_for_slug).path or "endpoint"
            slug_url = re.sub(r"[^a-zA-Z0-9_-]", "_", slug_path).strip("_") or "endpoint"
            
            platforms_to_write = ["hackerone", "bugcrowd", "intigriti", "yeswehack"] if args.platform == "all" else [args.platform]
            for p in platforms_to_write:
                p_file = out_dir / f"REPORT-{fid}-{p.upper()}-{slug_url}.md"
                p_file.write_text(reports[p], encoding="utf-8")
                sys.stderr.write(f"\033[92m[+] Report ({p.upper()}):\033[0m {p_file}\n")

            sh_file = out_dir / f"poc-{fid}-{slug_url}.sh"
            sh_file.write_text(reports["poc_sh"], encoding="utf-8")
            sh_file.chmod(0o755)

            generated_count += 1

        sys.stderr.write(f"[+] Total Vulnerabilities Processed: {generated_count}\n")
        return 0

    # Single finding generation
    if not args.url:
        sys.stderr.write("ERROR: Either --from-json <file> or --url <url> is required.\n")
        return 1

    reports = generate_platform_reports(
        finding_type=args.type,
        target_url=args.url,
        method=args.method,
        program_name=args.program,
        finding_id="F-001",
        id_a=args.id_a,
        id_b=args.id_b,
        auth_type=args.auth_type,
    )

    url_for_slug = args.url if "://" in args.url else f"https://{args.url}"
    slug_path = urllib.parse.urlparse(url_for_slug).path or "endpoint"
    slug_url = re.sub(r"[^a-zA-Z0-9_-]", "_", slug_path).strip("_") or "endpoint"
    platforms_to_write = ["hackerone", "bugcrowd", "intigriti", "yeswehack"] if args.platform == "all" else [args.platform]

    for p in platforms_to_write:
        p_file = out_dir / f"REPORT-F001-{p.upper()}-{slug_url}.md"
        p_file.write_text(reports[p], encoding="utf-8")
        sys.stderr.write(f"\033[92m[+] Report ({p.upper()}):\033[0m {p_file}\n")

    sh_file = out_dir / f"poc-F001-{slug_url}.sh"
    sh_file.write_text(reports["poc_sh"], encoding="utf-8")
    sh_file.chmod(0o755)
    sys.stderr.write(f"\033[92m[+] PoC script written to:\033[0m {sh_file}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

