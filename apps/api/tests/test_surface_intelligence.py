from __future__ import annotations

from pathlib import Path

from models.entities import Engagement, Finding
from orchestrator.surface_intelligence import (
    compare_actor_authorization,
    compute_differential_verdict,
    extract_http_surface_profile,
    load_compact_surface_memory,
    load_scan_depth_config,
    save_scan_depth_profile,
    update_surface_memory,
)
from reporting.exporter import MultiFormatExporter


def test_surface_profile_forms_cookies_headers_and_js_routes(tmp_path: Path) -> None:
    raw_http = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Set-Cookie: session_id=supersecretvalue123; Path=/\r\n"
        "Access-Control-Allow-Origin: *\r\n\r\n"
        "<html><body>"
        '<form action="/login" method="post">'
        '<input type="hidden" name="csrf_token" value="abc"/>'
        '<input type="text" name="username"/>'
        "</form>"
        '<a href="/catalog?searchTerm=juice&category=1">Catalog</a>'
        '<script>fetch("/api/v2/orders"); el.innerHTML = location.search;</script>'
        "</body></html>"
    )
    prof = extract_http_surface_profile(raw_http, "https://app.example.test/catalog?page=1")
    assert prof["status_code"] == 200
    assert len(prof["forms"]) == 1
    assert prof["forms"][0]["action"] == "/login"
    assert any(inp["name"] == "csrf_token" and inp["csrf_like"] for inp in prof["forms"][0]["inputs"])
    assert "searchTerm" in prof["query_params"]
    assert "page" in prof["query_params"]
    assert "/api/v2/orders" in prof["js_api_routes"]
    assert "innerHTML" in prof["dom_sink_indicators"]
    assert any("session_id missing" in c for c in prof["cookie_flag_issues"])

    update_surface_memory(str(tmp_path), "https://app.example.test/catalog", profile=prof)
    compact = load_compact_surface_memory(str(tmp_path))
    assert "username" in compact["all_discovered_params"]
    assert "/api/v2/orders" in compact["all_js_and_spa_routes"]


def test_differential_waf_and_soft404_false_positive_filter() -> None:
    baseline = extract_http_surface_profile(
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"items":[1,2]}',
        "https://api.example.test/items",
    )
    waf_probe = extract_http_surface_profile(
        "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\nAttention Required! | Cloudflare",
        "https://api.example.test/items",
    )
    diff_waf = compute_differential_verdict(baseline, waf_probe)
    assert diff_waf["waf_detected"] is True
    assert len(diff_waf["false_positive_warnings"]) >= 1

    soft404_probe = extract_http_surface_profile(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>404 Not Found</h1><p>Page not found</p>",
        "https://api.example.test/missing",
    )
    diff_404 = compute_differential_verdict(baseline, soft404_probe)
    assert diff_404["soft_404_detected"] is True
    assert any("Soft-404" in w for w in diff_404["false_positive_warnings"])


def test_dual_actor_authorization_comparison_and_scan_depth(tmp_path: Path) -> None:
    unauth = "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{\"error\":\"unauth\"}"
    actor_a = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"invoice_id": 42, "owner": "alice", "total": 199}'
    actor_b = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"invoice_id": 42, "owner": "alice", "total": 199}'

    cmp_res = compare_actor_authorization(unauth, actor_a, actor_b, "https://api.example.test/invoices/42")
    assert cmp_res["unauth_status"] == 401
    assert cmp_res["actor_a_status"] == 200
    assert cmp_res["actor_b_status"] == 200
    assert cmp_res["requires_manual_or_critic_review"] is True

    save_scan_depth_profile(str(tmp_path), "deep")
    cfg = load_scan_depth_config(str(tmp_path))
    assert cfg["scan_depth"] == "deep"
    assert cfg["autonomous_turns"] == 12
    assert cfg["dom_inspect"] is True


def test_exporter_redacts_live_secrets_and_cookies() -> None:
    eng = Engagement(
        id="eng-1",
        organization_id="org-1",
        name="Redaction Check",
        slug="redaction-check",
        target_url="https://api.example.test",
    )
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    finding = Finding(
        id="f-1",
        organization_id="org-1",
        engagement_id="eng-1",
        title="Cross-Tenant Invoice Read",
        vulnerability_class="BOLA",
        severity="high",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe_id="CWE-639",
        endpoint="https://api.example.test/invoices/42",
        http_method="GET",
        status="verified",
        critic_verdict="SURVIVES",
        hunt_observation_id="OBS-HUNT-1",
        replay_observation_id="OBS-REPLAY-1",
        actor_a_request={
            "method": "GET",
            "url": "https://api.example.test/invoices/42",
            "headers": {
                "Authorization": f"Bearer {fake_jwt}",
                "Cookie": "sid=topsecretcookie999; theme=dark",
            },
        },
        actor_a_response={
            "status_code": 200,
            "headers": {"Set-Cookie": "sid=topsecretcookie999; HttpOnly; Secure"},
            "body": f'{{"token": "{fake_jwt}"}}',
        },
    )
    exporter = MultiFormatExporter()
    md = exporter.render_markdown(eng, [finding])
    assert "topsecretcookie999" not in md
    assert fake_jwt not in md
    assert "sid=[REDACTED]; HttpOnly; Secure" in md


def test_canonical_route_signature_deduplicates_parameterized_urls() -> None:
    from orchestrator.state_machine import TwoStepOrchestrator

    sig = TwoStepOrchestrator._canonical_route_signature
    assert sig("/catalog/product?productId=14") == sig("/catalog/product?productId=15")
    assert sig("/catalog/product?productId=15") == sig("/catalog/product?productId=16")
    assert sig("/api/users/123/orders/99") == sig("/api/users/456/orders/12")
    assert sig("/catalog/product?productId=14") != sig("/catalog/product/stock")
    assert sig("/catalog/product?productId=14") != sig("/blog?search=test")


def test_vulnerable_js_library_and_js_schema_and_smart_excerpt() -> None:
    from orchestrator.surface_intelligence import (
        detect_vulnerable_js_libraries,
        extract_js_client_intelligence,
        extract_smart_body_excerpt,
    )

    libs = detect_vulnerable_js_libraries(
        [
            "/resources/js/angular_1-7-7.js",
            "/resources/js/deparam.js",
            "/resources/js/react.development.js",
        ]
    )
    lib_names = {x["library"] for x in libs}
    assert "AngularJS" in lib_names
    assert "deparam.js" in lib_names
    assert "React (development build)" in lib_names

    js_sample = """
    fetch('/catalog/product/stock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/xml' },
      body: '<?xml version="1.0"?><stockCheck><productId>1</productId></stockCheck>'
    });
    document.getElementById('out').innerHTML = location.search;
    """
    intel = extract_js_client_intelligence(js_sample, "/resources/js/xmlStockCheckPayload.js")
    assert "/catalog/product/stock" in intel["api_routes"]
    assert "application/xml" in intel["content_types"]
    assert intel["uses_xml_payload"] is True
    assert "innerHTML" in intel["dom_sinks"]

    big_html = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
        + ("<!-- padding -->\n" * 400)
        + '<form method="POST" action="/catalog/product/stock"><input name="storeId" value="1"></form>'
    )
    excerpt = extract_smart_body_excerpt(big_html, max_chars=2500)
    assert "/catalog/product/stock" in excerpt
    assert "EXTRACTED FORMS" in excerpt
