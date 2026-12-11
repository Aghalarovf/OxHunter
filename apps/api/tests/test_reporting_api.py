from __future__ import annotations

import ast
import io
import json
import zipfile
from typing import Dict

from fastapi.testclient import TestClient

from reporting.exporter import MultiFormatExporter


def test_all_four_export_formats_and_dashboard_graph_endpoints(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "Juice Shop Audit",
            "platform": "hackerone",
            "target_url": "http://localhost:3001",
            "in_scope": ["localhost:3001"],
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
            "allow_local_lab": True,
        },
    )
    assert create.status_code == 201
    eng_id = create.json()["id"]

    # Update Stage Config matrix
    sc_put = client.put(
        f"/api/v1/engagements/{eng_id}/stage-configs",
        headers=auth_headers,
        json={
            "stages": [
                {
                    "stage_role": "replay_validator",
                    "provider": "gemini",
                    "model_name": "gemini-2.5-pro",
                    "temperature": 0.0,
                    "max_tokens": 4096,
                    "budget_cap_usd": 6.0,
                    "custom_objective": "Replay every BOLA claim with fresh Actor B token",
                    "enabled": True,
                }
            ]
        },
    )
    assert sc_put.status_code == 200
    replay_cfg = next(s for s in sc_put.json() if s["stage_role"] == "replay_validator")
    assert replay_cfg["provider"] == "gemini"
    assert replay_cfg["model_name"] == "gemini-2.5-pro"

    # Record a verified finding with Actor A & Actor B HTTP diff
    f_resp = client.post(
        f"/api/v1/engagements/{eng_id}/findings",
        headers=auth_headers,
        json={
            "title": "BOLA on Basket Retrieval Endpoint",
            "vulnerability_class": "Broken Object Level Authorization",
            "cwe_id": "CWE-639",
            "severity": "high",
            "cvss_score": 8.1,
            "status": "verified",
            "critic_verdict": "SURVIVES",
            "hunt_observation_id": "OBS-HUNT-AA11",
            "replay_observation_id": "OBS-REPLAY-BB22",
            "endpoint": "http://localhost:3001/rest/basket/1",
            "http_method": "GET",
            "description": "Actor B can fetch Actor A's basket by supplying basket ID 1.",
            "impact": "Disclosure of another customer's shopping basket contents.",
            "remediation": "Verify req.user.basketId matches the requested basket parameter.",
            "reproduction_steps": [
                "Log in as Actor A (alice@test.local) and note basket ID 1.",
                "Log in as Actor B (bob@test.local) and request GET /rest/basket/1.",
            ],
            "actor_a_request": {
                "method": "GET",
                "url": "http://localhost:3001/rest/basket/1",
                "headers": {"Authorization": "Bearer <ACTOR_A_TOKEN>"},
                "body": "",
            },
            "actor_a_response": {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body": '{"status":"success","data":{"id":1,"UserId":1}}',
            },
            "actor_b_request": {
                "method": "GET",
                "url": "http://localhost:3001/rest/basket/1",
                "headers": {"Authorization": "Bearer <ACTOR_B_TOKEN>"},
                "body": "",
            },
            "actor_b_response": {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body": '{"status":"success","data":{"id":1,"UserId":1}}',
            },
        },
    )
    assert f_resp.status_code == 201, f_resp.text

    # 1. Export Markdown (HackerOne, Bugcrowd, Intigriti)
    for platform, expected_header in [
        ("hackerone", "HackerOne Triager Report"),
        ("bugcrowd", "Bugcrowd VRT Submission Report"),
        ("intigriti", "Intigriti Security Assessment Report"),
    ]:
        md_resp = client.get(
            f"/api/v1/engagements/{eng_id}/export/markdown?platform={platform}",
            headers=auth_headers,
        )
        assert md_resp.status_code == 200
        md_text = md_resp.text
        assert expected_header in md_text
        assert "BOLA on Basket Retrieval Endpoint" in md_text
        assert "OBS-HUNT-AA11" in md_text
        assert "OBS-REPLAY-BB22" in md_text

    # 2. Export PDF (ReportLab)
    pdf_resp = client.get(f"/api/v1/engagements/{eng_id}/export/pdf", headers=auth_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")
    assert len(pdf_resp.content) > 500

    # Also verify pure-Python fallback PDF generator produces valid PDF 1.4
    class _DummyEng:
        name = "Fallback Test"
        target_url = "https://fallback.test"

    fallback_pdf = MultiFormatExporter._render_pdf_pure_python(_DummyEng(), [])  # type: ignore[arg-type]
    assert fallback_pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in fallback_pdf

    # 3. Export reproducible curl & Python PoC script
    poc_resp = client.get(f"/api/v1/engagements/{eng_id}/export/poc", headers=auth_headers)
    assert poc_resp.status_code == 200
    poc_text = poc_resp.text
    assert "curl -i -sS -X GET" in poc_text
    assert "ACTOR_B_TOKEN" in poc_text
    assert "requests.request(" in poc_text
    ast.parse(poc_text)  # Valid Python syntax

    # 4. Export Evidence .zip package
    zip_resp = client.get(f"/api/v1/engagements/{eng_id}/export/zip", headers=auth_headers)
    assert zip_resp.status_code == 200
    assert zip_resp.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
        names = set(zf.namelist())
        assert {
            "report.md",
            "report.pdf",
            "poc_replay.py",
            "evidence/http_diffs.json",
            "evidence/observations.jsonl",
            "manifest.json",
        }.issubset(names)
        diffs = json.loads(zf.read("evidence/http_diffs.json").decode("utf-8"))
        assert len(diffs) == 1
        assert diffs[0]["hunt_observation_id"] == "OBS-HUNT-AA11"
        assert zf.read("report.pdf").startswith(b"%PDF-")
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["findings_count"] == 1

    # Dashboard summary, Attack Surface Graph, and Settings bridge status
    dash = client.get("/api/v1/dashboard/summary", headers=auth_headers)
    assert dash.status_code == 200
    djson = dash.json()
    assert djson["kpis"]["verified_findings"] == 1
    assert djson["kpis"]["running_waves"] == 0
    assert djson["severity_breakdown"]["high"] == 1
    assert isinstance(djson["telemetry_series"], list)
    eng_row = next(e for e in djson["engagements"] if e["id"] == eng_id)
    assert eng_row["high_count"] == 1
    assert eng_row["critical_count"] == 0
    assert eng_row["active_waves"] == 0
    assert eng_row["blocked_events"] == 0
    assert eng_row["live_rps"] == 0.0

    # Ingest real traffic (including 1 blocked event) and confirm real telemetry_series + blocked_events update
    ox = client.post(
        f"/api/v1/engagements/{eng_id}/ingest/oxburp",
        headers=auth_headers,
        json={
            "entries": [
                {
                    "request_id": "t1",
                    "request": {"method": "GET", "url": "http://localhost:3001/rest/basket/1"},
                    "response": {"status_code": 200, "headers": {"content-type": "application/json"}},
                },
                {
                    "request_id": "t2",
                    "request": {"method": "POST", "url": "http://localhost:3001/rest/user/login"},
                    "response": {
                        "status_code": 403,
                        "headers": {"X-OxHunter-Block-Reason": "unauthorized-identity-bruteforce"},
                    },
                },
            ]
        },
    )
    assert ox.status_code == 200

    dash2 = client.get("/api/v1/dashboard/summary", headers=auth_headers).json()
    assert dash2["kpis"]["blocked_guardrail_events"] == 1
    assert len(dash2["telemetry_series"]) >= 1
    assert dash2["telemetry_series"][-1]["requests"] == 2
    assert dash2["telemetry_series"][-1]["blocked"] == 1
    eng_row2 = next(e for e in dash2["engagements"] if e["id"] == eng_id)
    assert eng_row2["blocked_events"] == 1

    graph = client.get(f"/api/v1/engagements/{eng_id}/graph", headers=auth_headers)
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) >= 3
    assert len(graph.json()["edges"]) >= 2

    # Settings bridge status includes live sandbox_executor health & tools map
    from integrations.sandbox_client import sandbox_client

    async def _sb_health(method: str, path: str, payload: object) -> Dict[str, object]:
        return {
            "reachable": True,
            "status": "ok",
            "tools": {"subfinder": True, "httpx": True, "katana": True, "verumx8": True},
            "url": "http://verumx-runner:9000",
        }

    sandbox_client.set_transport(_sb_health)
    bridge = client.get("/api/v1/settings/bridge-status", headers=auth_headers)
    assert bridge.status_code == 200
    bdata = bridge.json()
    assert bdata["mode"] in {"local_live_burp", "headless_saas"}
    assert bdata["sandbox_executor"]["reachable"] is True
    assert bdata["sandbox_executor"]["tools"]["httpx"] is True
