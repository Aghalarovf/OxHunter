from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Dict

from fastapi.testclient import TestClient
from sqlalchemy import select

from core.db import db_manager
from integrations.oxburp_bridge import OxBurpFileWatcher
from integrations.safety_proxy import safety_proxy_client
from integrations.session_bridge import session_bridge
from models.entities import Engagement, SessionState


def test_multisource_verumx8_ingest_and_workspace_files(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    raw_dump = """
    HackerOne Program: Acme Fintech API
    In Scope:
    - https://api.acme-fintech.test
    - *.portal.acme-fintech.test

    Out of Scope:
    - status.acme-fintech.test
    - marketing.acme-fintech.test

    Bounty Table:
    Critical: $5,000 - $15,000
    High: $1,500 - $4,500

    Program Rules:
    Only test using authorized test accounts. No denial of service testing.
    """
    har_sample = {
        "log": {
            "entries": [
                {"request": {"method": "GET", "url": "https://api.acme-fintech.test/api/v1/invoices/42"}},
                {"request": {"method": "POST", "url": "https://api.acme-fintech.test/api/v1/transfers"}},
            ]
        }
    }
    openapi_sample = {
        "openapi": "3.0.3",
        "info": {"title": "Acme Fintech API"},
        "servers": [{"url": "https://api.acme-fintech.test"}],
        "paths": {
            "/api/v1/users/{id}": {"get": {}, "patch": {}},
            "/api/v1/export": {"post": {}},
        },
    }
    graphql_sdl = """
    type Query {
      accountBalance(accountId: ID!): Int
      auditEvents: [String]
    }
    type Mutation {
      updateUserRole(userId: ID!, role: String!): Boolean
    }
    """

    resp = client.post(
        "/api/v1/engagements/ingest",
        headers=auth_headers,
        json={
            "name": "Acme Fintech Program",
            "source_type": "auto",
            "raw_content": raw_dump,
            "domains": ["extra.acme-fintech.test"],
            "har_data": har_sample,
            "openapi_spec": openapi_sample,
            "graphql_schema": graphql_sdl,
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
            "rps_limit": 6.0,
            "burp_mode": "local_live_burp",
            "burp_upstream_url": "http://host.docker.internal:8080",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    eng = body["engagement"]
    receipt = body["receipt"]

    assert eng["platform"] == "hackerone"
    assert "api.acme-fintech.test" in eng["in_scope"]
    assert "extra.acme-fintech.test" in eng["in_scope"]
    assert "status.acme-fintech.test" in eng["out_of_scope"]
    assert receipt["endpoints_count"] >= 7  # HAR + OpenAPI + GraphQL

    ws = Path(eng["workspace_path"])
    assert ws.exists()
    for fname in ("SCOPE.in.md", "SCOPE.out.md", "RULES.md", "BOUNTY.md", "SESSION.md", "COVERAGE.md", "MATRIX.md", "hunt-state.json"):
        assert (ws / fname).exists(), f"Missing native VerumX8 file {fname}"
    assert list((ws / "raw").glob("ingest-*.txt"))

    # Verify Coverage & Matrix API endpoints read the workspace cleanly
    cov = client.get(f"/api/v1/engagements/{eng['id']}/coverage", headers=auth_headers)
    assert cov.status_code == 200
    assert cov.json()["triple"]["mapped"] >= 7

    mat = client.get(f"/api/v1/engagements/{eng['id']}/matrix", headers=auth_headers)
    assert mat.status_code == 200
    assert "userA" in mat.json()["actors"]

    # Verify Safety Proxy policy payload schema alignment
    async def _check_policy() -> Dict[str, object]:
        async with db_manager.session() as db:
            db_eng = await db.get(Engagement, eng["id"])
            assert db_eng is not None
            return safety_proxy_client.build_policy_payload(db_eng)

    policy = asyncio.run(_check_policy())
    assert policy["authorized_test_accounts"] == ["alice@test.local", "bob@test.local"]
    assert policy["max_rps"] == 6.0
    assert policy["auth_rate_limit_per_min"] == 8
    assert policy["upstream_mode"] == "burp"
    assert policy["circuit_breaker"] == {"enabled": True}
    assert policy["burp_upstream_url"] == "http://host.docker.internal:8080"


def test_oxburp_jsonl_and_js_files_ingest_and_watcher(
    client: TestClient, auth_headers: Dict[str, str], tmp_path: Path
) -> None:
    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "OxBurp Target",
            "target_url": "https://shop.target.test",
            "in_scope": ["shop.target.test"],
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
        },
    )
    assert create.status_code == 201
    eng_id = create.json()["id"]

    # Exact OxBurp.py JsonExporter JSONL entry structure (lines 190-205 of OxBurp.py)
    entry_allowed = {
        "request_id": 1001,
        "response_id": 1001,
        "timestamp": "2026-12-11T10:00:00Z",
        "http_version": "HTTP/1.1",
        "is_sse": False,
        "source": "proxy",
        "request": {
            "method": "GET",
            "url": "https://shop.target.test/api/v2/orders/88",
            "headers": {"host": "shop.target.test", "accept": "application/json"},
            "body": "",
        },
        "response": {
            "status_code": 200,
            "headers": {"content-type": "application/json"},
            "body_preview": '{"order_id": 88, "total": 120}',
        },
        "elapsed_seconds": 0.145,
    }
    entry_blocked = {
        "request_id": 1002,
        "response_id": 1002,
        "timestamp": "2026-12-11T10:00:02Z",
        "http_version": "HTTP/1.1",
        "is_sse": False,
        "source": "safety-proxy",
        "request": {
            "method": "POST",
            "url": "https://shop.target.test/api/v2/login",
            "headers": {"content-type": "application/json"},
            "body": '{"email":"stranger@victim.test"}',
        },
        "response": {
            "status_code": 403,
            "headers": {
                "content-type": "application/json",
                "X-OxHunter-Block-Reason": "unauthorized-identity-bruteforce",
            },
            "body_preview": '{"blocked": true}',
        },
        "elapsed_seconds": 0.004,
    }
    jsonl_text = json.dumps(entry_allowed) + "\n" + json.dumps(entry_blocked) + "\n"
    js_files = [
        {
            "js_name": "app.bundle.js",
            "js_content": 'const r1 = "/api/v2/internal/export"; const r2 = "/v1/billing/invoices";',
        }
    ]

    ingest = client.post(
        f"/api/v1/engagements/{eng_id}/ingest/oxburp",
        headers=auth_headers,
        json={"jsonl_text": jsonl_text, "js_files": js_files},
    )
    assert ingest.status_code == 200, ingest.text
    res = ingest.json()
    assert res["traffic_ingested"] == 2
    assert res["js_files_ingested"] == 1
    assert res["js_routes_extracted"] == 2
    assert res["verumx_surface_added"] >= 2

    traffic = client.get(f"/api/v1/engagements/{eng_id}/traffic", headers=auth_headers)
    assert traffic.status_code == 200
    tdata = traffic.json()
    assert tdata["count"] == 2
    assert tdata["blocked_count"] == 1
    assert len(tdata["js_files"]) == 1
    assert "/api/v2/internal/export" in tdata["js_files"][0]["extracted_routes"]

    # Test OxBurpFileWatcher incremental disk reading
    out_jsonl = tmp_path / "oxburp_capture.jsonl"
    out_jsonl.write_text(json.dumps(entry_allowed) + "\n", encoding="utf-8")
    js_dir = tmp_path / "JS-Files"
    js_dir.mkdir()
    (js_dir / "javascript_files.json").write_text(json.dumps(js_files), encoding="utf-8")

    watcher = OxBurpFileWatcher(out_jsonl)
    new_e, new_js = watcher.read_new_entries()
    assert len(new_e) == 1
    assert len(new_js) == 1
    # Second read with no changes returns empty
    new_e2, new_js2 = watcher.read_new_entries()
    assert new_e2 == []
    assert new_js2 == []


def test_dual_actor_session_sync_root_and_api(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "Dual Actor Lab",
            "target_url": "https://lab.acme.test",
            "in_scope": ["lab.acme.test"],
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
        },
    )
    assert create.status_code == 201
    eng = create.json()

    # 1. Root compatibility POST /sync (matches VerumX8 extension background.js payload)
    alice_sync = client.post(
        "/sync",
        json={
            "actor": "a",
            "url": "https://lab.acme.test/dashboard",
            "domain": "lab.acme.test",
            "cookies": "session_id=alice-cookie-val; csrftoken=csrf-alice-123",
            "cookie_count": 2,
            "bearer": "eyJhbGciOiJIUzI1NiJ9.alice.sig",
            "csrf": "csrf-alice-123",
            "headers": {"X-Requested-With": "XMLHttpRequest"},
            "source": "verumx8-chrome-extension",
            "engagement_id": eng["id"],
        },
    )
    assert alice_sync.status_code == 200, alice_sync.text
    assert alice_sync.json()["session"]["actor"] == "actor_a"
    assert alice_sync.json()["session"]["has_bearer"] is True
    assert alice_sync.json()["session"]["has_csrf"] is True

    # 2. API endpoint POST /api/v1/sessions/sync for Actor B (Bob)
    bob_sync = client.post(
        "/api/v1/sessions/sync",
        headers=auth_headers,
        json={
            "actor": "bob",
            "url": "https://lab.acme.test/dashboard",
            "domain": "lab.acme.test",
            "cookies": "session_id=bob-cookie-val",
            "bearer": "eyJhbGciOiJIUzI1NiJ9.bob.sig",
            "csrf": "csrf-bob-456",
            "engagement_id": eng["id"],
        },
    )
    assert bob_sync.status_code == 200, bob_sync.text
    assert bob_sync.json()["session"]["actor"] == "actor_b"

    # 3. Verify sessions health list API
    sess_list = client.get(f"/api/v1/engagements/{eng['id']}/sessions", headers=auth_headers)
    assert sess_list.status_code == 200
    actors = {s["actor"]: s for s in sess_list.json()}
    assert "actor_a" in actors and "actor_b" in actors
    assert actors["actor_a"]["health_status"] == "alive"

    # 4. Verify encrypted at rest in DB and AUTH.md has no raw cookies/tokens
    async def _verify_encrypted() -> None:
        async with db_manager.session() as db:
            rows = (
                await db.execute(select(SessionState).where(SessionState.engagement_id == eng["id"]))
            ).scalars().all()
            assert len(rows) == 2
            for row in rows:
                assert row.cookies_encrypted.startswith("v1:aes256gcm:")
                assert "cookie-val" not in row.cookies_encrypted
                decrypted = session_bridge.decrypt_session_material(row)
                assert "cookie-val" in decrypted["cookies"]

    asyncio.run(_verify_encrypted())

    auth_md = (Path(eng["workspace_path"]) / "AUTH.md").read_text(encoding="utf-8")
    assert "alice-cookie-val" not in auth_md
    assert "eyJhbGciOiJIUzI1NiJ9" not in auth_md
    assert "env://OXHUNTER_ACTOR_A_SESSION" in auth_md
