"""Unit tests for the FastAPI Control & Telemetry API (port 8889)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from safety_proxy.config import ProxyConfig
from safety_proxy.control_api import create_control_app
from safety_proxy.engine import SafetyGatewayEngine


def _make_client(burp_url: str | None = None) -> tuple[TestClient, SafetyGatewayEngine]:
    cfg = ProxyConfig(burp_upstream_url=burp_url, dns_check_enabled=False)
    engine = SafetyGatewayEngine(config=cfg)
    app = create_control_app(engine)
    return TestClient(app), engine


def test_health_endpoint_modes():
    client, _ = _make_client(burp_url=None)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["upstream_mode"] == "headless"
    assert body["proxy_port"] == 8888
    assert body["control_port"] == 8889

    burp_client, _ = _make_client(burp_url="http://host.docker.internal:8080")
    resp2 = burp_client.get("/health")
    assert resp2.status_code == 200
    assert resp2.json()["upstream_mode"] == "burp"
    assert resp2.json()["burp_upstream_url"] == "http://host.docker.internal:8080"


def test_policy_crud_aliases_stats_traffic_and_kill_switch():
    client, engine = _make_client()

    # Put policy using mix of canonical and alias fields
    payload = {
        "in_scope": ["target.example.com"],
        "out_of_scope": ["billing.target.example.com"],
        "authorized_test_accounts": ["alice@test.local"],
        "rps_limit": 6.0,
        "auth_rate_cap": 7,
        "upstream_mode": "burp",
        "burp_upstream_url": "http://127.0.0.1:8080",
        "proxy_token": "secret-token-1",
    }
    put_resp = client.put("/policy/eng-alpha", json=payload)
    assert put_resp.status_code == 200
    data = put_resp.json()
    assert data["status"] == "updated"
    assert data["engagement_id"] == "eng-alpha"
    assert data["upstream_mode"] == "burp"
    assert data["policy"]["in_scope_domains"] == ["target.example.com"]
    assert data["policy"]["max_rps"] == 6.0
    assert data["policy"]["auth_rate_limit_per_min"] == 7

    # GET policy
    get_resp = client.get("/policy/eng-alpha")
    assert get_resp.status_code == 200
    assert get_resp.json()["killed"] is False

    # Log synthetic traffic entries and inspect stats + traffic endpoints
    rt = engine.get_runtime("eng-alpha")
    engine.log_traffic(
        rt,
        engagement_id="eng-alpha",
        method="GET",
        url="https://target.example.com/api/items",
        host="target.example.com",
        path="/api/items",
        status_code=200,
        allowed=True,
        latency_ms=14.5,
        upstream_mode="burp",
    )
    engine.log_traffic(
        rt,
        engagement_id="eng-alpha",
        method="POST",
        url="https://target.example.com/api/login",
        host="target.example.com",
        path="/api/login",
        status_code=403,
        allowed=False,
        block_reason="unauthorized-identity-bruteforce",
        upstream_mode="burp",
        detected_identities=["victim@corp.com"],
    )

    stats_resp = client.get("/stats/eng-alpha")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["allowed_count"] == 1
    assert stats["blocked_count"] == 1
    assert stats["blocked_by_reason"]["unauthorized-identity-bruteforce"] == 1
    assert stats["circuit_breaker"]["state"] == "closed"
    assert len(stats["recent_traffic"]) == 2

    traffic_all = client.get("/traffic/eng-alpha").json()
    assert traffic_all["count"] == 2
    traffic_blocked = client.get("/traffic/eng-alpha?blocked_only=true").json()
    assert traffic_blocked["count"] == 1
    assert traffic_blocked["entries"][0]["block_reason"] == "unauthorized-identity-bruteforce"

    # Kill-switch revokes token & marks killed
    kill_resp = client.post("/kill/eng-alpha")
    assert kill_resp.status_code == 200
    assert kill_resp.json()["killed"] is True

    stats_after = client.get("/stats/eng-alpha").json()
    assert stats_after["killed"] is True
    assert rt.policy.proxy_token is None

    # 404 on unknown engagement
    assert client.get("/stats/unknown-eng").status_code == 404
    assert client.get("/traffic/unknown-eng").status_code == 404
