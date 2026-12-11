from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Tuple

from fastapi.testclient import TestClient

from core.config import get_settings
from llm.router import StageRoutingConfig, llm_router


def test_vault_provider_model_selection(client: TestClient, auth_headers: Dict[str, str]) -> None:
    # Select a custom model for OpenRouter BEFORE saving an API key
    r_put = client.put(
        "/api/v1/vault/providers/openrouter/model",
        headers=auth_headers,
        json={"model": "anthropic/claude-sonnet-4"},
    )
    assert r_put.status_code == 200, r_put.text
    assert r_put.json()["selected_model"] == "anthropic/claude-sonnet-4"

    # Provider must show selected_model but still configured=False (no key yet)
    r_list = client.get("/api/v1/vault/providers", headers=auth_headers)
    assert r_list.status_code == 200
    providers = {p["id"]: p for p in r_list.json()["providers"]}
    assert providers["openrouter"]["selected_model"] == "anthropic/claude-sonnet-4"
    assert "anthropic/claude-sonnet-4" in providers["openrouter"]["models"]
    assert providers["openrouter"]["configured"] is False

    # Now save API key; selected_model must be preserved
    r_key = client.post(
        "/api/v1/vault/secrets",
        headers=auth_headers,
        json={
            "category": "llm_api_key",
            "provider": "openrouter",
            "name": "openrouter_api_key",
            "value": "sk-or-v1-test-secret-key-9999",
            "metadata": {"selected_model": "anthropic/claude-sonnet-4"},
        },
    )
    assert r_key.status_code == 201, r_key.text

    r_list2 = client.get("/api/v1/vault/providers", headers=auth_headers)
    providers2 = {p["id"]: p for p in r_list2.json()["providers"]}
    assert providers2["openrouter"]["configured"] is True
    assert providers2["openrouter"]["selected_model"] == "anthropic/claude-sonnet-4"


def test_live_command_center_json_and_attack_surface_graph_json(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    # Create engagement
    r_eng = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "Graph JSON Target",
            "target_url": "https://app.example.test",
            "in_scope": ["app.example.test", "api.example.test"],
        },
    )
    assert r_eng.status_code == 201, r_eng.text
    eng = r_eng.json()
    eng_id = eng["id"]

    # 1. Dashboard summary writes and reads command_center.json
    r_dash = client.get("/api/v1/dashboard/summary", headers=auth_headers)
    assert r_dash.status_code == 200, r_dash.text
    dash = r_dash.json()
    assert dash["source_file"] == "command_center.json"
    assert len(dash["engagements"]) == 1
    cc_path = Path(get_settings().engagements_dir) / "command_center.json"
    assert cc_path.exists()
    on_disk_cc = json.loads(cc_path.read_text(encoding="utf-8"))
    assert on_disk_cc["source_file"] == "command_center.json"
    assert on_disk_cc["kpis"]["total_engagements"] == 1

    # 2. Attack Surface Graph writes and reads directly from attack_surface_graph.json
    r_graph = client.get(f"/api/v1/engagements/{eng_id}/graph", headers=auth_headers)
    assert r_graph.status_code == 200, r_graph.text
    g = r_graph.json()
    assert g["source_file"] == "attack_surface_graph.json"
    assert any(n["id"] == "target-root" for n in g["nodes"])

    # Modify attack_surface_graph.json directly on disk and verify API reads it directly
    graph_file = Path(dash["engagements"][0]["graph_file"])
    assert graph_file.exists()
    custom_graph = json.loads(graph_file.read_text(encoding="utf-8"))
    custom_graph["nodes"].append(
        {
            "id": "custom-ai-node",
            "type": "joint",
            "position": {"x": 600, "y": 240},
            "data": {"label": "/api/v2/billing/transfer", "kind": "joint"},
        }
    )
    graph_file.write_text(json.dumps(custom_graph), encoding="utf-8")

    r_graph2 = client.get(f"/api/v1/engagements/{eng_id}/graph", headers=auth_headers)
    assert r_graph2.status_code == 200
    assert any(n["id"] == "custom-ai-node" for n in r_graph2.json()["nodes"])


def test_orchestrator_chat_steering_and_fail_closed(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    r_eng = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "Steered Engagement",
            "target_url": "https://shop.example.test",
            "in_scope": ["shop.example.test"],
        },
    )
    assert r_eng.status_code == 201
    eng_id = r_eng.json()["id"]

    # Without any Vault key configured -> fail-closed (no fake reply), but directive IS injected
    r_unconf = client.post(
        "/api/v1/dashboard/orchestrator/chat",
        headers=auth_headers,
        json={
            "message": "Focus wave hunters on /api/v2/orders IDOR",
            "engagement_id": eng_id,
            "stage_role": "wave_hunter",
            "inject_as_objective": True,
        },
    )
    assert r_unconf.status_code == 200, r_unconf.text
    body_unconf = r_unconf.json()
    assert body_unconf["directive_applied"] is True
    assert body_unconf["llm_status"] == "unconfigured"
    assert body_unconf["reply"] is None

    # Now configure Vault key + custom model and test live Orchestrator reply via transport hook
    client.post(
        "/api/v1/vault/secrets",
        headers=auth_headers,
        json={
            "category": "llm_api_key",
            "provider": "openai",
            "name": "openai_api_key",
            "value": "sk-test-openai-key-123456",
            "metadata": {"selected_model": "gpt-4.1-mini"},
        },
    )

    seen_models: list[str] = []

    async def _test_transport(
        cfg: StageRoutingConfig, system_prompt: str, user_prompt: str, api_key: str, base_url: str
    ) -> Tuple[str, int, int]:
        seen_models.append(f"{cfg.provider}/{cfg.model_name}")
        return "Directive acknowledged. Wave hunters focused on /api/v2/orders IDOR.", 120, 35

    llm_router.set_transport(_test_transport)
    try:
        r_chat = client.post(
            "/api/v1/dashboard/orchestrator/chat",
            headers=auth_headers,
            json={
                "message": "Confirm wave hunter priority on /api/v2/orders",
                "engagement_id": eng_id,
                "stage_role": "wave_hunter",
                "inject_as_objective": True,
            },
        )
    finally:
        llm_router.set_transport(None)

    assert r_chat.status_code == 200, r_chat.text
    body = r_chat.json()
    assert body["llm_status"] == "ok"
    assert body["reply"] is not None
    assert body["reply"]["model_name"] == "gpt-4.1-mini"
    assert seen_models == ["openai/gpt-4.1-mini"]

    # Verify chat messages are persisted into command_center.json
    r_cc = client.get("/api/v1/dashboard/command-center.json", headers=auth_headers)
    assert r_cc.status_code == 200
    msgs = r_cc.json()["orchestrator_messages"]
    assert any(m["role"] == "operator" for m in msgs)
    assert any(m["role"] == "orchestrator" and m["model_name"] == "gpt-4.1-mini" for m in msgs)
