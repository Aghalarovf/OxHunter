from __future__ import annotations

import asyncio
import time
from typing import Dict, List

import pytest
from fastapi.testclient import TestClient

from llm.router import BudgetExceededError, HybridLLMRouter, LLMRequest, StageRoutingConfig
from orchestrator.events import event_bus
from orchestrator.state_machine import OrchestratorState, orchestrator, promote_finding_gate


def test_hybrid_llm_router_providers_budget_and_objective_injection() -> None:
    router = HybridLLMRouter()

    # Verify all 6 providers work through unified interface with custom objective injection
    for provider, model in [
        ("anthropic", "claude-3-7-sonnet-latest"),
        ("gemini", "gemini-2.5-pro"),
        ("openai", "gpt-4.1"),
        ("deepseek", "deepseek-chat"),
        ("openrouter", "anthropic/claude-3.7-sonnet"),
        ("ollama", "qwen2.5:14b"),
    ]:
        cfg = StageRoutingConfig(
            stage_role="wave_hunter",
            provider=provider,
            model_name=model,
            budget_cap_usd=5.0,
            custom_objective="Focus on cross-tenant billing APIs",
        )
        res = asyncio.run(
            router.complete(
                LLMRequest(
                    stage_role="wave_hunter",
                    system_prompt="You are a bounded wave hunter.",
                    user_prompt="Map /api/v1/billing/invoices/{id}",
                    engagement_objective="Prioritize Actor A vs Actor B BOLA checks",
                    stage_config=cfg,
                    allow_offline_simulation=True,
                )
            )
        )
        assert res.provider == provider
        assert res.total_tokens > 0
        assert "Prioritize Actor A vs Actor B BOLA checks" in res.injected_objectives
        assert "Focus on cross-tenant billing APIs" in res.injected_objectives

    # Budget cap enforcement
    with pytest.raises(BudgetExceededError):
        asyncio.run(
            router.complete(
                LLMRequest(
                    stage_role="wave_hunter",
                    system_prompt="System",
                    user_prompt="Prompt",
                    spent_usd=10.0,
                    engagement_budget_usd=10.0,
                )
            )
        )


def test_verumx8_strict_replay_and_critic_promotion_gate() -> None:
    # Missing replay OBS -> DENIED
    ok, msg = promote_finding_gate("OBS-HUNT-1111", "", "SURVIVES")
    assert ok is False and "DENIED" in msg

    # Identical hunt and replay OBS -> DENIED
    ok, msg = promote_finding_gate("OBS-HUNT-1111", "OBS-HUNT-1111", "SURVIVES")
    assert ok is False and "distinct" in msg

    # Critic rejected -> DENIED
    ok, msg = promote_finding_gate("OBS-HUNT-1111", "OBS-REPLAY-2222", "REJECTED")
    assert ok is False and "SURVIVES" in msg

    # Distinct hunt + replay OBS + Critic SURVIVES -> ALLOWED
    ok, msg = promote_finding_gate("OBS-HUNT-1111", "OBS-REPLAY-2222", "SURVIVES")
    assert ok is True and msg == "SURVIVES"


def test_orchestrator_two_step_run_objective_injection_and_step_switch(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "CRAPI Local Lab",
            "target_url": "http://localhost:8880",
            "in_scope": ["localhost:8880"],
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
            "allow_local_lab": True,
            "max_parallel_hunters": 3,
            "custom_objective": "Initial objective: map vehicle order endpoints",
        },
    )
    assert create.status_code == 201
    eng_id = create.json()["id"]

    # Inject objective BEFORE start
    pre_obj = client.post(
        f"/api/v1/engagements/{eng_id}/objective",
        headers=auth_headers,
        json={"objective": "Focus on /api/v1/orders/{id} BOLA with Alice and Bob"},
    )
    assert pre_obj.status_code == 200

    # Start full Two-Step pipeline run
    start = client.post(f"/api/v1/engagements/{eng_id}/start", headers=auth_headers)
    assert start.status_code == 200
    assert start.json()["ok"] is True

    # Wait briefly for fast simulated Two-Step pipeline to complete
    final_status = ""
    for _ in range(40):
        detail = client.get(f"/api/v1/engagements/{eng_id}", headers=auth_headers).json()
        final_status = detail["status"]
        if final_status == OrchestratorState.COMPLETED.value:
            break
        time.sleep(0.05)

    assert final_status == OrchestratorState.COMPLETED.value
    detail = client.get(f"/api/v1/engagements/{eng_id}", headers=auth_headers).json()
    assert len(detail["wave_jobs"]) == 3
    assert detail["total_tokens"] > 0

    # Verify strict Replay + Critic produced verified finding with distinct OBS IDs
    findings = client.get(f"/api/v1/engagements/{eng_id}/findings?status=verified", headers=auth_headers).json()
    assert len(findings) >= 1
    f0 = findings[0]
    assert f0["critic_verdict"] == "SURVIVES"
    assert f0["hunt_observation_id"].startswith("OBS-HUNT-")
    assert f0["replay_observation_id"].startswith("OBS-REPLAY-")
    assert f0["hunt_observation_id"] != f0["replay_observation_id"]

    # Manual Step 1 / Step 2 switch endpoint
    sw = client.post(
        f"/api/v1/engagements/{eng_id}/step-switch",
        headers=auth_headers,
        json={"step": "STEP_2", "reason": "Verify queued hypotheses"},
    )
    assert sw.status_code == 200
    assert sw.json()["current_step"] == "STEP_2"


def test_orchestrator_live_objective_kill_switch_and_websocket(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    killed_proxy_ids: List[str] = []

    async def fake_proxy_kill(eid: str) -> Dict[str, object]:
        killed_proxy_ids.append(eid)
        return {"ok": True, "engagement_id": eid, "killed": True}

    orchestrator.set_kill_proxy_callback(fake_proxy_kill)

    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "Kill Switch Target",
            "target_url": "https://killtest.local",
            "in_scope": ["killtest.local"],
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
        },
    )
    eng_id = create.json()["id"]

    # Start without auto-completing immediately (auto_execute=false) to test mid-run pause, live objective, and kill
    start = client.post(f"/api/v1/engagements/{eng_id}/start?auto_execute=false", headers=auth_headers)
    assert start.status_code == 200

    # Pause -> Resume
    p = client.post(f"/api/v1/engagements/{eng_id}/pause", headers=auth_headers)
    assert p.status_code == 200 and p.json()["state"] == "PAUSED"

    r = client.post(f"/api/v1/engagements/{eng_id}/resume", headers=auth_headers)
    assert r.status_code == 200 and r.json()["state"] == "SCOPE_COMPILE"

    # Inject live Custom Objective mid-run (both global and stage-specific)
    inj = client.post(
        f"/api/v1/engagements/{eng_id}/objective",
        headers=auth_headers,
        json={"objective": "Pivot immediately to GraphQL mutation authorization"},
    )
    assert inj.status_code == 200
    assert inj.json()["applied_to_live_run"] is True
    assert orchestrator.get_runtime(eng_id).active_objective == "Pivot immediately to GraphQL mutation authorization"

    inj_stage = client.post(
        f"/api/v1/engagements/{eng_id}/objective",
        headers=auth_headers,
        json={"stage_role": "critic", "objective": "Require dual-actor diff on all IDOR claims"},
    )
    assert inj_stage.status_code == 200
    assert orchestrator.get_runtime(eng_id).stage_objectives["critic"] == "Require dual-actor diff on all IDOR claims"

    # Trigger Emergency Kill-Switch
    kill = client.post(f"/api/v1/engagements/{eng_id}/kill", headers=auth_headers)
    assert kill.status_code == 200
    kdata = kill.json()
    assert kdata["state"] == "KILLED"
    assert eng_id in killed_proxy_ids
    assert kdata["proxy_kill_result"]["killed"] is True

    # Cannot resume a KILLED run
    resume_after_kill = client.post(f"/api/v1/engagements/{eng_id}/resume", headers=auth_headers)
    assert resume_after_kill.status_code == 400

    # WebSocket replays recent events including objective_injected and kill_switch, and supports ping/pong
    with client.websocket_connect(f"/ws/engagements/{eng_id}") as ws:
        received_types = set()
        for _ in range(3):
            evt = ws.receive_json()
            received_types.add(evt["type"])
        ws.send_text("ping")
        # Drain until pong
        got_pong = False
        for _ in range(10):
            msg = ws.receive_json()
            if msg.get("type") == "pong":
                got_pong = True
                break
            received_types.add(msg.get("type", ""))
        assert got_pong is True
        assert "kill_switch" in received_types or any(
            e["type"] == "kill_switch" for e in event_bus.get_recent_events(eng_id)
        )
