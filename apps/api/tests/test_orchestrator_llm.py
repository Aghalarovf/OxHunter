from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple

import pytest
from fastapi.testclient import TestClient

from integrations.sandbox_client import SandboxClient, sandbox_client
from llm.router import (
    BudgetExceededError,
    HybridLLMRouter,
    LLMRequest,
    ProviderNotConfiguredError,
    StageRoutingConfig,
    llm_router,
)
from orchestrator.events import event_bus
from orchestrator.state_machine import OrchestratorState, orchestrator, promote_finding_gate


def test_llm_router_fails_closed_when_provider_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    router = HybridLLMRouter()
    with pytest.raises(ProviderNotConfiguredError, match="Anthropic API key is not configured"):
        asyncio.run(
            router.complete(
                LLMRequest(
                    stage_role="wave_hunter",
                    system_prompt="Analyze endpoint",
                    user_prompt="Check /api/v1/items",
                    stage_config=StageRoutingConfig(
                        stage_role="wave_hunter",
                        provider="anthropic",
                        model_name="claude-3-7-sonnet-latest",
                    ),
                )
            )
        )


def test_hybrid_llm_router_providers_budget_and_objective_injection() -> None:
    recorded_prompts: List[str] = []

    async def fake_transport(
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
        api_key: str,
        base_url: str,
    ) -> Tuple[str, int, int]:
        recorded_prompts.append(system_prompt)
        return (
            json.dumps({"provider": cfg.provider, "model": cfg.model_name, "ok": True}),
            120,
            60,
        )

    router = HybridLLMRouter(transport=fake_transport)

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
        parsed, res = asyncio.run(
            router.complete_json(
                LLMRequest(
                    stage_role="wave_hunter",
                    system_prompt="You are a bounded wave hunter.",
                    user_prompt="Map /api/v1/billing/invoices/{id}",
                    engagement_objective="Prioritize Actor A vs Actor B BOLA checks",
                    stage_config=cfg,
                )
            )
        )
        assert res.provider == provider
        assert res.total_tokens == 180
        assert parsed["ok"] is True
        assert "Prioritize Actor A vs Actor B BOLA checks" in res.injected_objectives
        assert "Focus on cross-tenant billing APIs" in res.injected_objectives

    assert all("Prioritize Actor A vs Actor B BOLA checks" in p for p in recorded_prompts)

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


def test_sandbox_client_http_health_exec_and_kill_with_token() -> None:
    received: Dict[str, Any] = {"tokens": [], "exec_payload": None, "killed": []}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            received["tokens"].append(self.headers.get("X-OxHunter-Sandbox-Token"))
            if self.path == "/health":
                body = json.dumps(
                    {
                        "status": "ok",
                        "proxy": "http://safety-proxy:8888",
                        "tools": {"httpx": True, "subfinder": True, "katana": True, "verumx8": True},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self) -> None:
            received["tokens"].append(self.headers.get("X-OxHunter-Sandbox-Token"))
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path == "/exec":
                received["exec_payload"] = json.loads(raw.decode())
                body = json.dumps(
                    {
                        "exit_code": 0,
                        "stdout": "https://lab.local/api/v2/health\n",
                        "stderr": "",
                        "duration_ms": 42,
                        "blocked": False,
                        "command": received["exec_payload"]["argv"],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/kill/"):
                eid = self.path.split("/kill/", 1)[1]
                received["killed"].append(eid)
                body = json.dumps({"engagement_id": eid, "killed_pids": [4321]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        sc = SandboxClient(base_url=f"http://127.0.0.1:{port}", token="secret-exec-token")
        health = asyncio.run(sc.health())
        assert health["reachable"] is True
        assert health["tools"]["httpx"] is True

        exec_res = asyncio.run(
            sc.exec("eng-1", "lab-slug", ["httpx", "-silent", "-u", "https://lab.local"])
        )
        assert exec_res["ok"] is True
        assert "https://lab.local/api/v2/health" in exec_res["stdout"]
        assert received["exec_payload"]["engagement_slug"] == "lab-slug"

        kill_res = asyncio.run(sc.kill("eng-1"))
        assert kill_res["ok"] is True
        assert kill_res["killed_pids"] == [4321]
        assert received["killed"] == ["eng-1"]
        assert all(t == "secret-exec-token" for t in received["tokens"])
    finally:
        server.shutdown()
        server.server_close()


def test_verumx8_strict_replay_and_critic_promotion_gate() -> None:
    ok, msg = promote_finding_gate("OBS-HUNT-1111", "", "SURVIVES")
    assert ok is False and "DENIED" in msg

    ok, msg = promote_finding_gate("OBS-HUNT-1111", "OBS-HUNT-1111", "SURVIVES")
    assert ok is False and "distinct" in msg

    ok, msg = promote_finding_gate("OBS-HUNT-1111", "OBS-REPLAY-2222", "REJECTED")
    assert ok is False and "SURVIVES" in msg

    ok, msg = promote_finding_gate("OBS-HUNT-1111", "OBS-REPLAY-2222", "SURVIVES")
    assert ok is True and msg == "SURVIVES"


def test_orchestrator_zero_fabricated_findings_on_clean_target(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    executed_cmds: List[List[str]] = []

    async def clean_sandbox(method: str, path: str, payload: Any) -> Dict[str, Any]:
        if method == "GET" and path == "/health":
            return {
                "reachable": True,
                "status": "ok",
                "tools": {"httpx": True, "katana": True, "curl": True, "verumx8": False, "oxspa_sidecar": False},
                "url": "http://verumx-runner:9000",
            }
        if method == "POST" and path == "/exec":
            argv = payload["argv"]
            executed_cmds.append(argv)
            if argv[0] == "httpx":
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "https://clean.target.test/api/v1/status\n",
                    "stderr": "",
                    "duration_ms": 20.0,
                    "blocked": False,
                    "command": argv,
                }
            return {
                "ok": True,
                "exit_code": 0,
                "stdout": "HTTP/1.1 200 OK\n{\"status\":\"healthy\"}\n",
                "stderr": "",
                "duration_ms": 15.0,
                "blocked": False,
                "command": argv,
            }
        return {"ok": True, "killed_pids": []}

    async def clean_llm(
        cfg: StageRoutingConfig, system_prompt: str, user_prompt: str, api_key: str, base_url: str
    ) -> Tuple[str, int, int]:
        if cfg.stage_role == "wave_hunter" and "tool_argv" in system_prompt:
            return json.dumps({"tool_argv": ["curl", "-i", "-sS", "https://clean.target.test/api/v1/status"], "rationale": "Inspect status route"}), 80, 40
        if cfg.stage_role == "wave_hunter":
            return json.dumps({"has_candidate": False, "candidate": None, "summary": "Endpoint returns benign health JSON; no vulnerability found."}), 90, 40
        return json.dumps({"ok": True, "summary": "Clean pass"}), 60, 30

    sandbox_client.set_transport(clean_sandbox)
    llm_router.set_transport(clean_llm)

    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "Clean Target",
            "target_url": "https://clean.target.test",
            "in_scope": ["clean.target.test"],
            "authorized_test_accounts": ["alice@test.local"],
            "max_parallel_hunters": 2,
        },
    )
    assert create.status_code == 201
    eng_id = create.json()["id"]

    start = client.post(f"/api/v1/engagements/{eng_id}/start", headers=auth_headers)
    assert start.status_code == 200

    final_status = ""
    for _ in range(50):
        detail = client.get(f"/api/v1/engagements/{eng_id}", headers=auth_headers).json()
        final_status = detail["status"]
        if final_status in {OrchestratorState.COMPLETED.value, OrchestratorState.FAILED.value}:
            break
        time.sleep(0.05)

    assert final_status == OrchestratorState.COMPLETED.value
    detail = client.get(f"/api/v1/engagements/{eng_id}", headers=auth_headers).json()
    # Only the REAL discovered route was hunted — zero hardcoded /api/v1/orders/{id} slices!
    assert len(detail["wave_jobs"]) == 1
    assert detail["wave_jobs"][0]["target_path"] == "/api/v1/status"
    assert any(cmd[0] == "httpx" for cmd in executed_cmds)

    # Zero fabricated findings on a clean target!
    findings = client.get(f"/api/v1/engagements/{eng_id}/findings", headers=auth_headers).json()
    assert findings == []


def test_orchestrator_real_verified_finding_from_tool_and_llm_observations(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    async def vuln_sandbox(method: str, path: str, payload: Any) -> Dict[str, Any]:
        if method == "GET" and path == "/health":
            return {
                "reachable": True,
                "status": "ok",
                "tools": {"httpx": True, "curl": True, "verumx8": False, "oxspa_sidecar": False},
                "url": "http://verumx-runner:9000",
            }
        if method == "POST" and path == "/exec":
            argv = payload["argv"]
            if argv[0] == "httpx":
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "http://localhost:8880/api/v2/invoices/99\n",
                    "stderr": "",
                    "duration_ms": 12.0,
                    "blocked": False,
                    "command": argv,
                }
            return {
                "ok": True,
                "exit_code": 0,
                "stdout": 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"invoice_id":99,"owner":"actor_a","total":499}\n',
                "stderr": "",
                "duration_ms": 18.0,
                "blocked": False,
                "command": argv,
            }
        return {"ok": True, "killed_pids": []}

    async def vuln_llm(
        cfg: StageRoutingConfig, system_prompt: str, user_prompt: str, api_key: str, base_url: str
    ) -> Tuple[str, int, int]:
        if cfg.stage_role == "wave_hunter" and "tool_argv" in system_prompt:
            return json.dumps({"tool_argv": ["curl", "-i", "-sS", "http://localhost:8880/api/v2/invoices/99"], "rationale": "Test invoice ownership check"}), 80, 40
        if cfg.stage_role == "wave_hunter":
            return json.dumps(
                {
                    "has_candidate": True,
                    "summary": "Actor B read invoice 99 owned by actor_a",
                    "candidate": {
                        "title": "Invoice IDOR on /api/v2/invoices/99",
                        "vulnerability_class": "Broken Object Level Authorization (BOLA)",
                        "cwe_id": "CWE-639",
                        "severity": "high",
                        "cvss_score": 7.5,
                        "endpoint": "http://localhost:8880/api/v2/invoices/99",
                        "http_method": "GET",
                        "description": "Actor B retrieved Actor A's invoice record.",
                        "impact": "Cross-user financial invoice disclosure.",
                        "remediation": "Validate invoice owner against session user ID.",
                        "reproduction_steps": ["Send GET /api/v2/invoices/99 as Actor B."],
                    },
                }
            ), 110, 90
        if cfg.stage_role == "replay_validator" and "replay_argv" in system_prompt:
            return json.dumps({"replay_argv": ["curl", "-i", "-sS", "http://localhost:8880/api/v2/invoices/99"], "expected_signal": "invoice_id 99 returned"}), 70, 35
        if cfg.stage_role == "replay_validator":
            return json.dumps(
                {
                    "reproduced": True,
                    "summary": "Independent replay confirmed HTTP 200 with owner=actor_a.",
                    "observed_response": {
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": '{"invoice_id":99,"owner":"actor_a","total":499}',
                    },
                }
            ), 80, 50
        if cfg.stage_role == "critic":
            return json.dumps({"verdict": "SURVIVES", "rationale": "Hunt and replay observations match with HTTP 200 cross-actor read."}), 75, 40
        return json.dumps({"ok": True}), 50, 25

    sandbox_client.set_transport(vuln_sandbox)
    llm_router.set_transport(vuln_llm)

    create = client.post(
        "/api/v1/engagements",
        headers=auth_headers,
        json={
            "name": "CRAPI Real Tool Lab",
            "target_url": "http://localhost:8880",
            "in_scope": ["localhost:8880"],
            "authorized_test_accounts": ["alice@test.local", "bob@test.local"],
            "allow_local_lab": True,
            "max_parallel_hunters": 3,
        },
    )
    assert create.status_code == 201
    eng_id = create.json()["id"]

    pre_obj = client.post(
        f"/api/v1/engagements/{eng_id}/objective",
        headers=auth_headers,
        json={"objective": "Prioritize invoice object authorization"},
    )
    assert pre_obj.status_code == 200

    start = client.post(f"/api/v1/engagements/{eng_id}/start", headers=auth_headers)
    assert start.status_code == 200

    final_status = ""
    for _ in range(50):
        detail = client.get(f"/api/v1/engagements/{eng_id}", headers=auth_headers).json()
        final_status = detail["status"]
        if final_status in {OrchestratorState.COMPLETED.value, OrchestratorState.FAILED.value}:
            break
        time.sleep(0.05)

    assert final_status == OrchestratorState.COMPLETED.value
    findings = client.get(f"/api/v1/engagements/{eng_id}/findings?status=verified", headers=auth_headers).json()
    assert len(findings) == 1
    f0 = findings[0]
    assert f0["title"] == "Invoice IDOR on /api/v2/invoices/99"
    assert f0["critic_verdict"] == "SURVIVES"
    assert f0["hunt_observation_id"].startswith("OBS-HUNT-")
    assert f0["replay_observation_id"].startswith("OBS-REPLAY-")
    assert f0["hunt_observation_id"] != f0["replay_observation_id"]
    assert '"invoice_id":99' in f0["actor_b_response"]["body"]

    sw = client.post(
        f"/api/v1/engagements/{eng_id}/step-switch",
        headers=auth_headers,
        json={"step": "STEP_2", "reason": "Verify queued hypotheses"},
    )
    assert sw.status_code == 200
    assert sw.json()["current_step"] == "STEP_2"


def test_orchestrator_live_objective_kill_switch_calls_proxy_and_sandbox_and_ws(
    client: TestClient, auth_headers: Dict[str, str]
) -> None:
    killed_proxy_ids: List[str] = []
    killed_sandbox_ids: List[str] = []

    async def fake_proxy_kill(eid: str) -> Dict[str, object]:
        killed_proxy_ids.append(eid)
        return {"ok": True, "engagement_id": eid, "killed": True}

    async def fake_sandbox_kill(eid: str) -> Dict[str, object]:
        killed_sandbox_ids.append(eid)
        return {"ok": True, "engagement_id": eid, "killed_pids": [7771]}

    orchestrator.set_kill_proxy_callback(fake_proxy_kill)
    orchestrator.set_kill_sandbox_callback(fake_sandbox_kill)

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

    start = client.post(f"/api/v1/engagements/{eng_id}/start?auto_execute=false", headers=auth_headers)
    assert start.status_code == 200

    p = client.post(f"/api/v1/engagements/{eng_id}/pause", headers=auth_headers)
    assert p.status_code == 200 and p.json()["state"] == "PAUSED"

    r = client.post(f"/api/v1/engagements/{eng_id}/resume", headers=auth_headers)
    assert r.status_code == 200 and r.json()["state"] == "SCOPE_COMPILE"

    inj = client.post(
        f"/api/v1/engagements/{eng_id}/objective",
        headers=auth_headers,
        json={"objective": "Pivot immediately to GraphQL mutation authorization"},
    )
    assert inj.status_code == 200
    assert inj.json()["applied_to_live_run"] is True
    assert orchestrator.get_runtime(eng_id).active_objective == "Pivot immediately to GraphQL mutation authorization"

    kill = client.post(f"/api/v1/engagements/{eng_id}/kill", headers=auth_headers)
    assert kill.status_code == 200
    kdata = kill.json()
    assert kdata["state"] == "KILLED"
    assert eng_id in killed_proxy_ids
    assert eng_id in killed_sandbox_ids
    assert kdata["proxy_kill_result"]["killed"] is True
    assert kdata["sandbox_kill_result"]["killed_pids"] == [7771]

    resume_after_kill = client.post(f"/api/v1/engagements/{eng_id}/resume", headers=auth_headers)
    assert resume_after_kill.status_code == 400

    with client.websocket_connect(f"/ws/engagements/{eng_id}") as ws:
        received_types = set()
        for _ in range(3):
            evt = ws.receive_json()
            received_types.add(evt["type"])
        ws.send_text("ping")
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
