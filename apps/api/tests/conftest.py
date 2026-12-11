from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Dict, Generator

import pytest
from fastapi.testclient import TestClient

API_ROOT = Path(__file__).resolve().parents[1]
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[Path, None, None]:
    eng_dir = tmp_path / "engagements"
    eng_dir.mkdir(parents=True, exist_ok=True)
    db_file = tmp_path / "test_oxhunter.db"

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("ENGAGEMENTS_DIR", str(eng_dir))
    monkeypatch.setenv("JWT_SECRET_KEY", "test-jwt-secret-key-at-least-32-bytes-long")
    monkeypatch.setenv("VAULT_MASTER_KEY", "test-vault-master-key-at-least-32-bytes")
    monkeypatch.setenv("BOOTSTRAP_DEV_USER", "true")
    monkeypatch.setenv("SAFETY_PROXY_CONTROL_URL", "http://127.0.0.1:19999")
    monkeypatch.setenv("SANDBOX_EXECUTOR_URL", "http://127.0.0.1:19998")
    monkeypatch.setenv("SANDBOX_EXEC_TOKEN", "test-sandbox-token")

    # Clear any host LLM keys so fail-closed tests are deterministic
    for env_var in (
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
    ):
        monkeypatch.delenv(env_var, raising=False)

    from core.config import reset_settings_cache
    from core.db import db_manager
    from integrations.sandbox_client import sandbox_client
    from integrations.verumx_sync import verumx_syncer
    from llm.router import llm_router
    from orchestrator.events import event_bus
    from orchestrator.state_machine import orchestrator

    reset_settings_cache()
    db_manager.configure(f"sqlite:///{db_file.as_posix()}")
    verumx_syncer._base_dir = eng_dir
    event_bus.clear_history()
    orchestrator._runtimes.clear()
    llm_router.set_transport(None)
    sandbox_client.set_transport(None)
    orchestrator.set_kill_proxy_callback(None)
    orchestrator.set_kill_sandbox_callback(None)

    asyncio.run(db_manager.init_models())
    yield eng_dir

    llm_router.set_transport(None)
    sandbox_client.set_transport(None)
    orchestrator.set_kill_proxy_callback(None)
    orchestrator.set_kill_sandbox_callback(None)


@pytest.fixture()
def client(test_env: Path) -> Generator[TestClient, None, None]:
    from main import create_app

    app = create_app()
    with TestClient(app) as tc:
        yield tc


@pytest.fixture()
def auth_headers(client: TestClient) -> Dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "operator@acme-sec.test",
            "password": "StrongPassword!123",
            "full_name": "Alice Operator",
            "organization_name": "Acme Security",
        },
    )
    assert resp.status_code == 201, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
