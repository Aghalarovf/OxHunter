from __future__ import annotations

from typing import Dict

import pytest
from fastapi.testclient import TestClient

from core.vault import EncryptedVault, VaultError


def test_aes_gcm_vault_roundtrip_and_tamper_detection() -> None:
    vault = EncryptedVault(master_key="super-secret-master-key-for-aes-gcm-test")
    secret = "sk-ant-api03-very-sensitive-key-9999"

    ct1 = vault.encrypt(secret, aad="org-1")
    ct2 = vault.encrypt(secret, aad="org-1")

    assert ct1.startswith("v1:aes256gcm:")
    assert ct1 != ct2  # Unique 96-bit random nonces
    assert secret not in ct1
    assert vault.decrypt(ct1, aad="org-1") == secret

    # Wrong AAD (cross-tenant decryption attempt) must fail
    with pytest.raises(VaultError):
        vault.decrypt(ct1, aad="org-2")

    # Tampered ciphertext must fail authentication tag check
    tampered = ct1[:-4] + ("AAAA" if not ct1.endswith("AAAA") else "BBBB")
    with pytest.raises(VaultError):
        vault.decrypt(tampered, aad="org-1")

    assert vault.mask_secret(secret) == "sk-a...9999"


def test_auth_register_login_me_and_bootstrap(client: TestClient) -> None:
    # Default bootstrapped dev admin should be able to log in immediately
    dev_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@oxhunter.local", "password": "OxHunter!2026"},
    )
    assert dev_login.status_code == 200
    assert dev_login.json()["organization"]["name"] == "OxHunter Labs"

    # Register a new tenant user
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "hunter@tenant1.test",
            "password": "Password!2026",
            "full_name": "Tenant One",
            "organization_name": "Tenant One Org",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]

    # Duplicate email returns 409
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "email": "hunter@tenant1.test",
            "password": "Password!2026",
            "full_name": "Dup",
        },
    )
    assert dup.status_code == 409

    # Wrong password returns 401
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "hunter@tenant1.test", "password": "WrongPassword"},
    )
    assert bad.status_code == 401

    # /me returns user + organization
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "hunter@tenant1.test"
    assert me.json()["organization"]["name"] == "Tenant One Org"

    # Invalid token rejected
    invalid = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not.a.jwt"})
    assert invalid.status_code == 401


def test_vault_api_and_multitenant_isolation(client: TestClient, auth_headers: Dict[str, str]) -> None:
    # Store BYOK LLM API key and authorized test account credential in Vault
    raw_key = "sk-ant-test-key-1234567890abcdef"
    create_resp = client.post(
        "/api/v1/vault/secrets",
        headers=auth_headers,
        json={
            "category": "llm_api_key",
            "provider": "anthropic",
            "name": "Anthropic Primary",
            "value": raw_key,
            "metadata": {"tier": "production"},
        },
    )
    assert create_resp.status_code == 201
    secret_data = create_resp.json()
    assert raw_key not in str(secret_data)
    assert secret_data["masked_preview"] == "sk-a...cdef"

    # Provider list reflects configured status
    prov = client.get("/api/v1/vault/providers", headers=auth_headers)
    assert prov.status_code == 200
    anth = next(p for p in prov.json()["providers"] if p["id"] == "anthropic")
    assert anth["configured"] is True

    # Register a second isolated organization and verify zero cross-tenant leakage
    reg2 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@other-org.test",
            "password": "OtherPassword!123",
            "full_name": "Bob Other",
            "organization_name": "Other Org",
        },
    )
    assert reg2.status_code == 201
    other_headers = {"Authorization": f"Bearer {reg2.json()['access_token']}"}

    other_secrets = client.get("/api/v1/vault/secrets", headers=other_headers)
    assert other_secrets.status_code == 200
    assert other_secrets.json() == []

    # Org 2 cannot delete Org 1's secret
    del_attempt = client.delete(
        f"/api/v1/vault/secrets/{secret_data['id']}",
        headers=other_headers,
    )
    assert del_attempt.status_code == 404

    # Org 1 can delete its own secret
    del_ok = client.delete(
        f"/api/v1/vault/secrets/{secret_data['id']}",
        headers=auth_headers,
    )
    assert del_ok.status_code == 204


def test_admin_sync_on_startup_updates_password_across_restart(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path
    from core.config import reset_settings_cache
    from core.db import db_manager
    from main import create_app

    db_file = tmp_path / "sync_admin.db"
    eng_dir = tmp_path / "engs"
    eng_dir.mkdir(parents=True, exist_ok=True)
    db_url = f"sqlite:///{db_file.as_posix()}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("ENGAGEMENTS_DIR", str(eng_dir))
    monkeypatch.setenv("DEV_BOOTSTRAP_ADMIN", "true")
    monkeypatch.setenv("ADMIN_SYNC_ON_STARTUP", "true")
    monkeypatch.setenv("DEV_ADMIN_EMAIL", "operator@oxhunter.local")
    monkeypatch.setenv("DEV_ADMIN_PASSWORD", "InitialPass!123")
    reset_settings_cache()
    db_manager.configure(db_url)

    # First boot: creates admin with InitialPass!123
    with TestClient(create_app()) as tc1:
        r1 = tc1.post(
            "/api/v1/auth/login",
            json={"email": "operator@oxhunter.local", "password": "InitialPass!123"},
        )
        assert r1.status_code == 200
        user_id_1 = r1.json()["user"]["id"]

    # Second boot (restart with changed DEV_ADMIN_PASSWORD and ADMIN_SYNC_ON_STARTUP=true)
    monkeypatch.setenv("DEV_ADMIN_PASSWORD", "RotatedPass!999")
    reset_settings_cache()
    db_manager.configure(db_url)

    with TestClient(create_app()) as tc2:
        old_attempt = tc2.post(
            "/api/v1/auth/login",
            json={"email": "operator@oxhunter.local", "password": "InitialPass!123"},
        )
        assert old_attempt.status_code == 401

        new_attempt = tc2.post(
            "/api/v1/auth/login",
            json={"email": "operator@oxhunter.local", "password": "RotatedPass!999"},
        )
        assert new_attempt.status_code == 200
        # Same user record updated in-place (zero DB wipe)
        assert new_attempt.json()["user"]["id"] == user_id_1

    # Third boot with ADMIN_SYNC_ON_STARTUP=false leaves existing password unchanged
    monkeypatch.setenv("ADMIN_SYNC_ON_STARTUP", "false")
    monkeypatch.setenv("DEV_ADMIN_PASSWORD", "ShouldNotApply!000")
    reset_settings_cache()
    db_manager.configure(db_url)

    with TestClient(create_app()) as tc3:
        still_works = tc3.post(
            "/api/v1/auth/login",
            json={"email": "operator@oxhunter.local", "password": "RotatedPass!999"},
        )
        assert still_works.status_code == 200
        ignored = tc3.post(
            "/api/v1/auth/login",
            json={"email": "operator@oxhunter.local", "password": "ShouldNotApply!000"},
        )
        assert ignored.status_code == 401


def test_alembic_upgrade_head_fresh_and_existing_db(tmp_path: "Path") -> None:
    import os
    import sqlite3
    import subprocess
    import sys
    from pathlib import Path

    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "alembic_test.db"
    env = dict(os.environ)
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

    # 1. Run alembic upgrade head on a fresh DB
    proc1 = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(api_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, f"Alembic failed: {proc1.stdout}\n{proc1.stderr}"

    conn = sqlite3.connect(str(db_file))
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    conn.close()
    assert {"organizations", "users", "engagements", "vault_secrets", "alembic_version"}.issubset(tables)

    # 2. Re-running alembic upgrade head on an already migrated DB is idempotent
    proc2 = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(api_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, f"Alembic re-run failed: {proc2.stdout}\n{proc2.stderr}"


def test_default_engagements_dir_handles_shallow_docker_and_monorepo_paths() -> None:
    from pathlib import PurePosixPath
    from core.config import _default_engagements_dir

    # Shallow Docker layout (/app/core/config.py has only 3 parents -> parents[3] would IndexError)
    docker_path = PurePosixPath("/app/core/config.py")
    assert _default_engagements_dir(docker_path).replace("\\", "/") == "/app/engagements"  # type: ignore[arg-type]

    # Ultra-shallow paths must never raise IndexError
    assert _default_engagements_dir(PurePosixPath("/core/config.py")).replace("\\", "/") == "/engagements"  # type: ignore[arg-type]
    assert _default_engagements_dir(PurePosixPath("/config.py")).replace("\\", "/") == "/engagements"  # type: ignore[arg-type]

    # Local monorepo layout resolves to repo root / engagements
    mono_path = PurePosixPath("/workspace/OxHunter/apps/api/core/config.py")
    assert _default_engagements_dir(mono_path).replace("\\", "/") == "/workspace/OxHunter/engagements"  # type: ignore[arg-type]


