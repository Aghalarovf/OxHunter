from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_engagements_dir(config_file: Optional[Path] = None) -> str:
    """Resolve default engagements directory safely in both monorepo and shallow Docker (/app) layouts."""
    path = (config_file if config_file is not None else Path(__file__).resolve())
    parents = path.parents
    if len(parents) >= 4 and parents[1].name == "api" and parents[2].name == "apps":
        return str(parents[3] / "engagements")
    if len(parents) >= 2:
        return str(parents[1] / "engagements")
    return str(path.parent / "engagements")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "OxHunter Control Plane"
    app_version: str = "1.0.0"
    environment: str = Field(default="development", alias="ENVIRONMENT")

    # Database & Cache
    database_url: str = Field(
        default="sqlite+aiosqlite:///./oxhunter_dev.db",
        alias="DATABASE_URL",
    )
    redis_url: str = Field(default="redis://redis:6379/0", alias="REDIS_URL")

    # Auth / JWT
    jwt_secret_key: str = Field(
        default="oxhunter-dev-jwt-secret-change-in-production-32bytes",
        alias="JWT_SECRET_KEY",
    )
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=60 * 24, alias="JWT_EXPIRE_MINUTES")

    # Vault master key (32+ chars; derived via SHA-256 to 256-bit AES key)
    vault_master_key: str = Field(
        default="oxhunter-dev-vault-master-key-rotate-in-prod",
        alias="VAULT_MASTER_KEY",
    )

    # Dev bootstrap user
    bootstrap_dev_user: bool = Field(
        default=True,
        validation_alias=AliasChoices("BOOTSTRAP_DEV_USER", "DEV_BOOTSTRAP_ADMIN"),
    )
    admin_sync_on_startup: bool = Field(
        default=True,
        validation_alias=AliasChoices("ADMIN_SYNC_ON_STARTUP",),
    )
    dev_admin_email: str = Field(default="admin@oxhunter.local", alias="DEV_ADMIN_EMAIL")
    dev_admin_password: str = Field(default="OxHunter!2026", alias="DEV_ADMIN_PASSWORD")
    dev_org_name: str = Field(default="OxHunter Labs", alias="DEV_ORG_NAME")

    # CORS
    cors_origins_raw: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        alias="CORS_ORIGINS",
    )

    # Integrations & Paths
    engagements_dir: str = Field(
        default_factory=_default_engagements_dir,
        alias="ENGAGEMENTS_DIR",
    )
    safety_proxy_url: str = Field(
        default="http://safety-proxy:8889",
        alias="SAFETY_PROXY_CONTROL_URL",
    )
    safety_proxy_http_url: str = Field(
        default="http://safety-proxy:8888",
        validation_alias=AliasChoices("SAFETY_PROXY_HTTP_URL", "SAFETY_PROXY_URL"),
    )
    burp_upstream_url: str = Field(default="", alias="BURP_UPSTREAM_URL")
    oxburp_watch_path: str = Field(
        default="",
        validation_alias=AliasChoices("OXBURP_WATCH_PATH", "OXBURP_LIVE_DIR"),
    )
    sandbox_executor_url: str = Field(
        default="http://verumx-runner:9000",
        alias="SANDBOX_EXECUTOR_URL",
    )
    sandbox_exec_token: str = Field(
        default="",
        alias="SANDBOX_EXEC_TOKEN",
    )

    # Orchestrator defaults
    default_max_parallel_hunters: int = 3
    default_token_budget_usd: float = 25.0
    default_rps_limit: float = 8.0
    default_auth_rate_cap_per_min: int = 8

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]

    @property
    def engagements_path(self) -> Path:
        p = Path(self.engagements_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
