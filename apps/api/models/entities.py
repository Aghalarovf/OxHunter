from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from core.db import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    plan_tier: Mapped[str] = mapped_column(String(32), default="pro", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    users: Mapped[List["User"]] = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    engagements: Mapped[List["Engagement"]] = relationship(
        "Engagement", back_populates="organization", cascade="all, delete-orphan"
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False, default="Operator")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship("Organization", back_populates="users")


class Engagement(Base):
    __tablename__ = "engagements"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    platform: Mapped[str] = mapped_column(String(40), default="custom", nullable=False)
    target_url: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="READY", index=True, nullable=False)
    current_step: Mapped[str] = mapped_column(String(20), default="STEP_1", nullable=False)

    # Scope & Hardened Guardrails
    in_scope: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    out_of_scope: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    out_of_scope_paths: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    authorized_test_accounts: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    allow_local_lab: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    identity_firewall_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    rps_limit: Mapped[float] = mapped_column(Float, default=8.0, nullable=False)
    auth_rate_cap_per_min: Mapped[int] = mapped_column(Integer, default=8, nullable=False)
    circuit_breaker_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Burp / OxBurp mode
    burp_mode: Mapped[str] = mapped_column(String(32), default="headless_saas", nullable=False)
    burp_upstream_url: Mapped[str] = mapped_column(String(300), default="", nullable=False)

    # Orchestration controls
    max_parallel_hunters: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    token_budget_usd: Mapped[float] = mapped_column(Float, default=25.0, nullable=False)
    spent_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    custom_objective: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # VerumX8 runtime sync metadata
    workspace_path: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    coverage_mapped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    coverage_deep: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    coverage_unknown: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bounty_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    rules_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    js_files: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    organization: Mapped["Organization"] = relationship("Organization", back_populates="engagements")
    stage_configs: Mapped[List["StageConfig"]] = relationship(
        "StageConfig", back_populates="engagement", cascade="all, delete-orphan"
    )
    runs: Mapped[List["Run"]] = relationship("Run", back_populates="engagement", cascade="all, delete-orphan")
    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="engagement", cascade="all, delete-orphan"
    )


class StageConfig(Base):
    __tablename__ = "stage_configs"
    __table_args__ = (UniqueConstraint("engagement_id", "stage_role", name="uq_engagement_stage_role"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="CASCADE"), index=True, nullable=False
    )
    stage_role: Mapped[str] = mapped_column(String(40), nullable=False)
    provider: Mapped[str] = mapped_column(String(40), default="anthropic", nullable=False)
    model_name: Mapped[str] = mapped_column(String(120), default="claude-3-7-sonnet-latest", nullable=False)
    temperature: Mapped[float] = mapped_column(Float, default=0.2, nullable=False)
    max_tokens: Mapped[int] = mapped_column(Integer, default=4096, nullable=False)
    budget_cap_usd: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    custom_objective: Mapped[str] = mapped_column(Text, default="", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    engagement: Mapped["Engagement"] = relationship("Engagement", back_populates="stage_configs")


class Run(Base):
    __tablename__ = "runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="CASCADE"), index=True, nullable=False
    )
    state: Mapped[str] = mapped_column(String(40), default="SCOPE_COMPILE", index=True, nullable=False)
    step_mode: Mapped[str] = mapped_column(String(20), default="STEP_1", nullable=False)
    max_parallel_hunters: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    active_objective: Mapped[str] = mapped_column(Text, default="", nullable=False)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    current_rps: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    engagement: Mapped["Engagement"] = relationship("Engagement", back_populates="runs")
    wave_jobs: Mapped[List["WaveJob"]] = relationship(
        "WaveJob", back_populates="run", cascade="all, delete-orphan"
    )


class WaveJob(Base):
    __tablename__ = "wave_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="CASCADE"), index=True, nullable=False
    )
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    wave_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    worker_name: Mapped[str] = mapped_column(String(80), nullable=False)
    stage_role: Mapped[str] = mapped_column(String(40), default="wave_hunter", nullable=False)
    target_path: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    hunt_kind: Mapped[str] = mapped_column(String(80), default="identity-four", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="QUEUED", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    provider: Mapped[str] = mapped_column(String(40), default="anthropic", nullable=False)
    model_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    result_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    run: Mapped["Run"] = relationship("Run", back_populates="wave_jobs")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="CASCADE"), index=True, nullable=False
    )
    run_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("runs.id", ondelete="SET NULL"), index=True, nullable=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    vulnerability_class: Mapped[str] = mapped_column(String(100), default="Access Control", nullable=False)
    cwe_id: Mapped[str] = mapped_column(String(32), default="CWE-639", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True, nullable=False)
    cvss_score: Mapped[float] = mapped_column(Float, default=6.5, nullable=False)
    cvss_vector: Mapped[str] = mapped_column(
        String(120), default="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), default="hypothesis", index=True, nullable=False)
    critic_verdict: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    hunt_observation_id: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    replay_observation_id: Mapped[str] = mapped_column(String(80), default="", nullable=False)

    endpoint: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), default="GET", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reproduction_steps: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)

    actor_a_request: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    actor_a_response: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    actor_b_request: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    actor_b_response: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    evidence_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    engagement: Mapped["Engagement"] = relationship("Engagement", back_populates="findings")


class TrafficEvent(Base):
    __tablename__ = "traffic_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source: Mapped[str] = mapped_column(String(40), default="oxburp", nullable=False)
    request_id: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    method: Mapped[str] = mapped_column(String(16), default="GET", nullable=False)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    host: Mapped[str] = mapped_column(String(255), default="", index=True, nullable=False)
    path: Mapped[str] = mapped_column(String(500), default="/", nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    content_type: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    elapsed_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    blocked: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    block_reason: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    request_headers: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    request_body_preview: Mapped[str] = mapped_column(Text, default="", nullable=False)
    response_headers: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    response_body_preview: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="SET NULL"), index=True, nullable=True
    )
    user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="info", nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class VaultSecret(Base):
    __tablename__ = "vault_secrets"
    __table_args__ = (UniqueConstraint("organization_id", "category", "name", name="uq_org_secret_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    category: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(40), default="custom", nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    masked_preview: Mapped[str] = mapped_column(String(64), default="****", nullable=False)
    metadata_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )


class SessionState(Base):
    __tablename__ = "session_states"
    __table_args__ = (
        UniqueConstraint("organization_id", "engagement_id", "actor", "domain", name="uq_session_actor_domain"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    engagement_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="CASCADE"), index=True, nullable=True
    )
    actor: Mapped[str] = mapped_column(String(32), nullable=False)  # actor_a (Alice) / actor_b (Bob)
    actor_label: Mapped[str] = mapped_column(String(64), default="Actor A (Alice)", nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    url: Mapped[str] = mapped_column(String(1000), default="", nullable=False)
    cookies_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    bearer_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    csrf_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    headers_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    cookie_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    has_bearer: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_csrf: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String(80), default="verumx8-extension", nullable=False)
    health_status: Mapped[str] = mapped_column(String(32), default="alive", nullable=False)
    ttl_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    last_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
