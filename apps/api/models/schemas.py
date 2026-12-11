from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


# ---------- Auth ----------


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)
    full_name: str = Field(default="Operator", max_length=160)
    organization_name: Optional[str] = Field(default=None, max_length=160)


class LoginRequest(BaseModel):
    email: str
    password: str


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    slug: str
    plan_tier: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str
    email: str
    full_name: str
    role: str
    mfa_enabled: bool


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut
    organization: OrganizationOut


class MeResponse(BaseModel):
    user: UserOut
    organization: OrganizationOut


# ---------- Stage Config / LLM Matrix ----------


class StageConfigInput(BaseModel):
    stage_role: str
    provider: str = "anthropic"
    model_name: str = "claude-3-7-sonnet-latest"
    temperature: float = 0.2
    max_tokens: int = 4096
    budget_cap_usd: float = 5.0
    custom_objective: str = ""
    enabled: bool = True


class StageConfigOut(StageConfigInput):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str


class StageConfigBatchUpdate(BaseModel):
    stages: List[StageConfigInput]


# ---------- Engagements ----------


class EngagementCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    slug: Optional[str] = None
    platform: str = "custom"
    target_url: str = ""
    in_scope: List[str] = Field(default_factory=list)
    out_of_scope: List[str] = Field(default_factory=list)
    out_of_scope_paths: List[str] = Field(default_factory=list)
    authorized_test_accounts: List[str] = Field(default_factory=list)
    allow_local_lab: bool = False
    identity_firewall_enabled: bool = True
    rps_limit: float = 8.0
    auth_rate_cap_per_min: int = 8
    circuit_breaker_enabled: bool = True
    burp_mode: str = "headless_saas"
    burp_upstream_url: str = ""
    max_parallel_hunters: int = 3
    scan_depth: str = "standard"
    token_budget_usd: float = 25.0
    custom_objective: str = ""
    stage_configs: List[StageConfigInput] = Field(default_factory=list)


class EngagementUpdate(BaseModel):
    name: Optional[str] = None
    target_url: Optional[str] = None
    in_scope: Optional[List[str]] = None
    out_of_scope: Optional[List[str]] = None
    out_of_scope_paths: Optional[List[str]] = None
    authorized_test_accounts: Optional[List[str]] = None
    allow_local_lab: Optional[bool] = None
    identity_firewall_enabled: Optional[bool] = None
    rps_limit: Optional[float] = None
    auth_rate_cap_per_min: Optional[int] = None
    circuit_breaker_enabled: Optional[bool] = None
    burp_mode: Optional[str] = None
    burp_upstream_url: Optional[str] = None
    max_parallel_hunters: Optional[int] = None
    scan_depth: Optional[str] = None
    token_budget_usd: Optional[float] = None
    custom_objective: Optional[str] = None


class EngagementOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str
    name: str
    slug: str
    platform: str
    target_url: str
    status: str
    current_step: str
    in_scope: List[str]
    out_of_scope: List[str]
    out_of_scope_paths: List[str]
    authorized_test_accounts: List[str]
    allow_local_lab: bool
    identity_firewall_enabled: bool
    rps_limit: float
    auth_rate_cap_per_min: int
    circuit_breaker_enabled: bool
    burp_mode: str
    burp_upstream_url: str
    max_parallel_hunters: int
    token_budget_usd: float
    spent_usd: float
    total_tokens: int
    custom_objective: str
    workspace_path: str
    coverage_mapped: int
    coverage_deep: int
    coverage_unknown: int
    bounty_summary: str
    rules_summary: str
    created_at: datetime
    updated_at: datetime


class IngestRequest(BaseModel):
    name: Optional[str] = None
    slug: Optional[str] = None
    source_type: str = "auto"  # auto | hackerone | bugcrowd | intigriti | domains | har | openapi | graphql
    raw_content: str = ""
    domains: List[str] = Field(default_factory=list)
    har_data: Optional[Dict[str, Any]] = None
    openapi_spec: Optional[Dict[str, Any]] = None
    graphql_schema: Optional[str] = None
    authorized_test_accounts: List[str] = Field(default_factory=list)
    allow_local_lab: bool = False
    rps_limit: float = 8.0
    auth_rate_cap_per_min: int = 8
    burp_mode: str = "headless_saas"
    burp_upstream_url: str = ""
    max_parallel_hunters: int = 3
    scan_depth: str = "standard"
    token_budget_usd: float = 25.0
    custom_objective: str = ""
    stage_configs: List[StageConfigInput] = Field(default_factory=list)


class ObjectiveInjectRequest(BaseModel):
    objective: str = Field(..., min_length=1, max_length=4000)
    stage_role: Optional[str] = None  # None applies globally + active run


class StepSwitchRequest(BaseModel):
    step: str  # STEP_1 or STEP_2
    reason: str = "Manual operator step switch"


# ---------- Findings ----------


class FindingCreate(BaseModel):
    title: str
    vulnerability_class: str = "Access Control"
    cwe_id: str = "CWE-639"
    severity: str = "high"
    cvss_score: float = 7.5
    cvss_vector: str = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"
    status: str = "verified"
    critic_verdict: str = "SURVIVES"
    hunt_observation_id: str = ""
    replay_observation_id: str = ""
    endpoint: str = ""
    http_method: str = "GET"
    description: str = ""
    impact: str = ""
    remediation: str = ""
    reproduction_steps: List[str] = Field(default_factory=list)
    actor_a_request: Dict[str, Any] = Field(default_factory=dict)
    actor_a_response: Dict[str, Any] = Field(default_factory=dict)
    actor_b_request: Dict[str, Any] = Field(default_factory=dict)
    actor_b_response: Dict[str, Any] = Field(default_factory=dict)
    evidence_metadata: Dict[str, Any] = Field(default_factory=dict)


class FindingOut(FindingCreate):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str
    run_id: Optional[str] = None
    created_at: datetime


# ---------- OxBurp Ingest ----------


class OxBurpIngestRequest(BaseModel):
    entries: List[Dict[str, Any]] = Field(default_factory=list)
    jsonl_text: Optional[str] = None
    js_files: List[Dict[str, Any]] = Field(default_factory=list)


# ---------- Dual-Actor Session Sync ----------


class SessionSyncPayload(BaseModel):
    actor: str = "a"
    url: str = ""
    domain: str = ""
    cookies: str = ""
    cookie_count: int = 0
    bearer: str = ""
    csrf: str = ""
    headers: Dict[str, Any] = Field(default_factory=dict)
    source: str = "verumx8-extension"
    timestamp: Optional[str] = None
    engagement_id: Optional[str] = None
    ttl_seconds: int = 3600


class SessionStateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: Optional[str]
    actor: str
    actor_label: str
    domain: str
    url: str
    cookie_count: int
    has_bearer: bool
    has_csrf: bool
    source: str
    health_status: str
    ttl_seconds: int
    last_synced_at: datetime


# ---------- Vault ----------


class VaultSecretCreate(BaseModel):
    category: str = "llm_api_key"  # llm_api_key | test_account | proxy_token | custom
    provider: str = "anthropic"
    name: str
    value: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class VaultSecretOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    category: str
    provider: str
    name: str
    masked_preview: str
    metadata_json: Dict[str, Any]
    updated_at: datetime


class VaultProviderModelUpdate(BaseModel):
    model: str = Field(..., min_length=1, max_length=200)


class OrchestratorThreadCreate(BaseModel):
    title: Optional[str] = Field(default=None, max_length=160)
    engagement_id: Optional[str] = None
    stage_role: str = "coordinator"


class OrchestratorThreadRename(BaseModel):
    title: str = Field(..., min_length=1, max_length=160)


class OrchestratorChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    thread_id: Optional[str] = None
    engagement_id: Optional[str] = None
    stage_role: str = "coordinator"
    provider: Optional[str] = None
    model_name: Optional[str] = None
    inject_as_objective: bool = True


# ---------- Settings ----------


class BridgeSettingsUpdate(BaseModel):
    burp_upstream_url: Optional[str] = None
    oxburp_watch_path: Optional[str] = None
