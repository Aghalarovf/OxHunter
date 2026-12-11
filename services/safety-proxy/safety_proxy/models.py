"""Pydantic models for OxHunter Safety & Policy Gateway."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class CircuitBreakerConfig(BaseModel):
    enabled: bool = True
    failure_statuses: list[int] = Field(default_factory=lambda: [429, 502, 503, 504])
    consecutive_failure_threshold: int = Field(default=3, ge=1, le=50)
    latency_spike_multiplier: float = Field(default=3.0, gt=1.0, le=50.0)
    latency_spike_consecutive: int = Field(default=2, ge=1, le=20)
    min_baseline_samples: int = Field(default=3, ge=1, le=100)
    min_latency_ms_for_spike: float = Field(default=10.0, ge=0.0)
    cooldown_seconds: float = Field(default=30.0, gt=0.0, le=3600.0)


class EngagementPolicy(BaseModel):
    """Per-engagement guardrail policy enforced by the Safety Proxy."""

    in_scope_domains: list[str] = Field(default_factory=list)
    out_of_scope_domains: list[str] = Field(default_factory=list)
    in_scope_cidrs: list[str] = Field(default_factory=list)
    out_of_scope_paths: list[str] = Field(default_factory=list)
    allow_local_lab: bool = False

    # Identity Firewall (Anti-Brute-Force)
    authorized_test_accounts: list[str] = Field(default_factory=list)
    identity_firewall_enabled: bool = True
    auth_rate_limit_per_min: int = Field(default=8, ge=1, le=120)
    extra_auth_path_patterns: list[str] = Field(default_factory=list)

    # Anti-DoS / DDoS Governor
    max_rps: float = Field(default=8.0, gt=0.0, le=500.0)
    max_host_rps: float | None = Field(default=None, gt=0.0, le=500.0)
    burst_size: float | None = Field(default=None, ge=1.0, le=1000.0)
    max_concurrency: int = Field(default=10, ge=1, le=500)
    max_body_bytes: int = Field(default=2 * 1024 * 1024, ge=1, le=100 * 1024 * 1024)

    # Circuit Breaker
    circuit_breaker: CircuitBreakerConfig = Field(default_factory=CircuitBreakerConfig)

    # Upstream routing mode:
    # - "auto": use burp_upstream_url (policy or global BURP_UPSTREAM_URL) if set, else headless
    # - "burp": forward to burp_upstream_url (policy or global BURP_UPSTREAM_URL)
    # - "headless": always forward directly to target even if global BURP_UPSTREAM_URL is set
    upstream_mode: Literal["auto", "burp", "headless"] = "auto"
    burp_upstream_url: str | None = None

    # Optional per-engagement proxy authentication secret (Proxy-Authorization Basic password)
    proxy_token: str | None = None

    # Operational controls
    set_as_default: bool = True
    reactivate: bool = False

    @model_validator(mode="before")
    @classmethod
    def _normalize_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        normalized = dict(data)
        alias_map = {
            "in_scope": "in_scope_domains",
            "out_of_scope": "out_of_scope_domains",
            "rps_limit": "max_rps",
            "rate_limit_rps": "max_rps",
            "auth_rate_cap": "auth_rate_limit_per_min",
            "auth_max_rpm": "auth_rate_limit_per_min",
        }
        for alias, target in alias_map.items():
            if alias in normalized and target not in normalized:
                normalized[target] = normalized.pop(alias)
        return normalized

    def effective_host_rps(self) -> float:
        return self.max_host_rps if self.max_host_rps is not None else self.max_rps

    def effective_burst_size(self) -> float:
        if self.burst_size is not None:
            return self.burst_size
        return max(1.0, float(self.max_rps))


class GuardrailDecision(BaseModel):
    allowed: bool
    reason: str
    status_code: int = 200
    detail: str = ""
    retry_after: float | None = None
    signal: str | None = None
    detected_identities: list[str] = Field(default_factory=list)


class TrafficEntry(BaseModel):
    id: str
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    engagement_id: str
    method: str
    url: str
    host: str
    path: str
    status_code: int
    allowed: bool
    block_reason: str | None = None
    detail: str | None = None
    latency_ms: float = 0.0
    upstream_mode: str = "headless"
    request_bytes: int = 0
    response_bytes: int = 0
    detected_identities: list[str] = Field(default_factory=list)


class EngagementStats(BaseModel):
    engagement_id: str
    killed: bool
    killed_at: str | None = None
    upstream_mode: str
    burp_upstream_url: str | None = None
    allowed_count: int
    blocked_count: int
    total_count: int
    blocked_by_reason: dict[str, int]
    current_rps: float
    active_connections: int
    circuit_breaker: dict[str, Any]
    recent_traffic: list[TrafficEntry]
