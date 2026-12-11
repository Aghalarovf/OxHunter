"""Core Policy & Telemetry Engine coordinating all Safety Proxy guardrails."""
from __future__ import annotations

import asyncio
import base64
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from .circuit_breaker import CircuitBreakerManager
from .config import ProxyConfig
from .identity_firewall import IdentityFirewall
from .models import (
    CircuitBreakerConfig,
    EngagementPolicy,
    EngagementStats,
    GuardrailDecision,
    TrafficEntry,
)
from .rate_limiter import RateLimiterGovernor
from .scope import ScopeEngine


@dataclass
class EngagementRuntime:
    engagement_id: str
    policy: EngagementPolicy | None = None
    killed: bool = False
    killed_at: str | None = None
    allowed_count: int = 0
    blocked_count: int = 0
    blocked_by_reason: dict[str, int] = field(default_factory=dict)
    traffic_log: deque[TrafficEntry] = field(default_factory=lambda: deque(maxlen=1000))
    active_writers: set[asyncio.StreamWriter] = field(default_factory=set)

    def record_blocked(self, reason: str) -> None:
        self.blocked_count += 1
        self.blocked_by_reason[reason] = self.blocked_by_reason.get(reason, 0) + 1

    def record_allowed(self) -> None:
        self.allowed_count += 1


class SafetyGatewayEngine:
    """Central state & decision engine shared by Proxy Engine (8888) and Control API (8889)."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config or ProxyConfig.from_env()
        self.scope = ScopeEngine(dns_check_enabled=self.config.dns_check_enabled)
        self.identity_firewall = IdentityFirewall(clock=clock)
        self.rate_limiter = RateLimiterGovernor(clock=clock)
        self.circuit_breaker = CircuitBreakerManager(clock=clock)
        self._engagements: dict[str, EngagementRuntime] = {}
        self._default_engagement_id: str | None = self.config.default_engagement_id

    @property
    def default_engagement_id(self) -> str | None:
        return self._default_engagement_id

    def _get_or_create_runtime(self, engagement_id: str) -> EngagementRuntime:
        rt = self._engagements.get(engagement_id)
        if rt is None:
            rt = EngagementRuntime(
                engagement_id=engagement_id,
                traffic_log=deque(maxlen=self.config.traffic_log_max_entries),
            )
            self._engagements[engagement_id] = rt
        return rt

    def put_policy(
        self, engagement_id: str, policy: EngagementPolicy
    ) -> EngagementRuntime:
        rt = self._get_or_create_runtime(engagement_id)
        # Apply global env defaults for fields not explicitly set by the caller
        env_overrides: dict[str, Any] = {}
        if "max_rps" not in policy.model_fields_set:
            env_overrides["max_rps"] = self.config.default_rps_limit
        if "auth_rate_limit_per_min" not in policy.model_fields_set:
            env_overrides["auth_rate_limit_per_min"] = self.config.default_auth_rate_per_min
        if "max_concurrency" not in policy.model_fields_set:
            env_overrides["max_concurrency"] = self.config.max_concurrent_connections
        if "max_body_bytes" not in policy.model_fields_set:
            env_overrides["max_body_bytes"] = self.config.max_request_body_bytes
        if "allow_local_lab" not in policy.model_fields_set:
            env_overrides["allow_local_lab"] = self.config.allow_local_lab
        if env_overrides:
            policy = policy.model_copy(update=env_overrides)

        rt.policy = policy
        if policy.reactivate and rt.killed:
            rt.killed = False
            rt.killed_at = None
        self.rate_limiter.sync_policy(engagement_id, policy)
        if policy.set_as_default or self._default_engagement_id is None:
            self._default_engagement_id = engagement_id
        return rt

    def get_runtime(self, engagement_id: str) -> EngagementRuntime | None:
        return self._engagements.get(engagement_id)

    def list_policies(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for eid, rt in self._engagements.items():
            mode, burp_url = self.resolve_upstream(rt.policy)
            result[eid] = {
                "engagement_id": eid,
                "killed": rt.killed,
                "killed_at": rt.killed_at,
                "upstream_mode": mode,
                "burp_upstream_url": burp_url,
                "policy": rt.policy.model_dump() if rt.policy else None,
            }
        return result

    def kill_engagement(self, engagement_id: str) -> dict[str, Any]:
        """Immediately revoke access, mark killed, and close any active tunnels."""
        rt = self._get_or_create_runtime(engagement_id)
        rt.killed = True
        rt.killed_at = datetime.now(timezone.utc).isoformat()
        if rt.policy is not None:
            # Revoke proxy token immediately
            rt.policy.proxy_token = None

        terminated = 0
        for writer in list(rt.active_writers):
            try:
                writer.close()
                terminated += 1
            except Exception:
                pass
        rt.active_writers.clear()
        return {
            "status": "killed",
            "engagement_id": engagement_id,
            "killed": True,
            "killed_at": rt.killed_at,
            "terminated_connections": terminated,
        }

    def register_writer(
        self, engagement_id: str, writer: asyncio.StreamWriter
    ) -> None:
        rt = self._engagements.get(engagement_id)
        if rt is not None:
            rt.active_writers.add(writer)

    def unregister_writer(
        self, engagement_id: str, writer: asyncio.StreamWriter
    ) -> None:
        rt = self._engagements.get(engagement_id)
        if rt is not None:
            rt.active_writers.discard(writer)

    def resolve_upstream(
        self, policy: EngagementPolicy | None
    ) -> tuple[str, str | None]:
        """Determine effective upstream mode ('burp' or 'headless') and Burp URL."""
        if policy is not None:
            if policy.upstream_mode == "headless":
                return "headless", None
            burp_url = (policy.burp_upstream_url or "").strip() or self.config.burp_upstream_url
            if burp_url:
                return "burp", burp_url
            return "headless", None
        if self.config.burp_upstream_url:
            return "burp", self.config.burp_upstream_url
        return "headless", None

    def extract_engagement_from_headers(
        self, headers: dict[str, str]
    ) -> tuple[str | None, str | None]:
        """Extract (engagement_id, proxy_token) from X-OxHunter-Engagement or Proxy-Authorization."""
        lower = {k.lower(): v for k, v in headers.items()}
        supplied_token: str | None = None

        proxy_auth = lower.get("proxy-authorization", "")
        auth_eid: str | None = None
        if proxy_auth.lower().startswith("basic "):
            try:
                raw = base64.b64decode(proxy_auth.split(" ", 1)[1].strip()).decode(
                    "utf-8", errors="ignore"
                )
                if ":" in raw:
                    user, pwd = raw.split(":", 1)
                    auth_eid = user.strip() or None
                    supplied_token = pwd or None
                elif raw.strip():
                    auth_eid = raw.strip()
            except Exception:
                pass

        header_eid = (lower.get("x-oxhunter-engagement") or "").strip() or None
        if header_eid:
            return header_eid, supplied_token
        if auth_eid:
            return auth_eid, supplied_token

        if self._default_engagement_id and self._default_engagement_id in self._engagements:
            return self._default_engagement_id, supplied_token
        if len(self._engagements) == 1:
            only_id = next(iter(self._engagements))
            return only_id, supplied_token
        return None, supplied_token

    def get_max_body_bytes(self, engagement_id: str | None) -> int:
        if engagement_id and engagement_id in self._engagements:
            pol = self._engagements[engagement_id].policy
            if pol is not None:
                return pol.max_body_bytes
        return self.config.max_request_body_bytes

    def _check_engagement_access(
        self,
        engagement_id: str | None,
        supplied_token: str | None,
    ) -> tuple[GuardrailDecision | None, EngagementRuntime | None]:
        if not engagement_id:
            if self.config.fail_closed_without_policy:
                return (
                    GuardrailDecision(
                        allowed=False,
                        reason="no-active-policy",
                        status_code=403,
                        detail="No active engagement policy loaded; Safety Proxy fails closed.",
                    ),
                    None,
                )
            return None, None

        rt = self._engagements.get(engagement_id)
        if rt is None:
            return (
                GuardrailDecision(
                    allowed=False,
                    reason="no-active-policy",
                    status_code=403,
                    detail=f"Engagement '{engagement_id}' has no registered policy.",
                ),
                None,
            )

        if rt.killed:
            return (
                GuardrailDecision(
                    allowed=False,
                    reason="engagement-killed",
                    status_code=403,
                    detail=(
                        f"Engagement '{engagement_id}' was terminated via Emergency Kill-Switch."
                    ),
                ),
                rt,
            )

        if rt.policy is None:
            return (
                GuardrailDecision(
                    allowed=False,
                    reason="no-active-policy",
                    status_code=403,
                    detail=f"Engagement '{engagement_id}' has no active policy.",
                ),
                rt,
            )

        if rt.policy.proxy_token and supplied_token != rt.policy.proxy_token:
            return (
                GuardrailDecision(
                    allowed=False,
                    reason="invalid-proxy-token",
                    status_code=407,
                    detail="Proxy authentication token mismatch or revoked.",
                ),
                rt,
            )

        return None, rt

    async def evaluate_http_request(
        self,
        engagement_id: str | None,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes = b"",
        supplied_token: str | None = None,
        body_exceeded: bool = False,
        actual_body_size: int | None = None,
    ) -> tuple[GuardrailDecision, EngagementRuntime | None, bool]:
        """Run full guardrail pipeline for an HTTP request.

        Returns (decision, runtime, concurrency_acquired).
        If concurrency_acquired is True, caller MUST call release_concurrency(engagement_id).
        """
        err, rt = self._check_engagement_access(engagement_id, supplied_token)
        if err is not None:
            return err, rt, False

        assert rt is not None and rt.policy is not None
        policy = rt.policy
        eid = rt.engagement_id

        # 1. Scope Engine (domain, CIDR, internal/metadata IP, out-of-scope path, collection DELETE)
        scope_dec = await self.scope.evaluate(policy, url, method=method)
        if not scope_dec.allowed:
            return scope_dec, rt, False

        # 2. Request Body Size Limit
        body_len = actual_body_size if actual_body_size is not None else len(body)
        if body_exceeded:
            return (
                GuardrailDecision(
                    allowed=False,
                    reason="request-body-too-large",
                    status_code=413,
                    detail=(
                        f"Request body exceeds max_body_bytes ({policy.max_body_bytes} bytes)."
                    ),
                ),
                rt,
                False,
            )
        size_dec = self.rate_limiter.check_body_size(policy, body_len)
        if not size_dec.allowed:
            return size_dec, rt, False

        # 3. Identity Firewall (Anti-Brute-Force + Auth Rate Cap)
        id_dec = self.identity_firewall.evaluate(
            engagement_id=eid,
            policy=policy,
            method=method,
            url=url,
            headers=headers,
            body=body,
        )
        if not id_dec.allowed:
            return id_dec, rt, False

        parsed = urlparse(url if "://" in url else f"http://{url}")
        host = (parsed.hostname or "").lower()

        # 4. Circuit Breaker
        cb_dec = self.circuit_breaker.check_request(eid, host, policy.circuit_breaker)
        if not cb_dec.allowed:
            cb_dec.detected_identities = id_dec.detected_identities
            return cb_dec, rt, False

        # 5. Anti-DoS Token-Bucket Rate Limiter (Global + Per-Host)
        rate_dec = self.rate_limiter.check_rate_limit(eid, host, policy)
        if not rate_dec.allowed:
            rate_dec.detected_identities = id_dec.detected_identities
            return rate_dec, rt, False

        # 6. Max Concurrent Connections
        conc_dec = self.rate_limiter.acquire_concurrency(eid, policy)
        if not conc_dec.allowed:
            conc_dec.detected_identities = id_dec.detected_identities
            return conc_dec, rt, False

        return (
            GuardrailDecision(
                allowed=True,
                reason="allowed",
                status_code=200,
                detected_identities=id_dec.detected_identities,
            ),
            rt,
            True,
        )

    async def evaluate_connect_request(
        self,
        engagement_id: str | None,
        target_host: str,
        target_port: int,
        supplied_token: str | None = None,
    ) -> tuple[GuardrailDecision, EngagementRuntime | None, bool]:
        """Run guardrail pipeline for HTTPS CONNECT tunnel establishment."""
        err, rt = self._check_engagement_access(engagement_id, supplied_token)
        if err is not None:
            return err, rt, False

        assert rt is not None and rt.policy is not None
        policy = rt.policy
        eid = rt.engagement_id

        host_fmt = f"[{target_host}]" if ":" in target_host and not target_host.startswith("[") else target_host
        url = f"https://{host_fmt}:{target_port}/"

        scope_dec = await self.scope.evaluate(policy, url, method="CONNECT")
        if not scope_dec.allowed:
            return scope_dec, rt, False

        host = target_host.lower().strip("[]")
        cb_dec = self.circuit_breaker.check_request(eid, host, policy.circuit_breaker)
        if not cb_dec.allowed:
            return cb_dec, rt, False

        rate_dec = self.rate_limiter.check_rate_limit(eid, host, policy)
        if not rate_dec.allowed:
            return rate_dec, rt, False

        conc_dec = self.rate_limiter.acquire_concurrency(eid, policy)
        if not conc_dec.allowed:
            return conc_dec, rt, False

        return (
            GuardrailDecision(allowed=True, reason="allowed", status_code=200),
            rt,
            True,
        )

    def release_concurrency(self, engagement_id: str) -> None:
        self.rate_limiter.release_concurrency(engagement_id)

    def record_upstream_response(
        self,
        rt: EngagementRuntime,
        host: str,
        status_code: int,
        latency_ms: float,
    ) -> str:
        if rt.policy is None:
            return "closed"
        return self.circuit_breaker.record_response(
            rt.engagement_id,
            host,
            status_code,
            latency_ms,
            rt.policy.circuit_breaker,
        )

    def record_upstream_error(self, rt: EngagementRuntime, host: str) -> str:
        if rt.policy is None:
            return "closed"
        return self.circuit_breaker.record_network_error(
            rt.engagement_id, host, rt.policy.circuit_breaker
        )

    def log_traffic(
        self,
        rt: EngagementRuntime | None,
        *,
        engagement_id: str,
        method: str,
        url: str,
        host: str,
        path: str,
        status_code: int,
        allowed: bool,
        block_reason: str | None = None,
        detail: str | None = None,
        latency_ms: float = 0.0,
        upstream_mode: str = "headless",
        request_bytes: int = 0,
        response_bytes: int = 0,
        detected_identities: list[str] | None = None,
    ) -> TrafficEntry:
        entry = TrafficEntry(
            id=uuid.uuid4().hex[:12],
            engagement_id=engagement_id,
            method=method.upper(),
            url=url,
            host=host,
            path=path,
            status_code=status_code,
            allowed=allowed,
            block_reason=block_reason,
            detail=detail,
            latency_ms=round(latency_ms, 2),
            upstream_mode=upstream_mode,
            request_bytes=request_bytes,
            response_bytes=response_bytes,
            detected_identities=detected_identities or [],
        )
        if rt is not None:
            if allowed:
                rt.record_allowed()
            else:
                rt.record_blocked(block_reason or "blocked")
            rt.traffic_log.append(entry)
        return entry

    def get_stats(
        self, engagement_id: str, recent_limit: int = 20
    ) -> EngagementStats | None:
        rt = self._engagements.get(engagement_id)
        if rt is None:
            return None
        mode, burp_url = self.resolve_upstream(rt.policy)
        cb_cfg = rt.policy.circuit_breaker if rt.policy else CircuitBreakerConfig()
        recent = list(rt.traffic_log)[-recent_limit:]
        return EngagementStats(
            engagement_id=engagement_id,
            killed=rt.killed,
            killed_at=rt.killed_at,
            upstream_mode=mode,
            burp_upstream_url=burp_url,
            allowed_count=rt.allowed_count,
            blocked_count=rt.blocked_count,
            total_count=rt.allowed_count + rt.blocked_count,
            blocked_by_reason=dict(rt.blocked_by_reason),
            current_rps=self.rate_limiter.current_rps(engagement_id),
            active_connections=self.rate_limiter.active_connections(engagement_id),
            circuit_breaker=self.circuit_breaker.snapshot(engagement_id, cb_cfg),
            recent_traffic=recent,
        )

    def get_traffic(
        self,
        engagement_id: str,
        limit: int = 100,
        blocked_only: bool = False,
    ) -> list[TrafficEntry] | None:
        rt = self._engagements.get(engagement_id)
        if rt is None:
            return None
        entries = list(rt.traffic_log)
        if blocked_only:
            entries = [e for e in entries if not e.allowed]
        if limit > 0:
            entries = entries[-limit:]
        return entries

    def health_summary(self) -> dict[str, Any]:
        mode, burp_url = self.resolve_upstream(None)
        active = sum(1 for rt in self._engagements.values() if not rt.killed)
        killed = sum(1 for rt in self._engagements.values() if rt.killed)
        return {
            "status": "ok",
            "service": "oxhunter-safety-proxy",
            "proxy_port": self.config.proxy_port,
            "control_port": self.config.control_port,
            "upstream_mode": mode,
            "burp_upstream_url": burp_url,
            "default_engagement_id": self._default_engagement_id,
            "active_engagements": active,
            "killed_engagements": killed,
        }
