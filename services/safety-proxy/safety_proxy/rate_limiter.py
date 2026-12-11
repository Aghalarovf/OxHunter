"""Anti-DoS / DDoS Governor: Token-bucket rate limiter, concurrency cap, body size guard."""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

from .models import EngagementPolicy, GuardrailDecision


@dataclass
class TokenBucket:
    rate: float  # tokens per second
    capacity: float  # max burst tokens
    tokens: float
    last_refill: float

    def configure(self, rate: float, capacity: float, now: float) -> None:
        self._refill(now)
        self.rate = rate
        self.capacity = capacity
        if self.tokens > capacity:
            self.tokens = capacity

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self.last_refill)
        if elapsed > 0.0:
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill = now

    def can_consume(self, now: float, amount: float = 1.0) -> tuple[bool, float]:
        self._refill(now)
        if self.tokens >= amount:
            return True, 0.0
        deficit = amount - self.tokens
        retry_after = deficit / self.rate if self.rate > 0 else 1.0
        return False, retry_after

    def consume(self, now: float, amount: float = 1.0) -> None:
        self._refill(now)
        self.tokens = max(0.0, self.tokens - amount)


class RateLimiterGovernor:
    """Enforces global + per-host token-bucket RPS, max concurrency, and max body size."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._global_buckets: dict[str, TokenBucket] = {}
        self._host_buckets: dict[tuple[str, str], TokenBucket] = {}
        self._active_connections: dict[str, int] = {}
        # Recent allowed timestamps (5s sliding window) for live current_rps telemetry
        self._recent_hits: dict[str, deque[float]] = {}

    def sync_policy(self, engagement_id: str, policy: EngagementPolicy) -> None:
        now = self._clock()
        burst = policy.effective_burst_size()
        if engagement_id in self._global_buckets:
            self._global_buckets[engagement_id].configure(policy.max_rps, burst, now)
        else:
            self._global_buckets[engagement_id] = TokenBucket(
                rate=policy.max_rps,
                capacity=burst,
                tokens=burst,
                last_refill=now,
            )

        host_rps = policy.effective_host_rps()
        host_burst = min(burst, max(1.0, host_rps)) if policy.burst_size is None else policy.burst_size
        for (eid, host), bucket in list(self._host_buckets.items()):
            if eid == engagement_id:
                bucket.configure(host_rps, host_burst, now)

    def clear_engagement(self, engagement_id: str) -> None:
        self._global_buckets.pop(engagement_id, None)
        for key in [k for k in self._host_buckets if k[0] == engagement_id]:
            del self._host_buckets[key]
        self._active_connections.pop(engagement_id, None)
        self._recent_hits.pop(engagement_id, None)

    def check_body_size(
        self, policy: EngagementPolicy, body_size: int
    ) -> GuardrailDecision:
        if body_size > policy.max_body_bytes:
            return GuardrailDecision(
                allowed=False,
                reason="request-body-too-large",
                status_code=413,
                detail=(
                    f"Request body ({body_size} bytes) exceeds limit "
                    f"({policy.max_body_bytes} bytes)."
                ),
            )
        return GuardrailDecision(allowed=True, reason="body-size-ok", status_code=200)

    def check_rate_limit(
        self,
        engagement_id: str,
        host: str,
        policy: EngagementPolicy,
    ) -> GuardrailDecision:
        now = self._clock()
        burst = policy.effective_burst_size()
        g_bucket = self._global_buckets.get(engagement_id)
        if g_bucket is None:
            g_bucket = TokenBucket(
                rate=policy.max_rps, capacity=burst, tokens=burst, last_refill=now
            )
            self._global_buckets[engagement_id] = g_bucket

        host_key = (engagement_id, host.lower())
        host_rps = policy.effective_host_rps()
        host_burst = (
            max(1.0, host_rps) if policy.burst_size is None else policy.burst_size
        )
        h_bucket = self._host_buckets.get(host_key)
        if h_bucket is None:
            h_bucket = TokenBucket(
                rate=host_rps, capacity=host_burst, tokens=host_burst, last_refill=now
            )
            self._host_buckets[host_key] = h_bucket

        g_ok, g_retry = g_bucket.can_consume(now)
        if not g_ok:
            return GuardrailDecision(
                allowed=False,
                reason="rate-limit-exceeded",
                status_code=429,
                detail=(
                    f"Global RPS limit ({policy.max_rps} req/s) exceeded for engagement '{engagement_id}'."
                ),
                retry_after=round(max(0.1, g_retry), 2),
            )

        h_ok, h_retry = h_bucket.can_consume(now)
        if not h_ok:
            return GuardrailDecision(
                allowed=False,
                reason="rate-limit-exceeded",
                status_code=429,
                detail=(
                    f"Per-host RPS limit ({host_rps} req/s) exceeded for host '{host}'."
                ),
                retry_after=round(max(0.1, h_retry), 2),
            )

        g_bucket.consume(now)
        h_bucket.consume(now)

        hits = self._recent_hits.setdefault(engagement_id, deque())
        hits.append(now)
        self._prune_hits(hits, now)
        return GuardrailDecision(allowed=True, reason="rate-limit-ok", status_code=200)

    def acquire_concurrency(
        self, engagement_id: str, policy: EngagementPolicy
    ) -> GuardrailDecision:
        active = self._active_connections.get(engagement_id, 0)
        if active >= policy.max_concurrency:
            return GuardrailDecision(
                allowed=False,
                reason="max-concurrency-exceeded",
                status_code=429,
                detail=(
                    f"Max concurrent connections ({policy.max_concurrency}) reached "
                    f"for engagement '{engagement_id}'."
                ),
                retry_after=1.0,
            )
        self._active_connections[engagement_id] = active + 1
        return GuardrailDecision(allowed=True, reason="concurrency-ok", status_code=200)

    def release_concurrency(self, engagement_id: str) -> None:
        active = self._active_connections.get(engagement_id, 0)
        self._active_connections[engagement_id] = max(0, active - 1)

    def active_connections(self, engagement_id: str) -> int:
        return self._active_connections.get(engagement_id, 0)

    def current_rps(self, engagement_id: str, window_seconds: float = 5.0) -> float:
        hits = self._recent_hits.get(engagement_id)
        if not hits:
            return 0.0
        now = self._clock()
        self._prune_hits(hits, now, window_seconds)
        if not hits:
            return 0.0
        span = max(1.0, min(window_seconds, now - hits[0] + 0.001))
        return round(len(hits) / span, 2)

    @staticmethod
    def _prune_hits(
        hits: deque[float], now: float, window_seconds: float = 5.0
    ) -> None:
        cutoff = now - window_seconds
        while hits and hits[0] < cutoff:
            hits.popleft()
