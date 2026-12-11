"""Automatic Circuit Breaker protecting targets from stress and degradation.

Tracks per-host baseline latency (EMA) and upstream response statuses:
- Repeated 429 / 502 / 503 / 504 responses trip the circuit into OPEN (cooldown/paused).
- Latency spikes (> 3x baseline RTT) trip the circuit into OPEN (cooldown/paused).
- While OPEN, requests are rejected immediately with HTTP 429,
  `X-OxHunter-Block-Reason: circuit-breaker-open`, and `X-OxHunter-Signal: parked_429`.
- After cooldown elapses, transitions to HALF_OPEN for a single probe request.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

from .models import CircuitBreakerConfig, GuardrailDecision


@dataclass
class HostBreakerState:
    state: str = "closed"  # "closed" | "open" | "half_open"
    consecutive_failures: int = 0
    consecutive_latency_spikes: int = 0
    baseline_latency_ms: float | None = None
    baseline_samples: int = 0
    last_latency_ms: float = 0.0
    opened_at: float | None = None
    trip_reason: str | None = None
    trip_count: int = 0
    half_open_probe_in_flight: bool = False


class CircuitBreakerManager:
    """Manages per-(engagement, host) circuit breakers."""

    EMA_ALPHA = 0.25

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._states: dict[tuple[str, str], HostBreakerState] = {}

    def _get(self, engagement_id: str, host: str) -> HostBreakerState:
        key = (engagement_id, host.lower())
        st = self._states.get(key)
        if st is None:
            st = HostBreakerState()
            self._states[key] = st
        return st

    def clear_engagement(self, engagement_id: str) -> None:
        for key in [k for k in self._states if k[0] == engagement_id]:
            del self._states[key]

    def check_request(
        self,
        engagement_id: str,
        host: str,
        cfg: CircuitBreakerConfig,
    ) -> GuardrailDecision:
        if not cfg.enabled:
            return GuardrailDecision(
                allowed=True, reason="circuit-breaker-disabled", status_code=200
            )

        st = self._get(engagement_id, host)
        now = self._clock()

        if st.state == "open":
            elapsed = now - (st.opened_at or now)
            if elapsed < cfg.cooldown_seconds:
                remaining = max(0.1, cfg.cooldown_seconds - elapsed)
                return GuardrailDecision(
                    allowed=False,
                    reason="circuit-breaker-open",
                    status_code=429,
                    detail=(
                        f"Circuit breaker OPEN for host '{host}' "
                        f"(reason={st.trip_reason}, cooldown remaining={remaining:.1f}s)."
                    ),
                    retry_after=round(remaining, 2),
                    signal="parked_429",
                )
            # Cooldown expired -> allow a single probe in half-open state
            st.state = "half_open"
            st.half_open_probe_in_flight = True
            return GuardrailDecision(
                allowed=True, reason="circuit-breaker-half-open-probe", status_code=200
            )

        if st.state == "half_open":
            if st.half_open_probe_in_flight:
                return GuardrailDecision(
                    allowed=False,
                    reason="circuit-breaker-open",
                    status_code=429,
                    detail=f"Circuit breaker HALF_OPEN probe in flight for host '{host}'.",
                    retry_after=1.0,
                    signal="parked_429",
                )
            st.half_open_probe_in_flight = True
            return GuardrailDecision(
                allowed=True, reason="circuit-breaker-half-open-probe", status_code=200
            )

        return GuardrailDecision(
            allowed=True, reason="circuit-breaker-closed", status_code=200
        )

    def record_response(
        self,
        engagement_id: str,
        host: str,
        status_code: int,
        latency_ms: float,
        cfg: CircuitBreakerConfig,
    ) -> str:
        """Record upstream response metrics and update breaker state. Returns current state."""
        if not cfg.enabled:
            return "closed"

        st = self._get(engagement_id, host)
        now = self._clock()
        st.last_latency_ms = round(latency_ms, 2)
        failure_set = set(cfg.failure_statuses)
        is_failure_status = status_code in failure_set

        if st.state == "half_open":
            st.half_open_probe_in_flight = False
            is_spike = self._is_latency_spike(st, latency_ms, cfg)
            if is_failure_status or is_spike:
                self._trip(
                    st,
                    now,
                    f"half-open-probe-failed-status-{status_code}"
                    if is_failure_status
                    else "half-open-probe-latency-spike",
                )
                return st.state
            # Probe succeeded -> recover to closed
            st.state = "closed"
            st.consecutive_failures = 0
            st.consecutive_latency_spikes = 0
            st.opened_at = None
            st.trip_reason = None
            self._update_baseline(st, latency_ms)
            return st.state

        if is_failure_status:
            st.consecutive_failures += 1
            if st.consecutive_failures >= cfg.consecutive_failure_threshold:
                self._trip(st, now, f"upstream-status-{status_code}")
            return st.state

        # Healthy response status
        st.consecutive_failures = 0

        if self._is_latency_spike(st, latency_ms, cfg):
            st.consecutive_latency_spikes += 1
            if st.consecutive_latency_spikes >= cfg.latency_spike_consecutive:
                self._trip(
                    st,
                    now,
                    f"latency-spike-{latency_ms:.1f}ms-vs-{st.baseline_latency_ms:.1f}ms",
                )
            return st.state

        st.consecutive_latency_spikes = 0
        self._update_baseline(st, latency_ms)
        return st.state

    def record_network_error(
        self,
        engagement_id: str,
        host: str,
        cfg: CircuitBreakerConfig,
    ) -> str:
        """Record an upstream connection/timeout failure (treated like 504)."""
        return self.record_response(engagement_id, host, 504, 0.0, cfg)

    def _is_latency_spike(
        self,
        st: HostBreakerState,
        latency_ms: float,
        cfg: CircuitBreakerConfig,
    ) -> bool:
        if st.baseline_samples < cfg.min_baseline_samples:
            return False
        if st.baseline_latency_ms is None or st.baseline_latency_ms <= 0.0:
            return False
        if latency_ms < cfg.min_latency_ms_for_spike:
            return False
        return latency_ms > (st.baseline_latency_ms * cfg.latency_spike_multiplier)

    def _update_baseline(self, st: HostBreakerState, latency_ms: float) -> None:
        if latency_ms <= 0.0:
            return
        if st.baseline_latency_ms is None:
            st.baseline_latency_ms = latency_ms
        else:
            st.baseline_latency_ms = (
                self.EMA_ALPHA * latency_ms
                + (1.0 - self.EMA_ALPHA) * st.baseline_latency_ms
            )
        st.baseline_samples += 1

    @staticmethod
    def _trip(st: HostBreakerState, now: float, reason: str) -> None:
        st.state = "open"
        st.opened_at = now
        st.trip_reason = reason
        st.trip_count += 1
        st.half_open_probe_in_flight = False

    def snapshot(
        self, engagement_id: str, cfg: CircuitBreakerConfig
    ) -> dict[str, Any]:
        now = self._clock()
        hosts: dict[str, Any] = {}
        overall = "closed"
        for (eid, host), st in self._states.items():
            if eid != engagement_id:
                continue
            effective_state = st.state
            cooldown_remaining = 0.0
            if st.state == "open" and st.opened_at is not None:
                elapsed = now - st.opened_at
                if elapsed < cfg.cooldown_seconds:
                    cooldown_remaining = round(cfg.cooldown_seconds - elapsed, 2)
                else:
                    effective_state = "half_open"
            if effective_state == "open":
                overall = "open"
            elif effective_state == "half_open" and overall != "open":
                overall = "half_open"
            hosts[host] = {
                "state": effective_state,
                "consecutive_failures": st.consecutive_failures,
                "consecutive_latency_spikes": st.consecutive_latency_spikes,
                "baseline_latency_ms": (
                    round(st.baseline_latency_ms, 2)
                    if st.baseline_latency_ms is not None
                    else None
                ),
                "last_latency_ms": st.last_latency_ms,
                "trip_reason": st.trip_reason,
                "trip_count": st.trip_count,
                "cooldown_remaining_s": cooldown_remaining,
            }
        return {"state": overall, "hosts": hosts}
