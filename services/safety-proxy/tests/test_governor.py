"""Unit tests for Anti-DoS Rate Limiter Governor & Automatic Circuit Breaker."""
from __future__ import annotations

from safety_proxy.circuit_breaker import CircuitBreakerManager
from safety_proxy.models import CircuitBreakerConfig, EngagementPolicy
from safety_proxy.rate_limiter import RateLimiterGovernor


class FakeClock:
    def __init__(self, start: float = 500.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_token_bucket_global_and_per_host_rate_limit():
    clock = FakeClock()
    gov = RateLimiterGovernor(clock=clock)
    policy = EngagementPolicy(
        in_scope_domains=["a.example.com", "b.example.com"],
        max_rps=5.0,
        max_host_rps=3.0,
        burst_size=None,
    )
    gov.sync_policy("eng-1", policy)

    # Per-host burst is 3 for a.example.com
    for _ in range(3):
        assert gov.check_rate_limit("eng-1", "a.example.com", policy).allowed

    # 4th instant request to a.example.com blocked by per-host limit
    dec_host = gov.check_rate_limit("eng-1", "a.example.com", policy)
    assert not dec_host.allowed
    assert dec_host.status_code == 429
    assert dec_host.reason == "rate-limit-exceeded"

    # Global bucket still has 2 tokens left for b.example.com
    assert gov.check_rate_limit("eng-1", "b.example.com", policy).allowed
    assert gov.check_rate_limit("eng-1", "b.example.com", policy).allowed

    # 6th instant request overall blocked by global limit
    dec_global = gov.check_rate_limit("eng-1", "b.example.com", policy)
    assert not dec_global.allowed
    assert dec_global.status_code == 429
    assert dec_global.reason == "rate-limit-exceeded"

    # After 1 second, tokens refill
    clock.advance(1.0)
    assert gov.check_rate_limit("eng-1", "a.example.com", policy).allowed


def test_concurrency_and_body_size_limits():
    gov = RateLimiterGovernor()
    policy = EngagementPolicy(max_concurrency=2, max_body_bytes=1024)

    assert gov.check_body_size(policy, 1024).allowed
    dec_big = gov.check_body_size(policy, 1025)
    assert not dec_big.allowed
    assert dec_big.status_code == 413
    assert dec_big.reason == "request-body-too-large"

    assert gov.acquire_concurrency("eng-1", policy).allowed
    assert gov.acquire_concurrency("eng-1", policy).allowed
    dec_conc = gov.acquire_concurrency("eng-1", policy)
    assert not dec_conc.allowed
    assert dec_conc.status_code == 429
    assert dec_conc.reason == "max-concurrency-exceeded"

    gov.release_concurrency("eng-1")
    assert gov.acquire_concurrency("eng-1", policy).allowed


def test_circuit_breaker_trips_on_repeated_429_5xx_and_recovers_after_cooldown():
    clock = FakeClock()
    cb = CircuitBreakerManager(clock=clock)
    cfg = CircuitBreakerConfig(
        consecutive_failure_threshold=3,
        cooldown_seconds=15.0,
    )

    assert cb.check_request("eng-1", "api.example.com", cfg).allowed
    assert cb.record_response("eng-1", "api.example.com", 429, 25.0, cfg) == "closed"
    assert cb.record_response("eng-1", "api.example.com", 503, 30.0, cfg) == "closed"
    # 3rd consecutive failure trips circuit open
    assert cb.record_response("eng-1", "api.example.com", 502, 35.0, cfg) == "open"

    # While open, requests are blocked with 429 + circuit-breaker-open + parked_429
    dec = cb.check_request("eng-1", "api.example.com", cfg)
    assert not dec.allowed
    assert dec.status_code == 429
    assert dec.reason == "circuit-breaker-open"
    assert dec.signal == "parked_429"
    assert dec.retry_after is not None and dec.retry_after > 0

    # After cooldown elapses, transitions to half_open and allows a single probe
    clock.advance(16.0)
    probe = cb.check_request("eng-1", "api.example.com", cfg)
    assert probe.allowed
    assert probe.reason == "circuit-breaker-half-open-probe"

    # Second concurrent request during half_open probe is blocked
    assert not cb.check_request("eng-1", "api.example.com", cfg).allowed

    # Probe succeeds with 200 -> closes circuit
    assert cb.record_response("eng-1", "api.example.com", 200, 20.0, cfg) == "closed"
    assert cb.check_request("eng-1", "api.example.com", cfg).allowed


def test_circuit_breaker_trips_on_3x_latency_spike():
    clock = FakeClock()
    cb = CircuitBreakerManager(clock=clock)
    cfg = CircuitBreakerConfig(
        min_baseline_samples=3,
        latency_spike_multiplier=3.0,
        latency_spike_consecutive=2,
        min_latency_ms_for_spike=10.0,
        cooldown_seconds=20.0,
    )

    # Establish 20ms baseline over 3 healthy samples
    for _ in range(3):
        assert cb.record_response("eng-1", "slow.example.com", 200, 20.0, cfg) == "closed"

    # Spike 1 (> 3x baseline: 85ms > 60ms)
    assert cb.record_response("eng-1", "slow.example.com", 200, 85.0, cfg) == "closed"
    # Spike 2 -> trips OPEN!
    assert cb.record_response("eng-1", "slow.example.com", 200, 95.0, cfg) == "open"

    dec = cb.check_request("eng-1", "slow.example.com", cfg)
    assert not dec.allowed
    assert dec.status_code == 429
    assert dec.reason == "circuit-breaker-open"
    assert dec.signal == "parked_429"
