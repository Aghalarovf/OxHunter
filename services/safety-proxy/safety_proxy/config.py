"""Environment configuration for OxHunter Safety & Policy Gateway."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class ProxyConfig:
    proxy_host: str = "0.0.0.0"
    proxy_port: int = 8888
    control_host: str = "0.0.0.0"
    control_port: int = 8889
    burp_upstream_url: str | None = None
    default_engagement_id: str | None = None
    default_rps_limit: float = 8.0
    default_auth_rate_per_min: int = 8
    max_concurrent_connections: int = 20
    max_request_body_bytes: int = 2 * 1024 * 1024
    allow_local_lab: bool = False
    upstream_timeout_seconds: float = 30.0
    connect_timeout_seconds: float = 15.0
    traffic_log_max_entries: int = 1000
    dns_check_enabled: bool = True
    fail_closed_without_policy: bool = True
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> ProxyConfig:
        burp_url = (os.getenv("BURP_UPSTREAM_URL") or "").strip() or None
        default_eng = (os.getenv("DEFAULT_ENGAGEMENT_ID") or "").strip() or None
        return cls(
            proxy_host=os.getenv("PROXY_HOST", "0.0.0.0"),
            proxy_port=_env_int("PROXY_PORT", 8888),
            control_host=os.getenv("CONTROL_HOST", "0.0.0.0"),
            control_port=_env_int("CONTROL_PORT", 8889),
            burp_upstream_url=burp_url,
            default_engagement_id=default_eng,
            default_rps_limit=_env_float("DEFAULT_RPS_LIMIT", 8.0),
            default_auth_rate_per_min=_env_int("DEFAULT_AUTH_RATE_PER_MIN", 8),
            max_concurrent_connections=_env_int("MAX_CONCURRENT_CONNECTIONS", 20),
            max_request_body_bytes=_env_int("MAX_REQUEST_BODY_BYTES", 2 * 1024 * 1024),
            allow_local_lab=_env_bool("ALLOW_LOCAL_LAB", False),
            upstream_timeout_seconds=_env_float("UPSTREAM_TIMEOUT_SECONDS", 30.0),
            connect_timeout_seconds=_env_float("CONNECT_TIMEOUT_SECONDS", 15.0),
            traffic_log_max_entries=_env_int("TRAFFIC_LOG_MAX_ENTRIES", 1000),
            dns_check_enabled=_env_bool("DNS_CHECK_ENABLED", True),
            fail_closed_without_policy=_env_bool("FAIL_CLOSED_WITHOUT_POLICY", True),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        )
