from __future__ import annotations

from typing import Any, Dict, Optional

import aiohttp

from core.config import get_settings
from models.entities import Engagement


class SafetyProxyClient:
    """Async control-plane client for OxHunter Safety Proxy (port 8889)."""

    def __init__(self, base_url: Optional[str] = None, timeout_seconds: float = 5.0) -> None:
        self._base_url = base_url
        self.timeout_seconds = timeout_seconds

    @property
    def base_url(self) -> str:
        return (self._base_url or get_settings().safety_proxy_url).rstrip("/")

    def build_policy_payload(self, engagement: Engagement) -> Dict[str, Any]:
        """Construct the exact EngagementPolicy schema expected by Safety Proxy PUT /policy/{engagement_id}."""
        raw_mode = (engagement.burp_mode or "headless_saas").lower()
        if raw_mode in {"local_live_burp", "burp"}:
            upstream_mode = "burp"
            upstream = engagement.burp_upstream_url or None
        elif raw_mode in {"headless_saas", "headless"}:
            upstream_mode = "headless"
            upstream = None
        else:
            upstream_mode = "auto"
            upstream = engagement.burp_upstream_url or None

        return {
            "in_scope_domains": list(engagement.in_scope or []),
            "out_of_scope_domains": list(engagement.out_of_scope or []),
            "out_of_scope_paths": list(engagement.out_of_scope_paths or []),
            "authorized_test_accounts": list(engagement.authorized_test_accounts or []),
            "allow_local_lab": bool(engagement.allow_local_lab),
            "identity_firewall_enabled": bool(engagement.identity_firewall_enabled),
            "max_rps": float(engagement.rps_limit),
            "auth_rate_limit_per_min": int(engagement.auth_rate_cap_per_min),
            "circuit_breaker": {"enabled": bool(engagement.circuit_breaker_enabled)},
            "upstream_mode": upstream_mode,
            "burp_upstream_url": upstream,
            "set_as_default": True,
        }

    async def health(self) -> Dict[str, Any]:
        url = f"{self.base_url}/health"
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url) as resp:
                    data = await resp.json()
                    return {"reachable": resp.status == 200, "status_code": resp.status, "data": data}
        except Exception as exc:
            return {"reachable": False, "error": str(exc)}

    async def push_policy(self, engagement: Engagement) -> Dict[str, Any]:
        return await self.sync_policy(engagement)

    async def sync_policy(self, engagement: Engagement) -> Dict[str, Any]:
        url = f"{self.base_url}/policy/{engagement.id}"
        payload = self.build_policy_payload(engagement)
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.put(url, json=payload) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    return {"ok": resp.status < 400, "status_code": resp.status, "policy": payload, "response": data}
        except Exception as exc:
            return {"ok": False, "offline": True, "policy": payload, "error": str(exc)}

    async def kill(self, engagement_id: str) -> Dict[str, Any]:
        url = f"{self.base_url}/kill/{engagement_id}"
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(url) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    return {"ok": resp.status < 400, "status_code": resp.status, "response": data}
        except Exception as exc:
            return {"ok": False, "offline": True, "error": str(exc)}

    async def stats(self, engagement_id: str) -> Dict[str, Any]:
        url = f"{self.base_url}/stats/{engagement_id}"
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    return {"ok": resp.status < 400, "data": data}
        except Exception as exc:
            return {"ok": False, "offline": True, "error": str(exc)}

    async def traffic(self, engagement_id: str) -> Dict[str, Any]:
        url = f"{self.base_url}/traffic/{engagement_id}"
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    return {"ok": resp.status < 400, "data": data}
        except Exception as exc:
            return {"ok": False, "offline": True, "error": str(exc)}


safety_proxy_client = SafetyProxyClient()
