from __future__ import annotations

from typing import Any, Callable, Coroutine, Dict, List, Optional

import aiohttp

from core.config import get_settings


class SandboxClient:
    """Async HTTP client communicating with the isolated verumx-runner executor service (:9000)."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        timeout_seconds: float = 150.0,
        transport: Optional[Callable[..., Coroutine[Any, Any, Dict[str, Any]]]] = None,
    ) -> None:
        self._base_url = base_url
        self._token = token
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def base_url(self) -> str:
        return (self._base_url or get_settings().sandbox_executor_url).rstrip("/")

    @property
    def token(self) -> str:
        return self._token if self._token is not None else get_settings().sandbox_exec_token

    def _headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self.token:
            headers["X-OxHunter-Sandbox-Token"] = self.token
        return headers

    def set_transport(
        self, transport: Optional[Callable[..., Coroutine[Any, Any, Dict[str, Any]]]]
    ) -> None:
        """Allow tests to inject an explicit async transport without affecting production behavior."""
        self._transport = transport

    async def health(self) -> Dict[str, Any]:
        if self._transport is not None:
            return await self._transport("GET", "/health", None)

        url = f"{self.base_url}/health"
        try:
            timeout = aiohttp.ClientTimeout(total=5.0)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url, headers=self._headers()) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    ok = resp.status == 200 and data.get("status") == "ok"
                    return {
                        "reachable": ok,
                        "status_code": resp.status,
                        "status": data.get("status", "error"),
                        "tools": data.get("tools", {}),
                        "url": self.base_url,
                    }
        except Exception as exc:
            return {
                "reachable": False,
                "status": "unreachable",
                "tools": {},
                "url": self.base_url,
                "error": str(exc),
            }

    async def exec(
        self,
        engagement_id: str,
        engagement_slug: str,
        argv: List[str],
        timeout_seconds: int = 120,
        env_overrides: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "engagement_id": engagement_id,
            "engagement_slug": engagement_slug,
            "argv": list(argv),
            "timeout_seconds": int(timeout_seconds),
        }
        if env_overrides:
            payload["env_overrides"] = dict(env_overrides)

        if self._transport is not None:
            return await self._transport("POST", "/exec", payload)

        url = f"{self.base_url}/exec"
        try:
            req_timeout = aiohttp.ClientTimeout(total=max(self.timeout_seconds, timeout_seconds + 15))
            async with aiohttp.ClientSession(timeout=req_timeout) as session:
                async with session.post(url, headers=self._headers(), json=payload) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    if resp.status >= 400:
                        return {
                            "ok": False,
                            "exit_code": data.get("exit_code", -1),
                            "stdout": data.get("stdout", ""),
                            "stderr": data.get("stderr") or data.get("error") or f"HTTP {resp.status}",
                            "duration_ms": data.get("duration_ms", 0.0),
                            "blocked": bool(data.get("blocked", False)),
                            "command": data.get("command", argv),
                            "status_code": resp.status,
                        }
                    return {
                        "ok": int(data.get("exit_code", -1)) == 0 and not bool(data.get("blocked", False)),
                        "exit_code": int(data.get("exit_code", -1)),
                        "stdout": str(data.get("stdout", "")),
                        "stderr": str(data.get("stderr", "")),
                        "duration_ms": float(data.get("duration_ms", 0.0)),
                        "blocked": bool(data.get("blocked", False)),
                        "command": data.get("command", argv),
                    }
        except Exception as exc:
            return {
                "ok": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": f"Sandbox executor request failed: {exc}",
                "duration_ms": 0.0,
                "blocked": False,
                "command": argv,
                "offline": True,
            }

    async def kill(self, engagement_id: str) -> Dict[str, Any]:
        if self._transport is not None:
            return await self._transport("POST", f"/kill/{engagement_id}", None)

        url = f"{self.base_url}/kill/{engagement_id}"
        try:
            timeout = aiohttp.ClientTimeout(total=5.0)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(url, headers=self._headers()) as resp:
                    data = await resp.json() if resp.content_type == "application/json" else {}
                    return {
                        "ok": resp.status < 400,
                        "status_code": resp.status,
                        "engagement_id": engagement_id,
                        "killed_pids": data.get("killed_pids", []),
                        "response": data,
                    }
        except Exception as exc:
            return {
                "ok": False,
                "offline": True,
                "engagement_id": engagement_id,
                "killed_pids": [],
                "error": str(exc),
            }


sandbox_client = SandboxClient()
