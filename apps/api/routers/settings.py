from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends
from sqlalchemy import select

from core.config import get_settings
from core.db import get_db
from core.security import get_current_user
from integrations.safety_proxy import safety_proxy_client
from integrations.sandbox_client import sandbox_client
from models.entities import SessionState, User, VaultSecret

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])

_runtime_bridge_overrides: Dict[str, str] = {}


@router.get("/bridge-status")
async def get_bridge_status(
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    burp_url = _runtime_bridge_overrides.get("burp_upstream_url", settings.burp_upstream_url)
    oxburp_path = _runtime_bridge_overrides.get("oxburp_watch_path", settings.oxburp_watch_path)

    proxy_health = await safety_proxy_client.health()
    sandbox_health = await sandbox_client.health()

    secrets = (
        await db.execute(
            select(VaultSecret).where(
                VaultSecret.organization_id == current_user.organization_id,
                VaultSecret.category == "llm_api_key",
            )
        )
    ).scalars().all()
    sessions = (
        await db.execute(
            select(SessionState).where(SessionState.organization_id == current_user.organization_id)
        )
    ).scalars().all()

    oxburp_exists = bool(oxburp_path and Path(oxburp_path).exists())
    mode = "local_live_burp" if burp_url else "headless_saas"

    return {
        "mode": mode,
        "safety_proxy": {
            "control_url": settings.safety_proxy_url,
            "proxy_url": settings.safety_proxy_http_url,
            "reachable": proxy_health.get("reachable", False),
            "details": proxy_health,
        },
        "sandbox_executor": {
            "url": settings.sandbox_executor_url,
            "reachable": bool(sandbox_health.get("reachable", False)),
            "status": sandbox_health.get("status", "unreachable"),
            "tools": sandbox_health.get("tools", {}),
            "error": sandbox_health.get("error"),
        },
        "burp_upstream": {
            "enabled": bool(burp_url),
            "url": burp_url,
            "mode": mode,
        },
        "oxburp_watcher": {
            "watch_path": oxburp_path,
            "active": oxburp_exists,
            "ingest_endpoint": "/api/v1/engagements/{id}/ingest/oxburp",
        },
        "dual_actor_sync": {
            "endpoints": ["/sync", "/api/v1/sessions/sync"],
            "active_sessions": len(sessions),
            "actors": sorted({s.actor for s in sessions}),
        },
        "verumx8_workspace": {
            "engagements_dir": str(settings.engagements_path),
            "exists": settings.engagements_path.exists(),
        },
        "configured_llm_providers": sorted({s.provider for s in secrets}),
    }


@router.put("/bridge")
async def update_bridge_settings(
    payload: Dict[str, Any],
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    if "burp_upstream_url" in payload and payload["burp_upstream_url"] is not None:
        _runtime_bridge_overrides["burp_upstream_url"] = str(payload["burp_upstream_url"]).strip()
    if "oxburp_watch_path" in payload and payload["oxburp_watch_path"] is not None:
        _runtime_bridge_overrides["oxburp_watch_path"] = str(payload["oxburp_watch_path"]).strip()
    return {
        "ok": True,
        "updated_by": current_user.email,
        "overrides": dict(_runtime_bridge_overrides),
    }
