"""FastAPI Control & Telemetry API (port 8889) for OxHunter Safety Proxy."""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from .engine import SafetyGatewayEngine
from .models import EngagementPolicy


def create_control_app(engine: SafetyGatewayEngine) -> FastAPI:
    app = FastAPI(
        title="OxHunter Safety & Policy Gateway Control API",
        version="1.0.0",
        description="Manages per-engagement scope, Identity Firewall, Anti-DoS/Circuit Breaker policies, kill-switch, and live traffic telemetry.",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return engine.health_summary()

    @app.get("/policies")
    async def list_policies() -> dict[str, Any]:
        policies = engine.list_policies()
        return {"count": len(policies), "policies": policies}

    @app.get("/policy/{engagement_id}")
    async def get_policy(engagement_id: str) -> dict[str, Any]:
        rt = engine.get_runtime(engagement_id)
        if rt is None:
            raise HTTPException(
                status_code=404,
                detail=f"Engagement '{engagement_id}' not found.",
            )
        mode, burp_url = engine.resolve_upstream(rt.policy)
        return {
            "engagement_id": engagement_id,
            "killed": rt.killed,
            "killed_at": rt.killed_at,
            "upstream_mode": mode,
            "burp_upstream_url": burp_url,
            "policy": rt.policy.model_dump() if rt.policy else None,
        }

    @app.put("/policy/{engagement_id}")
    async def put_policy(
        engagement_id: str, policy: EngagementPolicy
    ) -> dict[str, Any]:
        rt = engine.put_policy(engagement_id, policy)
        mode, burp_url = engine.resolve_upstream(rt.policy)
        return {
            "status": "updated",
            "engagement_id": engagement_id,
            "killed": rt.killed,
            "upstream_mode": mode,
            "burp_upstream_url": burp_url,
            "policy": rt.policy.model_dump() if rt.policy else None,
        }

    @app.post("/kill/{engagement_id}")
    async def kill_engagement(engagement_id: str) -> dict[str, Any]:
        return engine.kill_engagement(engagement_id)

    @app.get("/stats/{engagement_id}")
    async def get_stats(
        engagement_id: str,
        recent_limit: int = Query(default=20, ge=0, le=500),
    ) -> dict[str, Any]:
        stats = engine.get_stats(engagement_id, recent_limit=recent_limit)
        if stats is None:
            raise HTTPException(
                status_code=404,
                detail=f"Engagement '{engagement_id}' not found.",
            )
        return stats.model_dump()

    @app.get("/traffic/{engagement_id}")
    async def get_traffic(
        engagement_id: str,
        limit: int = Query(default=100, ge=1, le=1000),
        blocked_only: bool = Query(default=False),
    ) -> dict[str, Any]:
        entries = engine.get_traffic(
            engagement_id, limit=limit, blocked_only=blocked_only
        )
        if entries is None:
            raise HTTPException(
                status_code=404,
                detail=f"Engagement '{engagement_id}' not found.",
            )
        return {
            "engagement_id": engagement_id,
            "count": len(entries),
            "entries": [e.model_dump() for e in entries],
        }

    return app
