from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Dict

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from core.config import get_settings
from core.db import db_manager
from core.security import bootstrap_dev_account
from integrations.safety_proxy import safety_proxy_client
from integrations.sandbox_client import sandbox_client
from orchestrator.state_machine import orchestrator
from routers import auth, dashboard, engagements, sessions, settings, vault, ws


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    await db_manager.init_models()
    async with db_manager.session() as db:
        await bootstrap_dev_account(db)
    orchestrator.set_kill_proxy_callback(safety_proxy_client.kill)
    orchestrator.set_kill_sandbox_callback(sandbox_client.kill)
    yield
    await db_manager.dispose()


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description="OxHunter Autonomous Web/API Security Assessment Control Plane & Two-Step VerumX8 Orchestrator",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(engagements.router)
    app.include_router(sessions.router)
    app.include_router(vault.router)
    app.include_router(settings.router)
    app.include_router(ws.router)

    @app.get("/health", tags=["health"])
    @app.get("/api/v1/health", tags=["health"])
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "oxhunter-api",
            "version": cfg.app_version,
            "db_native_async": db_manager.is_native_async,
        }

    return app


app = create_app()
