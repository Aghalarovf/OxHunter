from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
from typing import Any, Dict, List, Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from core.db import get_db
from core.security import get_current_user, slugify
from integrations.live_state import (
    read_attack_surface_graph_json,
    sync_attack_surface_graph_json,
    sync_command_center_json,
)
from integrations.oxburp_bridge import oxburp_bridge
from integrations.safety_proxy import safety_proxy_client
from integrations.session_bridge import session_bridge
from integrations.verumx_sync import verumx_syncer
from orchestrator.surface_intelligence import load_scan_depth_config, save_scan_depth_profile
from llm.router import DEFAULT_STAGE_MATRIX
from models.entities import (
    AuditLog,
    Engagement,
    Finding,
    Run,
    StageConfig,
    TrafficEvent,
    User,
    WaveJob,
)
from models.schemas import (
    EngagementCreate,
    EngagementOut,
    EngagementUpdate,
    FindingCreate,
    FindingOut,
    IngestRequest,
    ObjectiveInjectRequest,
    OxBurpIngestRequest,
    SessionStateOut,
    StageConfigBatchUpdate,
    StageConfigInput,
    StageConfigOut,
    StepSwitchRequest,
)
from orchestrator.events import event_bus
from orchestrator.state_machine import orchestrator
from reporting.exporter import exporter

router = APIRouter(prefix="/api/v1/engagements", tags=["engagements"])


async def _get_org_engagement(db: Any, engagement_id: str, org_id: str) -> Engagement:
    eng = await db.get(Engagement, engagement_id)
    if eng is None or eng.organization_id != org_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Engagement not found")
    return eng


async def _seed_stage_configs(
    db: Any,
    organization_id: str,
    engagement_id: str,
    custom_configs: List[StageConfigInput],
) -> None:
    by_role = {c.stage_role: c for c in custom_configs}
    for role, defaults in DEFAULT_STAGE_MATRIX.items():
        if role in by_role:
            c = by_role[role]
            db.add(
                StageConfig(
                    organization_id=organization_id,
                    engagement_id=engagement_id,
                    stage_role=role,
                    provider=c.provider,
                    model_name=c.model_name,
                    temperature=c.temperature,
                    max_tokens=c.max_tokens,
                    budget_cap_usd=c.budget_cap_usd,
                    custom_objective=c.custom_objective,
                    enabled=c.enabled,
                )
            )
        else:
            db.add(
                StageConfig(
                    organization_id=organization_id,
                    engagement_id=engagement_id,
                    stage_role=role,
                    provider=defaults["provider"],
                    model_name=defaults["model_name"],
                    temperature=defaults["temperature"],
                    max_tokens=defaults["max_tokens"],
                    budget_cap_usd=defaults["budget_cap_usd"],
                    custom_objective=defaults["custom_objective"],
                    enabled=True,
                )
            )


@router.post("", response_model=EngagementOut, status_code=status.HTTP_201_CREATED)
async def create_engagement(
    payload: EngagementCreate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> EngagementOut:
    org_id = current_user.organization_id
    slug = slugify(payload.slug or payload.name)
    workspace = verumx_syncer.base_dir / slug
    verumx_syncer.create_engagement_workspace(
        workspace=workspace,
        slug=slug,
        name=payload.name,
        platform=payload.platform,
        target_url=payload.target_url,
        raw_content=f"Engagement created via API: {payload.name}\nTarget: {payload.target_url}\n",
        in_scope=payload.in_scope,
        out_of_scope=payload.out_of_scope,
        bounty_summary="",
        rules_summary="",
        endpoints=[],
        authorized_test_accounts=payload.authorized_test_accounts,
        conflicts=[],
    )

    eng = Engagement(
        organization_id=org_id,
        name=payload.name,
        slug=slug,
        platform=payload.platform,
        target_url=payload.target_url,
        in_scope=payload.in_scope,
        out_of_scope=payload.out_of_scope,
        out_of_scope_paths=payload.out_of_scope_paths,
        authorized_test_accounts=payload.authorized_test_accounts,
        allow_local_lab=payload.allow_local_lab,
        identity_firewall_enabled=payload.identity_firewall_enabled,
        rps_limit=payload.rps_limit,
        auth_rate_cap_per_min=payload.auth_rate_cap_per_min,
        circuit_breaker_enabled=payload.circuit_breaker_enabled,
        burp_mode=payload.burp_mode,
        burp_upstream_url=payload.burp_upstream_url,
        max_parallel_hunters=payload.max_parallel_hunters,
        token_budget_usd=payload.token_budget_usd,
        custom_objective=payload.custom_objective,
        workspace_path=str(workspace),
    )
    db.add(eng)
    await db.flush()
    await _seed_stage_configs(db, org_id, eng.id, payload.stage_configs)
    db.add(
        AuditLog(
            organization_id=org_id,
            engagement_id=eng.id,
            user_id=current_user.id,
            action="engagement.created",
            severity="info",
            message=f"Created engagement '{eng.name}' ({eng.slug})",
        )
    )
    await db.commit()
    await db.refresh(eng)
    save_scan_depth_profile(eng.workspace_path, getattr(payload, "scan_depth", "standard"))

    await safety_proxy_client.sync_policy(eng)
    return EngagementOut.model_validate(eng)


@router.get("", response_model=List[EngagementOut])
async def list_engagements(
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[EngagementOut]:
    rows = (
        await db.execute(
            select(Engagement)
            .where(Engagement.organization_id == current_user.organization_id)
            .order_by(Engagement.created_at.desc())
        )
    ).scalars().all()
    return [EngagementOut.model_validate(r) for r in rows]


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_engagement(
    payload: IngestRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Multi-source VerumX8 ingest: H1/Bugcrowd/Intigriti raw dump, domains, HAR, OpenAPI, GraphQL."""
    org_id = current_user.organization_id
    parsed = verumx_syncer.ingest_and_write(
        name=payload.name,
        slug=payload.slug,
        source_type=payload.source_type,
        raw_content=payload.raw_content,
        domains=payload.domains,
        har_data=payload.har_data,
        openapi_spec=payload.openapi_spec,
        graphql_schema=payload.graphql_schema,
        authorized_test_accounts=payload.authorized_test_accounts,
    )

    eng = Engagement(
        organization_id=org_id,
        name=parsed.name,
        slug=parsed.slug,
        platform=parsed.platform,
        target_url=parsed.target_url,
        in_scope=parsed.in_scope,
        out_of_scope=parsed.out_of_scope,
        authorized_test_accounts=payload.authorized_test_accounts,
        allow_local_lab=payload.allow_local_lab,
        rps_limit=payload.rps_limit,
        auth_rate_cap_per_min=payload.auth_rate_cap_per_min,
        burp_mode=payload.burp_mode,
        burp_upstream_url=payload.burp_upstream_url,
        max_parallel_hunters=payload.max_parallel_hunters,
        token_budget_usd=payload.token_budget_usd,
        custom_objective=payload.custom_objective,
        workspace_path=parsed.workspace_path,
        coverage_mapped=len(parsed.endpoints),
        coverage_deep=0,
        coverage_unknown=len(parsed.endpoints),
        bounty_summary=parsed.bounty_summary,
        rules_summary=parsed.rules_summary,
    )
    db.add(eng)
    await db.flush()
    await _seed_stage_configs(db, org_id, eng.id, payload.stage_configs)
    db.add(
        AuditLog(
            organization_id=org_id,
            engagement_id=eng.id,
            user_id=current_user.id,
            action="engagement.ingested",
            severity="info",
            message=f"Multi-source ingest completed for '{eng.slug}' ({len(parsed.in_scope)} in-scope, {len(parsed.endpoints)} endpoints)",
            details={"platform": parsed.platform, "conflicts": parsed.conflicts},
        )
    )
    await db.commit()
    await db.refresh(eng)
    save_scan_depth_profile(eng.workspace_path, getattr(payload, "scan_depth", "standard"))

    proxy_sync = await safety_proxy_client.sync_policy(eng)
    return {
        "engagement": EngagementOut.model_validate(eng).model_dump(mode="json"),
        "receipt": {
            "slug": parsed.slug,
            "platform": parsed.platform,
            "raw_char_count": parsed.raw_char_count,
            "in_scope_count": len(parsed.in_scope),
            "out_of_scope_count": len(parsed.out_of_scope),
            "endpoints_count": len(parsed.endpoints),
            "conflicts": parsed.conflicts,
            "workspace_path": parsed.workspace_path,
            "files_written": parsed.files_written,
            "proxy_policy_sync": proxy_sync,
        },
    }


@router.get("/{engagement_id}")
async def get_engagement(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    stages = (
        await db.execute(select(StageConfig).where(StageConfig.engagement_id == eng.id))
    ).scalars().all()
    latest_run = (
        await db.execute(
            select(Run).where(Run.engagement_id == eng.id).order_by(Run.started_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    waves = []
    if latest_run:
        waves = (
            await db.execute(select(WaveJob).where(WaveJob.run_id == latest_run.id))
        ).scalars().all()

    proxy_stats = await safety_proxy_client.stats(eng.id)
    live_rps = (
        float(proxy_stats["data"].get("current_rps") or 0.0)
        if proxy_stats.get("ok") and isinstance(proxy_stats.get("data"), dict)
        else (float(latest_run.current_rps or 0.0) if latest_run else 0.0)
    )

    return {
        **EngagementOut.model_validate(eng).model_dump(mode="json"),
        "live_rps": live_rps,
        "stage_configs": [StageConfigOut.model_validate(s).model_dump(mode="json") for s in stages],
        "latest_run": (
            {
                "id": latest_run.id,
                "state": latest_run.state,
                "step_mode": latest_run.step_mode,
                "total_tokens": latest_run.total_tokens,
                "cost_usd": latest_run.cost_usd,
                "current_rps": latest_run.current_rps,
                "active_objective": latest_run.active_objective,
                "started_at": latest_run.started_at.isoformat() if latest_run.started_at else None,
                "ended_at": latest_run.ended_at.isoformat() if latest_run.ended_at else None,
            }
            if latest_run
            else None
        ),
        "wave_jobs": [
            {
                "id": w.id,
                "worker_name": w.worker_name,
                "stage_role": w.stage_role,
                "target_path": w.target_path,
                "hunt_kind": w.hunt_kind,
                "status": w.status,
                "attempts": w.attempts,
                "provider": w.provider,
                "model_name": w.model_name,
                "tokens_used": w.tokens_used,
                "cost_usd": w.cost_usd,
                "summary": w.summary,
            }
            for w in waves
        ],
        "recent_events": event_bus.get_recent_events(eng.id, limit=30),
        "scan_profile": load_scan_depth_config(eng.workspace_path),
    }


@router.patch("/{engagement_id}", response_model=EngagementOut)
async def update_engagement(
    engagement_id: str,
    payload: EngagementUpdate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> EngagementOut:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    patch_data = payload.model_dump(exclude_unset=True)
    scan_depth_val = patch_data.pop("scan_depth", None)
    for field, val in patch_data.items():
        if hasattr(eng, field):
            setattr(eng, field, val)
    if scan_depth_val:
        save_scan_depth_profile(eng.workspace_path, str(scan_depth_val))
    await db.commit()
    await db.refresh(eng)
    await safety_proxy_client.sync_policy(eng)
    return EngagementOut.model_validate(eng)


@router.delete("/{engagement_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_engagement(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> None:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    # Terminate any active runtime cleanly before deleting the engagement
    runtime = orchestrator.get_runtime(eng.id)
    if runtime is not None and not runtime.killed:
        try:
            await orchestrator.kill_engagement(eng.id, current_user.organization_id, reason="Engagement deleted by operator")
        except Exception:
            pass
    await db.delete(eng)
    await db.commit()
    await sync_command_center_json(db, current_user.organization_id, include_proxy_rps=False)


# ---------- Orchestrator Lifecycle Controls ----------


@router.post("/{engagement_id}/start")
async def start_engagement(
    engagement_id: str,
    auto_execute: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    await safety_proxy_client.sync_policy(eng)
    run = await orchestrator.start_run(
        engagement_id=eng.id,
        organization_id=current_user.organization_id,
        auto_execute=auto_execute,
    )
    return {
        "ok": True,
        "engagement_id": eng.id,
        "run_id": run.id,
        "state": run.state,
        "step_mode": run.step_mode,
    }


@router.post("/{engagement_id}/rerun")
async def rerun_engagement(
    engagement_id: str,
    auto_execute: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Clone an engagement into a NEW session and resume from its last saved checkpoint without overwriting the original."""
    orig = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    org_id = current_user.organization_id

    base_name = re.sub(r"\s*\(Re-Run[^)]*\)\s*$", "", orig.name or "Engagement").strip() or "Engagement"
    stamp = datetime.now(timezone.utc).strftime("%H:%M")
    short_id = uuid.uuid4().hex[:6]
    base_slug = re.sub(r"-rerun-[0-9a-f]{6}$", "", orig.slug or "engagement")
    new_slug = f"{base_slug[:96]}-rerun-{short_id}"
    new_name = f"{base_name} (Re-Run {stamp})"

    new_workspace = verumx_syncer.base_dir / new_slug
    if orig.workspace_path and Path(orig.workspace_path).is_dir():
        try:
            shutil.copytree(Path(orig.workspace_path), new_workspace, dirs_exist_ok=True)
        except Exception:
            new_workspace.mkdir(parents=True, exist_ok=True)
    else:
        new_workspace.mkdir(parents=True, exist_ok=True)

    new_eng = Engagement(
        organization_id=org_id,
        name=new_name,
        slug=new_slug,
        platform=orig.platform,
        target_url=orig.target_url,
        status="READY",
        current_step=orig.current_step,
        in_scope=list(orig.in_scope or []),
        out_of_scope=list(orig.out_of_scope or []),
        out_of_scope_paths=list(orig.out_of_scope_paths or []),
        authorized_test_accounts=list(orig.authorized_test_accounts or []),
        allow_local_lab=orig.allow_local_lab,
        identity_firewall_enabled=orig.identity_firewall_enabled,
        rps_limit=orig.rps_limit,
        auth_rate_cap_per_min=orig.auth_rate_cap_per_min,
        circuit_breaker_enabled=orig.circuit_breaker_enabled,
        burp_mode=orig.burp_mode,
        burp_upstream_url=orig.burp_upstream_url,
        max_parallel_hunters=orig.max_parallel_hunters,
        token_budget_usd=orig.token_budget_usd,
        custom_objective=orig.custom_objective,
        workspace_path=str(new_workspace),
        coverage_mapped=orig.coverage_mapped,
        coverage_deep=0,
        coverage_unknown=orig.coverage_unknown,
        bounty_summary=orig.bounty_summary,
        rules_summary=orig.rules_summary,
        js_files=list(orig.js_files or []),
    )
    db.add(new_eng)
    await db.flush()

    orig_stages = (
        await db.execute(select(StageConfig).where(StageConfig.engagement_id == orig.id))
    ).scalars().all()
    for st in orig_stages:
        db.add(
            StageConfig(
                organization_id=org_id,
                engagement_id=new_eng.id,
                stage_role=st.stage_role,
                provider=st.provider,
                model_name=st.model_name,
                temperature=st.temperature,
                max_tokens=st.max_tokens,
                budget_cap_usd=st.budget_cap_usd,
                custom_objective=st.custom_objective,
                enabled=st.enabled,
            )
        )

    db.add(
        AuditLog(
            organization_id=org_id,
            engagement_id=new_eng.id,
            user_id=current_user.id,
            action="engagement.rerun_cloned",
            severity="info",
            message=f"Cloned new Re-Run session '{new_eng.name}' from '{orig.name}' ({orig.id})",
            details={"cloned_from_id": orig.id, "new_engagement_id": new_eng.id},
        )
    )
    await db.commit()
    await db.refresh(new_eng)

    await safety_proxy_client.sync_policy(new_eng)
    run = await orchestrator.rerun_from_checkpoint(
        engagement_id=new_eng.id,
        organization_id=org_id,
        auto_execute=auto_execute,
    )
    await sync_command_center_json(db, org_id, include_proxy_rps=False)
    return {
        "ok": True,
        "engagement_id": new_eng.id,
        "cloned_from_id": orig.id,
        "name": new_eng.name,
        "run_id": run.id,
        "state": run.state,
        "step_mode": run.step_mode,
        "resumed_from": run.state,
    }


@router.post("/{engagement_id}/pause")
async def pause_engagement(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    return await orchestrator.pause_run(engagement_id)


@router.post("/{engagement_id}/resume")
async def resume_engagement(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    try:
        return await orchestrator.resume_run(engagement_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{engagement_id}/kill")
async def kill_engagement(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    return await orchestrator.kill_engagement(engagement_id, current_user.organization_id)


@router.post("/{engagement_id}/step-switch")
async def switch_engagement_step(
    engagement_id: str,
    payload: StepSwitchRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    try:
        return await orchestrator.switch_step(engagement_id, payload.step, payload.reason)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{engagement_id}/objective")
async def inject_engagement_objective(
    engagement_id: str,
    payload: ObjectiveInjectRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    return await orchestrator.inject_objective(
        engagement_id=engagement_id,
        organization_id=current_user.organization_id,
        objective=payload.objective,
        stage_role=payload.stage_role,
    )


# ---------- Stage / Model Routing Matrix ----------


@router.get("/{engagement_id}/stage-configs", response_model=List[StageConfigOut])
async def get_stage_configs(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[StageConfigOut]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    rows = (
        await db.execute(select(StageConfig).where(StageConfig.engagement_id == engagement_id))
    ).scalars().all()
    return [StageConfigOut.model_validate(r) for r in rows]


@router.put("/{engagement_id}/stage-configs", response_model=List[StageConfigOut])
async def update_stage_configs(
    engagement_id: str,
    payload: StageConfigBatchUpdate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[StageConfigOut]:
    org_id = current_user.organization_id
    await _get_org_engagement(db, engagement_id, org_id)

    for cfg in payload.stages:
        existing = (
            await db.execute(
                select(StageConfig).where(
                    StageConfig.engagement_id == engagement_id,
                    StageConfig.stage_role == cfg.stage_role,
                )
            )
        ).scalar_one_or_none()
        if existing:
            existing.provider = cfg.provider
            existing.model_name = cfg.model_name
            existing.temperature = cfg.temperature
            existing.max_tokens = cfg.max_tokens
            existing.budget_cap_usd = cfg.budget_cap_usd
            existing.custom_objective = cfg.custom_objective
            existing.enabled = cfg.enabled
        else:
            db.add(
                StageConfig(
                    organization_id=org_id,
                    engagement_id=engagement_id,
                    stage_role=cfg.stage_role,
                    provider=cfg.provider,
                    model_name=cfg.model_name,
                    temperature=cfg.temperature,
                    max_tokens=cfg.max_tokens,
                    budget_cap_usd=cfg.budget_cap_usd,
                    custom_objective=cfg.custom_objective,
                    enabled=cfg.enabled,
                )
            )
    await db.commit()
    rows = (
        await db.execute(select(StageConfig).where(StageConfig.engagement_id == engagement_id))
    ).scalars().all()
    return [StageConfigOut.model_validate(r) for r in rows]


# ---------- VerumX8 Surface, Matrix, Graph, Traffic, OxBurp, Sessions ----------


@router.get("/{engagement_id}/coverage")
async def get_coverage(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    if eng.workspace_path and Path(eng.workspace_path).exists():
        cov = verumx_syncer.parse_coverage_file(Path(eng.workspace_path))
        return {
            "engagement_id": eng.id,
            "triple": {
                "mapped": max(cov["mapped"], eng.coverage_mapped),
                "deep": max(cov["deep"], eng.coverage_deep),
                "unknown": cov["unknown"] if cov["rows"] else eng.coverage_unknown,
            },
            "rows": cov["rows"],
        }
    return {
        "engagement_id": eng.id,
        "triple": {
            "mapped": eng.coverage_mapped,
            "deep": eng.coverage_deep,
            "unknown": eng.coverage_unknown,
        },
        "rows": [],
    }


@router.get("/{engagement_id}/matrix")
async def get_matrix(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    if eng.workspace_path and Path(eng.workspace_path).exists():
        mat = verumx_syncer.parse_matrix_file(Path(eng.workspace_path))
        return {"engagement_id": eng.id, **mat}
    return {"engagement_id": eng.id, "actors": ["unauth", "userA", "userB", "stale"], "rows": []}


@router.get("/{engagement_id}/graph")
async def get_attack_surface_graph(
    engagement_id: str,
    refresh: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Read @xyflow/react Attack Surface Graph directly from attack_surface_graph.json (syncing if missing or refresh=true)."""
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    if refresh:
        await sync_attack_surface_graph_json(db, eng)
    graph_data = read_attack_surface_graph_json(eng)
    if graph_data is None:
        await sync_attack_surface_graph_json(db, eng)
        graph_data = read_attack_surface_graph_json(eng) or {
            "schema_version": 1,
            "source_file": "attack_surface_graph.json",
            "engagement_id": eng.id,
            "nodes": [],
            "edges": [],
        }
    return graph_data


@router.get("/{engagement_id}/traffic")
async def get_traffic(
    engagement_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    events = (
        await db.execute(
            select(TrafficEvent)
            .where(TrafficEvent.engagement_id == eng.id)
            .order_by(TrafficEvent.created_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return {
        "engagement_id": eng.id,
        "count": len(events),
        "blocked_count": sum(1 for e in events if e.blocked),
        "events": [
            {
                "id": e.id,
                "source": e.source,
                "request_id": e.request_id,
                "method": e.method,
                "url": e.url,
                "host": e.host,
                "path": e.path,
                "status_code": e.status_code,
                "content_type": e.content_type,
                "elapsed_ms": e.elapsed_ms,
                "blocked": e.blocked,
                "block_reason": e.block_reason,
                "request_body_preview": e.request_body_preview,
                "response_body_preview": e.response_body_preview,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events
        ],
        "js_files": eng.js_files or [],
    }


@router.post("/{engagement_id}/ingest/oxburp")
async def ingest_oxburp(
    engagement_id: str,
    payload: OxBurpIngestRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    res = await oxburp_bridge.ingest_to_engagement(
        db=db,
        engagement=eng,
        entries=payload.entries,
        jsonl_text=payload.jsonl_text,
        js_files=payload.js_files,
    )
    await sync_attack_surface_graph_json(db, eng)
    await sync_command_center_json(db, current_user.organization_id, include_proxy_rps=False)
    return res


@router.get("/{engagement_id}/sessions", response_model=List[SessionStateOut])
async def get_engagement_sessions(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[SessionStateOut]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    rows = await session_bridge.list_sessions(db, current_user.organization_id, engagement_id)
    return [SessionStateOut.model_validate(r) for r in rows]


# ---------- Findings & Multi-Format Pro Exporter ----------


@router.get("/{engagement_id}/findings", response_model=List[FindingOut])
async def list_findings(
    engagement_id: str,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[FindingOut]:
    await _get_org_engagement(db, engagement_id, current_user.organization_id)
    query = select(Finding).where(Finding.engagement_id == engagement_id)
    if status_filter:
        query = query.where(Finding.status == status_filter)
    if severity:
        query = query.where(Finding.severity == severity.lower())
    rows = (await db.execute(query.order_by(Finding.created_at.desc()))).scalars().all()
    return [FindingOut.model_validate(r) for r in rows]


@router.post("/{engagement_id}/findings", response_model=FindingOut, status_code=status.HTTP_201_CREATED)
async def create_finding(
    engagement_id: str,
    payload: FindingCreate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> FindingOut:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    finding = Finding(
        organization_id=current_user.organization_id,
        engagement_id=eng.id,
        **payload.model_dump(),
    )
    db.add(finding)
    await db.commit()
    await db.refresh(finding)
    await sync_attack_surface_graph_json(db, eng)
    await sync_command_center_json(db, current_user.organization_id, include_proxy_rps=False)
    return FindingOut.model_validate(finding)


@router.get("/{engagement_id}/export/{export_format}")
async def export_engagement_report(
    engagement_id: str,
    export_format: str,
    platform: str = Query(default="hackerone"),
    finding_id: Optional[str] = Query(default=None),
    include_hypotheses: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Response:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    query = select(Finding).where(Finding.engagement_id == eng.id)
    if finding_id:
        query = query.where(Finding.id == finding_id)
    elif not include_hypotheses:
        query = query.where(Finding.status == "verified")
    findings = list((await db.execute(query)).scalars().all())

    fmt = export_format.strip().lower()
    if fmt in {"md", "markdown"}:
        md = exporter.render_markdown(eng, findings, platform=platform)
        return Response(
            content=md.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{eng.slug}-{platform}.md"'},
        )
    if fmt == "pdf":
        pdf_bytes = exporter.render_pdf(eng, findings, platform=platform)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{eng.slug}-report.pdf"'},
        )
    if fmt in {"poc", "script", "curl"}:
        poc = exporter.render_poc_script(eng, findings)
        return Response(
            content=poc.encode("utf-8"),
            media_type="text/x-python; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{eng.slug}-poc.py"'},
        )
    if fmt == "zip":
        zip_bytes = exporter.render_evidence_zip(eng, findings, platform=platform)
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{eng.slug}-evidence.zip"'},
        )

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported export format. Use one of: markdown, md, pdf, poc, zip",
    )


# ---------- Live Browser Viewport Frames (Playwright Chromium Stream) ----------

_FRAME_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


class LiveBrowserNavigateRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2000)


@router.get("/{engagement_id}/browser/frames")
async def list_browser_frames(
    engagement_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    frames = orchestrator.list_live_browser_frames(eng.workspace_path or "")
    return {"engagement_id": eng.id, "frames": frames}


@router.get("/{engagement_id}/browser/frames/{frame_id}")
async def get_browser_frame_image(
    engagement_id: str,
    frame_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> FileResponse:
    if not _FRAME_ID_RE.match(frame_id):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid frame_id")
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    if not eng.workspace_path:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workspace not found")
    shot_path = Path(eng.workspace_path) / "live_browser" / f"{frame_id}.jpg"
    if not shot_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Browser frame not found")
    return FileResponse(path=str(shot_path), media_type="image/jpeg")


@router.post("/{engagement_id}/browser/navigate")
async def navigate_live_browser(
    engagement_id: str,
    payload: LiveBrowserNavigateRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    eng = await _get_org_engagement(db, engagement_id, current_user.organization_id)
    target_url = payload.url.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url.lstrip('/')}"
    res = await orchestrator.capture_live_browser_frame(
        engagement_id=eng.id,
        engagement_slug=eng.slug,
        workspace_path=eng.workspace_path or "",
        url=target_url,
        worker_name="operator",
        action="Manual Navigate",
        timeout_seconds=35,
    )
    if not res.get("ok"):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(res.get("error") or "Failed to capture Live Browser frame"),
        )
    return {"ok": True, "frame": res["frame"]}
