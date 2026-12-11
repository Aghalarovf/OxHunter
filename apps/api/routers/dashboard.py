from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy import select

from core.db import get_db
from core.security import get_current_user
from integrations.safety_proxy import safety_proxy_client
from models.entities import AuditLog, Engagement, Finding, TrafficEvent, User, WaveJob

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])

ACTIVE_STATUSES = {
    "SCOPE_COMPILE",
    "STEP1_RECON",
    "STEP1_AUTH_MAP",
    "STEP1_WAVE_HUNT",
    "STEP2_REPLAY_VERIFY",
    "STEP2_CRITIC_GATE",
    "REPORTING",
}


def _bucket_5min(dt: datetime) -> datetime:
    utc = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    utc = utc.astimezone(timezone.utc)
    minute = (utc.minute // 5) * 5
    return utc.replace(minute=minute, second=0, microsecond=0)


def _build_real_telemetry_series(
    traffic_events: List[TrafficEvent], audit_logs: List[AuditLog]
) -> List[Dict[str, Any]]:
    """Build time-bucketed telemetry strictly from real TrafficEvent + AuditLog records."""
    if not traffic_events and not audit_logs:
        return []

    buckets: Dict[datetime, Dict[str, Any]] = defaultdict(
        lambda: {"requests": 0, "blocked": 0, "audit_events": 0}
    )
    for ev in traffic_events:
        if ev.created_at:
            b = _bucket_5min(ev.created_at)
            buckets[b]["requests"] += 1
            if ev.blocked:
                buckets[b]["blocked"] += 1

    for log in audit_logs:
        if log.created_at:
            b = _bucket_5min(log.created_at)
            buckets[b]["audit_events"] += 1

    series: List[Dict[str, Any]] = []
    for ts in sorted(buckets.keys())[-24:]:
        row = buckets[ts]
        # Average RPS over the 300-second bucket
        rps = round(row["requests"] / 300.0, 3) if row["requests"] > 0 else 0.0
        series.append(
            {
                "timestamp": ts.isoformat(),
                "label": ts.strftime("%H:%M"),
                "requests": row["requests"],
                "rps": rps,
                "blocked": row["blocked"],
                "audit_events": row["audit_events"],
            }
        )
    return series


@router.get("/summary")
async def dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    org_id = current_user.organization_id
    engagements = list(
        (await db.execute(select(Engagement).where(Engagement.organization_id == org_id)))
        .scalars()
        .all()
    )
    findings = list(
        (await db.execute(select(Finding).where(Finding.organization_id == org_id)))
        .scalars()
        .all()
    )
    traffic_events = list(
        (
            await db.execute(
                select(TrafficEvent)
                .where(TrafficEvent.organization_id == org_id)
                .order_by(TrafficEvent.created_at.desc())
                .limit(1000)
            )
        )
        .scalars()
        .all()
    )
    running_wave_rows = list(
        (
            await db.execute(
                select(WaveJob).where(
                    WaveJob.organization_id == org_id,
                    WaveJob.status == "RUNNING",
                )
            )
        )
        .scalars()
        .all()
    )
    audit_logs = list(
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.organization_id == org_id)
                .order_by(AuditLog.created_at.desc())
                .limit(200)
            )
        )
        .scalars()
        .all()
    )

    verified_findings = [f for f in findings if f.status == "verified"]
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in verified_findings:
        sev = (f.severity or "medium").lower()
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

    blocked_by_eng: Dict[str, int] = defaultdict(int)
    total_blocked = 0
    for ev in traffic_events:
        if ev.blocked:
            total_blocked += 1
            blocked_by_eng[ev.engagement_id] += 1

    waves_by_eng: Dict[str, int] = defaultdict(int)
    for w in running_wave_rows:
        waves_by_eng[w.engagement_id] += 1

    # Query live RPS from Safety Proxy only when reachable; fall back cleanly to 0.0
    proxy_rps_by_eng: Dict[str, float] = {}
    if engagements:
        proxy_health = await safety_proxy_client.health()
        if proxy_health.get("reachable"):
            stats_results = await asyncio.gather(
                *(safety_proxy_client.stats(e.id) for e in engagements),
                return_exceptions=True,
            )
            for eng, st in zip(engagements, stats_results):
                if isinstance(st, dict) and st.get("ok") and isinstance(st.get("data"), dict):
                    proxy_rps_by_eng[eng.id] = float(st["data"].get("current_rps") or 0.0)

    active_hunts = sum(1 for e in engagements if e.status in ACTIVE_STATUSES)
    total_spend = round(sum(float(e.spent_usd or 0.0) for e in engagements), 4)
    total_tokens = sum(int(e.total_tokens or 0) for e in engagements)

    active_engagements: List[Dict[str, Any]] = []
    for e in engagements:
        eng_verified_list = [f for f in verified_findings if f.engagement_id == e.id]
        critical_count = sum(1 for f in eng_verified_list if (f.severity or "").lower() == "critical")
        high_count = sum(1 for f in eng_verified_list if (f.severity or "").lower() == "high")
        medium_count = sum(1 for f in eng_verified_list if (f.severity or "").lower() == "medium")
        low_count = sum(1 for f in eng_verified_list if (f.severity or "").lower() == "low")
        active_engagements.append(
            {
                "id": e.id,
                "name": e.name,
                "slug": e.slug,
                "platform": e.platform,
                "target_url": e.target_url,
                "status": e.status,
                "current_step": e.current_step,
                "burp_mode": e.burp_mode,
                "rps_limit": e.rps_limit,
                "live_rps": proxy_rps_by_eng.get(e.id, 0.0),
                "spent_usd": round(float(e.spent_usd or 0.0), 4),
                "token_budget_usd": e.token_budget_usd,
                "verified_findings": len(eng_verified_list),
                "critical_count": critical_count,
                "high_count": high_count,
                "medium_count": medium_count,
                "low_count": low_count,
                "blocked_events": blocked_by_eng.get(e.id, 0),
                "active_waves": waves_by_eng.get(e.id, 0),
                "coverage": {
                    "mapped": e.coverage_mapped,
                    "deep": e.coverage_deep,
                    "unknown": e.coverage_unknown,
                },
                "updated_at": e.updated_at.isoformat() if e.updated_at else None,
            }
        )

    return {
        "kpis": {
            "active_hunts": active_hunts,
            "running_waves": len(running_wave_rows),
            "total_engagements": len(engagements),
            "verified_findings": len(verified_findings),
            "hypotheses_count": len(findings) - len(verified_findings),
            "blocked_guardrail_events": total_blocked,
            "total_token_spend_usd": total_spend,
            "total_tokens": total_tokens,
        },
        "severity_breakdown": severity_breakdown,
        "telemetry_series": _build_real_telemetry_series(traffic_events, audit_logs),
        "engagements": active_engagements,
        "recent_audit": [
            {
                "id": a.id,
                "action": a.action,
                "severity": a.severity,
                "message": a.message,
                "engagement_id": a.engagement_id,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in audit_logs[:15]
        ],
    }
