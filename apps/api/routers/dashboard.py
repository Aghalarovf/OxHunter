from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy import select

from core.db import get_db
from core.security import get_current_user
from models.entities import AuditLog, Engagement, Finding, TrafficEvent, User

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


@router.get("/summary")
async def dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    org_id = current_user.organization_id
    engagements = (
        await db.execute(select(Engagement).where(Engagement.organization_id == org_id))
    ).scalars().all()
    findings = (
        await db.execute(select(Finding).where(Finding.organization_id == org_id))
    ).scalars().all()
    blocked_traffic = (
        await db.execute(
            select(TrafficEvent).where(
                TrafficEvent.organization_id == org_id,
                TrafficEvent.blocked.is_(True),
            )
        )
    ).scalars().all()
    recent_audit = (
        await db.execute(
            select(AuditLog)
            .where(AuditLog.organization_id == org_id)
            .order_by(AuditLog.created_at.desc())
            .limit(15)
        )
    ).scalars().all()

    verified_findings = [f for f in findings if f.status == "verified"]
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in verified_findings:
        sev = (f.severity or "medium").lower()
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

    active_hunts = sum(1 for e in engagements if e.status in ACTIVE_STATUSES)
    total_spend = round(sum(float(e.spent_usd or 0.0) for e in engagements), 4)
    total_tokens = sum(int(e.total_tokens or 0) for e in engagements)

    active_engagements: List[Dict[str, Any]] = []
    for e in engagements:
        eng_verified = sum(1 for f in verified_findings if f.engagement_id == e.id)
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
                "spent_usd": round(float(e.spent_usd or 0.0), 4),
                "token_budget_usd": e.token_budget_usd,
                "verified_findings": eng_verified,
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
            "total_engagements": len(engagements),
            "verified_findings": len(verified_findings),
            "hypotheses_count": len(findings) - len(verified_findings),
            "blocked_guardrail_events": len(blocked_traffic),
            "total_token_spend_usd": total_spend,
            "total_tokens": total_tokens,
        },
        "severity_breakdown": severity_breakdown,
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
            for a in recent_audit
        ],
    }
