from __future__ import annotations

import asyncio
import json
import os
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy import select

from core.config import get_settings
from core.db import db_manager
from integrations.safety_proxy import safety_proxy_client
from models.entities import AuditLog, Engagement, Finding, TrafficEvent, WaveJob

ACTIVE_STATUSES = {
    "SCOPE_COMPILE",
    "STEP1_RECON",
    "STEP1_AUTH_MAP",
    "STEP1_WAVE_HUNT",
    "STEP2_REPLAY_VERIFY",
    "STEP2_CRITIC_GATE",
    "REPORTING",
}


def _atomic_write_json(target: Path, payload: Dict[str, Any]) -> None:
    """Write JSON atomically via temp file + os.replace so live readers never see partial files."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def get_command_center_json_path(organization_id: Optional[str] = None) -> Path:
    root = Path(get_settings().engagements_dir)
    if organization_id:
        safe_org = "".join(c if c.isalnum() or c in "-_" else "_" for c in organization_id)
        return root / f".command_center_{safe_org}.json"
    return root / "command_center.json"


def get_attack_surface_graph_json_path(engagement: Engagement) -> Path:
    if engagement.workspace_path:
        base = Path(engagement.workspace_path)
    else:
        base = Path(get_settings().engagements_dir) / (engagement.slug or engagement.id)
    return base / "attack_surface_graph.json"


def _bucket_5min(dt: datetime) -> datetime:
    utc = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    utc = utc.astimezone(timezone.utc)
    minute = (utc.minute // 5) * 5
    return utc.replace(minute=minute, second=0, microsecond=0)


def _build_real_telemetry_series(
    traffic_events: List[TrafficEvent], audit_logs: List[AuditLog]
) -> List[Dict[str, Any]]:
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


async def build_command_center_payload(
    db: Any,
    organization_id: str,
    include_proxy_rps: bool = True,
) -> Dict[str, Any]:
    engagements = list(
        (await db.execute(select(Engagement).where(Engagement.organization_id == organization_id)))
        .scalars()
        .all()
    )
    findings = list(
        (await db.execute(select(Finding).where(Finding.organization_id == organization_id)))
        .scalars()
        .all()
    )
    traffic_events = list(
        (
            await db.execute(
                select(TrafficEvent)
                .where(TrafficEvent.organization_id == organization_id)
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
                    WaveJob.organization_id == organization_id,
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
                .where(AuditLog.organization_id == organization_id)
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
    recent_guardrail_events: List[Dict[str, Any]] = []
    eng_name_by_id = {e.id: e.name for e in engagements}
    for ev in traffic_events:
        if ev.blocked:
            total_blocked += 1
            blocked_by_eng[ev.engagement_id] += 1
            if len(recent_guardrail_events) < 20:
                recent_guardrail_events.append(
                    {
                        "id": ev.id,
                        "timestamp": ev.created_at.isoformat() if ev.created_at else "",
                        "engagement_id": ev.engagement_id,
                        "engagement_name": eng_name_by_id.get(ev.engagement_id, ""),
                        "method": ev.method,
                        "url": ev.url or ev.path,
                        "status_code": ev.status_code or 403,
                        "reason": ev.block_reason or "policy_blocked",
                        "actor": ev.source or "safety_proxy",
                    }
                )

    waves_by_eng: Dict[str, int] = defaultdict(int)
    for w in running_wave_rows:
        waves_by_eng[w.engagement_id] += 1

    proxy_rps_by_eng: Dict[str, float] = {}
    if include_proxy_rps and engagements:
        try:
            proxy_health = await safety_proxy_client.health()
            if proxy_health.get("reachable"):
                stats_results = await asyncio.gather(
                    *(safety_proxy_client.stats(e.id) for e in engagements),
                    return_exceptions=True,
                )
                for eng, st in zip(engagements, stats_results):
                    if isinstance(st, dict) and st.get("ok") and isinstance(st.get("data"), dict):
                        proxy_rps_by_eng[eng.id] = float(st["data"].get("current_rps") or 0.0)
        except Exception:
            pass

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
                "total_tokens": int(e.total_tokens or 0),
                "token_budget_usd": e.token_budget_usd,
                "verified_findings": len(eng_verified_list),
                "critical_count": critical_count,
                "high_count": high_count,
                "medium_count": medium_count,
                "low_count": low_count,
                "blocked_events": blocked_by_eng.get(e.id, 0),
                "active_waves": waves_by_eng.get(e.id, 0),
                "max_parallel_hunters": e.max_parallel_hunters,
                "coverage": {
                    "mapped": e.coverage_mapped,
                    "deep": e.coverage_deep,
                    "unknown": e.coverage_unknown,
                },
                "graph_file": str(get_attack_surface_graph_json_path(e)),
                "updated_at": e.updated_at.isoformat() if e.updated_at else None,
            }
        )

    orchestrator_messages: List[Dict[str, Any]] = []
    for a in reversed(audit_logs):
        if a.action in {"orchestrator.chat_operator", "orchestrator.chat_reply"}:
            details = a.details if isinstance(a.details, dict) else {}
            orchestrator_messages.append(
                {
                    "id": a.id,
                    "role": "operator" if a.action == "orchestrator.chat_operator" else "orchestrator",
                    "message": a.message,
                    "engagement_id": a.engagement_id,
                    "stage_role": details.get("stage_role", "coordinator"),
                    "provider": details.get("provider"),
                    "model_name": details.get("model_name"),
                    "tokens": details.get("tokens", 0),
                    "cost_usd": details.get("cost_usd", 0.0),
                    "directive_applied": bool(details.get("directive_applied", False)),
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
            )
    orchestrator_messages = orchestrator_messages[-50:]

    return {
        "schema_version": 1,
        "source_file": "command_center.json",
        "organization_id": organization_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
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
        "recent_guardrail_events": recent_guardrail_events,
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
        "orchestrator_messages": orchestrator_messages,
    }


async def sync_command_center_json(
    db: Any,
    organization_id: str,
    include_proxy_rps: bool = True,
) -> Dict[str, Any]:
    """Compute live Command Center state and atomically write command_center.json."""
    payload = await build_command_center_payload(db, organization_id, include_proxy_rps=include_proxy_rps)
    org_path = get_command_center_json_path(organization_id)
    shared_path = get_command_center_json_path(None)
    _atomic_write_json(org_path, payload)
    _atomic_write_json(shared_path, payload)
    return payload


def read_command_center_json(organization_id: str) -> Optional[Dict[str, Any]]:
    """Read Command Center snapshot directly from command_center.json on disk."""
    for candidate in (get_command_center_json_path(organization_id), get_command_center_json_path(None)):
        if candidate.exists():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("organization_id") == organization_id:
                    return data
            except Exception:
                continue
    return None


async def build_attack_surface_graph_payload(db: Any, engagement: Engagement) -> Dict[str, Any]:
    """Build @xyflow/react Attack Surface Graph from real scope, VerumX8 coverage, traffic, JS routes, and findings."""
    findings = list(
        (await db.execute(select(Finding).where(Finding.engagement_id == engagement.id)))
        .scalars()
        .all()
    )
    traffic_events = list(
        (
            await db.execute(
                select(TrafficEvent)
                .where(TrafficEvent.engagement_id == engagement.id)
                .order_by(TrafficEvent.created_at.desc())
                .limit(200)
            )
        )
        .scalars()
        .all()
    )
    from integrations.verumx_sync import verumx_syncer

    cov = (
        verumx_syncer.parse_coverage_file(Path(engagement.workspace_path))
        if engagement.workspace_path and Path(engagement.workspace_path).exists()
        else {"rows": []}
    )

    nodes: List[Dict[str, Any]] = [
        {
            "id": "target-root",
            "type": "target",
            "position": {"x": 40, "y": 160},
            "data": {
                "label": engagement.name,
                "subtitle": engagement.target_url or engagement.slug,
                "kind": "target",
                "status": engagement.status,
            },
        }
    ]
    edges: List[Dict[str, Any]] = []

    domains = list(engagement.in_scope or [])
    if not domains and (engagement.target_url or engagement.slug):
        domains = [engagement.target_url or engagement.slug]

    domain_ids: Dict[str, str] = {}
    for idx, dom in enumerate(domains[:10]):
        dom_id = f"domain-{idx}"
        domain_ids[dom.lower()] = dom_id
        nodes.append(
            {
                "id": dom_id,
                "type": "domain",
                "position": {"x": 300, "y": 40 + idx * 105},
                "data": {"label": dom, "subtitle": "in-scope", "kind": "subdomain"},
            }
        )
        edges.append({"id": f"e-root-{dom_id}", "source": "target-root", "target": dom_id})

    # Collect unique routes from VerumX8 coverage, OxBurp JS files, and real TrafficEvent paths
    route_items: List[Dict[str, str]] = []
    seen_routes: set[str] = set()
    for row in cov.get("rows", [])[:15]:
        label = str(row.get("node") or "").strip()
        if label and label not in seen_routes:
            seen_routes.add(label)
            route_items.append({"label": label, "status": str(row.get("status") or "mapped"), "source": "verumx8"})

    for js_entry in (engagement.js_files or [])[:10]:
        if isinstance(js_entry, dict):
            for rt in (js_entry.get("extracted_routes") or js_entry.get("routes") or [])[:8]:
                rt_str = str(rt).strip()
                if rt_str and rt_str not in seen_routes:
                    seen_routes.add(rt_str)
                    route_items.append({"label": rt_str, "status": "js_route", "source": "oxburp_js"})

    for ev in traffic_events:
        path = (ev.path or urlparse(ev.url or "").path or "").strip()
        if path and path != "/" and path not in seen_routes and len(route_items) < 20:
            seen_routes.add(path)
            route_items.append(
                {
                    "label": f"{ev.method} {path}",
                    "status": f"HTTP {ev.status_code}" if ev.status_code else "observed",
                    "source": ev.source or "traffic",
                }
            )

    route_id_by_label: Dict[str, str] = {}
    for idx, rt in enumerate(route_items[:18]):
        ep_id = f"route-{idx}"
        route_id_by_label[rt["label"].lower()] = ep_id
        parent_dom = "domain-0" if domains else "target-root"
        is_joint = any(k in rt["label"].lower() for k in ("/auth", "/login", "/admin", "/api", "/user", "/pay", "/token"))
        nodes.append(
            {
                "id": ep_id,
                "type": "joint" if is_joint else "route",
                "position": {"x": 580, "y": 20 + idx * 80},
                "data": {
                    "label": rt["label"],
                    "subtitle": f"{rt['source']} · {rt['status']}",
                    "status": rt["status"],
                    "kind": "joint" if is_joint else "route",
                },
            }
        )
        edges.append({"id": f"e-{parent_dom}-{ep_id}", "source": parent_dom, "target": ep_id})

    for idx, f in enumerate(findings[:15]):
        f_id = f"finding-{f.id}"
        parent = "domain-0" if domains else "target-root"
        ep_lower = (f.endpoint or "").lower()
        for r_label, r_id in route_id_by_label.items():
            if ep_lower and (ep_lower in r_label or r_label in ep_lower):
                parent = r_id
                break
        else:
            if route_items:
                parent = "route-0"
        nodes.append(
            {
                "id": f_id,
                "type": "finding",
                "position": {"x": 880, "y": 40 + idx * 95},
                "data": {
                    "label": f.title,
                    "subtitle": f"{(f.severity or 'HIGH').upper()} · CVSS {f.cvss_score}",
                    "severity": (f.severity or "HIGH").upper(),
                    "status": f.status,
                    "cvss": f.cvss_score,
                    "endpoint": f.endpoint,
                    "kind": "finding",
                },
            }
        )
        edges.append({"id": f"e-{parent}-{f_id}", "source": parent, "target": f_id, "animated": True})

    graph_path = get_attack_surface_graph_json_path(engagement)
    return {
        "schema_version": 1,
        "source_file": graph_path.name,
        "engagement_id": engagement.id,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "nodes": nodes,
        "edges": edges,
    }


async def sync_attack_surface_graph_json(db: Any, engagement: Engagement) -> Dict[str, Any]:
    """Generate and atomically persist attack_surface_graph.json for an engagement."""
    payload = await build_attack_surface_graph_payload(db, engagement)
    _atomic_write_json(get_attack_surface_graph_json_path(engagement), payload)
    return payload


def read_attack_surface_graph_json(engagement: Engagement) -> Optional[Dict[str, Any]]:
    """Read attack_surface_graph.json directly from disk if present and valid."""
    path = get_attack_surface_graph_json_path(engagement)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("nodes"), list) and isinstance(data.get("edges"), list):
            data.setdefault("source_file", path.name)
            data.setdefault("engagement_id", engagement.id)
            return data
    except Exception:
        return None
    return None


async def sync_live_state_async(
    organization_id: str,
    engagement_id: Optional[str] = None,
    include_proxy_rps: bool = False,
) -> None:
    """Safe helper called by the Orchestrator during live execution to persist command_center.json and graph JSON."""
    try:
        async with db_manager.session() as db:
            await sync_command_center_json(db, organization_id, include_proxy_rps=include_proxy_rps)
            if engagement_id:
                eng = await db.get(Engagement, engagement_id)
                if eng is not None and eng.organization_id == organization_id:
                    await sync_attack_surface_graph_json(db, eng)
    except Exception:
        # Never abort an active hunt on a non-fatal live snapshot write failure
        return
