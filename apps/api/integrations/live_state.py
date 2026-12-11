from __future__ import annotations

import asyncio
import json
import os
import tempfile
import uuid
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


def get_chat_threads_json_path(organization_id: str) -> Path:
    root = Path(get_settings().engagements_dir)
    safe_org = "".join(c if c.isalnum() or c in "-_" else "_" for c in organization_id)
    return root / f"orchestrator_chats_{safe_org}.json"


def _summarize_thread(thread: Dict[str, Any]) -> Dict[str, Any]:
    msgs = thread.get("messages") or []
    last_msg = msgs[-1] if msgs else None
    return {
        "id": thread["id"],
        "title": thread.get("title") or "Untitled Session",
        "engagement_id": thread.get("engagement_id"),
        "stage_role": thread.get("stage_role") or "coordinator",
        "message_count": len(msgs),
        "total_tokens": int(thread.get("total_tokens") or 0),
        "total_cost_usd": round(float(thread.get("total_cost_usd") or 0.0), 6),
        "last_message_preview": (str(last_msg.get("message") or "")[:120] if last_msg else ""),
        "created_at": thread.get("created_at"),
        "updated_at": thread.get("updated_at"),
    }


def load_chat_store(organization_id: str) -> Dict[str, Any]:
    path = get_chat_threads_json_path(organization_id)
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("threads"), list):
                return data
        except Exception:
            pass
    return {"schema_version": 1, "organization_id": organization_id, "active_thread_id": None, "threads": []}


def save_chat_store(organization_id: str, store: Dict[str, Any]) -> None:
    store["schema_version"] = 1
    store["organization_id"] = organization_id
    store["updated_at"] = datetime.now(timezone.utc).isoformat()
    _atomic_write_json(get_chat_threads_json_path(organization_id), store)


def list_chat_threads(organization_id: str) -> Dict[str, Any]:
    store = load_chat_store(organization_id)
    threads_sorted = sorted(
        store.get("threads") or [],
        key=lambda t: str(t.get("updated_at") or t.get("created_at") or ""),
        reverse=True,
    )
    active_id = store.get("active_thread_id")
    if active_id and not any(t.get("id") == active_id for t in threads_sorted):
        active_id = threads_sorted[0]["id"] if threads_sorted else None
    return {
        "active_thread_id": active_id,
        "threads": [_summarize_thread(t) for t in threads_sorted],
    }


def get_chat_thread(organization_id: str, thread_id: str) -> Optional[Dict[str, Any]]:
    store = load_chat_store(organization_id)
    for t in store.get("threads") or []:
        if t.get("id") == thread_id:
            return t
    return None


def create_chat_thread(
    organization_id: str,
    title: Optional[str] = None,
    engagement_id: Optional[str] = None,
    stage_role: str = "coordinator",
) -> Dict[str, Any]:
    store = load_chat_store(organization_id)
    now = datetime.now(timezone.utc).isoformat()
    thread = {
        "id": str(uuid.uuid4()),
        "title": (title or "").strip()[:160] or "New Orchestrator Chat",
        "engagement_id": engagement_id,
        "stage_role": stage_role or "coordinator",
        "created_at": now,
        "updated_at": now,
        "total_tokens": 0,
        "total_cost_usd": 0.0,
        "messages": [],
    }
    store.setdefault("threads", []).insert(0, thread)
    store["active_thread_id"] = thread["id"]
    save_chat_store(organization_id, store)
    return thread


def append_chat_messages(
    organization_id: str,
    thread_id: Optional[str],
    messages: List[Dict[str, Any]],
    engagement_id: Optional[str] = None,
    stage_role: str = "coordinator",
) -> Dict[str, Any]:
    store = load_chat_store(organization_id)
    threads = store.setdefault("threads", [])
    target: Optional[Dict[str, Any]] = None
    if thread_id:
        for t in threads:
            if t.get("id") == thread_id:
                target = t
                break
    now = datetime.now(timezone.utc).isoformat()
    if target is None:
        first_text = ""
        for m in messages:
            if m.get("role") == "operator" and m.get("message"):
                first_text = str(m["message"]).strip()
                break
        auto_title = (first_text[:56] + "...") if len(first_text) > 56 else (first_text or "Orchestrator Chat")
        target = {
            "id": thread_id or str(uuid.uuid4()),
            "title": auto_title,
            "engagement_id": engagement_id,
            "stage_role": stage_role or "coordinator",
            "created_at": now,
            "updated_at": now,
            "total_tokens": 0,
            "total_cost_usd": 0.0,
            "messages": [],
        }
        threads.insert(0, target)
    else:
        if target.get("title") in {"", "New Orchestrator Chat", "Untitled Session"} and messages:
            for m in messages:
                if m.get("role") == "operator" and m.get("message"):
                    ft = str(m["message"]).strip()
                    target["title"] = (ft[:56] + "...") if len(ft) > 56 else ft
                    break
        if engagement_id is not None:
            target["engagement_id"] = engagement_id
        if stage_role:
            target["stage_role"] = stage_role

    for m in messages:
        target.setdefault("messages", []).append(m)
        target["total_tokens"] = int(target.get("total_tokens") or 0) + int(m.get("tokens") or 0)
        target["total_cost_usd"] = round(
            float(target.get("total_cost_usd") or 0.0) + float(m.get("cost_usd") or 0.0), 6
        )
    target["messages"] = target["messages"][-200:]
    target["updated_at"] = now
    store["active_thread_id"] = target["id"]
    save_chat_store(organization_id, store)
    return target


def rename_chat_thread(organization_id: str, thread_id: str, title: str) -> Optional[Dict[str, Any]]:
    store = load_chat_store(organization_id)
    for t in store.get("threads") or []:
        if t.get("id") == thread_id:
            t["title"] = title.strip()[:160]
            t["updated_at"] = datetime.now(timezone.utc).isoformat()
            save_chat_store(organization_id, store)
            return t
    return None


def delete_chat_thread(organization_id: str, thread_id: str) -> bool:
    store = load_chat_store(organization_id)
    before = len(store.get("threads") or [])
    store["threads"] = [t for t in (store.get("threads") or []) if t.get("id") != thread_id]
    if len(store["threads"]) == before:
        return False
    if store.get("active_thread_id") == thread_id:
        store["active_thread_id"] = store["threads"][0]["id"] if store["threads"] else None
    save_chat_store(organization_id, store)
    return True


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
        (
            await db.execute(
                select(Engagement)
                .where(Engagement.organization_id == organization_id)
                .order_by(Engagement.created_at.desc())
            )
        )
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

    chat_store = load_chat_store(organization_id)
    threads_list = sorted(
        chat_store.get("threads") or [],
        key=lambda t: str(t.get("updated_at") or t.get("created_at") or ""),
        reverse=True,
    )
    active_thread_id = chat_store.get("active_thread_id")
    active_thread: Optional[Dict[str, Any]] = None
    for t in threads_list:
        if t.get("id") == active_thread_id:
            active_thread = t
            break
    if active_thread is None and threads_list:
        active_thread = threads_list[0]
        active_thread_id = active_thread.get("id")

    if active_thread is not None:
        orchestrator_messages = list(active_thread.get("messages") or [])[-50:]
    else:
        orchestrator_messages = []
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
        "active_thread_id": active_thread_id,
        "orchestrator_threads": [_summarize_thread(t) for t in threads_list],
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
