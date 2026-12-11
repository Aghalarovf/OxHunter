from __future__ import annotations

import json
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from core.db import db_manager, get_db
from core.security import get_current_user
from core.vault import get_vault
from integrations.live_state import (
    append_chat_messages,
    create_chat_thread,
    delete_chat_thread,
    get_chat_thread,
    list_chat_threads,
    read_command_center_json,
    rename_chat_thread,
    sync_attack_surface_graph_json,
    sync_command_center_json,
)
from llm.router import (
    SUPPORTED_PROVIDERS,
    LLMRequest,
    ProviderNotConfiguredError,
    StageRoutingConfig,
    llm_router,
)
from models.entities import AuditLog, Engagement, User, VaultSecret
from models.schemas import (
    OrchestratorChatRequest,
    OrchestratorThreadCreate,
    OrchestratorThreadRename,
)
from orchestrator.state_machine import orchestrator

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("/summary")
async def dashboard_summary(
    refresh: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Return Command Center telemetry rendered directly from live command_center.json."""
    org_id = current_user.organization_id
    if refresh:
        await sync_command_center_json(db, org_id, include_proxy_rps=True)
    snapshot = read_command_center_json(org_id)
    if snapshot is None:
        snapshot = await sync_command_center_json(db, org_id, include_proxy_rps=True)
    return snapshot


@router.get("/command-center.json")
async def get_command_center_json_file(
    refresh: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Serve the live command_center.json document directly."""
    org_id = current_user.organization_id
    if refresh:
        await sync_command_center_json(db, org_id, include_proxy_rps=True)
    snapshot = read_command_center_json(org_id)
    if snapshot is None:
        snapshot = await sync_command_center_json(db, org_id, include_proxy_rps=True)
    return snapshot


@router.get("/orchestrator/threads")
async def get_orchestrator_threads(
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    return list_chat_threads(current_user.organization_id)


@router.post("/orchestrator/threads", status_code=status.HTTP_201_CREATED)
async def create_orchestrator_thread(
    payload: OrchestratorThreadCreate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    org_id = current_user.organization_id
    thread = create_chat_thread(
        organization_id=org_id,
        title=payload.title,
        engagement_id=payload.engagement_id,
        stage_role=payload.stage_role,
    )
    await sync_command_center_json(db, org_id, include_proxy_rps=False)
    return thread


@router.get("/orchestrator/threads/{thread_id}")
async def get_orchestrator_thread_detail(
    thread_id: str,
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    thread = get_chat_thread(current_user.organization_id, thread_id)
    if thread is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat thread not found")
    return thread


@router.patch("/orchestrator/threads/{thread_id}")
async def rename_orchestrator_thread(
    thread_id: str,
    payload: OrchestratorThreadRename,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    org_id = current_user.organization_id
    thread = rename_chat_thread(org_id, thread_id, payload.title)
    if thread is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat thread not found")
    await sync_command_center_json(db, org_id, include_proxy_rps=False)
    return thread


@router.delete("/orchestrator/threads/{thread_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_orchestrator_thread(
    thread_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> None:
    org_id = current_user.organization_id
    deleted = delete_chat_thread(org_id, thread_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat thread not found")
    await sync_command_center_json(db, org_id, include_proxy_rps=False)


@router.get("/orchestrator/chat")
async def list_orchestrator_chat(
    thread_id: Optional[str] = Query(default=None),
    engagement_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    org_id = current_user.organization_id
    if thread_id:
        thread = get_chat_thread(org_id, thread_id)
        if thread is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat thread not found")
        return {
            "source_file": "command_center.json",
            "thread_id": thread["id"],
            "thread": thread,
            "messages": list(thread.get("messages") or []),
        }
    snapshot = read_command_center_json(org_id)
    if snapshot is None:
        snapshot = await sync_command_center_json(db, org_id, include_proxy_rps=False)
    messages: List[Dict[str, Any]] = list(snapshot.get("orchestrator_messages") or [])
    if engagement_id:
        messages = [m for m in messages if m.get("engagement_id") in (engagement_id, None)]
    return {
        "source_file": snapshot.get("source_file", "command_center.json"),
        "generated_at": snapshot.get("generated_at"),
        "active_thread_id": snapshot.get("active_thread_id"),
        "threads": snapshot.get("orchestrator_threads") or [],
        "messages": messages,
    }


async def _resolve_chat_provider_and_model(
    db: Any,
    org_id: str,
    requested_provider: Optional[str],
    requested_model: Optional[str],
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Resolve (provider, model_name, decrypted_api_key) from Vault preferences & keys."""
    vault = get_vault()
    rows = list(
        (
            await db.execute(
                select(VaultSecret).where(
                    VaultSecret.organization_id == org_id,
                    VaultSecret.category.in_(["llm_api_key", "llm_provider_pref"]),
                )
            )
        )
        .scalars()
        .all()
    )
    keys_by_provider: Dict[str, VaultSecret] = {}
    prefs_by_provider: Dict[str, str] = {}
    for row in rows:
        meta_model = (row.metadata_json or {}).get("selected_model")
        if row.category == "llm_api_key":
            keys_by_provider[row.provider] = row
            if isinstance(meta_model, str) and meta_model.strip():
                prefs_by_provider[row.provider] = meta_model.strip()
        elif row.category == "llm_provider_pref":
            if row.provider not in prefs_by_provider and isinstance(meta_model, str) and meta_model.strip():
                prefs_by_provider[row.provider] = meta_model.strip()

    chosen_provider: Optional[str] = None
    if requested_provider and requested_provider in SUPPORTED_PROVIDERS:
        chosen_provider = requested_provider
    elif keys_by_provider:
        for candidate in ("anthropic", "openai", "gemini", "openrouter", "deepseek", "ollama"):
            if candidate in keys_by_provider:
                chosen_provider = candidate
                break
        if chosen_provider is None:
            chosen_provider = next(iter(keys_by_provider.keys()))

    if chosen_provider is None:
        return None, None, None

    model_name = (
        (requested_model or "").strip()
        or prefs_by_provider.get(chosen_provider)
        or SUPPORTED_PROVIDERS[chosen_provider]["default_model"]
    )
    api_key: Optional[str] = None
    secret_row = keys_by_provider.get(chosen_provider)
    if secret_row is not None:
        try:
            api_key = vault.decrypt(secret_row.ciphertext, aad=org_id)
        except Exception:
            api_key = None
    return chosen_provider, model_name, api_key


@router.post("/orchestrator/chat")
async def chat_with_orchestrator(
    payload: OrchestratorChatRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Two-way interactive Command Center Orchestrator chat & live AI directive steering."""
    org_id = current_user.organization_id
    message_text = payload.message.strip()
    if not message_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message cannot be empty")

    target_eng: Optional[Engagement] = None
    if payload.engagement_id:
        eng = await db.get(Engagement, payload.engagement_id)
        if eng is None or eng.organization_id != org_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Engagement not found")
        target_eng = eng

    # 1. Inject directive into live orchestrator if an engagement is targeted
    directive_applied = False
    injection_result: Optional[Dict[str, Any]] = None
    if target_eng is not None and payload.inject_as_objective:
        injection_result = await orchestrator.inject_objective(
            engagement_id=target_eng.id,
            organization_id=org_id,
            objective=message_text,
            stage_role=payload.stage_role or None,
        )
        directive_applied = True

    # 2. Record operator message in AuditLog (mirrored into command_center.json)
    op_log = AuditLog(
        organization_id=org_id,
        user_id=current_user.id,
        engagement_id=target_eng.id if target_eng else None,
        action="orchestrator.chat_operator",
        severity="info",
        message=message_text,
        details={
            "stage_role": payload.stage_role or "coordinator",
            "directive_applied": directive_applied,
        },
    )
    db.add(op_log)
    await db.commit()
    await db.refresh(op_log)

    # 3. Build concise live command_center.json + thread history context for the Orchestrator LLM
    prior_thread = get_chat_thread(org_id, payload.thread_id) if payload.thread_id else None
    recent_history = [
        {"role": m.get("role"), "message": str(m.get("message") or "")[:400]}
        for m in ((prior_thread or {}).get("messages") or [])[-8:]
    ]
    snapshot = await sync_command_center_json(db, org_id, include_proxy_rps=False)
    compact_context = {
        "kpis": snapshot.get("kpis"),
        "severity_breakdown": snapshot.get("severity_breakdown"),
        "engagements": [
            {
                "id": e["id"],
                "name": e["name"],
                "status": e["status"],
                "step": e["current_step"],
                "target_url": e["target_url"],
                "coverage": e["coverage"],
                "verified_findings": e["verified_findings"],
                "active_waves": e["active_waves"],
                "blocked_events": e["blocked_events"],
            }
            for e in (snapshot.get("engagements") or [])[:8]
        ],
        "targeted_engagement": target_eng.name if target_eng else "global",
        "directive_injected": directive_applied,
        "stage_role": payload.stage_role or "coordinator",
        "recent_thread_history": recent_history,
    }

    provider, model_name, api_key = await _resolve_chat_provider_and_model(
        db, org_id, payload.provider, payload.model_name
    )

    reply_record: Optional[Dict[str, Any]] = None
    llm_status = "ok"
    llm_error: Optional[str] = None

    if provider is None:
        llm_status = "unconfigured"
        llm_error = (
            "No LLM provider key configured in Vault. Configure a provider & model in Settings -> Vault "
            "to enable live Orchestrator AI responses."
        )
    else:
        system_prompt = (
            "You are the OxHunter Tactical Orchestrator (VerumX8 Two-Step Bug Bounty Control Plane). "
            "Respond concisely in clear operational English. Acknowledge any operator directive injected into "
            "the engagement, summarize the concrete next steps for the assigned stage role, and respect "
            "Safety Proxy guardrails (strict scope, Identity Firewall, zero brute-force/DoS)."
        )
        user_prompt = (
            f"Live command_center.json context:\n{json.dumps(compact_context, indent=2)}\n\n"
            f"Operator directive / message:\n{message_text}"
        )
        cfg = StageRoutingConfig(
            stage_role=payload.stage_role or "coordinator",
            provider=provider,
            model_name=model_name or SUPPORTED_PROVIDERS[provider]["default_model"],
            temperature=0.2,
            max_tokens=1024,
            budget_cap_usd=5.0,
        )
        try:
            resp = await llm_router.complete(
                LLMRequest(
                    stage_role=cfg.stage_role,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    engagement_id=target_eng.id if target_eng else "",
                    stage_config=cfg,
                    api_key=api_key,
                )
            )
            if target_eng is not None:
                target_eng.spent_usd = round(float(target_eng.spent_usd or 0.0) + resp.cost_usd, 6)
                target_eng.total_tokens = int(target_eng.total_tokens or 0) + resp.total_tokens
            reply_log = AuditLog(
                organization_id=org_id,
                user_id=current_user.id,
                engagement_id=target_eng.id if target_eng else None,
                action="orchestrator.chat_reply",
                severity="info",
                message=resp.content,
                details={
                    "stage_role": cfg.stage_role,
                    "provider": resp.provider,
                    "model_name": resp.model_name,
                    "tokens": resp.total_tokens,
                    "cost_usd": resp.cost_usd,
                    "directive_applied": directive_applied,
                },
            )
            db.add(reply_log)
            await db.commit()
            await db.refresh(reply_log)
            reply_record = {
                "id": reply_log.id,
                "role": "orchestrator",
                "message": resp.content,
                "engagement_id": target_eng.id if target_eng else None,
                "stage_role": cfg.stage_role,
                "provider": resp.provider,
                "model_name": resp.model_name,
                "tokens": resp.total_tokens,
                "cost_usd": resp.cost_usd,
                "directive_applied": directive_applied,
                "created_at": reply_log.created_at.isoformat() if reply_log.created_at else None,
            }
        except ProviderNotConfiguredError as exc:
            llm_status = "unconfigured"
            llm_error = str(exc)
        except Exception as exc:
            llm_status = "error"
            llm_error = str(exc)

    operator_record = {
        "id": op_log.id,
        "role": "operator",
        "message": message_text,
        "engagement_id": target_eng.id if target_eng else None,
        "stage_role": payload.stage_role or "coordinator",
        "directive_applied": directive_applied,
        "created_at": op_log.created_at.isoformat() if op_log.created_at else None,
    }
    to_persist = [operator_record]
    if reply_record is not None:
        to_persist.append(reply_record)
    saved_thread = append_chat_messages(
        organization_id=org_id,
        thread_id=payload.thread_id,
        messages=to_persist,
        engagement_id=target_eng.id if target_eng else None,
        stage_role=payload.stage_role or "coordinator",
    )

    # 4. Sync command_center.json & graph JSON after chat/directive
    updated_snapshot = await sync_command_center_json(db, org_id, include_proxy_rps=False)
    if target_eng is not None:
        await sync_attack_surface_graph_json(db, target_eng)

    return {
        "thread_id": saved_thread["id"],
        "thread": saved_thread,
        "operator_message": operator_record,
        "reply": reply_record,
        "directive_applied": directive_applied,
        "injection": injection_result,
        "llm_status": llm_status,
        "llm_error": llm_error,
        "source_file": updated_snapshot.get("source_file", "command_center.json"),
    }


def _sse_frame(event: str, data: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@router.post("/orchestrator/chat/stream")
async def stream_chat_with_orchestrator(
    payload: OrchestratorChatRequest,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> StreamingResponse:
    """Live SSE token-by-token streaming for Command Center Orchestrator chat & AI steering."""
    org_id = current_user.organization_id
    user_id = current_user.id
    message_text = payload.message.strip()
    if not message_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message cannot be empty")

    target_eng: Optional[Engagement] = None
    if payload.engagement_id:
        eng = await db.get(Engagement, payload.engagement_id)
        if eng is None or eng.organization_id != org_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Engagement not found")
        target_eng = eng

    directive_applied = False
    if target_eng is not None and payload.inject_as_objective:
        await orchestrator.inject_objective(
            engagement_id=target_eng.id,
            organization_id=org_id,
            objective=message_text,
            stage_role=payload.stage_role or None,
        )
        directive_applied = True

    op_log = AuditLog(
        organization_id=org_id,
        user_id=user_id,
        engagement_id=target_eng.id if target_eng else None,
        action="orchestrator.chat_operator",
        severity="info",
        message=message_text,
        details={
            "stage_role": payload.stage_role or "coordinator",
            "directive_applied": directive_applied,
        },
    )
    db.add(op_log)
    await db.commit()
    await db.refresh(op_log)

    operator_record = {
        "id": op_log.id,
        "role": "operator",
        "message": message_text,
        "engagement_id": target_eng.id if target_eng else None,
        "stage_role": payload.stage_role or "coordinator",
        "directive_applied": directive_applied,
        "created_at": op_log.created_at.isoformat() if op_log.created_at else None,
    }

    prior_thread = get_chat_thread(org_id, payload.thread_id) if payload.thread_id else None
    recent_history = [
        {"role": m.get("role"), "message": str(m.get("message") or "")[:400]}
        for m in ((prior_thread or {}).get("messages") or [])[-8:]
    ]

    # Persist operator message immediately so thread_id exists even before LLM responds
    saved_thread = append_chat_messages(
        organization_id=org_id,
        thread_id=payload.thread_id,
        messages=[operator_record],
        engagement_id=target_eng.id if target_eng else None,
        stage_role=payload.stage_role or "coordinator",
    )
    thread_id = saved_thread["id"]
    target_eng_id = target_eng.id if target_eng else None
    target_eng_name = target_eng.name if target_eng else "global"

    snapshot = await sync_command_center_json(db, org_id, include_proxy_rps=False)
    compact_context = {
        "kpis": snapshot.get("kpis"),
        "severity_breakdown": snapshot.get("severity_breakdown"),
        "engagements": [
            {
                "id": e["id"],
                "name": e["name"],
                "status": e["status"],
                "step": e["current_step"],
                "target_url": e["target_url"],
                "coverage": e["coverage"],
                "verified_findings": e["verified_findings"],
                "active_waves": e["active_waves"],
                "blocked_events": e["blocked_events"],
            }
            for e in (snapshot.get("engagements") or [])[:8]
        ],
        "targeted_engagement": target_eng_name,
        "directive_injected": directive_applied,
        "stage_role": payload.stage_role or "coordinator",
        "recent_thread_history": recent_history,
    }

    provider, model_name, api_key = await _resolve_chat_provider_and_model(
        db, org_id, payload.provider, payload.model_name
    )

    async def _event_generator() -> AsyncIterator[str]:
        yield _sse_frame(
            "meta",
            {
                "thread_id": thread_id,
                "operator_message": operator_record,
                "directive_applied": directive_applied,
                "provider": provider,
                "model_name": model_name,
            },
        )

        if provider is None:
            yield _sse_frame(
                "done",
                {
                    "thread_id": thread_id,
                    "thread": get_chat_thread(org_id, thread_id),
                    "reply": None,
                    "directive_applied": directive_applied,
                    "llm_status": "unconfigured",
                    "llm_error": (
                        "No LLM provider key configured in Vault. Configure a provider & model in "
                        "Settings -> Vault to enable live Orchestrator AI responses."
                    ),
                },
            )
            return

        system_prompt = (
            "You are the OxHunter Tactical Orchestrator (VerumX8 Two-Step Bug Bounty Control Plane). "
            "Respond concisely in clear operational English. Acknowledge any operator directive injected into "
            "the engagement, summarize the concrete next steps for the assigned stage role, and respect "
            "Safety Proxy guardrails (strict scope, Identity Firewall, zero brute-force/DoS)."
        )
        user_prompt = (
            f"Live command_center.json context:\n{json.dumps(compact_context, indent=2)}\n\n"
            f"Operator directive / message:\n{message_text}"
        )
        cfg = StageRoutingConfig(
            stage_role=payload.stage_role or "coordinator",
            provider=provider,
            model_name=model_name or SUPPORTED_PROVIDERS[provider]["default_model"],
            temperature=0.2,
            max_tokens=1536,
            budget_cap_usd=5.0,
        )

        final_resp = None
        try:
            async for ev in llm_router.stream(
                LLMRequest(
                    stage_role=cfg.stage_role,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    engagement_id=target_eng_id or "",
                    stage_config=cfg,
                    api_key=api_key,
                )
            ):
                if ev["type"] == "delta":
                    yield _sse_frame("delta", {"text": ev["text"]})
                elif ev["type"] == "done":
                    final_resp = ev["response"]
        except ProviderNotConfiguredError as exc:
            yield _sse_frame(
                "done",
                {
                    "thread_id": thread_id,
                    "thread": get_chat_thread(org_id, thread_id),
                    "reply": None,
                    "directive_applied": directive_applied,
                    "llm_status": "unconfigured",
                    "llm_error": str(exc),
                },
            )
            return
        except Exception as exc:
            yield _sse_frame(
                "done",
                {
                    "thread_id": thread_id,
                    "thread": get_chat_thread(org_id, thread_id),
                    "reply": None,
                    "directive_applied": directive_applied,
                    "llm_status": "error",
                    "llm_error": str(exc),
                },
            )
            return

        if final_resp is None:
            yield _sse_frame(
                "done",
                {
                    "thread_id": thread_id,
                    "thread": get_chat_thread(org_id, thread_id),
                    "reply": None,
                    "directive_applied": directive_applied,
                    "llm_status": "error",
                    "llm_error": "Empty stream response from LLM provider.",
                },
            )
            return

        async with db_manager.session() as write_db:
            if target_eng_id:
                eng_row = await write_db.get(Engagement, target_eng_id)
                if eng_row is not None:
                    eng_row.spent_usd = round(float(eng_row.spent_usd or 0.0) + final_resp.cost_usd, 6)
                    eng_row.total_tokens = int(eng_row.total_tokens or 0) + final_resp.total_tokens
            reply_log = AuditLog(
                organization_id=org_id,
                user_id=user_id,
                engagement_id=target_eng_id,
                action="orchestrator.chat_reply",
                severity="info",
                message=final_resp.content,
                details={
                    "stage_role": cfg.stage_role,
                    "provider": final_resp.provider,
                    "model_name": final_resp.model_name,
                    "tokens": final_resp.total_tokens,
                    "cost_usd": final_resp.cost_usd,
                    "directive_applied": directive_applied,
                },
            )
            write_db.add(reply_log)
            await write_db.commit()
            await write_db.refresh(reply_log)

            reply_record = {
                "id": reply_log.id,
                "role": "orchestrator",
                "message": final_resp.content,
                "engagement_id": target_eng_id,
                "stage_role": cfg.stage_role,
                "provider": final_resp.provider,
                "model_name": final_resp.model_name,
                "tokens": final_resp.total_tokens,
                "cost_usd": final_resp.cost_usd,
                "directive_applied": directive_applied,
                "created_at": reply_log.created_at.isoformat() if reply_log.created_at else None,
            }
            updated_thread = append_chat_messages(
                organization_id=org_id,
                thread_id=thread_id,
                messages=[reply_record],
                engagement_id=target_eng_id,
                stage_role=cfg.stage_role,
            )
            await sync_command_center_json(write_db, org_id, include_proxy_rps=False)
            if target_eng_id:
                eng_row = await write_db.get(Engagement, target_eng_id)
                if eng_row is not None:
                    await sync_attack_surface_graph_json(write_db, eng_row)

        yield _sse_frame(
            "done",
            {
                "thread_id": thread_id,
                "thread": updated_thread,
                "reply": reply_record,
                "directive_applied": directive_applied,
                "llm_status": "ok",
                "llm_error": None,
            },
        )

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
