from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from core.db import get_db
from core.security import decode_access_token, get_current_user
from integrations.session_bridge import session_bridge
from models.entities import Engagement, Organization, User
from models.schemas import SessionStateOut, SessionSyncPayload

router = APIRouter(tags=["sessions"])


async def _resolve_org_for_extension_sync(
    request: Request, payload: SessionSyncPayload, db: Any
) -> str:
    """Resolve organization ID from Bearer JWT if present, else from engagement_id or default organization."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        if token:
            claims = decode_access_token(token)
            if claims.get("org_id"):
                return str(claims["org_id"])

    if payload.engagement_id:
        eng = await db.get(Engagement, payload.engagement_id)
        if eng is not None:
            return eng.organization_id

    first_org = (await db.execute(select(Organization).limit(1))).scalar_one_or_none()
    if first_org is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No organization initialized; register or authenticate first",
        )
    return first_org.id


@router.post("/sync")
async def root_compat_sync(
    payload: SessionSyncPayload,
    request: Request,
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    """Root compatibility endpoint matching VerumX8 browser extension POST /sync."""
    org_id = await _resolve_org_for_extension_sync(request, payload, db)
    state = await session_bridge.sync_session(db, org_id, payload)
    return {
        "ok": True,
        "session": SessionStateOut.model_validate(state).model_dump(mode="json"),
    }


@router.post("/api/v1/sessions/sync")
async def api_sync_session(
    payload: SessionSyncPayload,
    request: Request,
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    org_id = await _resolve_org_for_extension_sync(request, payload, db)
    state = await session_bridge.sync_session(db, org_id, payload)
    return {
        "ok": True,
        "session": SessionStateOut.model_validate(state).model_dump(mode="json"),
    }


@router.get("/api/v1/sessions", response_model=List[SessionStateOut])
async def list_all_sessions(
    engagement_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[SessionStateOut]:
    rows = await session_bridge.list_sessions(db, current_user.organization_id, engagement_id)
    return [SessionStateOut.model_validate(r) for r in rows]
