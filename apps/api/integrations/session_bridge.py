from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy import select

from core.vault import get_vault
from models.entities import Engagement, SessionState
from models.schemas import SessionSyncPayload
from orchestrator.events import event_bus


def normalize_actor(raw_actor: str) -> tuple[str, str]:
    val = (raw_actor or "a").strip().lower()
    if val in {"a", "alice", "actor_a", "usera", "user_a", "1"}:
        return "actor_a", "Actor A (Alice)"
    if val in {"b", "bob", "actor_b", "userb", "user_b", "2"}:
        return "actor_b", "Actor B (Bob)"
    return val, f"Actor ({raw_actor})"


def compute_session_health(last_synced_at: datetime, ttl_seconds: int) -> str:
    now = datetime.now(timezone.utc)
    synced = last_synced_at if last_synced_at.tzinfo else last_synced_at.replace(tzinfo=timezone.utc)
    age = (now - synced).total_seconds()
    if age > ttl_seconds:
        return "stale"
    if age > ttl_seconds * 0.75:
        return "expiring"
    return "alive"


class SessionBridge:
    """Dual-Actor (Alice / Bob) encrypted session sync bridge compatible with VerumX8 browser extension."""

    async def sync_session(
        self,
        db: Any,
        organization_id: str,
        payload: SessionSyncPayload,
    ) -> SessionState:
        actor_key, actor_label = normalize_actor(payload.actor)
        domain = (payload.domain or "").strip().lower()
        if not domain and payload.url:
            domain = urlparse(payload.url).netloc.lower()
        if not domain:
            domain = "unknown.local"

        # Auto-match engagement by explicit ID or matching domain in in_scope
        engagement: Optional[Engagement] = None
        if payload.engagement_id:
            engagement = await db.get(Engagement, payload.engagement_id)
            if engagement and engagement.organization_id != organization_id:
                engagement = None
        if engagement is None:
            res = await db.execute(
                select(Engagement).where(Engagement.organization_id == organization_id)
            )
            for eng in res.scalars().all():
                if any(domain == s.lstrip("*.").lower() or domain.endswith("." + s.lstrip("*.").lower()) for s in (eng.in_scope or [])):
                    engagement = eng
                    break

        engagement_id = engagement.id if engagement else payload.engagement_id

        vault = get_vault()
        cookies_enc = vault.encrypt(payload.cookies, aad=organization_id) if payload.cookies else ""
        bearer_enc = vault.encrypt(payload.bearer, aad=organization_id) if payload.bearer else ""
        csrf_enc = vault.encrypt(payload.csrf, aad=organization_id) if payload.csrf else ""
        headers_enc = (
            vault.encrypt(json.dumps(payload.headers), aad=organization_id)
            if payload.headers
            else ""
        )

        cookie_count = payload.cookie_count
        if cookie_count == 0 and payload.cookies:
            cookie_count = len([c for c in payload.cookies.split(";") if "=" in c])

        query = select(SessionState).where(
            SessionState.organization_id == organization_id,
            SessionState.actor == actor_key,
            SessionState.domain == domain,
        )
        if engagement_id:
            query = query.where(SessionState.engagement_id == engagement_id)

        existing = (await db.execute(query)).scalars().first()
        now = datetime.now(timezone.utc)

        if existing:
            existing.url = payload.url or existing.url
            existing.actor_label = actor_label
            if cookies_enc:
                existing.cookies_encrypted = cookies_enc
                existing.cookie_count = cookie_count
            if bearer_enc:
                existing.bearer_encrypted = bearer_enc
                existing.has_bearer = True
            if csrf_enc:
                existing.csrf_encrypted = csrf_enc
                existing.has_csrf = True
            if headers_enc:
                existing.headers_encrypted = headers_enc
            existing.source = payload.source or existing.source
            existing.ttl_seconds = payload.ttl_seconds or existing.ttl_seconds
            existing.health_status = "alive"
            existing.last_synced_at = now
            session_obj = existing
        else:
            session_obj = SessionState(
                organization_id=organization_id,
                engagement_id=engagement_id,
                actor=actor_key,
                actor_label=actor_label,
                domain=domain,
                url=payload.url,
                cookies_encrypted=cookies_enc,
                bearer_encrypted=bearer_enc,
                csrf_encrypted=csrf_enc,
                headers_encrypted=headers_enc,
                cookie_count=cookie_count,
                has_bearer=bool(payload.bearer),
                has_csrf=bool(payload.csrf),
                source=payload.source or "verumx8-extension",
                health_status="alive",
                ttl_seconds=payload.ttl_seconds or 3600,
                last_synced_at=now,
            )
            db.add(session_obj)

        await db.commit()
        await db.refresh(session_obj)

        # Safely update engagement AUTH.md with env:// references (never write plaintext tokens to disk)
        if engagement and engagement.workspace_path:
            auth_file = Path(engagement.workspace_path) / "AUTH.md"
            if auth_file.parent.exists():
                self._update_auth_md_reference(auth_file, actor_key, domain, session_obj)

        if engagement_id:
            await event_bus.publish(
                engagement_id,
                "session_synced",
                {
                    "actor": actor_key,
                    "actor_label": actor_label,
                    "domain": domain,
                    "cookie_count": session_obj.cookie_count,
                    "has_bearer": session_obj.has_bearer,
                    "has_csrf": session_obj.has_csrf,
                    "health_status": session_obj.health_status,
                },
            )
        return session_obj

    @staticmethod
    def _update_auth_md_reference(
        auth_file: Path, actor_key: str, domain: str, state: SessionState
    ) -> None:
        env_var = f"env://OXHUNTER_{actor_key.upper()}_SESSION"
        marker = f"# synced:{actor_key}:{domain}"
        entry = (
            f"\n{marker}\n"
            f"- actor: {actor_key} ({state.actor_label})\n"
            f"  domain: {domain}\n"
            f"  credential_ref: {env_var}\n"
            f"  has_bearer: {str(state.has_bearer).lower()}\n"
            f"  has_csrf: {str(state.has_csrf).lower()}\n"
            f"  synced_at: {state.last_synced_at.isoformat()}\n"
        )
        existing = auth_file.read_text(encoding="utf-8", errors="ignore") if auth_file.exists() else ""
        if marker not in existing:
            auth_file.write_text(existing + entry, encoding="utf-8")

    def decrypt_session_material(self, state: SessionState) -> Dict[str, Any]:
        """Decrypt stored session credentials strictly for internal authorized replay."""
        vault = get_vault()
        aad = state.organization_id
        return {
            "actor": state.actor,
            "domain": state.domain,
            "cookies": vault.decrypt(state.cookies_encrypted, aad=aad) if state.cookies_encrypted else "",
            "bearer": vault.decrypt(state.bearer_encrypted, aad=aad) if state.bearer_encrypted else "",
            "csrf": vault.decrypt(state.csrf_encrypted, aad=aad) if state.csrf_encrypted else "",
            "headers": json.loads(vault.decrypt(state.headers_encrypted, aad=aad)) if state.headers_encrypted else {},
        }

    async def list_sessions(
        self, db: Any, organization_id: str, engagement_id: Optional[str] = None
    ) -> List[SessionState]:
        query = select(SessionState).where(SessionState.organization_id == organization_id)
        if engagement_id:
            query = query.where(SessionState.engagement_id == engagement_id)
        rows = (await db.execute(query)).scalars().all()
        for r in rows:
            r.health_status = compute_session_health(r.last_synced_at, r.ttl_seconds)
        return list(rows)


session_bridge = SessionBridge()
