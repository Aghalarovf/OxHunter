from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from core.db import get_db
from core.security import get_current_user
from core.vault import get_vault
from llm.router import SUPPORTED_PROVIDERS
from models.entities import AuditLog, User, VaultSecret
from models.schemas import VaultSecretCreate, VaultSecretOut

router = APIRouter(prefix="/api/v1/vault", tags=["vault"])


@router.get("/secrets", response_model=List[VaultSecretOut])
async def list_secrets(
    category: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> List[VaultSecretOut]:
    query = select(VaultSecret).where(VaultSecret.organization_id == current_user.organization_id)
    if category:
        query = query.where(VaultSecret.category == category)
    rows = (await db.execute(query)).scalars().all()
    return [VaultSecretOut.model_validate(r) for r in rows]


@router.post("/secrets", response_model=VaultSecretOut, status_code=status.HTTP_201_CREATED)
async def upsert_secret(
    payload: VaultSecretCreate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> VaultSecretOut:
    org_id = current_user.organization_id
    vault = get_vault()
    ciphertext = vault.encrypt(payload.value, aad=org_id)
    preview = vault.mask_secret(payload.value)

    existing = (
        await db.execute(
            select(VaultSecret).where(
                VaultSecret.organization_id == org_id,
                VaultSecret.category == payload.category,
                VaultSecret.name == payload.name,
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.provider = payload.provider
        existing.ciphertext = ciphertext
        existing.masked_preview = preview
        existing.metadata_json = payload.metadata
        secret_obj = existing
    else:
        secret_obj = VaultSecret(
            organization_id=org_id,
            category=payload.category,
            provider=payload.provider,
            name=payload.name,
            ciphertext=ciphertext,
            masked_preview=preview,
            metadata_json=payload.metadata,
        )
        db.add(secret_obj)

    db.add(
        AuditLog(
            organization_id=org_id,
            user_id=current_user.id,
            action="vault.secret_upserted",
            severity="info",
            message=f"Stored AES-256-GCM secret '{payload.name}' ({payload.category}/{payload.provider})",
        )
    )
    await db.commit()
    await db.refresh(secret_obj)
    return VaultSecretOut.model_validate(secret_obj)


@router.delete("/secrets/{secret_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_secret(
    secret_id: str,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> None:
    secret = await db.get(VaultSecret, secret_id)
    if secret is None or secret.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault secret not found")
    await db.delete(secret)
    await db.commit()


@router.get("/providers")
async def list_providers(
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        await db.execute(
            select(VaultSecret).where(
                VaultSecret.organization_id == current_user.organization_id,
                VaultSecret.category == "llm_api_key",
            )
        )
    ).scalars().all()
    configured = {r.provider: r.masked_preview for r in rows}
    providers = []
    for key, meta in SUPPORTED_PROVIDERS.items():
        providers.append(
            {
                "id": key,
                "label": meta["label"],
                "default_model": meta["default_model"],
                "models": meta["models"],
                "configured": key in configured,
                "masked_preview": configured.get(key),
                "price_per_1m_input": meta["price_per_1m_input"],
                "price_per_1m_output": meta["price_per_1m_output"],
            }
        )
    return {"providers": providers}
