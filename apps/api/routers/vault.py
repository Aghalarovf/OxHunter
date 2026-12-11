from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from core.db import get_db
from core.security import get_current_user
from core.vault import get_vault
from llm.router import SUPPORTED_PROVIDERS
from models.entities import AuditLog, User, VaultSecret
from models.schemas import VaultProviderModelUpdate, VaultSecretCreate, VaultSecretOut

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
        merged_meta = dict(existing.metadata_json or {})
        merged_meta.update(payload.metadata or {})
        existing.provider = payload.provider
        existing.ciphertext = ciphertext
        existing.masked_preview = preview
        existing.metadata_json = merged_meta
        secret_obj = existing
    else:
        secret_obj = VaultSecret(
            organization_id=org_id,
            category=payload.category,
            provider=payload.provider,
            name=payload.name,
            ciphertext=ciphertext,
            masked_preview=preview,
            metadata_json=dict(payload.metadata or {}),
        )
        db.add(secret_obj)

    # Keep provider preference row in sync if a selected_model was supplied
    selected_model = (payload.metadata or {}).get("selected_model")
    if isinstance(selected_model, str) and selected_model.strip() and payload.category == "llm_api_key":
        pref = (
            await db.execute(
                select(VaultSecret).where(
                    VaultSecret.organization_id == org_id,
                    VaultSecret.category == "llm_provider_pref",
                    VaultSecret.provider == payload.provider,
                )
            )
        ).scalar_one_or_none()
        if pref is not None:
            pref.metadata_json = {"selected_model": selected_model.strip()}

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


@router.put("/providers/{provider}/model")
async def update_provider_model(
    provider: str,
    payload: VaultProviderModelUpdate,
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    if provider not in SUPPORTED_PROVIDERS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unsupported provider '{provider}'",
        )
    org_id = current_user.organization_id
    model_name = payload.model.strip()

    key_row = (
        await db.execute(
            select(VaultSecret).where(
                VaultSecret.organization_id == org_id,
                VaultSecret.category == "llm_api_key",
                VaultSecret.provider == provider,
            )
        )
    ).scalar_one_or_none()
    if key_row is not None:
        meta = dict(key_row.metadata_json or {})
        meta["selected_model"] = model_name
        key_row.metadata_json = meta

    pref_row = (
        await db.execute(
            select(VaultSecret).where(
                VaultSecret.organization_id == org_id,
                VaultSecret.category == "llm_provider_pref",
                VaultSecret.provider == provider,
            )
        )
    ).scalar_one_or_none()
    if pref_row is not None:
        pref_row.metadata_json = {"selected_model": model_name}
    else:
        vault = get_vault()
        db.add(
            VaultSecret(
                organization_id=org_id,
                category="llm_provider_pref",
                provider=provider,
                name=f"{provider}_model_pref",
                ciphertext=vault.encrypt(model_name, aad=org_id),
                masked_preview=model_name,
                metadata_json={"selected_model": model_name},
            )
        )

    db.add(
        AuditLog(
            organization_id=org_id,
            user_id=current_user.id,
            action="vault.model_selected",
            severity="info",
            message=f"Selected default model '{model_name}' for provider '{provider}'",
        )
    )
    await db.commit()
    return {"provider": provider, "selected_model": model_name}


@router.get("/providers")
async def list_providers(
    current_user: User = Depends(get_current_user),
    db: Any = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        await db.execute(
            select(VaultSecret).where(
                VaultSecret.organization_id == current_user.organization_id,
                VaultSecret.category.in_(["llm_api_key", "llm_provider_pref"]),
            )
        )
    ).scalars().all()
    configured: Dict[str, str] = {}
    selected_models: Dict[str, str] = {}
    for r in rows:
        meta_model = (r.metadata_json or {}).get("selected_model")
        if r.category == "llm_api_key":
            configured[r.provider] = r.masked_preview
            if isinstance(meta_model, str) and meta_model.strip():
                selected_models[r.provider] = meta_model.strip()
        elif r.category == "llm_provider_pref":
            if r.provider not in selected_models and isinstance(meta_model, str) and meta_model.strip():
                selected_models[r.provider] = meta_model.strip()

    providers = []
    for key, meta in SUPPORTED_PROVIDERS.items():
        selected = selected_models.get(key) or meta["default_model"]
        models = list(meta["models"])
        if selected and selected not in models:
            models.append(selected)
        providers.append(
            {
                "id": key,
                "label": meta["label"],
                "default_model": meta["default_model"],
                "selected_model": selected,
                "models": models,
                "configured": key in configured,
                "masked_preview": configured.get(key),
                "price_per_1m_input": meta["price_per_1m_input"],
                "price_per_1m_output": meta["price_per_1m_output"],
            }
        )
    return {"providers": providers}
