from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from core.db import get_db
from core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    slugify,
    verify_password,
)
from models.entities import AuditLog, Organization, User
from models.schemas import (
    AuthResponse,
    LoginRequest,
    MeResponse,
    OrganizationOut,
    RegisterRequest,
    UserOut,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, db: Any = Depends(get_db)) -> AuthResponse:
    email = payload.email.strip().lower()
    existing = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    org_name = (payload.organization_name or f"{payload.full_name}'s Org").strip()
    base_slug = slugify(org_name)
    slug = base_slug
    existing_org = (await db.execute(select(Organization).where(Organization.slug == slug))).scalar_one_or_none()
    if existing_org is not None:
        slug = f"{base_slug}-{uuid.uuid4().hex[:6]}"

    org = Organization(name=org_name, slug=slug, plan_tier="pro")
    db.add(org)
    await db.flush()

    user = User(
        organization_id=org.id,
        email=email,
        full_name=payload.full_name.strip() or "Operator",
        password_hash=hash_password(payload.password),
        role="admin",
        is_active=True,
    )
    db.add(user)
    await db.flush()

    db.add(
        AuditLog(
            organization_id=org.id,
            user_id=user.id,
            action="auth.register",
            severity="info",
            message=f"Registered operator {email}",
        )
    )
    await db.commit()
    await db.refresh(user)
    await db.refresh(org)

    token = create_access_token(user.id, org.id, user.email, user.role)
    return AuthResponse(
        access_token=token,
        user=UserOut.model_validate(user),
        organization=OrganizationOut.model_validate(org),
    )


@router.post("/login", response_model=AuthResponse)
async def login(payload: LoginRequest, db: Any = Depends(get_db)) -> AuthResponse:
    email = payload.email.strip().lower()
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    org = await db.get(Organization, user.organization_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Organization missing")

    token = create_access_token(user.id, org.id, user.email, user.role)
    return AuthResponse(
        access_token=token,
        user=UserOut.model_validate(user),
        organization=OrganizationOut.model_validate(org),
    )


@router.get("/me", response_model=MeResponse)
async def me(current_user: User = Depends(get_current_user), db: Any = Depends(get_db)) -> MeResponse:
    org = await db.get(Organization, current_user.organization_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    return MeResponse(
        user=UserOut.model_validate(current_user),
        organization=OrganizationOut.model_validate(org),
    )
