from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.tables import BreakGlassSession, RevokedToken, Tenant, User
from app.schemas.auth import (
    BreakGlassRequest,
    BreakGlassResponse,
    CategoryPermissionSummary,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    UserProfile,
)
from app.security.audit import record_audit_event
from app.security.auth import create_access_token, verify_password
from app.security.rbac_gbac import ActorContext, get_current_actor, require_roles

router = APIRouter(prefix="/auth", tags=["Authentication"])


async def _build_user_profile(db: AsyncSession, actor: ActorContext) -> UserProfile:
    tenant_name = None
    if actor.tenant_id:
        t = (
            await db.execute(select(Tenant).where(Tenant.tenant_id == actor.tenant_id))
        ).scalar_one_or_none()
        tenant_name = t.name if t else None

    permitted = [
        CategoryPermissionSummary(
            category_id=p.category_id,
            tenant_id=p.tenant_id,
            tenant_name=p.tenant_name,
            slug=p.slug,
            name=p.name,
            default_jurisdiction=p.default_jurisdiction,
            can_view_records=p.can_view_records,
            can_run_discovery=p.can_run_discovery,
            can_draft_outreach=p.can_draft_outreach,
            can_approve_outreach=p.can_approve_outreach,
            can_unmask_pii=p.can_unmask_pii,
            can_manage_category_kb=p.can_manage_category_kb,
            can_export_csv=p.can_export_csv,
            can_delete_records=p.can_delete_records,
        )
        for p in actor.category_perms.values()
    ]
    return UserProfile(
        user_id=actor.user_id,
        tenant_id=actor.tenant_id,
        tenant_name=tenant_name,
        email=actor.email,
        full_name=actor.full_name,
        role=actor.role,  # type: ignore[arg-type]
        groups=actor.group_names,
        permitted_categories=permitted,
    )


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> LoginResponse:
    user = (
        await db.execute(
            select(User).where(User.email == payload.email.lower(), User.is_active == True)  # noqa: E712
        )
    ).scalar_one_or_none()

    client_ip = request.client.host if request.client else "127.0.0.1"
    if user is None or not verify_password(payload.password, user.password_hash):
        await record_audit_event(
            db,
            action="AUTH_LOGIN_FAILED",
            actor_user_id=user.user_id if user else None,
            actor_role=user.role if user else "ANONYMOUS",
            tenant_id=user.tenant_id if user else None,
            resource_id=payload.email,
            client_ip=client_ip,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    user.last_login_utc = datetime.now(timezone.utc)
    token, jti, expires_at = create_access_token(
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        role=user.role,
        email=user.email,
    )
    await record_audit_event(
        db,
        action="AUTH_LOGIN_SUCCESS",
        actor_user_id=user.user_id,
        actor_role=user.role,
        tenant_id=user.tenant_id,
        resource_id=user.user_id,
        metadata={"jti": jti},
        client_ip=client_ip,
    )
    await db.commit()

    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=7200,
    )

    # Resolve full ActorContext using the newly minted token via bearer simulation
    from fastapi.security import HTTPAuthorizationCredentials

    actor = await get_current_actor(
        request=request,
        credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=token),
        db=db,
    )
    profile = await _build_user_profile(db, actor)
    return LoginResponse(
        access_token=token,
        expires_at_utc=expires_at,
        user=profile,
    )


@router.post("/logout", response_model=LogoutResponse)
async def logout(
    response: Response,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> LogoutResponse:
    exists = (
        await db.execute(select(RevokedToken).where(RevokedToken.jti == actor.jti))
    ).scalar_one_or_none()
    if exists is None:
        db.add(
            RevokedToken(
                jti=actor.jti,
                user_id=actor.user_id,
                expires_at_utc=datetime.now(timezone.utc) + timedelta(hours=4),
            )
        )
    await record_audit_event(
        db,
        action="AUTH_LOGOUT",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=actor.tenant_id,
        resource_id=actor.user_id,
        metadata={"revoked_jti": actor.jti},
        client_ip=actor.client_ip,
    )
    await db.commit()
    response.delete_cookie("access_token")
    return LogoutResponse(revoked_jti=actor.jti)


@router.get("/me", response_model=UserProfile)
async def me(
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> UserProfile:
    return await _build_user_profile(db, actor)


@router.post("/break-glass", response_model=BreakGlassResponse)
async def open_break_glass(
    payload: BreakGlassRequest,
    actor: ActorContext = Depends(require_roles("SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> BreakGlassResponse:
    expires = datetime.now(timezone.utc) + timedelta(minutes=payload.duration_minutes)
    bg = BreakGlassSession(
        superuser_id=actor.user_id,
        target_tenant_id=payload.target_tenant_id,
        reason=payload.reason,
        approved_by=payload.approved_by,
        expires_at_utc=expires,
    )
    db.add(bg)
    await db.flush()
    await record_audit_event(
        db,
        action="SUPERUSER_BREAK_GLASS_OPENED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=payload.target_tenant_id,
        resource_id=bg.session_id,
        metadata={
            "reason": payload.reason,
            "approved_by": payload.approved_by,
            "duration_minutes": payload.duration_minutes,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return BreakGlassResponse(
        session_id=bg.session_id,
        target_tenant_id=bg.target_tenant_id,
        expires_at_utc=bg.expires_at_utc,
    )
