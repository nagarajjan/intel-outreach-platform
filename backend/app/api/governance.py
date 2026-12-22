from __future__ import annotations

from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.mcp_servers.enrichment_quota import (
    list_tenant_quotas,
    reset_monthly_quota,
    resolve_connector_runtime,
)
from app.mcp_servers.outreach_dispatcher import send_smtp_message, verify_smtp_connection
from app.models.tables import (
    Category,
    CategoryGroupPermission,
    EmailDispatchConfig,
    EntityTemplate,
    ExternalAPIConfig,
    LIAAssessment,
    SuppressionEntry,
    Tenant,
    User,
    UserGroup,
    UserGroupMember,
)
from app.schemas.governance import (
    CategoryCreate,
    CategoryGroupPermissionOut,
    CategoryGroupPermissionUpsert,
    CategoryOut,
    CategoryUpdate,
    EmailDispatchConfigOut,
    EmailDispatchConfigUpsert,
    EmailDispatchTestRequest,
    EmailDispatchTestResponse,
    EntityTemplateCreate,
    EntityTemplateOut,
    ExternalAPIAvailableOut,
    ExternalAPIConfigOut,
    ExternalAPIConfigUpsert,
    ExternalAPIValidateRequest,
    ExternalAPIValidateResponse,
    GroupMembershipUpdate,
    LIACreate,
    LIAOut,
    SuppressionCreate,
    SuppressionOut,
    UserGroupCreate,
    UserGroupOut,
)
from app.security.audit import record_audit_event
from app.security.rbac_gbac import ActorContext, get_current_actor, require_roles
from app.security.vault import (
    decrypt_platform_secret,
    encrypt_platform_secret,
    hash_identifier,
    mask_secret_token,
)

router = APIRouter(prefix="/governance", tags=["Governance & Schema Registry"])


@router.get("/tenants")
async def list_tenants(
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    if actor.role == "SUPERUSER":
        rows = (await db.execute(select(Tenant))).scalars().all()
    else:
        rows = (
            await db.execute(select(Tenant).where(Tenant.tenant_id == actor.tenant_id))
        ).scalars().all()
    return [
        {
            "tenant_id": t.tenant_id,
            "slug": t.slug,
            "name": t.name,
            "default_country": t.default_country,
            "default_region": t.default_region,
        }
        for t in rows
    ]


async def _resolve_target_tenant(
    db: AsyncSession, actor: ActorContext, requested_tenant_id: str | None
) -> str:
    if actor.role != "SUPERUSER":
        return actor.tenant_id or ""
    if requested_tenant_id:
        return requested_tenant_id
    first_tenant = (await db.execute(select(Tenant.tenant_id).limit(1))).scalar_one_or_none()
    if not first_tenant:
        raise HTTPException(status_code=400, detail="No tenant exists yet.")
    return first_tenant


@router.get("/users")
async def list_tenant_users(
    tenant_id: str | None = None,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    stmt = select(User)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(User.tenant_id == actor.tenant_id)
    elif tenant_id:
        stmt = stmt.where(User.tenant_id == tenant_id)
    users = (await db.execute(stmt)).scalars().all()
    return [
        {
            "user_id": u.user_id,
            "tenant_id": u.tenant_id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
        }
        for u in users
    ]


# ----------------------------------------------------------------------------
# Categories
# ----------------------------------------------------------------------------
@router.get("/categories", response_model=list[CategoryOut])
async def list_categories(
    tenant_id: str | None = None,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[CategoryOut]:
    if actor.role == "SUPERUSER":
        stmt = select(Category)
        if tenant_id:
            stmt = stmt.where(Category.tenant_id == tenant_id)
        rows = (await db.execute(stmt)).scalars().all()
    elif actor.role == "CLIENT_ADMIN":
        rows = (
            await db.execute(select(Category).where(Category.tenant_id == actor.tenant_id))
        ).scalars().all()
    else:
        permitted = list(actor.category_perms.keys())
        if not permitted:
            return []
        rows = (
            await db.execute(
                select(Category).where(
                    Category.tenant_id == actor.tenant_id,
                    Category.category_id.in_(permitted),
                )
            )
        ).scalars().all()
    return [
        CategoryOut(
            category_id=c.category_id,
            tenant_id=c.tenant_id,
            slug=c.slug,
            name=c.name,
            description=c.description,
            default_jurisdiction=c.default_jurisdiction,
            is_active=c.is_active,
            created_at_utc=c.created_at_utc,
        )
        for c in rows
    ]


@router.post("/categories", response_model=CategoryOut, status_code=status.HTTP_201_CREATED)
async def create_category(
    payload: CategoryCreate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> CategoryOut:
    target_tenant = await _resolve_target_tenant(db, actor, payload.tenant_id)
    cat = Category(
        tenant_id=target_tenant,
        slug=payload.slug,
        name=payload.name,
        description=payload.description,
        default_jurisdiction=payload.default_jurisdiction,
        created_by=actor.user_id,
    )
    db.add(cat)
    await db.flush()
    await record_audit_event(
        db,
        action="CATEGORY_CREATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=target_tenant,
        category_id=cat.category_id,
        jurisdiction=cat.default_jurisdiction,
        resource_id=cat.category_id,
        metadata={"slug": cat.slug, "name": cat.name},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return CategoryOut(
        category_id=cat.category_id,
        tenant_id=cat.tenant_id,
        slug=cat.slug,
        name=cat.name,
        description=cat.description,
        default_jurisdiction=cat.default_jurisdiction,
        is_active=cat.is_active,
        created_at_utc=cat.created_at_utc,
    )


@router.patch("/categories/{category_id}", response_model=CategoryOut)
async def update_category(
    category_id: str,
    payload: CategoryUpdate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> CategoryOut:
    stmt = select(Category).where(Category.category_id == category_id)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(Category.tenant_id == actor.tenant_id)
    cat = (await db.execute(stmt)).scalar_one_or_none()
    if cat is None:
        raise HTTPException(status_code=404, detail="Category not found in your tenant.")
    for field_name in ("name", "description", "default_jurisdiction", "is_active"):
        val = getattr(payload, field_name)
        if val is not None:
            setattr(cat, field_name, val)
    await record_audit_event(
        db,
        action="CATEGORY_UPDATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=cat.tenant_id,
        category_id=cat.category_id,
        resource_id=cat.category_id,
        metadata=payload.model_dump(exclude_none=True),
        client_ip=actor.client_ip,
    )
    await db.commit()
    return CategoryOut(
        category_id=cat.category_id,
        tenant_id=cat.tenant_id,
        slug=cat.slug,
        name=cat.name,
        description=cat.description,
        default_jurisdiction=cat.default_jurisdiction,
        is_active=cat.is_active,
        created_at_utc=cat.created_at_utc,
    )


# ----------------------------------------------------------------------------
# User Groups & Memberships
# ----------------------------------------------------------------------------
@router.get("/groups", response_model=list[UserGroupOut])
async def list_groups(
    tenant_id: str | None = None,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> list[UserGroupOut]:
    stmt = select(UserGroup)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(UserGroup.tenant_id == actor.tenant_id)
    elif tenant_id:
        stmt = stmt.where(UserGroup.tenant_id == tenant_id)
    groups = (await db.execute(stmt)).scalars().all()
    out: list[UserGroupOut] = []
    for g in groups:
        members = (
            await db.execute(
                select(UserGroupMember.user_id).where(UserGroupMember.group_id == g.group_id)
            )
        ).scalars().all()
        out.append(
            UserGroupOut(
                group_id=g.group_id,
                tenant_id=g.tenant_id,
                name=g.name,
                description=g.description,
                member_ids=list(members),
                created_at_utc=g.created_at_utc,
            )
        )
    return out


@router.post("/groups", response_model=UserGroupOut, status_code=status.HTTP_201_CREATED)
async def create_group(
    payload: UserGroupCreate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> UserGroupOut:
    target_tenant = await _resolve_target_tenant(db, actor, payload.tenant_id)
    grp = UserGroup(
        tenant_id=target_tenant,
        name=payload.name,
        description=payload.description,
    )
    db.add(grp)
    await db.flush()
    await record_audit_event(
        db,
        action="USER_GROUP_CREATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=target_tenant,
        group_id=grp.group_id,
        resource_id=grp.group_id,
        metadata={"name": grp.name},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return UserGroupOut(
        group_id=grp.group_id,
        tenant_id=grp.tenant_id,
        name=grp.name,
        description=grp.description,
        member_ids=[],
        created_at_utc=grp.created_at_utc,
    )


@router.post("/groups/{group_id}/members")
async def add_group_member(
    group_id: str,
    payload: GroupMembershipUpdate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    grp = (
        await db.execute(select(UserGroup).where(UserGroup.group_id == group_id))
    ).scalar_one_or_none()
    user = (
        await db.execute(select(User).where(User.user_id == payload.user_id))
    ).scalar_one_or_none()
    if grp is None or user is None or grp.tenant_id != user.tenant_id:
        raise HTTPException(status_code=404, detail="Group or user not found in tenant.")
    if actor.role != "SUPERUSER" and grp.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=403, detail="Cross-tenant group access denied.")

    existing = (
        await db.execute(
            select(UserGroupMember).where(
                UserGroupMember.group_id == group_id, UserGroupMember.user_id == payload.user_id
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            UserGroupMember(
                group_id=group_id,
                user_id=payload.user_id,
                assigned_by=actor.user_id,
            )
        )
    await record_audit_event(
        db,
        action="USER_GROUP_MEMBER_ADDED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=grp.tenant_id,
        group_id=group_id,
        resource_id=payload.user_id,
        client_ip=actor.client_ip,
    )
    await db.commit()
    return {"status": "added", "group_id": group_id, "user_id": payload.user_id}


@router.delete("/groups/{group_id}/members/{user_id}")
async def remove_group_member(
    group_id: str,
    user_id: str,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    grp = (
        await db.execute(select(UserGroup).where(UserGroup.group_id == group_id))
    ).scalar_one_or_none()
    if grp is None or (actor.role != "SUPERUSER" and grp.tenant_id != actor.tenant_id):
        raise HTTPException(status_code=404, detail="Group not found in tenant.")
    row = (
        await db.execute(
            select(UserGroupMember).where(
                UserGroupMember.group_id == group_id, UserGroupMember.user_id == user_id
            )
        )
    ).scalar_one_or_none()
    if row is not None:
        await db.delete(row)
    await record_audit_event(
        db,
        action="USER_GROUP_MEMBER_REMOVED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=grp.tenant_id,
        group_id=group_id,
        resource_id=user_id,
        client_ip=actor.client_ip,
    )
    await db.commit()
    return {"status": "removed", "group_id": group_id, "user_id": user_id}


# ----------------------------------------------------------------------------
# Category-Group Permission Matrix
# ----------------------------------------------------------------------------
@router.get("/permissions", response_model=list[CategoryGroupPermissionOut])
async def list_permissions(
    tenant_id: str | None = None,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> list[CategoryGroupPermissionOut]:
    stmt = select(CategoryGroupPermission)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(CategoryGroupPermission.tenant_id == actor.tenant_id)
    elif tenant_id:
        stmt = stmt.where(CategoryGroupPermission.tenant_id == tenant_id)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        CategoryGroupPermissionOut(
            id=r.id,
            tenant_id=r.tenant_id,
            category_id=r.category_id,
            group_id=r.group_id,
            can_view_records=r.can_view_records,
            can_run_discovery=r.can_run_discovery,
            can_draft_outreach=r.can_draft_outreach,
            can_approve_outreach=r.can_approve_outreach,
            can_unmask_pii=r.can_unmask_pii,
            can_manage_category_kb=r.can_manage_category_kb,
            can_export_csv=r.can_export_csv,
            can_delete_records=r.can_delete_records,
            updated_at_utc=r.updated_at_utc,
        )
        for r in rows
    ]


@router.post("/external-apis/{connector}/validate", response_model=ExternalAPIValidateResponse)
async def validate_external_api_key(
    connector: str,
    payload: ExternalAPIValidateRequest | None = None,
    actor: ActorContext = Depends(require_roles("SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> ExternalAPIValidateResponse:
    """
    Tests whether the stored (or provided unsaved) API key is valid and retrieves
    vendor-reported credit availability using non-destructive account/health endpoints.
    """
    runtime = await resolve_connector_runtime(db, connector)
    candidate_key = (
        payload.api_token.strip().strip('"').strip("'")
        if payload and payload.api_token and payload.api_token.strip()
        else runtime.api_key
    )
    if not candidate_key:
        return ExternalAPIValidateResponse(
            connector=connector,
            provider_type=runtime.provider_type,
            valid=False,
            message="No API token is configured or provided for this connector.",
        )

    valid = False
    status_code: int | None = None
    message = ""
    vendor_plan: str | None = None
    credits_remaining: int | None = None
    credits_used: int | None = None
    reset_date: str | None = None

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            if runtime.provider_type == "hunter":
                resp = await client.get(
                    "https://api.hunter.io/v2/account",
                    headers={"X-API-KEY": candidate_key},
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    data = (resp.json() or {}).get("data") or {}
                    valid = True
                    vendor_plan = data.get("plan_name")
                    reset_date = data.get("reset_date")
                    reqs = data.get("requests") or {}
                    pool = reqs.get("searches") or reqs.get("credits") or {}
                    credits_remaining = pool.get("remaining")
                    credits_used = pool.get("used")
                    message = "Hunter.io API key is valid."
                else:
                    detail = ""
                    try:
                        errs = (resp.json() or {}).get("errors") or []
                        if errs and isinstance(errs, list):
                            detail = errs[0].get("details", "")
                    except Exception:
                        detail = ""
                    message = (
                        f"Hunter.io rejected key (HTTP {resp.status_code}): {detail}"
                        if detail
                        else f"Hunter.io rejected key (HTTP {resp.status_code})."
                    )

            elif runtime.provider_type == "apollo":
                resp = await client.get(
                    "https://api.apollo.io/api/v1/auth/health",
                    headers={
                        "Content-Type": "application/json",
                        "x-api-key": candidate_key,
                    },
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    body = resp.json() or {}
                    valid = bool(body.get("is_logged_in", True))
                    message = (
                        "Apollo.io API key authenticated (Apollo balance is viewed in Apollo Settings > Billing)."
                        if valid
                        else "Apollo.io returned is_logged_in=false."
                    )
                else:
                    message = f"Apollo.io rejected key (HTTP {resp.status_code})."

            elif runtime.provider_type == "pdl":
                resp = await client.get(
                    runtime.base_url or "https://api.peopledatalabs.com/v5/person/enrich",
                    headers={"X-Api-Key": candidate_key},
                    params={"profile": "linkedin.com/in/__antigravity_healthcheck_probe__"},
                )
                status_code = resp.status_code
                rem_hdr = resp.headers.get("x-totallimit-remaining") or resp.headers.get(
                    "X-TotalLimit-Remaining"
                )
                used_hdr = resp.headers.get("x-lifetime-used") or resp.headers.get(
                    "X-Lifetime-Used"
                )
                if rem_hdr is not None and str(rem_hdr).isdigit():
                    credits_remaining = int(rem_hdr)
                if used_hdr is not None and str(used_hdr).isdigit():
                    credits_used = int(used_hdr)

                if resp.status_code in (200, 404):
                    valid = True
                    message = "People Data Labs API key is valid (0 credits spent on probe)."
                elif resp.status_code == 402:
                    valid = False
                    message = "People Data Labs key is valid, but account has 0 credits remaining (HTTP 402)."
                else:
                    message = f"People Data Labs rejected key (HTTP {resp.status_code})."

            else:
                if not runtime.base_url:
                    return ExternalAPIValidateResponse(
                        connector=connector,
                        provider_type=runtime.provider_type,
                        valid=False,
                        message="Custom connector has no Endpoint Base URL configured.",
                    )
                resp = await client.get(
                    runtime.base_url,
                    headers={"Authorization": f"Bearer {candidate_key}"},
                )
                status_code = resp.status_code
                valid = resp.status_code < 400 or resp.status_code == 405
                message = (
                    f"Custom endpoint reachable and accepted token (HTTP {resp.status_code})."
                    if valid
                    else f"Custom endpoint returned HTTP {resp.status_code}."
                )
    except Exception as exc:
        message = f"Validation request failed: {exc}"

    await record_audit_event(
        db,
        action="SUPERUSER_EXTERNAL_API_VALIDATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=connector,
        metadata={
            "valid": valid,
            "status_code": status_code,
            "vendor_credits_remaining": credits_remaining,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return ExternalAPIValidateResponse(
        connector=connector,
        provider_type=runtime.provider_type,
        valid=valid,
        status_code=status_code,
        message=message,
        vendor_plan=vendor_plan,
        vendor_credits_remaining=credits_remaining,
        vendor_credits_used=credits_used,
        vendor_reset_date=reset_date,
    )


# ----------------------------------------------------------------------------
# Email Dispatch Configuration & Testing (Local / thenewgeninfotech / Gmail)
# ----------------------------------------------------------------------------
def _serialize_email_cfg(row: EmailDispatchConfig) -> EmailDispatchConfigOut:
    return EmailDispatchConfigOut(
        config_id=row.config_id,
        provider_preset=row.provider_preset,
        display_name=row.display_name,
        smtp_host=row.smtp_host,
        smtp_port=row.smtp_port,
        smtp_sender=row.smtp_sender,
        smtp_username=row.smtp_username,
        has_password=bool(row.encrypted_password_b64),
        password_masked=row.password_masked,
        use_tls=row.use_tls,
        use_ssl=row.use_ssl,
        is_active=row.is_active,
        notes=row.notes,
        updated_at_utc=row.updated_at_utc,
    )


async def _ensure_email_presets(db: AsyncSession) -> list[EmailDispatchConfig]:
    rows = (
        await db.execute(
            select(EmailDispatchConfig).order_by(EmailDispatchConfig.provider_preset.asc())
        )
    ).scalars().all()
    if rows:
        return list(rows)
    defaults = [
        EmailDispatchConfig(
            provider_preset="local_sandbox",
            display_name="Local Sandbox Queue (No External Send)",
            smtp_host="",
            smtp_port=587,
            smtp_sender="compliance-outreach@example.com",
            use_tls=False,
            use_ssl=False,
            is_active=True,
            notes="Safe local simulation mode; logs dispatches without sending external emails.",
        ),
        EmailDispatchConfig(
            provider_preset="thenewgeninfotech",
            display_name="thenewgeninfotech.com (HostGator SMTP)",
            smtp_host="mail.thenewgeninfotech.com",
            smtp_port=465,
            smtp_sender="consulting@thenewgeninfotech.com",
            smtp_username="consulting@thenewgeninfotech.com",
            use_tls=False,
            use_ssl=True,
            is_active=False,
            notes="HostGator cPanel mail: port 465 SSL (or 587 STARTTLS). Enter mailbox password & activate.",
        ),
        EmailDispatchConfig(
            provider_preset="gmail",
            display_name="Gmail SMTP (App Password)",
            smtp_host="smtp.gmail.com",
            smtp_port=587,
            smtp_sender="",
            smtp_username="",
            use_tls=True,
            use_ssl=False,
            is_active=False,
            notes="Requires Google 2-Step Verification + 16-char App Password.",
        ),
    ]
    db.add_all(defaults)
    await db.commit()
    return defaults


@router.get("/email-configs", response_model=list[EmailDispatchConfigOut])
async def list_email_configs(
    _actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> list[EmailDispatchConfigOut]:
    rows = await _ensure_email_presets(db)
    return [_serialize_email_cfg(r) for r in rows]


@router.put("/email-configs/{provider_preset}", response_model=EmailDispatchConfigOut)
async def upsert_email_config(
    provider_preset: str,
    payload: EmailDispatchConfigUpsert,
    actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> EmailDispatchConfigOut:
    await _ensure_email_presets(db)
    if payload.is_active:
        others = (
            await db.execute(
                select(EmailDispatchConfig).where(
                    EmailDispatchConfig.provider_preset != provider_preset
                )
            )
        ).scalars().all()
        for o in others:
            o.is_active = False

    row = (
        await db.execute(
            select(EmailDispatchConfig).where(
                EmailDispatchConfig.provider_preset == provider_preset
            )
        )
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None:
        row = EmailDispatchConfig(
            provider_preset=provider_preset, display_name=payload.display_name
        )
        db.add(row)

    row.display_name = payload.display_name
    row.smtp_host = payload.smtp_host.strip()
    row.smtp_port = payload.smtp_port
    row.smtp_sender = payload.smtp_sender.strip()
    row.smtp_username = payload.smtp_username.strip()
    row.use_tls = payload.use_tls
    row.use_ssl = payload.use_ssl
    row.is_active = payload.is_active
    row.notes = payload.notes
    row.updated_by = actor.user_id
    row.updated_at_utc = now

    if payload.smtp_password is not None and payload.smtp_password.strip():
        clean_pw = payload.smtp_password.strip()
        row.encrypted_password_b64 = encrypt_platform_secret(clean_pw)
        row.password_masked = mask_secret_token(clean_pw)

    await db.flush()
    await record_audit_event(
        db,
        action="EMAIL_DISPATCH_CONFIGURED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=provider_preset,
        metadata={
            "smtp_host": row.smtp_host,
            "smtp_port": row.smtp_port,
            "smtp_sender": row.smtp_sender,
            "is_active": row.is_active,
            "password_updated": bool(payload.smtp_password and payload.smtp_password.strip()),
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return _serialize_email_cfg(row)


@router.post("/email-configs/{provider_preset}/test", response_model=EmailDispatchTestResponse)
async def test_email_config(
    provider_preset: str,
    payload: EmailDispatchTestRequest | None = None,
    actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> EmailDispatchTestResponse:
    await _ensure_email_presets(db)
    row = (
        await db.execute(
            select(EmailDispatchConfig).where(
                EmailDispatchConfig.provider_preset == provider_preset
            )
        )
    ).scalar_one_or_none()

    if provider_preset == "local_sandbox":
        await record_audit_event(
            db,
            action="EMAIL_DISPATCH_TESTED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            resource_id=provider_preset,
            metadata={"valid": True, "delivery_mode": "local-sandbox-queue"},
            client_ip=actor.client_ip,
        )
        await db.commit()
        return EmailDispatchTestResponse(
            provider_preset=provider_preset,
            valid=True,
            delivery_mode="local-sandbox-queue",
            message="Local Sandbox Queue is ready (simulates dispatch without sending external emails).",
            test_email_sent=False,
        )

    host = ((payload.smtp_host if payload and payload.smtp_host is not None else None) or (row.smtp_host if row else "")).strip()
    port = (payload.smtp_port if payload and payload.smtp_port is not None else None) or (row.smtp_port if row else 587)
    sender = ((payload.smtp_sender if payload and payload.smtp_sender is not None else None) or (row.smtp_sender if row else "")).strip()
    username = ((payload.smtp_username if payload and payload.smtp_username is not None else None) or (row.smtp_username if row else "")).strip()
    use_tls = payload.use_tls if (payload and payload.use_tls is not None) else (row.use_tls if row else True)
    use_ssl = payload.use_ssl if (payload and payload.use_ssl is not None) else (row.use_ssl if row else False)

    saved_secret = (
        decrypt_platform_secret(row.encrypted_password_b64)
        if row and row.encrypted_password_b64
        else ""
    )
    secret = (
        payload.smtp_password.strip()
        if payload and payload.smtp_password and payload.smtp_password.strip()
        else saved_secret
    )
    recipient = payload.test_recipient.strip() if payload and payload.test_recipient else ""

    valid = False
    test_sent = False
    delivery_mode = f"smtp:{provider_preset}"
    message = ""

    if provider_preset == "resend":
        delivery_mode = "resend"
        if not secret:
            message = "Resend API key is missing."
        elif not recipient:
            valid = True
            message = "Resend API key is configured. Enter a Test Recipient Email to send a test email."
        else:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        "https://api.resend.com/emails",
                        headers={"Authorization": f"Bearer {secret}"},
                        json={
                            "from": sender or "compliance-outreach@example.com",
                            "to": [recipient],
                            "subject": "Antigravity Platform — Resend Test Email",
                            "text": "Your Resend email configuration is verified.",
                        },
                    )
                    resp.raise_for_status()
                valid = True
                test_sent = True
                message = f"Resend test email sent to {recipient}."
            except Exception as exc:
                message = f"Resend test failed: {exc}"
    else:
        if not host:
            message = "SMTP Host is required (e.g. mail.thenewgeninfotech.com or smtp.gmail.com)."
        else:
            try:
                if recipient:
                    send_smtp_message(
                        host=host,
                        port=port,
                        sender=sender or username,
                        recipient=recipient,
                        subject="Antigravity Platform — SMTP Configuration Test",
                        body=(
                            f"Hello,\n\nThis is a verified test email from '{provider_preset}' "
                            f"({host}:{port}, sender={sender or username})."
                        ),
                        username=username,
                        password=secret,
                        use_tls=use_tls,
                        use_ssl=use_ssl,
                    )
                    valid = True
                    test_sent = True
                    message = f"SMTP login succeeded and test email sent to {recipient} via {host}:{port}."
                else:
                    verify_smtp_connection(
                        host=host,
                        port=port,
                        username=username,
                        password=secret,
                        use_tls=use_tls,
                        use_ssl=use_ssl,
                    )
                    valid = True
                    message = f"SMTP connection & login verified against {host}:{port} ({username})."
            except Exception as exc:
                message = f"SMTP test failed ({host}:{port}): {exc}"

    await record_audit_event(
        db,
        action="EMAIL_DISPATCH_TESTED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=provider_preset,
        metadata={
            "valid": valid,
            "delivery_mode": delivery_mode,
            "test_email_sent": test_sent,
            "smtp_host": host,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return EmailDispatchTestResponse(
        provider_preset=provider_preset,
        valid=valid,
        delivery_mode=delivery_mode,
        message=message,
        test_email_sent=test_sent,
    )


@router.put("/permissions", response_model=CategoryGroupPermissionOut)
async def upsert_permission(
    payload: CategoryGroupPermissionUpsert,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> CategoryGroupPermissionOut:
    cat = (
        await db.execute(select(Category).where(Category.category_id == payload.category_id))
    ).scalar_one_or_none()
    grp = (
        await db.execute(select(UserGroup).where(UserGroup.group_id == payload.group_id))
    ).scalar_one_or_none()
    if cat is None or grp is None or cat.tenant_id != grp.tenant_id:
        raise HTTPException(status_code=404, detail="Category or Group not found in the same tenant.")
    if actor.role != "SUPERUSER" and cat.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Category or Group not found in your tenant.")

    existing = (
        await db.execute(
            select(CategoryGroupPermission).where(
                CategoryGroupPermission.category_id == payload.category_id,
                CategoryGroupPermission.group_id == payload.group_id,
            )
        )
    ).scalar_one_or_none()

    now = datetime.now(timezone.utc)
    if existing is None:
        existing = CategoryGroupPermission(
            tenant_id=cat.tenant_id,
            category_id=payload.category_id,
            group_id=payload.group_id,
        )
        db.add(existing)

    for flag in (
        "can_view_records",
        "can_run_discovery",
        "can_draft_outreach",
        "can_approve_outreach",
        "can_unmask_pii",
        "can_manage_category_kb",
        "can_export_csv",
        "can_delete_records",
    ):
        setattr(existing, flag, getattr(payload, flag))
    existing.updated_at_utc = now
    await db.flush()

    await record_audit_event(
        db,
        action="CATEGORY_GROUP_PERMISSION_MUTATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=cat.tenant_id,
        category_id=payload.category_id,
        group_id=payload.group_id,
        resource_id=existing.id,
        metadata=payload.model_dump(),
        client_ip=actor.client_ip,
    )
    await db.commit()
    return CategoryGroupPermissionOut(
        id=existing.id,
        tenant_id=existing.tenant_id,
        category_id=existing.category_id,
        group_id=existing.group_id,
        can_view_records=existing.can_view_records,
        can_run_discovery=existing.can_run_discovery,
        can_draft_outreach=existing.can_draft_outreach,
        can_approve_outreach=existing.can_approve_outreach,
        can_unmask_pii=existing.can_unmask_pii,
        can_manage_category_kb=existing.can_manage_category_kb,
        can_export_csv=existing.can_export_csv,
        can_delete_records=existing.can_delete_records,
        updated_at_utc=existing.updated_at_utc,
    )


# ----------------------------------------------------------------------------
# Extensible Entity Templates
# ----------------------------------------------------------------------------
@router.get("/templates", response_model=list[EntityTemplateOut])
async def list_templates(
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[EntityTemplateOut]:
    if actor.role == "SUPERUSER":
        rows = (await db.execute(select(EntityTemplate))).scalars().all()
    else:
        rows = (
            await db.execute(
                select(EntityTemplate).where(
                    (EntityTemplate.tenant_id == actor.tenant_id)
                    | (EntityTemplate.tenant_id.is_(None))
                    | (EntityTemplate.is_shared_readonly == True)  # noqa: E712
                )
            )
        ).scalars().all()
    return [
        EntityTemplateOut(
            template_id=t.template_id,
            tenant_id=t.tenant_id,
            category_id=t.category_id,
            slug=t.slug,
            display_name=t.display_name,
            description=t.description,
            json_schema=t.json_schema,
            pii_field_paths=t.pii_field_paths,
            default_outreach_prompt_template=t.default_outreach_prompt_template,
            is_shared_readonly=t.is_shared_readonly,
            is_builtin=t.is_builtin,
            created_at_utc=t.created_at_utc,
        )
        for t in rows
    ]


@router.post("/templates", response_model=EntityTemplateOut, status_code=status.HTTP_201_CREATED)
async def create_template(
    payload: EntityTemplateCreate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> EntityTemplateOut:
    is_builtin = actor.role == "SUPERUSER"
    tenant_scope = None if is_builtin else actor.tenant_id
    tpl = EntityTemplate(
        tenant_id=tenant_scope,
        category_id=payload.category_id,
        slug=payload.slug,
        display_name=payload.display_name,
        description=payload.description,
        json_schema=payload.json_schema,
        pii_field_paths=payload.pii_field_paths,
        default_outreach_prompt_template=payload.default_outreach_prompt_template,
        is_shared_readonly=payload.is_shared_readonly,
        is_builtin=is_builtin,
    )
    db.add(tpl)
    await db.flush()
    await record_audit_event(
        db,
        action="ENTITY_TEMPLATE_CREATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=tenant_scope,
        category_id=payload.category_id,
        template_slug=tpl.slug,
        resource_id=tpl.template_id,
        metadata={"pii_field_paths": tpl.pii_field_paths},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return EntityTemplateOut(
        template_id=tpl.template_id,
        tenant_id=tpl.tenant_id,
        category_id=tpl.category_id,
        slug=tpl.slug,
        display_name=tpl.display_name,
        description=tpl.description,
        json_schema=tpl.json_schema,
        pii_field_paths=tpl.pii_field_paths,
        default_outreach_prompt_template=tpl.default_outreach_prompt_template,
        is_shared_readonly=tpl.is_shared_readonly,
        is_builtin=tpl.is_builtin,
        created_at_utc=tpl.created_at_utc,
    )


# ----------------------------------------------------------------------------
# Suppression / DNC & GDPR LIA Assessments
# ----------------------------------------------------------------------------
@router.get("/suppression", response_model=list[SuppressionOut])
async def list_suppression(
    tenant_id: str | None = None,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "APPROVER", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> list[SuppressionOut]:
    stmt = select(SuppressionEntry)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(SuppressionEntry.tenant_id == actor.tenant_id)
    elif tenant_id:
        stmt = stmt.where(SuppressionEntry.tenant_id == tenant_id)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        SuppressionOut(
            suppression_id=s.suppression_id,
            channel=s.channel,
            identifier_hash=s.identifier_hash,
            reason=s.reason,
            jurisdiction=s.jurisdiction,
            created_at_utc=s.created_at_utc,
        )
        for s in rows
    ]


@router.post("/suppression", response_model=SuppressionOut, status_code=status.HTTP_201_CREATED)
async def add_suppression(
    payload: SuppressionCreate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> SuppressionOut:
    target_tenant = await _resolve_target_tenant(db, actor, payload.tenant_id)
    id_hash = hash_identifier(payload.identifier_value)
    entry = SuppressionEntry(
        tenant_id=target_tenant,
        channel=payload.channel,
        identifier_hash=id_hash,
        reason=payload.reason,
        jurisdiction=payload.jurisdiction,
    )
    db.add(entry)
    await db.flush()
    await record_audit_event(
        db,
        action="SUPPRESSION_ENTRY_ADDED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=target_tenant,
        jurisdiction=payload.jurisdiction,
        resource_id=entry.suppression_id,
        metadata={"channel": payload.channel, "reason": payload.reason},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return SuppressionOut(
        suppression_id=entry.suppression_id,
        channel=entry.channel,
        identifier_hash=entry.identifier_hash,
        reason=entry.reason,
        jurisdiction=entry.jurisdiction,
        created_at_utc=entry.created_at_utc,
    )


@router.get("/lia", response_model=list[LIAOut])
async def list_lia(
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[LIAOut]:
    permitted = actor.permitted_category_ids("can_view_records")
    if not permitted:
        return []
    stmt = select(LIAAssessment).where(LIAAssessment.category_id.in_(permitted))
    if actor.role != "SUPERUSER":
        stmt = stmt.where(LIAAssessment.tenant_id == actor.tenant_id)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        LIAOut(
            lia_id=r.lia_id,
            tenant_id=r.tenant_id,
            category_id=r.category_id,
            purpose=r.purpose,
            necessity_summary=r.necessity_summary,
            balancing_test=r.balancing_test,
            retention_days=r.retention_days,
            is_active=r.is_active,
            created_at_utc=r.created_at_utc,
        )
        for r in rows
    ]


@router.post("/external-apis/{connector}/validate", response_model=ExternalAPIValidateResponse)
async def validate_external_api_key(
    connector: str,
    payload: ExternalAPIValidateRequest | None = None,
    actor: ActorContext = Depends(require_roles("SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> ExternalAPIValidateResponse:
    """
    Tests whether the stored (or provided unsaved) API key is valid and retrieves
    vendor-reported credit availability using non-destructive account/health endpoints.
    """
    runtime = await resolve_connector_runtime(db, connector)
    candidate_key = (
        payload.api_token.strip().strip('"').strip("'")
        if payload and payload.api_token and payload.api_token.strip()
        else runtime.api_key
    )
    if not candidate_key:
        return ExternalAPIValidateResponse(
            connector=connector,
            provider_type=runtime.provider_type,
            valid=False,
            message="No API token is configured or provided for this connector.",
        )

    valid = False
    status_code: int | None = None
    message = ""
    vendor_plan: str | None = None
    credits_remaining: int | None = None
    credits_used: int | None = None
    reset_date: str | None = None

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            if runtime.provider_type == "hunter":
                resp = await client.get(
                    "https://api.hunter.io/v2/account",
                    headers={"X-API-KEY": candidate_key},
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    data = (resp.json() or {}).get("data") or {}
                    valid = True
                    vendor_plan = data.get("plan_name")
                    reset_date = data.get("reset_date")
                    reqs = data.get("requests") or {}
                    pool = reqs.get("searches") or reqs.get("credits") or {}
                    credits_remaining = pool.get("remaining")
                    credits_used = pool.get("used")
                    message = "Hunter.io API key is valid."
                else:
                    detail = ""
                    try:
                        errs = (resp.json() or {}).get("errors") or []
                        if errs and isinstance(errs, list):
                            detail = errs[0].get("details", "")
                    except Exception:
                        detail = ""
                    message = (
                        f"Hunter.io rejected key (HTTP {resp.status_code}): {detail}"
                        if detail
                        else f"Hunter.io rejected key (HTTP {resp.status_code})."
                    )

            elif runtime.provider_type == "apollo":
                resp = await client.get(
                    "https://api.apollo.io/api/v1/auth/health",
                    headers={
                        "Content-Type": "application/json",
                        "x-api-key": candidate_key,
                    },
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    body = resp.json() or {}
                    valid = bool(body.get("is_logged_in", True))
                    message = (
                        "Apollo.io API key authenticated (Apollo balance is viewed in Apollo Settings > Billing)."
                        if valid
                        else "Apollo.io returned is_logged_in=false."
                    )
                else:
                    message = f"Apollo.io rejected key (HTTP {resp.status_code})."

            elif runtime.provider_type == "pdl":
                resp = await client.get(
                    runtime.base_url or "https://api.peopledatalabs.com/v5/person/enrich",
                    headers={"X-Api-Key": candidate_key},
                    params={"profile": "linkedin.com/in/__antigravity_healthcheck_probe__"},
                )
                status_code = resp.status_code
                rem_hdr = resp.headers.get("x-totallimit-remaining") or resp.headers.get(
                    "X-TotalLimit-Remaining"
                )
                used_hdr = resp.headers.get("x-lifetime-used") or resp.headers.get(
                    "X-Lifetime-Used"
                )
                if rem_hdr is not None and str(rem_hdr).isdigit():
                    credits_remaining = int(rem_hdr)
                if used_hdr is not None and str(used_hdr).isdigit():
                    credits_used = int(used_hdr)

                if resp.status_code in (200, 404):
                    valid = True
                    message = "People Data Labs API key is valid (0 credits spent on probe)."
                elif resp.status_code == 402:
                    valid = False
                    message = "People Data Labs key is valid, but account has 0 credits remaining (HTTP 402)."
                else:
                    message = f"People Data Labs rejected key (HTTP {resp.status_code})."

            else:
                if not runtime.base_url:
                    return ExternalAPIValidateResponse(
                        connector=connector,
                        provider_type=runtime.provider_type,
                        valid=False,
                        message="Custom connector has no Endpoint Base URL configured.",
                    )
                resp = await client.get(
                    runtime.base_url,
                    headers={"Authorization": f"Bearer {candidate_key}"},
                )
                status_code = resp.status_code
                valid = resp.status_code < 400 or resp.status_code == 405
                message = (
                    f"Custom endpoint reachable and accepted token (HTTP {resp.status_code})."
                    if valid
                    else f"Custom endpoint returned HTTP {resp.status_code}."
                )
    except Exception as exc:
        message = f"Validation request failed: {exc}"

    await record_audit_event(
        db,
        action="SUPERUSER_EXTERNAL_API_VALIDATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=connector,
        metadata={
            "valid": valid,
            "status_code": status_code,
            "vendor_credits_remaining": credits_remaining,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return ExternalAPIValidateResponse(
        connector=connector,
        provider_type=runtime.provider_type,
        valid=valid,
        status_code=status_code,
        message=message,
        vendor_plan=vendor_plan,
        vendor_credits_remaining=credits_remaining,
        vendor_credits_used=credits_used,
        vendor_reset_date=reset_date,
    )


# ----------------------------------------------------------------------------
# Email Dispatch Configuration & Testing (Local / thenewgeninfotech / Gmail)
# ----------------------------------------------------------------------------
def _serialize_email_cfg(row: EmailDispatchConfig) -> EmailDispatchConfigOut:
    return EmailDispatchConfigOut(
        config_id=row.config_id,
        provider_preset=row.provider_preset,
        display_name=row.display_name,
        smtp_host=row.smtp_host,
        smtp_port=row.smtp_port,
        smtp_sender=row.smtp_sender,
        smtp_username=row.smtp_username,
        has_password=bool(row.encrypted_password_b64),
        password_masked=row.password_masked,
        use_tls=row.use_tls,
        use_ssl=row.use_ssl,
        is_active=row.is_active,
        notes=row.notes,
        updated_at_utc=row.updated_at_utc,
    )


async def _ensure_email_presets(db: AsyncSession) -> list[EmailDispatchConfig]:
    rows = (
        await db.execute(
            select(EmailDispatchConfig).order_by(EmailDispatchConfig.provider_preset.asc())
        )
    ).scalars().all()
    if rows:
        return list(rows)
    defaults = [
        EmailDispatchConfig(
            provider_preset="local_sandbox",
            display_name="Local Sandbox Queue (No External Send)",
            smtp_host="",
            smtp_port=587,
            smtp_sender="compliance-outreach@example.com",
            use_tls=False,
            use_ssl=False,
            is_active=True,
            notes="Safe local simulation mode; logs dispatches without sending external emails.",
        ),
        EmailDispatchConfig(
            provider_preset="thenewgeninfotech",
            display_name="thenewgeninfotech.com (HostGator SMTP)",
            smtp_host="mail.thenewgeninfotech.com",
            smtp_port=465,
            smtp_sender="consulting@thenewgeninfotech.com",
            smtp_username="consulting@thenewgeninfotech.com",
            use_tls=False,
            use_ssl=True,
            is_active=False,
            notes="HostGator cPanel mail: port 465 SSL (or 587 STARTTLS). Enter mailbox password & activate.",
        ),
        EmailDispatchConfig(
            provider_preset="gmail",
            display_name="Gmail SMTP (App Password)",
            smtp_host="smtp.gmail.com",
            smtp_port=587,
            smtp_sender="",
            smtp_username="",
            use_tls=True,
            use_ssl=False,
            is_active=False,
            notes="Requires Google 2-Step Verification + 16-char App Password.",
        ),
    ]
    db.add_all(defaults)
    await db.commit()
    return defaults


@router.get("/email-configs", response_model=list[EmailDispatchConfigOut])
async def list_email_configs(
    _actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> list[EmailDispatchConfigOut]:
    rows = await _ensure_email_presets(db)
    return [_serialize_email_cfg(r) for r in rows]


@router.put("/email-configs/{provider_preset}", response_model=EmailDispatchConfigOut)
async def upsert_email_config(
    provider_preset: str,
    payload: EmailDispatchConfigUpsert,
    actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> EmailDispatchConfigOut:
    await _ensure_email_presets(db)
    if payload.is_active:
        others = (
            await db.execute(
                select(EmailDispatchConfig).where(
                    EmailDispatchConfig.provider_preset != provider_preset
                )
            )
        ).scalars().all()
        for o in others:
            o.is_active = False

    row = (
        await db.execute(
            select(EmailDispatchConfig).where(
                EmailDispatchConfig.provider_preset == provider_preset
            )
        )
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None:
        row = EmailDispatchConfig(
            provider_preset=provider_preset, display_name=payload.display_name
        )
        db.add(row)

    row.display_name = payload.display_name
    row.smtp_host = payload.smtp_host.strip()
    row.smtp_port = payload.smtp_port
    row.smtp_sender = payload.smtp_sender.strip()
    row.smtp_username = payload.smtp_username.strip()
    row.use_tls = payload.use_tls
    row.use_ssl = payload.use_ssl
    row.is_active = payload.is_active
    row.notes = payload.notes
    row.updated_by = actor.user_id
    row.updated_at_utc = now

    if payload.smtp_password is not None and payload.smtp_password.strip():
        clean_pw = payload.smtp_password.strip()
        row.encrypted_password_b64 = encrypt_platform_secret(clean_pw)
        row.password_masked = mask_secret_token(clean_pw)

    await db.flush()
    await record_audit_event(
        db,
        action="EMAIL_DISPATCH_CONFIGURED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=provider_preset,
        metadata={
            "smtp_host": row.smtp_host,
            "smtp_port": row.smtp_port,
            "smtp_sender": row.smtp_sender,
            "is_active": row.is_active,
            "password_updated": bool(payload.smtp_password and payload.smtp_password.strip()),
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return _serialize_email_cfg(row)


@router.post("/email-configs/{provider_preset}/test", response_model=EmailDispatchTestResponse)
async def test_email_config(
    provider_preset: str,
    payload: EmailDispatchTestRequest | None = None,
    actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> EmailDispatchTestResponse:
    await _ensure_email_presets(db)
    row = (
        await db.execute(
            select(EmailDispatchConfig).where(
                EmailDispatchConfig.provider_preset == provider_preset
            )
        )
    ).scalar_one_or_none()

    if provider_preset == "local_sandbox":
        await record_audit_event(
            db,
            action="EMAIL_DISPATCH_TESTED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            resource_id=provider_preset,
            metadata={"valid": True, "delivery_mode": "local-sandbox-queue"},
            client_ip=actor.client_ip,
        )
        await db.commit()
        return EmailDispatchTestResponse(
            provider_preset=provider_preset,
            valid=True,
            delivery_mode="local-sandbox-queue",
            message="Local Sandbox Queue is ready (simulates dispatch without sending external emails).",
            test_email_sent=False,
        )

    host = ((payload.smtp_host if payload and payload.smtp_host is not None else None) or (row.smtp_host if row else "")).strip()
    port = (payload.smtp_port if payload and payload.smtp_port is not None else None) or (row.smtp_port if row else 587)
    sender = ((payload.smtp_sender if payload and payload.smtp_sender is not None else None) or (row.smtp_sender if row else "")).strip()
    username = ((payload.smtp_username if payload and payload.smtp_username is not None else None) or (row.smtp_username if row else "")).strip()
    use_tls = payload.use_tls if (payload and payload.use_tls is not None) else (row.use_tls if row else True)
    use_ssl = payload.use_ssl if (payload and payload.use_ssl is not None) else (row.use_ssl if row else False)

    saved_secret = (
        decrypt_platform_secret(row.encrypted_password_b64)
        if row and row.encrypted_password_b64
        else ""
    )
    secret = (
        payload.smtp_password.strip()
        if payload and payload.smtp_password and payload.smtp_password.strip()
        else saved_secret
    )
    recipient = payload.test_recipient.strip() if payload and payload.test_recipient else ""

    valid = False
    test_sent = False
    delivery_mode = f"smtp:{provider_preset}"
    message = ""

    if provider_preset == "resend":
        delivery_mode = "resend"
        if not secret:
            message = "Resend API key is missing."
        elif not recipient:
            valid = True
            message = "Resend API key is configured. Enter a Test Recipient Email to send a test email."
        else:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        "https://api.resend.com/emails",
                        headers={"Authorization": f"Bearer {secret}"},
                        json={
                            "from": sender or "compliance-outreach@example.com",
                            "to": [recipient],
                            "subject": "Antigravity Platform — Resend Test Email",
                            "text": "Your Resend email configuration is verified.",
                        },
                    )
                    resp.raise_for_status()
                valid = True
                test_sent = True
                message = f"Resend test email sent to {recipient}."
            except Exception as exc:
                message = f"Resend test failed: {exc}"
    else:
        if not host:
            message = "SMTP Host is required (e.g. mail.thenewgeninfotech.com or smtp.gmail.com)."
        else:
            try:
                if recipient:
                    send_smtp_message(
                        host=host,
                        port=port,
                        sender=sender or username,
                        recipient=recipient,
                        subject="Antigravity Platform — SMTP Configuration Test",
                        body=(
                            f"Hello,\n\nThis is a verified test email from '{provider_preset}' "
                            f"({host}:{port}, sender={sender or username})."
                        ),
                        username=username,
                        password=secret,
                        use_tls=use_tls,
                        use_ssl=use_ssl,
                    )
                    valid = True
                    test_sent = True
                    message = f"SMTP login succeeded and test email sent to {recipient} via {host}:{port}."
                else:
                    verify_smtp_connection(
                        host=host,
                        port=port,
                        username=username,
                        password=secret,
                        use_tls=use_tls,
                        use_ssl=use_ssl,
                    )
                    valid = True
                    message = f"SMTP connection & login verified against {host}:{port} ({username})."
            except Exception as exc:
                message = f"SMTP test failed ({host}:{port}): {exc}"

    await record_audit_event(
        db,
        action="EMAIL_DISPATCH_TESTED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=provider_preset,
        metadata={
            "valid": valid,
            "delivery_mode": delivery_mode,
            "test_email_sent": test_sent,
            "smtp_host": host,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return EmailDispatchTestResponse(
        provider_preset=provider_preset,
        valid=valid,
        delivery_mode=delivery_mode,
        message=message,
        test_email_sent=test_sent,
    )


@router.post("/lia", response_model=LIAOut, status_code=status.HTTP_201_CREATED)
async def create_lia(
    payload: LIACreate,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> LIAOut:
    cat = (
        await db.execute(select(Category).where(Category.category_id == payload.category_id))
    ).scalar_one_or_none()
    if cat is None or (actor.role != "SUPERUSER" and cat.tenant_id != actor.tenant_id):
        raise HTTPException(status_code=404, detail="Category not found in tenant.")
    lia = LIAAssessment(
        tenant_id=cat.tenant_id,
        category_id=payload.category_id,
        purpose=payload.purpose,
        necessity_summary=payload.necessity_summary,
        balancing_test=payload.balancing_test,
        approved_by=actor.user_id,
        retention_days=payload.retention_days,
    )
    db.add(lia)
    await db.flush()
    await record_audit_event(
        db,
        action="GDPR_LIA_LOGGED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=cat.tenant_id,
        category_id=payload.category_id,
        jurisdiction="EU-GDPR",
        resource_id=lia.lia_id,
        metadata={"purpose": payload.purpose, "retention_days": payload.retention_days},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return LIAOut(
        lia_id=lia.lia_id,
        tenant_id=lia.tenant_id,
        category_id=lia.category_id,
        purpose=lia.purpose,
        necessity_summary=lia.necessity_summary,
        balancing_test=lia.balancing_test,
        retention_days=lia.retention_days,
        is_active=lia.is_active,
        created_at_utc=lia.created_at_utc,
    )


# ----------------------------------------------------------------------------
# External Enrichment Monthly Quotas (FREE / PAID Subscription Control)
# ----------------------------------------------------------------------------
@router.get("/enrichment-quotas")
async def get_enrichment_quotas(
    tenant_id: str | None = None,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    target_tenant = await _resolve_target_tenant(db, actor, tenant_id)
    quotas = await list_tenant_quotas(db, tenant_id=target_tenant)
    await db.commit()
    return quotas


@router.post("/enrichment-quotas/reset")
async def reset_enrichment_quotas(
    connector: str | None = None,
    tenant_id: str | None = None,
    actor: ActorContext = Depends(require_roles("CLIENT_ADMIN", "SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    target_tenant = await _resolve_target_tenant(db, actor, tenant_id)
    updated = await reset_monthly_quota(
        db, tenant_id=target_tenant, connector=connector
    )
    await record_audit_event(
        db,
        action="EXTERNAL_API_QUOTA_RESET",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=target_tenant,
        resource_id=connector or "ALL_CONNECTORS",
        metadata={"rows_reset": updated},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return {"status": "reset", "rows_reset": updated, "connector": connector or "ALL"}


# ----------------------------------------------------------------------------
# Super Admin External API & Token Configuration Registry
# ----------------------------------------------------------------------------
def _serialize_ext_api(row: ExternalAPIConfig) -> ExternalAPIConfigOut:
    return ExternalAPIConfigOut(
        config_id=row.config_id,
        connector=row.connector,
        display_name=row.display_name,
        provider_type=row.provider_type,
        base_url=row.base_url,
        has_api_key=bool(row.encrypted_api_key_b64),
        api_key_masked=row.api_key_masked,
        subscription_tier=row.subscription_tier,
        monthly_token_limit=row.monthly_token_limit,
        is_enabled=row.is_enabled,
        is_default=row.is_default,
        notes=row.notes,
        updated_at_utc=row.updated_at_utc,
    )


@router.get("/external-apis", response_model=list[ExternalAPIConfigOut])
async def list_external_apis(
    _actor: ActorContext = Depends(require_roles("SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> list[ExternalAPIConfigOut]:
    rows = (
        await db.execute(select(ExternalAPIConfig).order_by(ExternalAPIConfig.connector.asc()))
    ).scalars().all()
    return [_serialize_ext_api(r) for r in rows]


@router.put("/external-apis/{connector}", response_model=ExternalAPIConfigOut)
async def upsert_external_api(
    connector: str,
    payload: ExternalAPIConfigUpsert,
    actor: ActorContext = Depends(require_roles("SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> ExternalAPIConfigOut:
    if payload.is_default:
        others = (
            await db.execute(select(ExternalAPIConfig).where(ExternalAPIConfig.connector != connector))
        ).scalars().all()
        for o in others:
            o.is_default = False

    row = (
        await db.execute(select(ExternalAPIConfig).where(ExternalAPIConfig.connector == connector))
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None:
        row = ExternalAPIConfig(connector=connector, display_name=payload.display_name)
        db.add(row)

    row.display_name = payload.display_name
    row.provider_type = payload.provider_type
    row.base_url = payload.base_url
    row.subscription_tier = payload.subscription_tier
    row.monthly_token_limit = payload.monthly_token_limit
    row.is_enabled = payload.is_enabled
    row.is_default = payload.is_default
    row.notes = payload.notes
    row.updated_by = actor.user_id
    row.updated_at_utc = now

    if payload.api_token is not None and payload.api_token.strip():
        clean_tok = payload.api_token.strip().strip('"').strip("'")
        row.encrypted_api_key_b64 = encrypt_platform_secret(clean_tok)
        row.api_key_masked = mask_secret_token(clean_tok)

    await db.flush()
    await record_audit_event(
        db,
        action="SUPERUSER_EXTERNAL_API_CONFIGURED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=connector,
        metadata={
            "provider_type": row.provider_type,
            "subscription_tier": row.subscription_tier,
            "monthly_token_limit": row.monthly_token_limit,
            "is_enabled": row.is_enabled,
            "is_default": row.is_default,
            "token_updated": bool(payload.api_token and payload.api_token.strip()),
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return _serialize_ext_api(row)


@router.get("/external-apis/available", response_model=list[ExternalAPIAvailableOut])
async def list_available_external_apis(
    _actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[ExternalAPIAvailableOut]:
    rows = (
        await db.execute(
            select(ExternalAPIConfig)
            .where(ExternalAPIConfig.is_enabled == True)  # noqa: E712
            .order_by(ExternalAPIConfig.is_default.desc(), ExternalAPIConfig.connector.asc())
        )
    ).scalars().all()
    return [
        ExternalAPIAvailableOut(
            connector=r.connector,
            display_name=r.display_name,
            provider_type=r.provider_type,
            subscription_tier=r.subscription_tier,
            monthly_token_limit=r.monthly_token_limit,
            is_default=r.is_default,
            has_api_key=bool(r.encrypted_api_key_b64),
        )
        for r in rows
    ]


@router.post("/external-apis/{connector}/validate", response_model=ExternalAPIValidateResponse)
async def validate_external_api_key(
    connector: str,
    payload: ExternalAPIValidateRequest | None = None,
    actor: ActorContext = Depends(require_roles("SUPERUSER")),
    db: AsyncSession = Depends(get_db),
) -> ExternalAPIValidateResponse:
    """
    Tests whether the stored (or provided unsaved) API key is valid and retrieves
    vendor-reported credit availability using non-destructive account/health endpoints.
    """
    runtime = await resolve_connector_runtime(db, connector)
    candidate_key = (
        payload.api_token.strip().strip('"').strip("'")
        if payload and payload.api_token and payload.api_token.strip()
        else runtime.api_key
    )
    if not candidate_key:
        return ExternalAPIValidateResponse(
            connector=connector,
            provider_type=runtime.provider_type,
            valid=False,
            message="No API token is configured or provided for this connector.",
        )

    valid = False
    status_code: int | None = None
    message = ""
    vendor_plan: str | None = None
    credits_remaining: int | None = None
    credits_used: int | None = None
    reset_date: str | None = None

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            if runtime.provider_type == "hunter":
                resp = await client.get(
                    "https://api.hunter.io/v2/account",
                    headers={"X-API-KEY": candidate_key},
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    data = (resp.json() or {}).get("data") or {}
                    valid = True
                    vendor_plan = data.get("plan_name")
                    reset_date = data.get("reset_date")
                    reqs = data.get("requests") or {}
                    pool = reqs.get("searches") or reqs.get("credits") or {}
                    credits_remaining = pool.get("remaining")
                    credits_used = pool.get("used")
                    message = "Hunter.io API key is valid."
                else:
                    detail = ""
                    try:
                        errs = (resp.json() or {}).get("errors") or []
                        if errs and isinstance(errs, list):
                            detail = errs[0].get("details", "")
                    except Exception:
                        detail = ""
                    message = (
                        f"Hunter.io rejected key (HTTP {resp.status_code}): {detail}"
                        if detail
                        else f"Hunter.io rejected key (HTTP {resp.status_code})."
                    )

            elif runtime.provider_type == "apollo":
                resp = await client.get(
                    "https://api.apollo.io/api/v1/auth/health",
                    headers={
                        "Content-Type": "application/json",
                        "x-api-key": candidate_key,
                    },
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    body = resp.json() or {}
                    valid = bool(body.get("is_logged_in", True))
                    message = (
                        "Apollo.io API key authenticated (Apollo balance is viewed in Apollo Settings > Billing)."
                        if valid
                        else "Apollo.io returned is_logged_in=false."
                    )
                else:
                    message = f"Apollo.io rejected key (HTTP {resp.status_code})."

            elif runtime.provider_type == "pdl":
                resp = await client.get(
                    runtime.base_url or "https://api.peopledatalabs.com/v5/person/enrich",
                    headers={"X-Api-Key": candidate_key},
                    params={"profile": "linkedin.com/in/__antigravity_healthcheck_probe__"},
                )
                status_code = resp.status_code
                rem_hdr = resp.headers.get("x-totallimit-remaining") or resp.headers.get(
                    "X-TotalLimit-Remaining"
                )
                used_hdr = resp.headers.get("x-lifetime-used") or resp.headers.get(
                    "X-Lifetime-Used"
                )
                if rem_hdr is not None and str(rem_hdr).isdigit():
                    credits_remaining = int(rem_hdr)
                if used_hdr is not None and str(used_hdr).isdigit():
                    credits_used = int(used_hdr)

                if resp.status_code in (200, 404):
                    valid = True
                    message = "People Data Labs API key is valid (0 credits spent on probe)."
                elif resp.status_code == 402:
                    valid = False
                    message = "People Data Labs key is valid, but account has 0 credits remaining (HTTP 402)."
                else:
                    message = f"People Data Labs rejected key (HTTP {resp.status_code})."

            else:
                if not runtime.base_url:
                    return ExternalAPIValidateResponse(
                        connector=connector,
                        provider_type=runtime.provider_type,
                        valid=False,
                        message="Custom connector has no Endpoint Base URL configured.",
                    )
                resp = await client.get(
                    runtime.base_url,
                    headers={"Authorization": f"Bearer {candidate_key}"},
                )
                status_code = resp.status_code
                valid = resp.status_code < 400 or resp.status_code == 405
                message = (
                    f"Custom endpoint reachable and accepted token (HTTP {resp.status_code})."
                    if valid
                    else f"Custom endpoint returned HTTP {resp.status_code}."
                )
    except Exception as exc:
        message = f"Validation request failed: {exc}"

    await record_audit_event(
        db,
        action="SUPERUSER_EXTERNAL_API_VALIDATED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=connector,
        metadata={
            "valid": valid,
            "status_code": status_code,
            "vendor_credits_remaining": credits_remaining,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return ExternalAPIValidateResponse(
        connector=connector,
        provider_type=runtime.provider_type,
        valid=valid,
        status_code=status_code,
        message=message,
        vendor_plan=vendor_plan,
        vendor_credits_remaining=credits_remaining,
        vendor_credits_used=credits_used,
        vendor_reset_date=reset_date,
    )


# ----------------------------------------------------------------------------
# Email Dispatch Configuration & Testing (Local / thenewgeninfotech / Gmail)
# ----------------------------------------------------------------------------
def _serialize_email_cfg(row: EmailDispatchConfig) -> EmailDispatchConfigOut:
    return EmailDispatchConfigOut(
        config_id=row.config_id,
        provider_preset=row.provider_preset,
        display_name=row.display_name,
        smtp_host=row.smtp_host,
        smtp_port=row.smtp_port,
        smtp_sender=row.smtp_sender,
        smtp_username=row.smtp_username,
        has_password=bool(row.encrypted_password_b64),
        password_masked=row.password_masked,
        use_tls=row.use_tls,
        use_ssl=row.use_ssl,
        is_active=row.is_active,
        notes=row.notes,
        updated_at_utc=row.updated_at_utc,
    )


async def _ensure_email_presets(db: AsyncSession) -> list[EmailDispatchConfig]:
    rows = (
        await db.execute(
            select(EmailDispatchConfig).order_by(EmailDispatchConfig.provider_preset.asc())
        )
    ).scalars().all()
    if rows:
        return list(rows)
    defaults = [
        EmailDispatchConfig(
            provider_preset="local_sandbox",
            display_name="Local Sandbox Queue (No External Send)",
            smtp_host="",
            smtp_port=587,
            smtp_sender="compliance-outreach@example.com",
            use_tls=False,
            use_ssl=False,
            is_active=True,
            notes="Safe local simulation mode; logs dispatches without sending external emails.",
        ),
        EmailDispatchConfig(
            provider_preset="thenewgeninfotech",
            display_name="thenewgeninfotech.com (HostGator SMTP)",
            smtp_host="mail.thenewgeninfotech.com",
            smtp_port=465,
            smtp_sender="consulting@thenewgeninfotech.com",
            smtp_username="consulting@thenewgeninfotech.com",
            use_tls=False,
            use_ssl=True,
            is_active=False,
            notes="HostGator cPanel mail: port 465 SSL (or 587 STARTTLS). Enter mailbox password & activate.",
        ),
        EmailDispatchConfig(
            provider_preset="gmail",
            display_name="Gmail SMTP (App Password)",
            smtp_host="smtp.gmail.com",
            smtp_port=587,
            smtp_sender="",
            smtp_username="",
            use_tls=True,
            use_ssl=False,
            is_active=False,
            notes="Requires Google 2-Step Verification + 16-char App Password.",
        ),
    ]
    db.add_all(defaults)
    await db.commit()
    return defaults


@router.get("/email-configs", response_model=list[EmailDispatchConfigOut])
async def list_email_configs(
    _actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> list[EmailDispatchConfigOut]:
    rows = await _ensure_email_presets(db)
    return [_serialize_email_cfg(r) for r in rows]


@router.put("/email-configs/{provider_preset}", response_model=EmailDispatchConfigOut)
async def upsert_email_config(
    provider_preset: str,
    payload: EmailDispatchConfigUpsert,
    actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> EmailDispatchConfigOut:
    await _ensure_email_presets(db)
    if payload.is_active:
        others = (
            await db.execute(
                select(EmailDispatchConfig).where(
                    EmailDispatchConfig.provider_preset != provider_preset
                )
            )
        ).scalars().all()
        for o in others:
            o.is_active = False

    row = (
        await db.execute(
            select(EmailDispatchConfig).where(
                EmailDispatchConfig.provider_preset == provider_preset
            )
        )
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None:
        row = EmailDispatchConfig(
            provider_preset=provider_preset, display_name=payload.display_name
        )
        db.add(row)

    row.display_name = payload.display_name
    row.smtp_host = payload.smtp_host.strip()
    row.smtp_port = payload.smtp_port
    row.smtp_sender = payload.smtp_sender.strip()
    row.smtp_username = payload.smtp_username.strip()
    row.use_tls = payload.use_tls
    row.use_ssl = payload.use_ssl
    row.is_active = payload.is_active
    row.notes = payload.notes
    row.updated_by = actor.user_id
    row.updated_at_utc = now

    if payload.smtp_password is not None and payload.smtp_password.strip():
        clean_pw = payload.smtp_password.strip()
        row.encrypted_password_b64 = encrypt_platform_secret(clean_pw)
        row.password_masked = mask_secret_token(clean_pw)

    await db.flush()
    await record_audit_event(
        db,
        action="EMAIL_DISPATCH_CONFIGURED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=provider_preset,
        metadata={
            "smtp_host": row.smtp_host,
            "smtp_port": row.smtp_port,
            "smtp_sender": row.smtp_sender,
            "is_active": row.is_active,
            "password_updated": bool(payload.smtp_password and payload.smtp_password.strip()),
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return _serialize_email_cfg(row)


@router.post("/email-configs/{provider_preset}/test", response_model=EmailDispatchTestResponse)
async def test_email_config(
    provider_preset: str,
    payload: EmailDispatchTestRequest | None = None,
    actor: ActorContext = Depends(require_roles("SUPERUSER", "CLIENT_ADMIN")),
    db: AsyncSession = Depends(get_db),
) -> EmailDispatchTestResponse:
    await _ensure_email_presets(db)
    row = (
        await db.execute(
            select(EmailDispatchConfig).where(
                EmailDispatchConfig.provider_preset == provider_preset
            )
        )
    ).scalar_one_or_none()

    if provider_preset == "local_sandbox":
        await record_audit_event(
            db,
            action="EMAIL_DISPATCH_TESTED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            resource_id=provider_preset,
            metadata={"valid": True, "delivery_mode": "local-sandbox-queue"},
            client_ip=actor.client_ip,
        )
        await db.commit()
        return EmailDispatchTestResponse(
            provider_preset=provider_preset,
            valid=True,
            delivery_mode="local-sandbox-queue",
            message="Local Sandbox Queue is ready (simulates dispatch without sending external emails).",
            test_email_sent=False,
        )

    host = ((payload.smtp_host if payload and payload.smtp_host is not None else None) or (row.smtp_host if row else "")).strip()
    port = (payload.smtp_port if payload and payload.smtp_port is not None else None) or (row.smtp_port if row else 587)
    sender = ((payload.smtp_sender if payload and payload.smtp_sender is not None else None) or (row.smtp_sender if row else "")).strip()
    username = ((payload.smtp_username if payload and payload.smtp_username is not None else None) or (row.smtp_username if row else "")).strip()
    use_tls = payload.use_tls if (payload and payload.use_tls is not None) else (row.use_tls if row else True)
    use_ssl = payload.use_ssl if (payload and payload.use_ssl is not None) else (row.use_ssl if row else False)

    saved_secret = (
        decrypt_platform_secret(row.encrypted_password_b64)
        if row and row.encrypted_password_b64
        else ""
    )
    secret = (
        payload.smtp_password.strip()
        if payload and payload.smtp_password and payload.smtp_password.strip()
        else saved_secret
    )
    recipient = payload.test_recipient.strip() if payload and payload.test_recipient else ""

    valid = False
    test_sent = False
    delivery_mode = f"smtp:{provider_preset}"
    message = ""

    if provider_preset == "resend":
        delivery_mode = "resend"
        if not secret:
            message = "Resend API key is missing."
        elif not recipient:
            valid = True
            message = "Resend API key is configured. Enter a Test Recipient Email to send a test email."
        else:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        "https://api.resend.com/emails",
                        headers={"Authorization": f"Bearer {secret}"},
                        json={
                            "from": sender or "compliance-outreach@example.com",
                            "to": [recipient],
                            "subject": "Antigravity Platform — Resend Test Email",
                            "text": "Your Resend email configuration is verified.",
                        },
                    )
                    resp.raise_for_status()
                valid = True
                test_sent = True
                message = f"Resend test email sent to {recipient}."
            except Exception as exc:
                message = f"Resend test failed: {exc}"
    else:
        if not host:
            message = "SMTP Host is required (e.g. mail.thenewgeninfotech.com or smtp.gmail.com)."
        else:
            try:
                if recipient:
                    send_smtp_message(
                        host=host,
                        port=port,
                        sender=sender or username,
                        recipient=recipient,
                        subject="Antigravity Platform — SMTP Configuration Test",
                        body=(
                            f"Hello,\n\nThis is a verified test email from '{provider_preset}' "
                            f"({host}:{port}, sender={sender or username})."
                        ),
                        username=username,
                        password=secret,
                        use_tls=use_tls,
                        use_ssl=use_ssl,
                    )
                    valid = True
                    test_sent = True
                    message = f"SMTP login succeeded and test email sent to {recipient} via {host}:{port}."
                else:
                    verify_smtp_connection(
                        host=host,
                        port=port,
                        username=username,
                        password=secret,
                        use_tls=use_tls,
                        use_ssl=use_ssl,
                    )
                    valid = True
                    message = f"SMTP connection & login verified against {host}:{port} ({username})."
            except Exception as exc:
                message = f"SMTP test failed ({host}:{port}): {exc}"

    await record_audit_event(
        db,
        action="EMAIL_DISPATCH_TESTED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        resource_id=provider_preset,
        metadata={
            "valid": valid,
            "delivery_mode": delivery_mode,
            "test_email_sent": test_sent,
            "smtp_host": host,
        },
        client_ip=actor.client_ip,
    )
    await db.commit()
    return EmailDispatchTestResponse(
        provider_preset=provider_preset,
        valid=valid,
        delivery_mode=delivery_mode,
        message=message,
        test_email_sent=test_sent,
    )
