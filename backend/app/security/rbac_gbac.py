from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import apply_rls_context, get_db
from app.models.tables import (
    BreakGlassSession,
    Category,
    CategoryGroupPermission,
    RevokedToken,
    Tenant,
    User,
    UserGroup,
    UserGroupMember,
)
from app.security.audit import record_audit_event
from app.security.auth import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)

PERMISSION_FLAGS = (
    "can_view_records",
    "can_run_discovery",
    "can_draft_outreach",
    "can_approve_outreach",
    "can_unmask_pii",
    "can_manage_category_kb",
    "can_export_csv",
    "can_delete_records",
)


@dataclass
class CategoryPerm:
    category_id: str
    slug: str
    name: str
    default_jurisdiction: str
    tenant_id: str | None = None
    tenant_name: str | None = None
    can_view_records: bool = False
    can_run_discovery: bool = False
    can_draft_outreach: bool = False
    can_approve_outreach: bool = False
    can_unmask_pii: bool = False
    can_manage_category_kb: bool = False
    can_export_csv: bool = False
    can_delete_records: bool = False


@dataclass
class ActorContext:
    user_id: str
    tenant_id: str | None
    email: str
    full_name: str
    role: str
    jti: str
    client_ip: str
    group_ids: list[str] = field(default_factory=list)
    group_names: list[str] = field(default_factory=list)
    category_perms: dict[str, CategoryPerm] = field(default_factory=dict)

    def permitted_category_ids(self, action_flag: str = "can_view_records") -> list[str]:
        if self.role == "CLIENT_ADMIN":
            return list(self.category_perms.keys())
        return [
            cid
            for cid, perm in self.category_perms.items()
            if getattr(perm, action_flag, False)
        ]

    def has_category_permission(self, category_id: str, action_flag: str) -> bool:
        if self.role == "CLIENT_ADMIN":
            return category_id in self.category_perms
        perm = self.category_perms.get(category_id)
        return bool(perm and getattr(perm, action_flag, False))


async def get_current_actor(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> ActorContext:
    token = credentials.credentials if credentials else request.cookies.get("access_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    claims = decode_access_token(token)
    jti = claims.get("jti", "")
    user_id = claims.get("sub", "")

    revoked = (
        await db.execute(select(RevokedToken).where(RevokedToken.jti == jti))
    ).scalar_one_or_none()
    if revoked is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been logged out / revoked.",
        )

    user = (
        await db.execute(select(User).where(User.user_id == user_id, User.is_active == True))  # noqa: E712
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )

    client_ip = request.client.host if request.client else "127.0.0.1"
    actor = ActorContext(
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        jti=jti,
        client_ip=client_ip,
    )

    if user.tenant_id:
        categories = (
            await db.execute(
                select(Category).where(
                    Category.tenant_id == user.tenant_id,
                    Category.is_active == True,  # noqa: E712
                )
            )
        ).scalars().all()

        if user.role == "CLIENT_ADMIN":
            for cat in categories:
                actor.category_perms[cat.category_id] = CategoryPerm(
                    category_id=cat.category_id,
                    slug=cat.slug,
                    name=cat.name,
                    default_jurisdiction=cat.default_jurisdiction,
                    **{flag: True for flag in PERMISSION_FLAGS},
                )
        else:
            memberships = (
                await db.execute(
                    select(UserGroup)
                    .join(UserGroupMember, UserGroup.group_id == UserGroupMember.group_id)
                    .where(
                        UserGroupMember.user_id == user.user_id,
                        UserGroup.tenant_id == user.tenant_id,
                    )
                )
            ).scalars().all()
            actor.group_ids = [g.group_id for g in memberships]
            actor.group_names = [g.name for g in memberships]

            if actor.group_ids:
                cat_map = {c.category_id: c for c in categories}
                perms = (
                    await db.execute(
                        select(CategoryGroupPermission).where(
                            CategoryGroupPermission.tenant_id == user.tenant_id,
                            CategoryGroupPermission.group_id.in_(actor.group_ids),
                        )
                    )
                ).scalars().all()
                for p in perms:
                    cat = cat_map.get(p.category_id)
                    if not cat:
                        continue
                    existing = actor.category_perms.get(cat.category_id)
                    if existing is None:
                        existing = CategoryPerm(
                            category_id=cat.category_id,
                            slug=cat.slug,
                            name=cat.name,
                            default_jurisdiction=cat.default_jurisdiction,
                        )
                        actor.category_perms[cat.category_id] = existing
                    # Union permissions across all groups user belongs to
                    for flag in PERMISSION_FLAGS:
                        if getattr(p, flag, False):
                            setattr(existing, flag, True)

        await apply_rls_context(
            db,
            tenant_id=user.tenant_id,
            permitted_categories=actor.permitted_category_ids("can_view_records"),
            bypass_rls=(user.role == "CLIENT_ADMIN"),
        )
    elif user.role == "SUPERUSER":
        categories = (
            await db.execute(select(Category).where(Category.is_active == True))  # noqa: E712
        ).scalars().all()
        tenants = {
            t.tenant_id: t.name
            for t in (await db.execute(select(Tenant))).scalars().all()
        }
        now = datetime.now(timezone.utc)
        bg_tenant_ids = set(
            (
                await db.execute(
                    select(BreakGlassSession.target_tenant_id).where(
                        BreakGlassSession.superuser_id == user.user_id,
                        BreakGlassSession.expires_at_utc > now,
                    )
                )
            ).scalars().all()
        )
        for cat in categories:
            actor.category_perms[cat.category_id] = CategoryPerm(
                category_id=cat.category_id,
                tenant_id=cat.tenant_id,
                tenant_name=tenants.get(cat.tenant_id),
                slug=cat.slug,
                name=cat.name,
                default_jurisdiction=cat.default_jurisdiction,
                can_view_records=True,
                can_run_discovery=True,
                can_draft_outreach=True,
                can_approve_outreach=True,
                can_unmask_pii=(cat.tenant_id in bg_tenant_ids),
                can_manage_category_kb=True,
                can_export_csv=True,
                can_delete_records=True,
            )
        await apply_rls_context(db, bypass_rls=True)

    return actor


async def enforce_category_permission(
    db: AsyncSession,
    actor: ActorContext,
    category_id: str,
    action_flag: str,
    *,
    resource_id: str = "",
) -> CategoryPerm:
    """
    Verifies tenant + category permission. On unauthorized category access,
    logs a security audit event and raises 403 Forbidden.
    """
    cat = (
        await db.execute(select(Category).where(Category.category_id == category_id))
    ).scalar_one_or_none()

    if actor.role == "SUPERUSER":
        if cat is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Category not found.")
        if action_flag == "can_unmask_pii":
            await enforce_unmask_eligibility(
                db, actor, category_id, cat.tenant_id, resource_id=resource_id
            )
        return actor.category_perms.get(category_id) or CategoryPerm(
            category_id=cat.category_id,
            tenant_id=cat.tenant_id,
            slug=cat.slug,
            name=cat.name,
            default_jurisdiction=cat.default_jurisdiction,
            **{flag: (flag != "can_unmask_pii") for flag in PERMISSION_FLAGS},
        )

    if cat is None or cat.tenant_id != actor.tenant_id:
        await record_audit_event(
            db,
            action="SECURITY_CROSS_TENANT_CATEGORY_DENIED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            tenant_id=actor.tenant_id,
            category_id=None,
            resource_id=resource_id or category_id,
            metadata={"attempted_category_id": category_id, "attempted_flag": action_flag},
            client_ip=actor.client_ip,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Category does not exist in your tenant or access is denied.",
        )

    if not actor.has_category_permission(category_id, action_flag):
        await record_audit_event(
            db,
            action="SECURITY_CATEGORY_ACCESS_DENIED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            tenant_id=actor.tenant_id,
            category_id=category_id,
            resource_id=resource_id or category_id,
            metadata={
                "required_permission": action_flag,
                "user_groups": actor.group_names,
            },
            client_ip=actor.client_ip,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: missing '{action_flag}' on category '{cat.name}'.",
        )

    return actor.category_perms[category_id]


async def enforce_unmask_eligibility(
    db: AsyncSession,
    actor: ActorContext,
    category_id: str,
    target_tenant_id: str,
    *,
    resource_id: str = "",
) -> None:
    """Enforces BOTH workspace role eligibility AND category can_unmask_pii (or Superuser break-glass)."""
    if actor.role == "SUPERUSER":
        now = datetime.now(timezone.utc)
        bg = (
            await db.execute(
                select(BreakGlassSession).where(
                    BreakGlassSession.superuser_id == actor.user_id,
                    BreakGlassSession.target_tenant_id == target_tenant_id,
                    BreakGlassSession.expires_at_utc > now,
                )
            )
        ).scalar_one_or_none()
        if bg is None:
            await record_audit_event(
                db,
                action="SECURITY_SUPERUSER_PII_BLOCKED",
                actor_user_id=actor.user_id,
                actor_role=actor.role,
                tenant_id=target_tenant_id,
                category_id=category_id,
                resource_id=resource_id,
                metadata={"reason": "No active break-glass session"},
                client_ip=actor.client_ip,
            )
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Superuser blocked from tenant PII without an active logged break-glass session.",
            )
        return

    await enforce_category_permission(
        db, actor, category_id, "can_unmask_pii", resource_id=resource_id
    )


def require_roles(*allowed_roles: str):
    async def _guard(actor: ActorContext = Depends(get_current_actor)) -> ActorContext:
        if actor.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Workspace role '{actor.role}' is not authorized for this operation.",
            )
        return actor

    return _guard
