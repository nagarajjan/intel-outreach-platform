from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.tables import AuditLog
from app.schemas.outreach import AuditChainVerifyResponse, AuditLogOut
from app.security.audit import verify_audit_chain
from app.security.rbac_gbac import ActorContext, enforce_category_permission, get_current_actor

router = APIRouter(prefix="/audit", tags=["Immutable Audit Logs"])


@router.get("/logs", response_model=list[AuditLogOut])
async def list_audit_logs(
    category_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[AuditLogOut]:
    stmt = select(AuditLog)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(AuditLog.tenant_id == actor.tenant_id)
        if category_id:
            await enforce_category_permission(db, actor, category_id, "can_view_records")
            stmt = stmt.where(AuditLog.category_id == category_id)
        elif actor.role != "CLIENT_ADMIN":
            permitted = actor.permitted_category_ids("can_view_records")
            stmt = stmt.where((AuditLog.category_id.in_(permitted)) | (AuditLog.actor_user_id == actor.user_id))
    if action:
        stmt = stmt.where(AuditLog.action == action)

    rows = (await db.execute(stmt.order_by(AuditLog.seq_id.desc()).limit(limit))).scalars().all()
    return [
        AuditLogOut(
            seq_id=r.seq_id,
            event_id=r.event_id,
            timestamp_utc=r.timestamp_utc,
            tenant_id=r.tenant_id,
            category_id=r.category_id,
            group_id=r.group_id,
            actor_user_id=r.actor_user_id,
            actor_role=r.actor_role,
            template_slug=r.template_slug,
            jurisdiction=r.jurisdiction,
            action=r.action,
            resource_id=r.resource_id,
            event_metadata=r.event_metadata or {},
            payload_hash=r.payload_hash,
            previous_event_hash=r.previous_event_hash,
            client_ip=r.client_ip,
        )
        for r in rows
    ]


@router.get("/verify", response_model=AuditChainVerifyResponse)
async def verify_chain(
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> AuditChainVerifyResponse:
    valid, checked, broken_seq, msg = await verify_audit_chain(
        db, tenant_id=None if actor.role == "SUPERUSER" else actor.tenant_id
    )
    return AuditChainVerifyResponse(
        valid=valid,
        checked_events=checked,
        broken_seq_id=broken_seq,
        message=msg,
    )
