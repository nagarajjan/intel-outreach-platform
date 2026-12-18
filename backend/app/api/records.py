from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.mcp_servers.compliance_guard import ComplianceGuardMCP
from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.enrichment_quota import QuotaExceededError
from app.mcp_servers.lead_ingestion import LeadIngestionMCP
from app.mcp_servers.schema_extractor import SchemaExtractorMCP
from app.models.tables import ContactsPIIVault, EntityTemplate, ExtractedRecord
from app.schemas.records import (
    DiscoveryBatchRequest,
    ErasureResponse,
    ExtractedRecordOut,
    UnmaskRequest,
)
from app.security.audit import record_audit_event
from app.security.rbac_gbac import (
    ActorContext,
    enforce_category_permission,
    enforce_unmask_eligibility,
    get_current_actor,
)
from app.security.vault import crypto_shred_record_pii, decrypt_pii_from_vault, mask_pii_dict

router = APIRouter(prefix="/records", tags=["Entity Discovery & PII Vault"])


async def _serialize_record(
    db: AsyncSession,
    rec: ExtractedRecord,
    *,
    unmasked_pii: dict | None = None,
) -> ExtractedRecordOut:
    masked_pii: dict = {}
    if rec.pii_vault_ref_id:
        vault = (
            await db.execute(
                select(ContactsPIIVault).where(
                    ContactsPIIVault.pii_vault_ref_id == rec.pii_vault_ref_id
                )
            )
        ).scalar_one_or_none()
        if vault:
            if vault.is_erased:
                masked_pii = {"status": "CRYPTO_SHREDDED"}
            else:
                decrypted = await decrypt_pii_from_vault(db, vault_row=vault)
                masked_pii = mask_pii_dict(decrypted)

    return ExtractedRecordOut(
        record_id=rec.record_id,
        tenant_id=rec.tenant_id,
        category_id=rec.category_id,
        template_slug=rec.template_slug,
        country=rec.country,
        region=rec.region,
        jurisdiction=rec.jurisdiction,
        structured_data=rec.structured_data or {},
        masked_pii=masked_pii,
        unmasked_pii=unmasked_pii,
        source_connector=rec.source_connector,
        source_provenance=rec.source_provenance,
        is_business_contact_info=rec.is_business_contact_info,
        compliance_status=rec.compliance_status,
        compliance_notes=rec.compliance_notes or [],
        collected_at_utc=rec.collected_at_utc,
        retention_expires_at_utc=rec.retention_expires_at_utc,
    )


@router.post("/discover", response_model=list[ExtractedRecordOut], status_code=status.HTTP_201_CREATED)
async def run_discovery_batch(
    payload: DiscoveryBatchRequest,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[ExtractedRecordOut]:
    perm = await enforce_category_permission(db, actor, payload.category_id, "can_run_discovery")
    template = (
        await db.execute(
            select(EntityTemplate).where(
                EntityTemplate.slug == payload.template_slug,
                (EntityTemplate.tenant_id == (perm.tenant_id or actor.tenant_id))
                | (EntityTemplate.tenant_id.is_(None)),
            )
        )
    ).scalars().first()
    if template is None:
        raise HTTPException(status_code=404, detail=f"Template '{payload.template_slug}' not found.")

    mcp_ctx = SignedMCPContext.from_actor(
        actor, "can_run_discovery", tenant_id_override=perm.tenant_id
    )
    try:
        ingested = await LeadIngestionMCP.ingest_batch(
            mcp_ctx,
            category_id=payload.category_id,
            source_connector=payload.source_connector,
            records=payload.records,
            source_url=payload.source_url,
            criteria={
                **(payload.criteria or {}),
                "country": payload.country,
                "region": payload.region,
                "template_slug": payload.template_slug,
            },
            db=db,
        )
        extracted = await SchemaExtractorMCP.extract_and_store(
            db,
            mcp_ctx,
            category_id=payload.category_id,
            template=template,
            country=payload.country,
            region=payload.region,
            source_connector=payload.source_connector,
            raw_items=ingested["records"],
            source_provenance=payload.source_url or f"connector:{payload.source_connector}",
        )
    except QuotaExceededError as exc:
        await record_audit_event(
            db,
            action="EXTERNAL_API_QUOTA_EXCEEDED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            tenant_id=actor.tenant_id,
            category_id=payload.category_id,
            resource_id=payload.source_connector,
            metadata={"detail": str(exc)},
            client_ip=actor.client_ip,
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    rows = (
        await db.execute(
            select(ExtractedRecord).where(ExtractedRecord.record_id.in_(extracted["record_ids"]))
        )
    ).scalars().all()
    for rec in rows:
        await ComplianceGuardMCP.evaluate_record(db, mcp_ctx, record=rec, channel="email")
    await db.commit()
    return [await _serialize_record(db, r) for r in rows]


@router.get("", response_model=list[ExtractedRecordOut])
async def list_records(
    category_id: str | None = Query(default=None),
    template_slug: str | None = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[ExtractedRecordOut]:
    if category_id is not None:
        await enforce_category_permission(db, actor, category_id, "can_view_records")
        scoped_ids = [category_id]
    else:
        scoped_ids = actor.permitted_category_ids("can_view_records")
        if not scoped_ids:
            return []

    stmt = select(ExtractedRecord).where(ExtractedRecord.category_id.in_(scoped_ids))
    if actor.role != "SUPERUSER":
        stmt = stmt.where(ExtractedRecord.tenant_id == actor.tenant_id)
    if template_slug:
        stmt = stmt.where(ExtractedRecord.template_slug == template_slug)
    rows = (await db.execute(stmt.order_by(ExtractedRecord.collected_at_utc.desc()))).scalars().all()
    return [await _serialize_record(db, r) for r in rows]


@router.post("/{record_id}/unmask", response_model=ExtractedRecordOut)
async def unmask_record_pii(
    record_id: str,
    payload: UnmaskRequest,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> ExtractedRecordOut:
    rec = (
        await db.execute(select(ExtractedRecord).where(ExtractedRecord.record_id == record_id))
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=404, detail="Record not found.")

    await enforce_unmask_eligibility(
        db, actor, rec.category_id, rec.tenant_id, resource_id=record_id
    )

    unmasked: dict = {}
    if rec.pii_vault_ref_id:
        vault = (
            await db.execute(
                select(ContactsPIIVault).where(
                    ContactsPIIVault.pii_vault_ref_id == rec.pii_vault_ref_id
                )
            )
        ).scalar_one_or_none()
        if vault:
            unmasked = await decrypt_pii_from_vault(db, vault_row=vault)

    await record_audit_event(
        db,
        action="PII_UNMASKED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=rec.tenant_id,
        category_id=rec.category_id,
        template_slug=rec.template_slug,
        jurisdiction=rec.jurisdiction,
        resource_id=rec.record_id,
        metadata={"reason": payload.reason},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return await _serialize_record(db, rec, unmasked_pii=unmasked)


@router.delete("/{record_id}/erase", response_model=ErasureResponse)
async def erase_record_pii(
    record_id: str,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> ErasureResponse:
    rec = (
        await db.execute(select(ExtractedRecord).where(ExtractedRecord.record_id == record_id))
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=404, detail="Record not found.")

    await enforce_category_permission(
        db, actor, rec.category_id, "can_delete_records", resource_id=record_id
    )
    erased_at = await crypto_shred_record_pii(db, record=rec)
    audit = await record_audit_event(
        db,
        action="GDPR_CRYPTO_SHRED_ERASURE",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=rec.tenant_id,
        category_id=rec.category_id,
        template_slug=rec.template_slug,
        jurisdiction=rec.jurisdiction,
        resource_id=rec.record_id,
        metadata={"erased_at_utc": erased_at.isoformat()},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return ErasureResponse(
        record_id=rec.record_id,
        status="ERASED",
        erased_at_utc=erased_at,
        audit_event_id=audit.event_id,
    )


@router.get("/export/csv")
async def export_category_csv(
    category_id: str,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> Response:
    perm = await enforce_category_permission(db, actor, category_id, "can_export_csv")
    stmt = select(ExtractedRecord).where(ExtractedRecord.category_id == category_id)
    if actor.role != "SUPERUSER":
        stmt = stmt.where(ExtractedRecord.tenant_id == actor.tenant_id)
    rows = (await db.execute(stmt)).scalars().all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["record_id", "template_slug", "country", "region", "jurisdiction", "compliance_status", "structured_data"])
    for r in rows:
        writer.writerow([r.record_id, r.template_slug, r.country, r.region, r.jurisdiction, r.compliance_status, r.structured_data])

    await record_audit_event(
        db,
        action="CATEGORY_RECORDS_EXPORTED_CSV",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=perm.tenant_id or actor.tenant_id,
        category_id=category_id,
        metadata={"row_count": len(rows)},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="category_{category_id}.csv"'},
    )
