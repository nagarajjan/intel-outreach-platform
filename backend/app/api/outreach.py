from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.langgraph_pipeline import run_langgraph_outreach_pipeline
from app.ai.pii_tokenizer import build_token_map_from_pii, rehydrate_text
from app.database import get_db
from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.outreach_dispatcher import OutreachDispatcherMCP
from app.models.tables import ContactsPIIVault, EntityTemplate, ExtractedRecord, OutreachDraft
from app.schemas.outreach import (
    CampaignRunRequest,
    CampaignRunResponse,
    HITLDecisionRequest,
    OutreachDraftOut,
)
from app.security.audit import record_audit_event
from app.security.auth import mint_hitl_approval_token
from app.security.rbac_gbac import ActorContext, enforce_category_permission, get_current_actor
from app.security.vault import decrypt_pii_from_vault

router = APIRouter(prefix="/outreach", tags=["LangGraph Campaigns & HITL Queue"])


async def _serialize_draft(
    db: AsyncSession,
    draft: OutreachDraft,
    *,
    include_rehydrated: bool = False,
) -> OutreachDraftOut:
    rehydrated_preview = None
    if include_rehydrated:
        rec = (
            await db.execute(select(ExtractedRecord).where(ExtractedRecord.record_id == draft.record_id))
        ).scalar_one_or_none()
        tpl = (
            await db.execute(select(EntityTemplate).where(EntityTemplate.slug == draft.template_slug))
        ).scalars().first()
        if rec and rec.pii_vault_ref_id:
            vault = (
                await db.execute(
                    select(ContactsPIIVault).where(
                        ContactsPIIVault.pii_vault_ref_id == rec.pii_vault_ref_id
                    )
                )
            ).scalar_one_or_none()
            if vault and not vault.is_erased:
                decrypted = await decrypt_pii_from_vault(db, vault_row=vault)
                tmap = build_token_map_from_pii(decrypted, tpl.pii_field_paths if tpl else [])
                rehydrated_preview = {
                    "subject": rehydrate_text(draft.subject_tokenized, tmap),
                    "body": rehydrate_text(draft.body_tokenized, tmap),
                    "linkedin": rehydrate_text(draft.linkedin_tokenized, tmap),
                }

    return OutreachDraftOut(
        draft_id=draft.draft_id,
        tenant_id=draft.tenant_id,
        category_id=draft.category_id,
        record_id=draft.record_id,
        thread_id=draft.thread_id,
        template_slug=draft.template_slug,
        channel=draft.channel,
        subject_tokenized=draft.subject_tokenized,
        body_tokenized=draft.body_tokenized,
        linkedin_tokenized=draft.linkedin_tokenized,
        compliance_footer=draft.compliance_footer,
        compliance_verdict=draft.compliance_verdict,
        rag_citations=draft.rag_citations or [],
        fit_score=draft.fit_score,
        status=draft.status,
        rehydrated_preview=rehydrated_preview,
        created_at_utc=draft.created_at_utc,
        dispatched_at_utc=draft.dispatched_at_utc,
    )


@router.post("/campaigns/run", response_model=CampaignRunResponse)
async def run_campaign(
    payload: CampaignRunRequest,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> CampaignRunResponse:
    perm = await enforce_category_permission(db, actor, payload.category_id, "can_draft_outreach")
    if payload.inline_records:
        await enforce_category_permission(db, actor, payload.category_id, "can_run_discovery")

    mcp_ctx = SignedMCPContext.from_actor(
        actor, "can_draft_outreach", tenant_id_override=perm.tenant_id
    )
    actor_perm_dict = {
        "can_view_records": perm.can_view_records,
        "can_run_discovery": perm.can_run_discovery,
        "can_draft_outreach": perm.can_draft_outreach,
        "can_approve_outreach": perm.can_approve_outreach,
    }
    try:
        thread_id, drafts = await run_langgraph_outreach_pipeline(
            db,
            mcp_ctx=mcp_ctx,
            category_id=payload.category_id,
            template_slug=payload.template_slug,
            country=payload.country,
            region=payload.region,
            domain_keywords=payload.domain_keywords,
            channel=payload.channel,
            source_connector=payload.source_connector,
            inline_records=payload.inline_records,
            record_ids=payload.record_ids,
            actor_permissions=actor_perm_dict,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    await db.commit()
    serialized = [await _serialize_draft(db, d) for d in drafts]
    return CampaignRunResponse(
        thread_id=thread_id,
        category_id=payload.category_id,
        processed_count=len(serialized),
        drafts=serialized,
    )


@router.get("/drafts", response_model=list[OutreachDraftOut])
async def list_drafts(
    category_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[OutreachDraftOut]:
    if category_id is not None:
        await enforce_category_permission(db, actor, category_id, "can_view_records")
        scoped_ids = [category_id]
    else:
        scoped_ids = list(
            set(actor.permitted_category_ids("can_view_records"))
            | set(actor.permitted_category_ids("can_approve_outreach"))
        )
        if not scoped_ids:
            return []

    stmt = select(OutreachDraft).where(OutreachDraft.category_id.in_(scoped_ids))
    if actor.role != "SUPERUSER":
        stmt = stmt.where(OutreachDraft.tenant_id == actor.tenant_id)
    if status_filter:
        stmt = stmt.where(OutreachDraft.status == status_filter)
    rows = (await db.execute(stmt.order_by(OutreachDraft.created_at_utc.desc()))).scalars().all()

    out: list[OutreachDraftOut] = []
    for d in rows:
        can_unmask = actor.has_category_permission(d.category_id, "can_unmask_pii")
        out.append(await _serialize_draft(db, d, include_rehydrated=can_unmask))
    return out


@router.post("/drafts/{draft_id}/decision", response_model=OutreachDraftOut)
async def decide_draft(
    draft_id: str,
    payload: HITLDecisionRequest,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> OutreachDraftOut:
    draft = (
        await db.execute(select(OutreachDraft).where(OutreachDraft.draft_id == draft_id))
    ).scalar_one_or_none()
    if draft is None:
        raise HTTPException(status_code=404, detail="Outreach draft not found.")

    await enforce_category_permission(
        db, actor, draft.category_id, "can_approve_outreach", resource_id=draft_id
    )

    if payload.edited_subject is not None:
        draft.subject_tokenized = payload.edited_subject
    if payload.edited_body is not None:
        draft.body_tokenized = payload.edited_body
    if payload.edited_linkedin is not None:
        draft.linkedin_tokenized = payload.edited_linkedin

    draft.reviewed_by = actor.user_id
    draft.review_note = payload.review_note

    if payload.decision == "REJECT":
        draft.status = "REJECTED"
        await record_audit_event(
            db,
            action="HITL_DRAFT_REJECTED",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            tenant_id=draft.tenant_id,
            category_id=draft.category_id,
            template_slug=draft.template_slug,
            resource_id=draft.draft_id,
            metadata={"review_note": payload.review_note},
            client_ip=actor.client_ip,
        )
        await db.commit()
        return await _serialize_draft(db, draft)

    if draft.compliance_verdict == "BLOCKED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot approve a draft with compliance verdict BLOCKED.",
        )

    draft.status = "APPROVED"
    approval_token, jti = mint_hitl_approval_token(
        draft_id=draft.draft_id,
        tenant_id=draft.tenant_id,
        category_id=draft.category_id,
        approver_user_id=actor.user_id,
    )
    draft.approval_token_jti = jti

    await record_audit_event(
        db,
        action="HITL_DRAFT_APPROVED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=draft.tenant_id,
        category_id=draft.category_id,
        template_slug=draft.template_slug,
        resource_id=draft.draft_id,
        metadata={"approval_token_jti": jti, "review_note": payload.review_note},
        client_ip=actor.client_ip,
    )

    if payload.dispatch_immediately:
        mcp_ctx = SignedMCPContext.from_actor(
            actor, "can_approve_outreach", tenant_id_override=draft.tenant_id
        )
        try:
            await OutreachDispatcherMCP.dispatch(
                db, mcp_ctx, draft=draft, approval_token=approval_token
            )
        except Exception as exc:
            await db.commit()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    await db.commit()
    return await _serialize_draft(
        db, draft, include_rehydrated=actor.has_category_permission(draft.category_id, "can_unmask_pii")
    )
