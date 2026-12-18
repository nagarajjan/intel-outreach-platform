from __future__ import annotations

import uuid
from typing import Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.llm_gateway import MultiLLMGateway
from app.ai.pii_tokenizer import build_token_map_from_pii
from app.mcp_servers.compliance_guard import ComplianceGuardMCP
from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.lead_ingestion import LeadIngestionMCP
from app.mcp_servers.rag_retriever import RagRetrieverMCP
from app.mcp_servers.schema_extractor import SchemaExtractorMCP
from app.models.tables import ContactsPIIVault, EntityTemplate, ExtractedRecord, OutreachDraft
from app.security.audit import record_audit_event
from app.security.vault import decrypt_pii_from_vault


class DraftLLMOutput(BaseModel):
    subject: str = Field(default="B2B Introduction Regarding {{company}}")
    email_body: str = Field(
        default="Hello {{PERSON_1}},\n\nWe reviewed {{company}}'s profile and believe there is strong alignment with our category playbook.\n\nBest regards,\nOutreach Team"
    )
    linkedin_message: str = Field(
        default="Hi {{PERSON_1}}, noticed your work at {{company}} — would love to connect briefly."
    )


class PipelineState(TypedDict, total=False):
    thread_id: str
    tenant_id: str
    category_id: str
    template_slug: str
    country: str
    region: str
    domain_keywords: str
    channel: str
    source_connector: str
    inline_records: list[dict[str, Any]]
    target_record_ids: list[str]
    actor_permissions: dict[str, bool]
    ingested_items: list[dict[str, Any]]
    extracted_records: list[dict[str, Any]]
    rag_citations: list[dict[str, Any]]
    fit_scores: dict[str, float]
    compliance_results: dict[str, dict[str, Any]]
    created_drafts: list[dict[str, Any]]
    checkpoint_status: str


_checkpointer = MemorySaver()


async def run_langgraph_outreach_pipeline(
    db: AsyncSession,
    *,
    mcp_ctx: SignedMCPContext,
    category_id: str,
    template_slug: str,
    country: str,
    region: str,
    domain_keywords: str,
    channel: str,
    source_connector: str,
    inline_records: list[dict[str, Any]],
    record_ids: list[str],
    actor_permissions: dict[str, bool],
) -> tuple[str, list[OutreachDraft]]:
    """
    Executes the 5-stage stateful LangGraph pipeline and halts at
    INTERRUPT_BEFORE_SEND, persisting drafts in PENDING_APPROVAL state.
    """
    thread_id = f"lg-{uuid.uuid4().hex[:12]}"
    llm = MultiLLMGateway()

    template = (
        await db.execute(
            select(EntityTemplate).where(
                EntityTemplate.slug == template_slug,
                (EntityTemplate.tenant_id == mcp_ctx.tenant_id) | (EntityTemplate.tenant_id.is_(None)),
            )
        )
    ).scalars().first()
    if template is None:
        raise ValueError(f"Unknown entity template '{template_slug}'")

    async def supervisor_node(state: PipelineState) -> PipelineState:
        if not state["actor_permissions"].get("can_draft_outreach"):
            raise PermissionError("Supervisor blocked run: missing can_draft_outreach on category.")
        if category_id not in mcp_ctx.permitted_category_ids:
            raise PermissionError("Supervisor blocked run: category_id not in signed MCP context.")
        return {"checkpoint_status": "SUPERVISOR_APPROVED"}

    async def discovery_extraction_node(state: PipelineState) -> PipelineState:
        created_or_loaded_ids = list(state.get("target_record_ids") or [])
        if state.get("inline_records"):
            ingested = await LeadIngestionMCP.ingest_batch(
                mcp_ctx,
                category_id=category_id,
                source_connector=source_connector,
                records=state["inline_records"],
            )
            extracted = await SchemaExtractorMCP.extract_and_store(
                db,
                mcp_ctx,
                category_id=category_id,
                template=template,
                country=country,
                region=region,
                source_connector=source_connector,
                raw_items=ingested["records"],
            )
            created_or_loaded_ids.extend(extracted["record_ids"])

        if not created_or_loaded_ids:
            rows = (
                await db.execute(
                    select(ExtractedRecord.record_id).where(
                        ExtractedRecord.tenant_id == mcp_ctx.tenant_id,
                        ExtractedRecord.category_id == category_id,
                        ExtractedRecord.template_slug == template_slug,
                        ExtractedRecord.compliance_status != "ERASED",
                    ).limit(5)
                )
            ).scalars().all()
            created_or_loaded_ids = list(rows)

        return {"target_record_ids": created_or_loaded_ids}

    async def context_matching_node(state: PipelineState) -> PipelineState:
        query_text = f"{template_slug} {country} {region} {domain_keywords}".strip()
        rag_res = await RagRetrieverMCP.search(
            db,
            mcp_ctx,
            query=query_text or template.display_name,
            category_id=category_id,
            include_global_compliance=True,
            include_entity_index=True,
            top_k=5,
        )
        citations = rag_res["hits"]
        fit_scores: dict[str, float] = {}
        for rid in state.get("target_record_ids", []):
            base = 0.72 + min(0.25, len(citations) * 0.04)
            fit_scores[rid] = round(base, 2)
        return {"rag_citations": citations, "fit_scores": fit_scores}

    async def compliance_gatekeeper_node(state: PipelineState) -> PipelineState:
        results: dict[str, dict[str, Any]] = {}
        for rid in state.get("target_record_ids", []):
            rec = (
                await db.execute(
                    select(ExtractedRecord).where(
                        ExtractedRecord.record_id == rid,
                        ExtractedRecord.tenant_id == mcp_ctx.tenant_id,
                        ExtractedRecord.category_id == category_id,
                    )
                )
            ).scalar_one_or_none()
            if rec is None:
                continue
            verdict = await ComplianceGuardMCP.evaluate_record(
                db,
                mcp_ctx,
                record=rec,
                channel=channel,
            )
            results[rid] = verdict
        return {"compliance_results": results}

    async def outreach_drafting_node(state: PipelineState) -> PipelineState:
        drafts_out: list[dict[str, Any]] = []
        citations = state.get("rag_citations", [])
        citation_snippets = "\n".join(f"- [{c['title']}] {c['content'][:160]}" for c in citations[:3])

        for rid in state.get("target_record_ids", []):
            rec = (
                await db.execute(
                    select(ExtractedRecord).where(
                        ExtractedRecord.record_id == rid,
                        ExtractedRecord.tenant_id == mcp_ctx.tenant_id,
                        ExtractedRecord.category_id == category_id,
                    )
                )
            ).scalar_one_or_none()
            if rec is None:
                continue

            comp = state.get("compliance_results", {}).get(rid, {})
            verdict = comp.get("verdict", "PASS")
            footer = comp.get("footer", "To opt out of future communications, reply STOP or click Unsubscribe.")

            # Tokenize PII strictly before LLM call
            token_map: dict[str, str] = {}
            reverse_map: dict[str, str] = {}
            if rec.pii_vault_ref_id:
                vault_row = (
                    await db.execute(
                        select(ContactsPIIVault).where(
                            ContactsPIIVault.pii_vault_ref_id == rec.pii_vault_ref_id
                        )
                    )
                ).scalar_one_or_none()
                if vault_row and not vault_row.is_erased:
                    decrypted = await decrypt_pii_from_vault(db, vault_row=vault_row)
                    token_map = build_token_map_from_pii(decrypted, template.pii_field_paths)
                    reverse_map = {v: k for k, v in token_map.items()}

            non_pii = rec.structured_data or {}
            company = non_pii.get("company", "your organization")
            role_or_offer = (
                non_pii.get("job_role")
                or non_pii.get("offering_name")
                or non_pii.get("nature_of_sales")
                or non_pii.get("expertise")
                or template.display_name
            )
            person_tok = "{{PERSON_1}}" if "{{PERSON_1}}" in token_map else "Team"

            system_prompt = (
                "You are a compliance-first B2B outreach assistant. "
                "Never invent personal data; keep all {{PERSON_*}}, {{EMAIL_*}} placeholders intact."
            )
            user_prompt = (
                f"Template: {template.display_name}\n"
                f"Prompt Guidance: {template.default_outreach_prompt_template}\n"
                f"Entity Non-PII Attributes: {non_pii}\n"
                f"Jurisdiction: {rec.jurisdiction}\n"
                f"RAG Citations:\n{citation_snippets}\n"
                f"Recipient Token: {person_tok}"
            )

            def _deterministic_fallback(_safe_prompt: str) -> DraftLLMOutput:
                return DraftLLMOutput(
                    subject=f"{role_or_offer} — Partnership & Intelligence Brief for {company}",
                    email_body=(
                        f"Hello {person_tok},\n\n"
                        f"Following our research into {company} ({rec.country}, {rec.region}) regarding {role_or_offer}, "
                        f"we wanted to share relevant insights aligned with your team's priorities.\n\n"
                        f"Grounding context: {citations[0]['title'] if citations else 'Category Playbook'}.\n\n"
                        f"Best regards,\nIntelligence & Outreach Team"
                    ),
                    linkedin_message=(
                        f"Hi {person_tok}, saw {company}'s work on {role_or_offer} in {rec.country}. "
                        f"Happy to share a brief note if relevant."
                    ),
                )

            draft_struct, model_used, _ = await llm.generate_structured(
                db,
                tenant_id=mcp_ctx.tenant_id or "",
                category_id=category_id,
                task_type="drafting",
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_model=DraftLLMOutput,
                pii_reverse_map=reverse_map,
                fallback_factory=_deterministic_fallback,
            )

            draft_status = "BLOCKED" if verdict == "BLOCKED" else "PENDING_APPROVAL"
            draft = OutreachDraft(
                tenant_id=mcp_ctx.tenant_id or "",
                category_id=category_id,
                record_id=rec.record_id,
                thread_id=thread_id,
                template_slug=template_slug,
                channel=channel,
                subject_tokenized=draft_struct.subject,
                body_tokenized=draft_struct.email_body,
                linkedin_tokenized=draft_struct.linkedin_message,
                compliance_footer=footer,
                compliance_verdict=verdict,
                rag_citations=[
                    {"title": c["title"], "namespace": c["namespace"], "score": c["rerank_score"]}
                    for c in citations[:3]
                ],
                fit_score=state.get("fit_scores", {}).get(rid, 0.75),
                status=draft_status,
                created_by=mcp_ctx.user_id,
            )
            db.add(draft)
            await db.flush()
            drafts_out.append({"draft_id": draft.draft_id, "model": model_used, "status": draft_status})

            await record_audit_event(
                db,
                action="LANGGRAPH_DRAFT_INTERRUPT_BEFORE_SEND",
                actor_user_id=mcp_ctx.user_id,
                actor_role=mcp_ctx.actor_role,
                tenant_id=mcp_ctx.tenant_id,
                category_id=category_id,
                template_slug=template_slug,
                jurisdiction=rec.jurisdiction,
                resource_id=draft.draft_id,
                metadata={
                    "thread_id": thread_id,
                    "compliance_verdict": verdict,
                    "model_used": model_used,
                },
            )

        return {"created_drafts": drafts_out, "checkpoint_status": "INTERRUPT_BEFORE_SEND"}

    async def dispatch_node(state: PipelineState) -> PipelineState:
        # Never executes automatically because graph interrupts before this node
        return {"checkpoint_status": "DISPATCH_READY"}

    builder = StateGraph(PipelineState)
    builder.add_node("supervisor", supervisor_node)
    builder.add_node("discovery_extraction", discovery_extraction_node)
    builder.add_node("context_matching", context_matching_node)
    builder.add_node("compliance_gatekeeper", compliance_gatekeeper_node)
    builder.add_node("outreach_drafting", outreach_drafting_node)
    builder.add_node("dispatch_node", dispatch_node)

    builder.add_edge(START, "supervisor")
    builder.add_edge("supervisor", "discovery_extraction")
    builder.add_edge("discovery_extraction", "context_matching")
    builder.add_edge("context_matching", "compliance_gatekeeper")
    builder.add_edge("compliance_gatekeeper", "outreach_drafting")
    builder.add_edge("outreach_drafting", "dispatch_node")
    builder.add_edge("dispatch_node", END)

    graph = builder.compile(checkpointer=_checkpointer, interrupt_before=["dispatch_node"])
    config = {"configurable": {"thread_id": thread_id}}
    initial_state: PipelineState = {
        "thread_id": thread_id,
        "tenant_id": mcp_ctx.tenant_id or "",
        "category_id": category_id,
        "template_slug": template_slug,
        "country": country,
        "region": region,
        "domain_keywords": domain_keywords,
        "channel": channel,
        "source_connector": source_connector,
        "inline_records": inline_records,
        "target_record_ids": record_ids,
        "actor_permissions": actor_permissions,
    }
    result = await graph.ainvoke(initial_state, config=config)
    draft_ids = [d["draft_id"] for d in result.get("created_drafts", [])]
    if not draft_ids:
        return thread_id, []
    persisted = (
        await db.execute(select(OutreachDraft).where(OutreachDraft.draft_id.in_(draft_ids)))
    ).scalars().all()
    return thread_id, list(persisted)
