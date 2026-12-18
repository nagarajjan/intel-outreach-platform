from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.hybrid_rag import ingest_kb_document
from app.database import get_db
from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.rag_retriever import RagRetrieverMCP
from app.models.tables import KBChunk, KBDocument
from app.schemas.rag import (
    HybridSearchHit,
    HybridSearchRequest,
    HybridSearchResponse,
    KBDocumentCreate,
    KBDocumentOut,
)
from app.security.audit import record_audit_event
from app.security.rbac_gbac import ActorContext, enforce_category_permission, get_current_actor

router = APIRouter(prefix="/rag", tags=["Hybrid RAG Knowledge Base"])


@router.post("/documents", response_model=KBDocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_kb_document(
    payload: KBDocumentCreate,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> KBDocumentOut:
    if payload.namespace == "GLOBAL_COMPLIANCE":
        if actor.role != "SUPERUSER":
            raise HTTPException(status_code=403, detail="Only SUPERUSER can manage global compliance KB.")
        tenant_scope = None
        cat_scope = None
    else:
        if not payload.category_id:
            raise HTTPException(status_code=400, detail="category_id is required for CATEGORY_PLAYBOOK.")
        perm = await enforce_category_permission(
            db, actor, payload.category_id, "can_manage_category_kb"
        )
        tenant_scope = perm.tenant_id or actor.tenant_id
        cat_scope = payload.category_id

    doc, chunk_count = await ingest_kb_document(
        db,
        tenant_id=tenant_scope,
        category_id=cat_scope,
        namespace=payload.namespace,
        title=payload.title,
        content=payload.content,
        source_uri=payload.source_uri,
        jurisdiction=payload.jurisdiction,
        created_by=actor.user_id,
    )
    await record_audit_event(
        db,
        action="KB_DOCUMENT_INGESTED",
        actor_user_id=actor.user_id,
        actor_role=actor.role,
        tenant_id=tenant_scope,
        category_id=cat_scope,
        jurisdiction=payload.jurisdiction,
        resource_id=doc.doc_id,
        metadata={"namespace": payload.namespace, "title": payload.title, "chunks": chunk_count},
        client_ip=actor.client_ip,
    )
    await db.commit()
    return KBDocumentOut(
        doc_id=doc.doc_id,
        tenant_id=doc.tenant_id,
        category_id=doc.category_id,
        namespace=doc.namespace,
        title=doc.title,
        source_uri=doc.source_uri,
        jurisdiction=doc.jurisdiction,
        chunk_count=chunk_count,
        created_at_utc=doc.created_at_utc,
    )


@router.get("/documents", response_model=list[KBDocumentOut])
async def list_kb_documents(
    category_id: str | None = None,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> list[KBDocumentOut]:
    if category_id is not None:
        await enforce_category_permission(db, actor, category_id, "can_view_records")
        permitted = [category_id]
    else:
        permitted = actor.permitted_category_ids("can_view_records")

    filters = [KBDocument.namespace == "GLOBAL_COMPLIANCE"]
    if permitted:
        cat_filter = (KBDocument.category_id.in_(permitted)) & (
            KBDocument.namespace == "CATEGORY_PLAYBOOK"
        )
        if actor.tenant_id:
            cat_filter = (KBDocument.tenant_id == actor.tenant_id) & cat_filter
        filters.append(cat_filter)
    docs = (await db.execute(select(KBDocument).where(or_(*filters)))).scalars().all()
    out: list[KBDocumentOut] = []
    for d in docs:
        chunks = (
            await db.execute(select(KBChunk.chunk_id).where(KBChunk.doc_id == d.doc_id))
        ).scalars().all()
        out.append(
            KBDocumentOut(
                doc_id=d.doc_id,
                tenant_id=d.tenant_id,
                category_id=d.category_id,
                namespace=d.namespace,
                title=d.title,
                source_uri=d.source_uri,
                jurisdiction=d.jurisdiction,
                chunk_count=len(chunks),
                created_at_utc=d.created_at_utc,
            )
        )
    return out


@router.post("/search", response_model=HybridSearchResponse)
async def search_hybrid_rag(
    payload: HybridSearchRequest,
    actor: ActorContext = Depends(get_current_actor),
    db: AsyncSession = Depends(get_db),
) -> HybridSearchResponse:
    tenant_override = None
    if payload.category_id is not None:
        perm = await enforce_category_permission(db, actor, payload.category_id, "can_view_records")
        tenant_override = perm.tenant_id

    mcp_ctx = SignedMCPContext.from_actor(
        actor, "can_view_records", tenant_id_override=tenant_override
    )
    res = await RagRetrieverMCP.search(
        db,
        mcp_ctx,
        query=payload.query,
        category_id=payload.category_id,
        include_global_compliance=payload.include_global_compliance,
        include_entity_index=payload.include_entity_index,
        top_k=payload.top_k,
    )
    await db.commit()
    return HybridSearchResponse(
        query=res["query"],
        scoped_category_ids=res["scoped_category_ids"],
        hits=[HybridSearchHit(**h) for h in res["hits"]],
    )
