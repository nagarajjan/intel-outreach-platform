from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.hybrid_rag import hybrid_search
from app.mcp_servers.context import SignedMCPContext
from app.security.audit import record_audit_event


class RagRetrieverMCP:
    """
    mcp-rag-retriever:
    Enforces category_id group permissions over regulatory KB, category playbooks,
    and cross-entity semantic index.
    """

    @staticmethod
    async def search(
        db: AsyncSession,
        ctx: SignedMCPContext,
        *,
        query: str,
        category_id: str | None = None,
        include_global_compliance: bool = True,
        include_entity_index: bool = False,
        top_k: int = 5,
    ) -> dict[str, Any]:
        ctx.verify()
        if category_id is not None:
            ctx.assert_category_allowed(category_id)
            scoped_categories = [category_id]
        else:
            scoped_categories = list(ctx.permitted_category_ids)

        hits = await hybrid_search(
            db,
            query=query,
            tenant_id=ctx.tenant_id,
            permitted_category_ids=scoped_categories,
            include_global_compliance=include_global_compliance,
            include_entity_index=include_entity_index,
            top_k=top_k,
        )

        await record_audit_event(
            db,
            action="MCP_RAG_RETRIEVER_QUERY",
            actor_user_id=ctx.user_id,
            actor_role=ctx.actor_role,
            tenant_id=ctx.tenant_id,
            category_id=category_id,
            resource_id=category_id or "MULTI_PERMITTED",
            metadata={
                "query_preview": query[:120],
                "scoped_categories": scoped_categories,
                "hit_count": len(hits),
            },
        )
        return {
            "query": query,
            "scoped_category_ids": scoped_categories,
            "hits": hits,
        }
