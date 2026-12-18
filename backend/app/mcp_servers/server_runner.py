"""
Standalone MCP Python SDK Server Runner exposing the 5 Category-Scoped MCP servers:
- mcp-lead-ingestion
- mcp-schema-extractor
- mcp-compliance-guard
- mcp-rag-retriever
- mcp-outreach-dispatcher
"""
from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP

from app.database import AsyncSessionLocal
from app.mcp_servers.compliance_guard import ComplianceGuardMCP, classify_jurisdiction
from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.lead_ingestion import LeadIngestionMCP
from app.mcp_servers.outreach_dispatcher import OutreachDispatcherMCP
from app.mcp_servers.rag_retriever import RagRetrieverMCP
from app.models.tables import OutreachDraft
from sqlalchemy import select

mcp = FastMCP("antigravity-intel-outreach-mcp")


def _parse_ctx(context_json: str) -> SignedMCPContext:
    data = json.loads(context_json)
    ctx = SignedMCPContext(
        tenant_id=data.get("tenant_id"),
        user_id=data["user_id"],
        actor_role=data["actor_role"],
        permitted_category_ids=data.get("permitted_category_ids", []),
        signature=data["signature"],
    )
    ctx.verify()
    return ctx


@mcp.tool(name="mcp_lead_ingestion_batch")
async def mcp_lead_ingestion_batch(
    context_json: str,
    category_id: str,
    source_connector: str,
    records_json: str,
    source_url: str = "",
) -> str:
    ctx = _parse_ctx(context_json)
    records = json.loads(records_json)
    res = await LeadIngestionMCP.ingest_batch(
        ctx,
        category_id=category_id,
        source_connector=source_connector,
        records=records,
        source_url=source_url or None,
    )
    return json.dumps(res)


@mcp.tool(name="mcp_compliance_guard_classify")
async def mcp_compliance_guard_classify(context_json: str, country: str, region: str) -> str:
    ctx = _parse_ctx(context_json)
    return json.dumps({"jurisdiction": classify_jurisdiction(country, region), "user_id": ctx.user_id})


@mcp.tool(name="mcp_rag_retriever_search")
async def mcp_rag_retriever_search(
    context_json: str,
    query: str,
    category_id: str = "",
    top_k: int = 5,
) -> str:
    ctx = _parse_ctx(context_json)
    async with AsyncSessionLocal() as db:
        res = await RagRetrieverMCP.search(
            db,
            ctx,
            query=query,
            category_id=category_id or None,
            top_k=top_k,
        )
        await db.commit()
    return json.dumps(res, default=str)


@mcp.tool(name="mcp_outreach_dispatcher_send")
async def mcp_outreach_dispatcher_send(
    context_json: str,
    draft_id: str,
    approval_token: str,
) -> str:
    ctx = _parse_ctx(context_json)
    async with AsyncSessionLocal() as db:
        draft = (
            await db.execute(select(OutreachDraft).where(OutreachDraft.draft_id == draft_id))
        ).scalar_one_or_none()
        if draft is None:
            raise ValueError("Draft not found")
        res = await OutreachDispatcherMCP.dispatch(
            db, ctx, draft=draft, approval_token=approval_token
        )
        await db.commit()
    return json.dumps(res)


if __name__ == "__main__":
    mcp.run()
