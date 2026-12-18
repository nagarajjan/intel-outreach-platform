from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import AuditLog, Category
from tests.conftest import login_as


@pytest.mark.asyncio
async def test_cross_group_category_isolation_and_audit_event(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rec_headers, rec_user = await login_as(client, "recruiter@sg-talent.local")
    sales_headers, sales_user = await login_as(client, "sales@sg-talent.local")

    # Recruiter only sees SG Tech Hiring
    rec_cats = [c["slug"] for c in rec_user["permitted_categories"]]
    assert rec_cats == ["sg-tech-hiring"]

    # Sales only sees APAC SaaS Sales
    sales_cats = [c["slug"] for c in sales_user["permitted_categories"]]
    assert sales_cats == ["apac-saas-sales"]

    sg_hiring_cat = (
        await db_session.execute(select(Category).where(Category.slug == "sg-tech-hiring"))
    ).scalar_one()
    apac_sales_cat = (
        await db_session.execute(select(Category).where(Category.slug == "apac-saas-sales"))
    ).scalar_one()

    # Recruiter querying default /records only receives SG Tech Hiring records
    rec_records = await client.get("/api/v1/records", headers=rec_headers)
    assert rec_records.status_code == 200
    assert all(r["category_id"] == sg_hiring_cat.category_id for r in rec_records.json())

    # Recruiter attempting to read APAC SaaS Sales returns 403 + security audit event
    denied = await client.get(
        f"/api/v1/records?category_id={apac_sales_cat.category_id}",
        headers=rec_headers,
    )
    assert denied.status_code == 403

    sec_event = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "SECURITY_CATEGORY_ACCESS_DENIED",
                AuditLog.category_id == apac_sales_cat.category_id,
            )
        )
    ).scalar_one_or_none()
    assert sec_event is not None

    # Hybrid RAG containment: Sales user searching for "AI Security Architect" (in SG Tech Hiring)
    # must NOT receive SG Tech Hiring playbook/entity chunks
    rag_resp = await client.post(
        "/api/v1/rag/search",
        headers=sales_headers,
        json={"query": "AI Security Architect", "include_entity_index": True, "top_k": 10},
    )
    assert rag_resp.status_code == 200
    hits = rag_resp.json()["hits"]
    assert all(h["category_id"] != sg_hiring_cat.category_id for h in hits)

    # Sales user explicitly targeting SG Tech Hiring in RAG search gets 403
    rag_denied = await client.post(
        "/api/v1/rag/search",
        headers=sales_headers,
        json={"query": "hiring", "category_id": sg_hiring_cat.category_id},
    )
    assert rag_denied.status_code == 403


@pytest.mark.asyncio
async def test_cross_tenant_isolation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sg_headers, _ = await login_as(client, "admin@sg-talent.local")
    eu_cat = (
        await db_session.execute(select(Category).where(Category.slug == "eu-saas-outbound"))
    ).scalar_one()

    resp = await client.get(
        f"/api/v1/records?category_id={eu_cat.category_id}",
        headers=sg_headers,
    )
    assert resp.status_code == 403
