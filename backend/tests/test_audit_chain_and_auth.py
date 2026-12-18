from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import AuditLog, ExtractedRecord
from tests.conftest import login_as


@pytest.mark.asyncio
async def test_login_logout_revocation_and_audit_chain(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _ = await login_as(client, "admin@sg-talent.local")

    me_resp = await client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200

    # Logout revokes JWT jti
    logout_resp = await client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200
    assert logout_resp.json()["status"] == "logged_out"

    # Using revoked token returns 401
    after_logout = await client.get("/api/v1/auth/me", headers=headers)
    assert after_logout.status_code == 401

    # Re-login and verify immutable SHA-256 hash chain
    admin_headers, _ = await login_as(client, "admin@sg-talent.local")
    verify_resp = await client.get("/api/v1/audit/verify", headers=admin_headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["checked_events"] > 0


@pytest.mark.asyncio
async def test_superuser_blocked_from_tenant_pii_without_break_glass(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    su_headers, _ = await login_as(client, "superuser@antigravity.local")
    rec = (
        await db_session.execute(
            select(ExtractedRecord).where(ExtractedRecord.template_slug == "job_offerings")
        )
    ).scalars().first()
    assert rec is not None

    # Blocked without break-glass session
    blocked = await client.post(
        f"/api/v1/records/{rec.record_id}/unmask",
        headers=su_headers,
        json={"reason": "Investigating support ticket"},
    )
    assert blocked.status_code == 403

    # Open break-glass session
    bg_resp = await client.post(
        "/api/v1/auth/break-glass",
        headers=su_headers,
        json={
            "target_tenant_id": rec.tenant_id,
            "reason": "Security incident P1 investigation approved by CISO",
            "approved_by": "CISO Maya Tan",
            "duration_minutes": 15,
        },
    )
    assert bg_resp.status_code == 200

    # Now permitted + audited
    allowed = await client.post(
        f"/api/v1/records/{rec.record_id}/unmask",
        headers=su_headers,
        json={"reason": "Security incident P1 investigation"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["unmasked_pii"] is not None

    bg_audit = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "SUPERUSER_BREAK_GLASS_OPENED")
        )
    ).scalar_one_or_none()
    assert bg_audit is not None


@pytest.mark.asyncio
async def test_superuser_full_functional_access(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    su_headers, su_user = await login_as(client, "superuser@antigravity.local")

    # 1. Sees all active categories across tenants (SG + EU)
    cat_slugs = {c["slug"] for c in su_user["permitted_categories"]}
    assert {"sg-tech-hiring", "apac-saas-sales", "eu-saas-outbound"}.issubset(cat_slugs)

    sg_cat = next(c for c in su_user["permitted_categories"] if c["slug"] == "sg-tech-hiring")

    # 2. Can list masked records, run Hybrid RAG search, and run LangGraph campaign + HITL dispatch
    recs = await client.get(f"/api/v1/records?category_id={sg_cat['category_id']}", headers=su_headers)
    assert recs.status_code == 200
    assert len(recs.json()) >= 1
    assert recs.json()[0]["unmasked_pii"] is None  # Still masked until break-glass

    rag = await client.post(
        "/api/v1/rag/search",
        headers=su_headers,
        json={"query": "AI Security", "category_id": sg_cat["category_id"], "include_entity_index": True},
    )
    assert rag.status_code == 200
    assert len(rag.json()["hits"]) >= 1

    camp = await client.post(
        "/api/v1/outreach/campaigns/run",
        headers=su_headers,
        json={
            "category_id": sg_cat["category_id"],
            "template_slug": "job_offerings",
            "country": "SG",
            "region": "APAC",
            "domain_keywords": "AI Security",
            "channel": "email",
        },
    )
    assert camp.status_code == 200, camp.text
    draft_id = camp.json()["drafts"][0]["draft_id"]

    dec = await client.post(
        f"/api/v1/outreach/drafts/{draft_id}/decision",
        headers=su_headers,
        json={"decision": "APPROVE", "dispatch_immediately": True},
    )
    assert dec.status_code == 200, dec.text
    assert dec.json()["status"] == "DISPATCHED"

    # 3. Can manage tenant categories & groups
    new_cat = await client.post(
        "/api/v1/governance/categories",
        headers=su_headers,
        json={
            "tenant_id": sg_cat["tenant_id"],
            "slug": "su-created-cat",
            "name": "Superuser Created Category",
            "default_jurisdiction": "SG-PDPA",
        },
    )
    assert new_cat.status_code == 201, new_cat.text
