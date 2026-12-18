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
