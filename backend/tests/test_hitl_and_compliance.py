from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.outreach_dispatcher import OutreachDispatcherMCP
from app.models.tables import Category, ContactsPIIVault, ExtractedRecord, OutreachDraft
from app.security.auth import mint_hitl_approval_token, sign_mcp_context
from tests.conftest import login_as


@pytest.mark.asyncio
async def test_hitl_interrupt_and_cryptographic_dispatch_gate(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rec_headers, _ = await login_as(client, "recruiter@sg-talent.local")
    approver_headers, _ = await login_as(client, "approver@sg-talent.local")

    sg_hiring_cat = (
        await db_session.execute(select(Category).where(Category.slug == "sg-tech-hiring"))
    ).scalar_one()

    # 1. Recruiter triggers LangGraph campaign -> halts at INTERRUPT_BEFORE_SEND
    run_resp = await client.post(
        "/api/v1/outreach/campaigns/run",
        headers=rec_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "job_offerings",
            "country": "SG",
            "region": "APAC",
            "domain_keywords": "AI Security",
            "channel": "email",
        },
    )
    assert run_resp.status_code == 200, run_resp.text
    run_data = run_resp.json()
    assert run_data["checkpoint_status"] == "INTERRUPT_BEFORE_SEND"
    assert run_data["processed_count"] >= 1
    draft_id = run_data["drafts"][0]["draft_id"]
    assert run_data["drafts"][0]["status"] == "PENDING_APPROVAL"

    # 2. Recruiter (lacking can_approve_outreach) CANNOT approve/dispatch -> 403
    rec_approve = await client.post(
        f"/api/v1/outreach/drafts/{draft_id}/decision",
        headers=rec_headers,
        json={"decision": "APPROVE", "dispatch_immediately": True},
    )
    assert rec_approve.status_code == 403

    # 3. Direct MCP dispatch with a forged/mismatched approval_token fails
    draft_row = (
        await db_session.execute(select(OutreachDraft).where(OutreachDraft.draft_id == draft_id))
    ).scalar_one()
    bad_tok, _ = mint_hitl_approval_token(
        draft_id="wrong-draft-id",
        tenant_id=draft_row.tenant_id,
        category_id=draft_row.category_id,
        approver_user_id="approver",
    )
    ctx = SignedMCPContext(
        tenant_id=draft_row.tenant_id,
        user_id="approver",
        actor_role="APPROVER",
        permitted_category_ids=[draft_row.category_id],
        signature=sign_mcp_context(
            {
                "tenant_id": draft_row.tenant_id,
                "user_id": "approver",
                "actor_role": "APPROVER",
                "permitted_category_ids": [draft_row.category_id],
            }
        ),
    )
    with pytest.raises(ValueError, match="draft_id mismatch"):
        await OutreachDispatcherMCP.dispatch(db_session, ctx, draft=draft_row, approval_token=bad_tok)

    # 4. Authorized Compliance Approver approves & dispatches
    app_resp = await client.post(
        f"/api/v1/outreach/drafts/{draft_id}/decision",
        headers=approver_headers,
        json={"decision": "APPROVE", "review_note": "PDPA verified", "dispatch_immediately": True},
    )
    assert app_resp.status_code == 200, app_resp.text
    assert app_resp.json()["status"] == "DISPATCHED"


@pytest.mark.asyncio
async def test_gdpr_crypto_shredding_erasure(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    eu_headers, _ = await login_as(client, "admin@eu-cloud.local")

    eu_recs = await client.get("/api/v1/records", headers=eu_headers)
    assert eu_recs.status_code == 200
    eu_rec = eu_recs.json()[0]
    assert eu_rec["jurisdiction"] == "EU-GDPR"

    erase_resp = await client.delete(
        f"/api/v1/records/{eu_rec['record_id']}/erase",
        headers=eu_headers,
    )
    assert erase_resp.status_code == 200
    assert erase_resp.json()["status"] == "ERASED"

    db_rec = (
        await db_session.execute(
            select(ExtractedRecord).where(ExtractedRecord.record_id == eu_rec["record_id"])
        )
    ).scalar_one()
    assert db_rec.compliance_status == "ERASED"
    vault = (
        await db_session.execute(
            select(ContactsPIIVault).where(
                ContactsPIIVault.pii_vault_ref_id == db_rec.pii_vault_ref_id
            )
        )
    ).scalar_one()
    assert vault.is_erased is True
    assert vault.ciphertext_b64 == "[CRYPTO_SHREDDED]"


@pytest.mark.asyncio
async def test_n8n_signed_webhook_dispatch(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import hmac
    import httpx
    from app.config import get_settings

    captured: dict[str, object] = {}

    class _FakeResp:
        def raise_for_status(self) -> None:
            return None

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url: str, content: bytes, headers: dict[str, str]):
            captured["url"] = url
            captured["content"] = content
            captured["headers"] = headers
            return _FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)
    settings = get_settings()
    monkeypatch.setattr(settings, "n8n_dispatch_webhook_url", "http://localhost:5678/webhook/outreach-dispatch")
    monkeypatch.setattr(settings, "n8n_webhook_secret", "test-n8n-secret")

    draft_row = (
        await db_session.execute(select(OutreachDraft).where(OutreachDraft.status == "PENDING_APPROVAL"))
    ).scalars().first()
    assert draft_row is not None

    approval_tok, _ = mint_hitl_approval_token(
        draft_id=draft_row.draft_id,
        tenant_id=draft_row.tenant_id,
        category_id=draft_row.category_id,
        approver_user_id="approver",
    )
    ctx = SignedMCPContext(
        tenant_id=draft_row.tenant_id,
        user_id="approver",
        actor_role="APPROVER",
        permitted_category_ids=[draft_row.category_id],
        signature=sign_mcp_context(
            {
                "tenant_id": draft_row.tenant_id,
                "user_id": "approver",
                "actor_role": "APPROVER",
                "permitted_category_ids": [draft_row.category_id],
            }
        ),
    )

    res = await OutreachDispatcherMCP.dispatch(db_session, ctx, draft=draft_row, approval_token=approval_tok)
    assert res["delivery_mode"] == "n8n-webhook"
    assert captured["url"] == "http://localhost:5678/webhook/outreach-dispatch"
    expected_sig = hmac.new(b"test-n8n-secret", captured["content"], hashlib.sha256).hexdigest()  # type: ignore[arg-type]
    assert captured["headers"]["X-Antigravity-Signature"] == expected_sig  # type: ignore[index]
    assert b"aaron.tan@lioncloud.sg" in captured["content"]  # type: ignore[operator]


@pytest.mark.asyncio
async def test_free_tier_linkedin_enrichment_adapters(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx
    from app.config import get_settings

    class _FakeResp:
        def __init__(self, data: dict) -> None:
            self._data = data

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return self._data

    class _FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str, **kwargs):
            assert "peopledatalabs.com" in url
            return _FakeResp(
                {
                    "data": {
                        "full_name": "Evelyn Yeo",
                        "job_company_name": "Merlion AI",
                        "job_title": "VP Engineering",
                        "work_email": "evelyn.yeo@merlion-ai.sg",
                        "phone_numbers": ["+65 9555 8899"],
                        "linkedin_url": "https://www.linkedin.com/in/evelyn-yeo",
                        "location_country": "SG",
                        "skills": ["Python", "Kubernetes"],
                    }
                }
            )

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    settings = get_settings()
    monkeypatch.setattr(settings, "pdl_api_key", "test-pdl-free-key")

    rec_headers, _ = await login_as(client, "recruiter@sg-talent.local")
    sg_hiring_cat = (
        await db_session.execute(select(Category).where(Category.slug == "sg-tech-hiring"))
    ).scalar_one()

    resp = await client.post(
        "/api/v1/records/discover",
        headers=rec_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "candidates",
            "country": "SG",
            "region": "APAC",
            "source_connector": "pdl_free_api",
            "criteria": {"linkedin_url": "https://www.linkedin.com/in/evelyn-yeo"},
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert len(body) == 1
    assert body[0]["source_connector"] == "pdl_free_api"
    assert body[0]["masked_pii"]["contact_details"]["email"].startswith("e***@merlion-ai.sg")


@pytest.mark.asyncio
async def test_enrichment_monthly_quota_reset_and_paid_upgrade(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import datetime, timezone
    import httpx
    from app.config import get_settings
    from app.mcp_servers.enrichment_quota import consume_monthly_credits

    class _FakeResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "data": {
                    "full_name": "Test Contact",
                    "job_company_name": "Test Co",
                    "job_title": "Engineer",
                    "work_email": "test.contact@testco.sg",
                    "linkedin_url": "https://www.linkedin.com/in/test-contact",
                    "location_country": "SG",
                }
            }

    class _FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str, **kwargs):
            return _FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    su_headers, _ = await login_as(client, "superuser@antigravity.local")
    await client.put(
        "/api/v1/governance/external-apis/pdl_free_api",
        headers=su_headers,
        json={
            "display_name": "People Data Labs (PDL)",
            "provider_type": "pdl",
            "base_url": "https://api.peopledatalabs.com/v5/person/enrich",
            "api_token": "test-pdl-key",
            "subscription_tier": "FREE",
            "monthly_token_limit": 1,
            "is_enabled": True,
            "is_default": True,
        },
    )

    admin_headers, admin_user = await login_as(client, "admin@sg-talent.local")
    sg_hiring_cat = (
        await db_session.execute(select(Category).where(Category.slug == "sg-tech-hiring"))
    ).scalar_one()

    # 1. First FREE credit succeeds (1/1 used)
    first = await client.post(
        "/api/v1/records/discover",
        headers=admin_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "candidates",
            "country": "SG",
            "region": "APAC",
            "source_connector": "pdl_free_api",
            "criteria": {"linkedin_url": "https://www.linkedin.com/in/test-contact"},
        },
    )
    assert first.status_code == 201, first.text

    # 2. Second call in same month hits FREE limit -> 429 Too Many Requests
    second = await client.post(
        "/api/v1/records/discover",
        headers=admin_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "candidates",
            "country": "SG",
            "region": "APAC",
            "source_connector": "pdl_free_api",
            "criteria": {"linkedin_url": "https://www.linkedin.com/in/test-contact-2"},
        },
    )
    assert second.status_code == 429

    # 3. Verify quota status endpoint reports 1/1 used (0 remaining)
    q_resp = await client.get("/api/v1/governance/enrichment-quotas", headers=admin_headers)
    assert q_resp.status_code == 200
    pdl_q = next(x for x in q_resp.json() if x["connector"] == "pdl_free_api")
    assert pdl_q["credits_used"] == 1
    assert pdl_q["remaining_credits"] == 0
    assert pdl_q["tier"] == "FREE"

    # 4. Automatic monthly rollover resets counter to 0 in next month
    next_month = datetime(2027, 1, 2, 0, 0, tzinfo=timezone.utc)
    rolled = await consume_monthly_credits(
        db_session,
        tenant_id=admin_user["tenant_id"],
        connector="pdl_free_api",
        credits_needed=1,
        now=next_month,
    )
    assert rolled.period_ym == "2027-01"
    assert rolled.credits_used == 1

    # 5. Super Admin switches connector to PAID tier -> unlocks quota immediately
    await client.put(
        "/api/v1/governance/external-apis/pdl_free_api",
        headers=su_headers,
        json={
            "display_name": "People Data Labs (PDL)",
            "provider_type": "pdl",
            "base_url": "https://api.peopledatalabs.com/v5/person/enrich",
            "subscription_tier": "PAID",
            "monthly_token_limit": 0,
            "is_enabled": True,
            "is_default": True,
        },
    )
    paid_resp = await client.post(
        "/api/v1/records/discover",
        headers=admin_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "candidates",
            "country": "SG",
            "region": "APAC",
            "source_connector": "pdl_free_api",
            "criteria": {"linkedin_url": "https://www.linkedin.com/in/test-contact-paid"},
        },
    )
    assert paid_resp.status_code == 201, paid_resp.text


@pytest.mark.asyncio
async def test_superuser_external_api_selection_and_encrypted_token(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    seen_headers: list[dict] = []

    class _FakeResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "data": {
                    "emails": [
                        {
                            "first_name": "Claire",
                            "last_name": "Tan",
                            "position": "Head of Growth",
                            "value": "claire.tan@growthco.sg",
                            "linkedin": "https://linkedin.com/in/clairetan",
                        }
                    ],
                    "organization": "GrowthCo SG",
                }
            }

    class _FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str, params=None, headers=None, **kwargs):
            seen_headers.append({"url": url, "params": params, "headers": headers})
            return _FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    su_headers, _ = await login_as(client, "superuser@antigravity.local")
    admin_headers, _ = await login_as(client, "admin@sg-talent.local")
    sg_hiring_cat = (
        await db_session.execute(select(Category).where(Category.slug == "sg-tech-hiring"))
    ).scalar_one()

    # 1. Client Admin cannot configure platform external APIs -> 403
    forbidden = await client.put(
        "/api/v1/governance/external-apis/hunter_free_api",
        headers=admin_headers,
        json={"display_name": "Hunter", "provider_type": "hunter"},
    )
    assert forbidden.status_code == 403

    # 2. Superuser configures Hunter API with encrypted token + PAID tier + sets as default
    up = await client.put(
        "/api/v1/governance/external-apis/hunter_free_api",
        headers=su_headers,
        json={
            "display_name": "Hunter.io Pro",
            "provider_type": "hunter",
            "base_url": "https://api.hunter.io/v2/domain-search",
            "api_token": "hunt_live_token_987654",
            "subscription_tier": "PAID",
            "monthly_token_limit": 500,
            "is_enabled": True,
            "is_default": True,
            "notes": "500 monthly credits configured by Super Admin",
        },
    )
    assert up.status_code == 200, up.text
    up_body = up.json()
    assert up_body["has_api_key"] is True
    assert up_body["api_key_masked"] == "hunt***7654"
    assert "hunt_live_token_987654" not in str(up_body)

    # 3. Tenant user discovers using 'default_external_api' -> uses Superuser's decrypted token
    disc = await client.post(
        "/api/v1/records/discover",
        headers=admin_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "sales_professionals",
            "country": "SG",
            "region": "APAC",
            "source_connector": "default_external_api",
            "criteria": {"domain": "growthco.sg", "limit": 1},
        },
    )
    assert disc.status_code == 201, disc.text
    assert seen_headers[-1]["params"]["api_key"] == "hunt_live_token_987654"

    # 4. Superuser disables connector -> tenant discovery immediately returns 403
    dis = await client.put(
        "/api/v1/governance/external-apis/hunter_free_api",
        headers=su_headers,
        json={
            "display_name": "Hunter.io Pro",
            "provider_type": "hunter",
            "base_url": "https://api.hunter.io/v2/domain-search",
            "subscription_tier": "PAID",
            "monthly_token_limit": 500,
            "is_enabled": False,
            "is_default": False,
            "notes": "Temporarily disabled",
        },
    )
    assert dis.status_code == 200
    assert dis.json()["has_api_key"] is True  # Token preserved when omitted

    blocked = await client.post(
        "/api/v1/records/discover",
        headers=admin_headers,
        json={
            "category_id": sg_hiring_cat.category_id,
            "template_slug": "sales_professionals",
            "country": "SG",
            "region": "APAC",
            "source_connector": "hunter_free_api",
            "criteria": {"domain": "growthco.sg"},
        },
    )
    assert blocked.status_code == 403


@pytest.mark.asyncio
async def test_superuser_validate_api_key_and_vendor_balance(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    class _FakeResp:
        def __init__(self, status_code: int, body: dict, headers: dict | None = None) -> None:
            self.status_code = status_code
            self._body = body
            self.headers = headers or {}

        def json(self) -> dict:
            return self._body

    class _FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str, headers=None, params=None, **kwargs):
            if "api.hunter.io/v2/account" in url:
                return _FakeResp(
                    200,
                    {
                        "data": {
                            "plan_name": "Free",
                            "reset_date": "2027-01-01",
                            "requests": {"searches": {"used": 12, "remaining": 38}},
                        }
                    },
                )
            if "api.apollo.io/api/v1/auth/health" in url:
                if (headers or {}).get("x-api-key") == "bad-key":
                    return _FakeResp(401, {"error": "Invalid key"})
                return _FakeResp(200, {"is_logged_in": True})
            if "api.peopledatalabs.com" in url:
                return _FakeResp(
                    404,
                    {"status": 404},
                    headers={"x-totallimit-remaining": "97", "x-lifetime-used": "3"},
                )
            return _FakeResp(404, {})

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    su_headers, _ = await login_as(client, "superuser@antigravity.local")

    # Hunter validation returns plan, remaining, used, reset_date
    h_res = await client.post(
        "/api/v1/governance/external-apis/hunter_free_api/validate",
        headers=su_headers,
        json={"api_token": "hunt_test_1234"},
    )
    assert h_res.status_code == 200, h_res.text
    hb = h_res.json()
    assert hb["valid"] is True
    assert hb["vendor_plan"] == "Free"
    assert hb["vendor_credits_remaining"] == 38
    assert hb["vendor_credits_used"] == 12
    assert hb["vendor_reset_date"] == "2027-01-01"

    # PDL validation parses X-TotalLimit-Remaining header on 404 probe (0 credits spent)
    p_res = await client.post(
        "/api/v1/governance/external-apis/pdl_free_api/validate",
        headers=su_headers,
        json={"api_token": "pdl_test_1234"},
    )
    assert p_res.status_code == 200
    pb = p_res.json()
    assert pb["valid"] is True
    assert pb["vendor_credits_remaining"] == 97
    assert pb["vendor_credits_used"] == 3

    # Invalid Apollo key returns valid=False with HTTP 401
    a_bad = await client.post(
        "/api/v1/governance/external-apis/apollo_free_api/validate",
        headers=su_headers,
        json={"api_token": "bad-key"},
    )
    assert a_bad.status_code == 200
    assert a_bad.json()["valid"] is False
    assert a_bad.json()["status_code"] == 401


@pytest.mark.asyncio
async def test_authenticated_smtp_dispatch_hostgator_or_gmail(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import smtplib
    from app.config import get_settings

    events: dict[str, object] = {"tls": False, "login": None, "sent": False}

    class _FakeSMTP:
        def __init__(self, host: str, port: int, timeout: int = 15) -> None:
            events["host"] = host
            events["port"] = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self) -> None:
            events["tls"] = True

        def login(self, user: str, pwd: str) -> None:
            events["login"] = (user, pwd)

        def send_message(self, msg) -> None:
            events["sent"] = True
            events["from"] = msg["From"]
            events["to"] = msg["To"]

    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)
    settings = get_settings()
    monkeypatch.setattr(settings, "n8n_dispatch_webhook_url", "")
    monkeypatch.setattr(settings, "resend_api_key", "")
    monkeypatch.setattr(settings, "smtp_host", "mail.thenewgeninfotech.com")
    monkeypatch.setattr(settings, "smtp_port", 587)
    monkeypatch.setattr(settings, "smtp_sender", "consulting@thenewgeninfotech.com")
    monkeypatch.setattr(settings, "smtp_username", "consulting@thenewgeninfotech.com")
    monkeypatch.setattr(settings, "smtp_password", "test-smtp-pass")
    monkeypatch.setattr(settings, "smtp_use_tls", True)
    monkeypatch.setattr(settings, "smtp_use_ssl", False)

    draft_row = (
        await db_session.execute(select(OutreachDraft).where(OutreachDraft.status == "PENDING_APPROVAL"))
    ).scalars().first()
    assert draft_row is not None

    approval_tok, _ = mint_hitl_approval_token(
        draft_id=draft_row.draft_id,
        tenant_id=draft_row.tenant_id,
        category_id=draft_row.category_id,
        approver_user_id="approver",
    )
    ctx = SignedMCPContext(
        tenant_id=draft_row.tenant_id,
        user_id="approver",
        actor_role="APPROVER",
        permitted_category_ids=[draft_row.category_id],
        signature=sign_mcp_context(
            {
                "tenant_id": draft_row.tenant_id,
                "user_id": "approver",
                "actor_role": "APPROVER",
                "permitted_category_ids": [draft_row.category_id],
            }
        ),
    )

    res = await OutreachDispatcherMCP.dispatch(db_session, ctx, draft=draft_row, approval_token=approval_tok)
    assert res["delivery_mode"] == "smtp"
    assert events["host"] == "mail.thenewgeninfotech.com"
    assert events["tls"] is True
    assert events["login"] == ("consulting@thenewgeninfotech.com", "test-smtp-pass")
    assert events["from"] == "consulting@thenewgeninfotech.com"
    assert events["sent"] is True


@pytest.mark.asyncio
async def test_configure_and_test_email_providers_local_hostgator_gmail(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
) -> None:
    """Verify Superuser/Admin can configure Local Sandbox, HostGator (thenewgeninfotech.com), and Gmail, test them, and dispatch via active config."""
    import smtplib
    from app.config import get_settings

    su_headers, _ = await login_as(client, "superuser@antigravity.local")

    # 1. List seeded email provider presets
    list_resp = await client.get("/api/v1/governance/email-configs", headers=su_headers)
    assert list_resp.status_code == 200, list_resp.text
    presets = {item["provider_preset"]: item for item in list_resp.json()}
    assert {"local_sandbox", "thenewgeninfotech", "gmail"} <= set(presets.keys())
    assert presets["local_sandbox"]["is_active"] is True

    # 2. Test Local Sandbox preset directly
    local_test = await client.post(
        "/api/v1/governance/email-configs/local_sandbox/test",
        headers=su_headers,
        json={"test_recipient": "verify@thenewgeninfotech.com"},
    )
    assert local_test.status_code == 200, local_test.text
    lt_data = local_test.json()
    assert lt_data["valid"] is True
    assert lt_data["delivery_mode"] == "local-sandbox-queue"

    # 2b. Testing or activating an SMTP preset without a password must fail clearly
    empty_pw_test = await client.post(
        "/api/v1/governance/email-configs/thenewgeninfotech/test",
        headers=su_headers,
        json={},
    )
    assert empty_pw_test.status_code == 200, empty_pw_test.text
    assert empty_pw_test.json()["valid"] is False

    empty_pw_activate = await client.put(
        "/api/v1/governance/email-configs/thenewgeninfotech",
        headers=su_headers,
        json={
            "display_name": "thenewgeninfotech.com (HostGator)",
            "smtp_host": "mail.thenewgeninfotech.com",
            "smtp_port": 465,
            "smtp_sender": "consulting@thenewgeninfotech.com",
            "smtp_username": "consulting@thenewgeninfotech.com",
            "smtp_password": None,
            "use_tls": False,
            "use_ssl": True,
            "is_active": True,
            "notes": "",
        },
    )
    assert empty_pw_activate.status_code == 400

    # 3. Mock smtplib.SMTP_SSL (HostGator port 465) and SMTP (Gmail port 587)
    smtp_events: list[dict] = []

    class FakeSSLSMTP:
        def __init__(self, host, port, timeout=15):
            self.rec = {"mode": "ssl", "host": host, "port": port, "sent": False}
            smtp_events.append(self.rec)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def noop(self):
            self.rec["noop"] = True
            return (250, b"OK")

        def login(self, user, pwd):
            self.rec["login"] = (user, pwd)

        def send_message(self, msg):
            self.rec["sent"] = True
            self.rec["from"] = msg["From"]
            self.rec["to"] = msg["To"]

    class FakeSTARTTLSSMTP:
        def __init__(self, host, port, timeout=15):
            self.rec = {"mode": "starttls", "host": host, "port": port, "tls": False, "sent": False}
            smtp_events.append(self.rec)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def starttls(self):
            self.rec["tls"] = True

        def noop(self):
            self.rec["noop"] = True
            return (250, b"OK")

        def login(self, user, pwd):
            self.rec["login"] = (user, pwd)

        def send_message(self, msg):
            self.rec["sent"] = True
            self.rec["from"] = msg["From"]
            self.rec["to"] = msg["To"]

    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSSLSMTP)
    monkeypatch.setattr(smtplib, "SMTP", FakeSTARTTLSSMTP)

    # 4. Configure and activate HostGator (thenewgeninfotech.com)
    put_hg = await client.put(
        "/api/v1/governance/email-configs/thenewgeninfotech",
        headers=su_headers,
        json={
            "display_name": "thenewgeninfotech.com (HostGator)",
            "smtp_host": "mail.thenewgeninfotech.com",
            "smtp_port": 465,
            "smtp_sender": "consulting@thenewgeninfotech.com",
            "smtp_username": "consulting@thenewgeninfotech.com",
            "smtp_password": "hg-secret-pass",
            "use_tls": False,
            "use_ssl": True,
            "is_active": True,
            "notes": "HostGator SSL 465",
        },
    )
    assert put_hg.status_code == 200, put_hg.text
    hg_cfg = put_hg.json()
    assert hg_cfg["has_password"] is True
    assert hg_cfg["is_active"] is True
    assert "hg-secret-pass" not in put_hg.text

    # Send test email through HostGator preset
    hg_test = await client.post(
        "/api/v1/governance/email-configs/thenewgeninfotech/test",
        headers=su_headers,
        json={"test_recipient": "verify@thenewgeninfotech.com"},
    )
    assert hg_test.status_code == 200, hg_test.text
    hg_test_data = hg_test.json()
    assert hg_test_data["valid"] is True
    assert hg_test_data["test_email_sent"] is True
    assert smtp_events[-1]["mode"] == "ssl"
    assert smtp_events[-1]["host"] == "mail.thenewgeninfotech.com"
    assert smtp_events[-1]["port"] == 465
    assert smtp_events[-1]["login"] == ("consulting@thenewgeninfotech.com", "hg-secret-pass")
    assert smtp_events[-1]["to"] == "verify@thenewgeninfotech.com"

    # 5. Verify OutreachDispatcherMCP uses the active HostGator DB config for real outreach dispatch
    app_settings = get_settings()
    monkeypatch.setattr(app_settings, "n8n_dispatch_webhook_url", "")
    draft_row = (
        await db_session.execute(
            select(OutreachDraft).where(
                OutreachDraft.status == "PENDING_APPROVAL",
                OutreachDraft.channel == "email",
            )
        )
    ).scalars().first()
    assert draft_row is not None
    draft_row.status = "APPROVED"
    await db_session.flush()
    tok, _ = mint_hitl_approval_token(
        draft_id=draft_row.draft_id,
        tenant_id=draft_row.tenant_id,
        category_id=draft_row.category_id,
        approver_user_id="approver",
    )
    ctx = SignedMCPContext(
        tenant_id=draft_row.tenant_id,
        user_id="approver",
        actor_role="APPROVER",
        permitted_category_ids=[draft_row.category_id],
        signature=sign_mcp_context(
            {
                "tenant_id": draft_row.tenant_id,
                "user_id": "approver",
                "actor_role": "APPROVER",
                "permitted_category_ids": [draft_row.category_id],
            }
        ),
    )
    disp_res = await OutreachDispatcherMCP.dispatch(db_session, ctx, draft=draft_row, approval_token=tok)
    assert disp_res["delivery_mode"] == "smtp:thenewgeninfotech"
    assert smtp_events[-1]["sent"] is True
    assert smtp_events[-1]["from"] == "consulting@thenewgeninfotech.com"

    # 6. Configure and test Gmail STARTTLS preset without storing password in plaintext
    gmail_test = await client.post(
        "/api/v1/governance/email-configs/gmail/test",
        headers=su_headers,
        json={
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_sender": "myteam@gmail.com",
            "smtp_username": "myteam@gmail.com",
            "smtp_password": "abcd-efgh-ijkl-mnop",
            "use_tls": True,
            "use_ssl": False,
            "test_recipient": "check@gmail.com",
        },
    )
    assert gmail_test.status_code == 200, gmail_test.text
    assert gmail_test.json()["valid"] is True
    assert gmail_test.json()["test_email_sent"] is True
    assert smtp_events[-1]["mode"] == "starttls"
    assert smtp_events[-1]["tls"] is True
    assert smtp_events[-1]["login"] == ("myteam@gmail.com", "abcd-efgh-ijkl-mnop")
