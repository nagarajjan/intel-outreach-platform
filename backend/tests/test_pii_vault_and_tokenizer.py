from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.pii_tokenizer import scrub_text_with_tokens, split_and_tokenize_record
from app.models.tables import AuditLog, ContactsPIIVault, ExtractedRecord
from tests.conftest import login_as


@pytest.mark.asyncio
async def test_pii_vault_encryption_masking_and_logged_unmask(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rec_headers, _ = await login_as(client, "recruiter@sg-talent.local")
    sales_headers, _ = await login_as(client, "sales@sg-talent.local")

    # 1. Verify DB never stores raw email in extracted_records.structured_data
    db_rec = (
        await db_session.execute(
            select(ExtractedRecord).where(ExtractedRecord.template_slug == "job_offerings")
        )
    ).scalars().first()
    assert db_rec is not None
    assert "aaron.tan@lioncloud.sg" not in str(db_rec.structured_data)
    assert "hiring_manager" not in db_rec.structured_data

    vault_row = (
        await db_session.execute(
            select(ContactsPIIVault).where(
                ContactsPIIVault.pii_vault_ref_id == db_rec.pii_vault_ref_id
            )
        )
    ).scalar_one()
    assert "aaron.tan@lioncloud.sg" not in vault_row.ciphertext_b64

    # 2. Default API response masks PII
    list_resp = await client.get("/api/v1/records", headers=rec_headers)
    assert list_resp.status_code == 200
    item = next(r for r in list_resp.json() if r["record_id"] == db_rec.record_id)
    assert item["unmasked_pii"] is None
    assert item["masked_pii"]["contact_details"]["email"].startswith("a***@")

    # 3. Recruiter holds can_unmask_pii on SG Tech Hiring -> succeeds + logs audit event
    unmask_resp = await client.post(
        f"/api/v1/records/{db_rec.record_id}/unmask",
        headers=rec_headers,
        json={"reason": "Verify hiring manager contact"},
    )
    assert unmask_resp.status_code == 200
    assert unmask_resp.json()["unmasked_pii"]["contact_details"]["email"] == "aaron.tan@lioncloud.sg"

    unmask_audit = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "PII_UNMASKED",
                AuditLog.resource_id == db_rec.record_id,
            )
        )
    ).scalar_one_or_none()
    assert unmask_audit is not None

    # 4. Sales user lacks can_unmask_pii even on their own APAC SaaS Sales records -> 403
    sales_list = await client.get("/api/v1/records", headers=sales_headers)
    assert sales_list.status_code == 200
    sales_rec_id = sales_list.json()[0]["record_id"]
    denied_unmask = await client.post(
        f"/api/v1/records/{sales_rec_id}/unmask",
        headers=sales_headers,
        json={"reason": "Unauthorized attempt"},
    )
    assert denied_unmask.status_code == 403


def test_pii_tokenizer_scrubs_before_llm() -> None:
    raw = {
        "company": "Acme SG",
        "hiring_manager": "Jane Doe",
        "contact_details": {
            "email": "jane.doe@acme.sg",
            "phone": "+65 9111 2222",
            "linkedin_url": "https://linkedin.com/in/janedoe",
        },
    }
    paths = ["hiring_manager", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"]
    tok = split_and_tokenize_record(raw, paths)
    assert "{{PERSON_1}}" in tok.token_map
    assert "{{EMAIL_1}}" in tok.token_map
    assert "{{PHONE_1}}" in tok.token_map
    assert "{{LINKEDIN_1}}" in tok.token_map

    prompt = "Email Jane Doe at jane.doe@acme.sg or call +65 9111 2222 or https://linkedin.com/in/janedoe"
    scrubbed = scrub_text_with_tokens(prompt, tok.reverse_map)
    assert "Jane Doe" not in scrubbed
    assert "jane.doe@acme.sg" not in scrubbed
    assert "+65 9111 2222" not in scrubbed
    assert "linkedin.com/in/janedoe" not in scrubbed
