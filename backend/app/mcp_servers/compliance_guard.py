from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.pii_tokenizer import scrub_text_with_tokens
from app.mcp_servers.context import SignedMCPContext
from app.models.tables import ContactsPIIVault, ExtractedRecord, LIAAssessment, SuppressionEntry
from app.security.audit import record_audit_event
from app.security.vault import decrypt_pii_from_vault, hash_identifier

EU_UK_COUNTRIES = {
    "UK", "GB", "UNITED KINGDOM", "DE", "GERMANY", "FR", "FRANCE", "NL", "NETHERLANDS",
    "IE", "IRELAND", "ES", "SPAIN", "IT", "ITALY", "SE", "SWEDEN", "EU", "EUROPEAN UNION",
}
SG_COUNTRIES = {"SG", "SINGAPORE"}


def classify_jurisdiction(country: str, region: str) -> str:
    c = country.strip().upper()
    r = region.strip().upper()
    if c in SG_COUNTRIES:
        return "SG-PDPA"
    if c in EU_UK_COUNTRIES or r in ("EU", "EMEA", "UK", "EEA"):
        return "EU-GDPR"
    return "GLOBAL"


def build_compliance_footer(jurisdiction: str, provenance: str) -> str:
    if jurisdiction == "SG-PDPA":
        return (
            "PDPA Notice (Singapore): Sent by an authorized B2B representative using Business Contact Information. "
            "DNC-screened. To opt out, reply UNSUBSCRIBE or email privacy@antigravity-platform.local."
        )
    if jurisdiction == "EU-GDPR":
        return (
            f"GDPR Art. 14 Transparency Notice: Processed under Legitimate Interest Assessment. "
            f"Source: {provenance or 'Public corporate/professional directory'}. "
            "You have the right to object or request erasure anytime by replying ERASE or clicking Unsubscribe."
        )
    return "Compliance Notice: To opt out of future messages, reply STOP or click Unsubscribe."


class ComplianceGuardMCP:
    """
    mcp-compliance-guard:
    Jurisdiction classifier (SG-PDPA, EU-GDPR, GLOBAL), DNC/suppression list check,
    LIA/purpose verifier, and PII tokenizer wrapper.
    """

    @staticmethod
    async def evaluate_record(
        db: AsyncSession,
        ctx: SignedMCPContext,
        *,
        record: ExtractedRecord,
        channel: str = "email",
    ) -> dict[str, Any]:
        ctx.assert_category_allowed(record.category_id)
        tenant_id = ctx.tenant_id or record.tenant_id

        notes: list[str] = []
        verdict = "PASS"

        if record.compliance_status == "ERASED":
            return {
                "verdict": "BLOCKED",
                "jurisdiction": record.jurisdiction,
                "notes": ["Record has been crypto-shredded under GDPR/PDPA erasure."],
                "footer": "",
            }

        contact_pii: dict[str, Any] = {}
        if record.pii_vault_ref_id:
            vault = (
                await db.execute(
                    select(ContactsPIIVault).where(
                        ContactsPIIVault.pii_vault_ref_id == record.pii_vault_ref_id
                    )
                )
            ).scalar_one_or_none()
            if vault and not vault.is_erased:
                contact_pii = await decrypt_pii_from_vault(db, vault_row=vault)

        contact_details = contact_pii.get("contact_details") or {}
        email = contact_details.get("email") or contact_pii.get("email")
        phone = contact_details.get("phone") or contact_pii.get("phone")
        linkedin = contact_details.get("linkedin_url") or contact_pii.get("linkedin_url")

        # 1. Check Suppression / DNC List
        checks = []
        if email:
            checks.append(("email", email))
        if phone:
            checks.append(("phone", phone))
        if linkedin:
            checks.append(("linkedin", linkedin))

        for ch, val in checks:
            id_hash = hash_identifier(str(val))
            sup = (
                await db.execute(
                    select(SuppressionEntry).where(
                        SuppressionEntry.tenant_id == tenant_id,
                        SuppressionEntry.channel == ch,
                        SuppressionEntry.identifier_hash == id_hash,
                    )
                )
            ).scalar_one_or_none()
            if sup is not None:
                verdict = "BLOCKED"
                notes.append(f"Matched tenant suppression/DNC entry on {ch} ({sup.reason}).")

        # 2. Jurisdiction-specific checks
        jurisdiction = classify_jurisdiction(record.country, record.region)
        if jurisdiction == "SG-PDPA":
            if channel in ("phone", "sms") and phone:
                notes.append("SG-PDPA DNC registry hook required prior to phone/SMS contact.")
            if not record.is_business_contact_info:
                verdict = "FLAGGED" if verdict != "BLOCKED" else verdict
                notes.append("SG-PDPA: Non-Business Contact Information requires explicit consent.")
            else:
                notes.append("SG-PDPA: Validated as Business Contact Information (BCI).")
        elif jurisdiction == "EU-GDPR":
            lia = (
                await db.execute(
                    select(LIAAssessment).where(
                        LIAAssessment.tenant_id == tenant_id,
                        LIAAssessment.category_id == record.category_id,
                        LIAAssessment.is_active == True,  # noqa: E712
                    )
                )
            ).scalar_one_or_none()
            if lia is None:
                verdict = "FLAGGED" if verdict != "BLOCKED" else verdict
                notes.append("EU-GDPR: No active Legitimate Interest Assessment (LIA) logged for this category.")
            else:
                notes.append(f"EU-GDPR: LIA '{lia.purpose[:60]}' verified (TTL {lia.retention_days}d).")
            if not record.source_provenance:
                verdict = "FLAGGED" if verdict != "BLOCKED" else verdict
                notes.append("EU-GDPR Art. 14: Missing source provenance notice.")

        record.compliance_status = verdict
        record.compliance_notes = notes
        await db.flush()

        footer = build_compliance_footer(jurisdiction, record.source_provenance)
        await record_audit_event(
            db,
            action="MCP_COMPLIANCE_GUARD_EVALUATED",
            actor_user_id=ctx.user_id,
            actor_role=ctx.actor_role,
            tenant_id=tenant_id,
            category_id=record.category_id,
            template_slug=record.template_slug,
            jurisdiction=jurisdiction,
            resource_id=record.record_id,
            metadata={"verdict": verdict, "notes": notes},
        )
        return {
            "verdict": verdict,
            "jurisdiction": jurisdiction,
            "notes": notes,
            "footer": footer,
        }

    @staticmethod
    def tokenize_prompt(ctx: SignedMCPContext, text: str, reverse_map: dict[str, str] | None = None) -> str:
        ctx.verify()
        return scrub_text_with_tokens(text, reverse_map)
