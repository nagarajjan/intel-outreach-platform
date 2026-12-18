from __future__ import annotations

from typing import Any

import jsonschema
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.hybrid_rag import ingest_kb_document
from app.ai.pii_tokenizer import split_and_tokenize_record
from app.mcp_servers.compliance_guard import classify_jurisdiction
from app.mcp_servers.context import SignedMCPContext
from app.models.tables import ContactsPIIVault, EntityTemplate, ExtractedRecord
from app.security.audit import record_audit_event
from app.security.vault import encrypt_pii_to_vault, hash_pii_payload


class SchemaExtractorMCP:
    """
    mcp-schema-extractor:
    Validates raw items against the category's target entity_template JSON Schema,
    routes PII paths into contacts_pii_vault, deduplicates within tenant+category,
    and updates the category-scoped Cross-Entity Semantic Index.
    """

    @staticmethod
    async def extract_and_store(
        db: AsyncSession,
        ctx: SignedMCPContext,
        *,
        category_id: str,
        template: EntityTemplate,
        country: str,
        region: str,
        source_connector: str,
        raw_items: list[dict[str, Any]],
        source_provenance: str = "Authorized B2B/API feed",
    ) -> dict[str, Any]:
        ctx.assert_category_allowed(category_id)
        tenant_id = ctx.tenant_id or ""

        created_ids: list[str] = []
        deduplicated = 0

        for item in raw_items:
            normalized = {
                **item,
                "country": item.get("country") or country,
                "region": item.get("region") or region,
                "contact_details": item.get("contact_details") or {},
            }
            jsonschema.validate(instance=normalized, schema=template.json_schema)

            tokenized = split_and_tokenize_record(normalized, template.pii_field_paths or [])
            pii_hash = hash_pii_payload(tokenized.pii_data)

            existing_vault = (
                await db.execute(
                    select(ContactsPIIVault).where(
                        ContactsPIIVault.tenant_id == tenant_id,
                        ContactsPIIVault.category_id == category_id,
                        ContactsPIIVault.pii_hash_sha256 == pii_hash,
                        ContactsPIIVault.is_erased == False,  # noqa: E712
                    )
                )
            ).scalar_one_or_none()

            if existing_vault is not None:
                existing_rec = (
                    await db.execute(
                        select(ExtractedRecord).where(
                            ExtractedRecord.pii_vault_ref_id == existing_vault.pii_vault_ref_id,
                            ExtractedRecord.template_slug == template.slug,
                        )
                    )
                ).scalar_one_or_none()
                if existing_rec is not None:
                    deduplicated += 1
                    created_ids.append(existing_rec.record_id)
                    continue

            vault_row = await encrypt_pii_to_vault(
                db,
                tenant_id=tenant_id,
                category_id=category_id,
                pii_data=tokenized.pii_data,
            )

            jurisdiction = classify_jurisdiction(
                normalized["country"], normalized["region"]
            )
            is_bci = bool(normalized.get("company")) and jurisdiction == "SG-PDPA"

            record = ExtractedRecord(
                tenant_id=tenant_id,
                category_id=category_id,
                template_slug=template.slug,
                country=normalized["country"],
                region=normalized["region"],
                jurisdiction=jurisdiction,
                structured_data=tokenized.non_pii_data,
                pii_vault_ref_id=vault_row.pii_vault_ref_id,
                source_connector=source_connector,
                source_provenance=source_provenance,
                is_business_contact_info=is_bci,
                compliance_status="PASS",
                compliance_notes=[f"Extracted via template '{template.slug}'"],
            )
            db.add(record)
            await db.flush()
            created_ids.append(record.record_id)

            # Index non-PII summary into Cross-Entity Semantic Index scoped by category_id
            summary_text = f"[{template.display_name}] Country={record.country} Region={record.region} Data={tokenized.non_pii_data}"
            await ingest_kb_document(
                db,
                tenant_id=tenant_id,
                category_id=category_id,
                namespace="ENTITY_INDEX",
                title=f"{template.display_name} ({record.country})",
                content=summary_text,
                source_uri=f"record://{record.record_id}",
                jurisdiction=jurisdiction,
                created_by=ctx.user_id,
                record_id=record.record_id,
            )

            await record_audit_event(
                db,
                action="MCP_SCHEMA_EXTRACTOR_STORED",
                actor_user_id=ctx.user_id,
                actor_role=ctx.actor_role,
                tenant_id=tenant_id,
                category_id=category_id,
                template_slug=template.slug,
                jurisdiction=jurisdiction,
                resource_id=record.record_id,
                metadata={"pii_vault_ref_id": vault_row.pii_vault_ref_id},
            )

        return {
            "category_id": category_id,
            "template_slug": template.slug,
            "record_ids": created_ids,
            "deduplicated_count": deduplicated,
        }
