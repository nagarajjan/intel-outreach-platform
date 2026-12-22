"""
Idempotent Phase 4 Seed Script:
- Seeds 4 baseline entity templates (if not already inserted via SQL)
- Seeds Global Compliance KB (SG PDPA & EU/UK GDPR)
- Seeds SG Tenant ("SG Talent & GTM Hub") and EU Tenant ("EU Cloud Ventures")
- Seeds Superuser, Client Admins, Group-Scoped Users & Approvers
- Seeds Categories ("SG Tech Hiring", "APAC SaaS Sales", "EU SaaS Outbound")
- Seeds User Groups & strict Category-Group Permission Matrix
- Seeds Sample Records across all 4 illustrative baseline templates + 1 HITL draft
"""
from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.hybrid_rag import ingest_kb_document
from app.ai.langgraph_pipeline import run_langgraph_outreach_pipeline
from app.database import AsyncSessionLocal, Base, apply_rls_context, engine
from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.schema_extractor import SchemaExtractorMCP
from app.models.tables import (
    Category,
    CategoryGroupPermission,
    EmailDispatchConfig,
    EntityTemplate,
    ExternalAPIConfig,
    LIAAssessment,
    Tenant,
    User,
    UserGroup,
    UserGroupMember,
)
from app.security.audit import record_audit_event
from app.security.auth import hash_password, sign_mcp_context

DEMO_PASSWORD = "AntigravityDemo#2026"

BASELINE_TEMPLATES: list[dict[str, Any]] = [
    {
        "slug": "job_offerings",
        "display_name": "Job Offerings",
        "description": "Active technical and executive roles discovered from career pages or authorized ATS feeds.",
        "json_schema": {
            "type": "object",
            "required": ["company", "hiring_manager", "job_role", "job_description", "requirements", "country", "region", "contact_details"],
            "properties": {
                "company": {"type": "string", "title": "Company"},
                "hiring_manager": {"type": "string", "title": "Hiring Manager"},
                "job_role": {"type": "string", "title": "Job Role"},
                "job_description": {"type": "string", "title": "Job Description"},
                "requirements": {"type": "string", "title": "Requirements"},
                "country": {"type": "string", "title": "Country"},
                "region": {"type": "string", "title": "Region"},
                "contact_details": {
                    "type": "object",
                    "properties": {
                        "email": {"type": "string"},
                        "phone": {"type": "string"},
                        "linkedin_url": {"type": "string"},
                    },
                },
            },
        },
        "pii_field_paths": ["hiring_manager", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"],
        "default_outreach_prompt_template": "Draft a B2B recruitment partnership email to {{PERSON_1}} regarding {{job_role}} at {{company}}.",
    },
    {
        "slug": "product_service_offerings",
        "display_name": "Product & Service Offerings",
        "description": "B2B vendor/SaaS offerings for partnership, procurement, or outbound intelligence.",
        "json_schema": {
            "type": "object",
            "required": ["company", "offering_name", "contact_person", "product_details", "country", "region", "contact_details"],
            "properties": {
                "company": {"type": "string", "title": "Company"},
                "offering_name": {"type": "string", "title": "Offering Name"},
                "contact_person": {"type": "string", "title": "Contact Person"},
                "product_details": {"type": "string", "title": "Product Details"},
                "country": {"type": "string", "title": "Country"},
                "region": {"type": "string", "title": "Region"},
                "contact_details": {
                    "type": "object",
                    "properties": {
                        "email": {"type": "string"},
                        "phone": {"type": "string"},
                        "linkedin_url": {"type": "string"},
                    },
                },
            },
        },
        "pii_field_paths": ["contact_person", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"],
        "default_outreach_prompt_template": "Draft a B2B outreach note to {{PERSON_1}} at {{company}} regarding {{offering_name}}.",
    },
    {
        "slug": "sales_professionals",
        "display_name": "Sales Professionals",
        "description": "Enterprise account executives and channel leads mapped by territory and nature of sales.",
        "json_schema": {
            "type": "object",
            "required": ["salesperson_name", "company", "nature_of_sales", "territory", "country", "region", "contact_details"],
            "properties": {
                "salesperson_name": {"type": "string", "title": "Salesperson Name"},
                "company": {"type": "string", "title": "Company"},
                "nature_of_sales": {"type": "string", "title": "Nature of Sales"},
                "territory": {"type": "string", "title": "Territory"},
                "country": {"type": "string", "title": "Country"},
                "region": {"type": "string", "title": "Region"},
                "contact_details": {
                    "type": "object",
                    "properties": {
                        "email": {"type": "string"},
                        "phone": {"type": "string"},
                        "linkedin_url": {"type": "string"},
                    },
                },
            },
        },
        "pii_field_paths": ["salesperson_name", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"],
        "default_outreach_prompt_template": "Draft a consultative peer message for {{PERSON_1}} ({{territory}}) at {{company}}.",
    },
    {
        "slug": "candidates",
        "display_name": "Candidates",
        "description": "Talent profiles with verified experience, expertise, and skill sets.",
        "json_schema": {
            "type": "object",
            "required": ["candidate_name", "expertise", "years_of_experience", "skills", "country", "region", "contact_details"],
            "properties": {
                "candidate_name": {"type": "string", "title": "Candidate Name"},
                "expertise": {"type": "string", "title": "Expertise"},
                "years_of_experience": {"type": "number", "title": "Years of Experience"},
                "skills": {"type": "array", "items": {"type": "string"}, "title": "Skills"},
                "country": {"type": "string", "title": "Country"},
                "region": {"type": "string", "title": "Region"},
                "contact_details": {
                    "type": "object",
                    "properties": {
                        "email": {"type": "string"},
                        "phone": {"type": "string"},
                        "linkedin_url": {"type": "string"},
                    },
                },
            },
        },
        "pii_field_paths": ["candidate_name", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"],
        "default_outreach_prompt_template": "Draft a career outreach email to {{PERSON_1}} highlighting {{expertise}}.",
    },
]


async def seed_all(db: AsyncSession) -> dict[str, Any]:
    await apply_rls_context(db, bypass_rls=True)

    # Check if already seeded
    existing_su = (
        await db.execute(select(User).where(User.email == "superuser@antigravity.local"))
    ).scalar_one_or_none()
    if existing_su is not None:
        return {"status": "already_seeded"}

    # 1. Baseline Entity Templates
    templates_by_slug: dict[str, EntityTemplate] = {}
    for tpl_def in BASELINE_TEMPLATES:
        existing_tpl = (
            await db.execute(
                select(EntityTemplate).where(
                    EntityTemplate.slug == tpl_def["slug"], EntityTemplate.tenant_id.is_(None)
                )
            )
        ).scalar_one_or_none()
        if existing_tpl is None:
            existing_tpl = EntityTemplate(
                tenant_id=None,
                category_id=None,
                is_shared_readonly=True,
                is_builtin=True,
                **tpl_def,
            )
            db.add(existing_tpl)
            await db.flush()
        templates_by_slug[tpl_def["slug"]] = existing_tpl

    # 2. Global Regulatory KB (SG PDPA + EU/UK GDPR)
    await ingest_kb_document(
        db,
        tenant_id=None,
        category_id=None,
        namespace="GLOBAL_COMPLIANCE",
        title="Singapore PDPA — Business Contact Information & DNC Rules",
        jurisdiction="SG-PDPA",
        source_uri="https://www.pdpc.gov.sg/overview-of-pdpa",
        content=(
            "Under the Singapore Personal Data Protection Act (PDPA), Business Contact Information (BCI) "
            "such as an individual's corporate name, title, business email, and business telephone number "
            "is exempt from consent obligations when collected for B2B purposes. However, Do Not Call (DNC) "
            "screening is mandatory before sending marketing messages to Singapore telephone numbers, and every "
            "message must clearly identify the sender and provide a working opt-out mechanism."
        ),
    )
    await ingest_kb_document(
        db,
        tenant_id=None,
        category_id=None,
        namespace="GLOBAL_COMPLIANCE",
        title="EU/UK GDPR — Art. 6 Legitimate Interest & Art. 14 Provenance",
        jurisdiction="EU-GDPR",
        source_uri="https://gdpr-info.eu/art-14-gdpr/",
        content=(
            "For B2B outbound intelligence in the EU and UK, processing must rest on a documented "
            "Legitimate Interest Assessment (LIA) under GDPR Article 6(1)(f) scoped per campaign/category. "
            "Where personal data is not obtained directly from the data subject, Article 14 requires disclosing "
            "the source provenance, retention TTL, and right to object or request erasure (crypto-shredding)."
        ),
    )

    # 3. Tenants
    sg_tenant = Tenant(slug="sg-talent-gtm", name="SG Talent & GTM Hub", default_country="SG", default_region="APAC")
    eu_tenant = Tenant(slug="eu-cloud-ventures", name="EU Cloud Ventures", default_country="DE", default_region="EU")
    db.add_all([sg_tenant, eu_tenant])
    await db.flush()

    pw_hash = hash_password(DEMO_PASSWORD)

    # 4. Users
    superuser = User(tenant_id=None, email="superuser@antigravity.local", full_name="Platform Superuser", password_hash=pw_hash, role="SUPERUSER")
    sg_admin = User(tenant_id=sg_tenant.tenant_id, email="admin@sg-talent.local", full_name="Maya Tan (SG Admin)", password_hash=pw_hash, role="CLIENT_ADMIN")
    sg_recruiter = User(tenant_id=sg_tenant.tenant_id, email="recruiter@sg-talent.local", full_name="Liam Lim (Recruiter)", password_hash=pw_hash, role="USER")
    sg_sales = User(tenant_id=sg_tenant.tenant_id, email="sales@sg-talent.local", full_name="Chloe Ng (Enterprise Sales)", password_hash=pw_hash, role="USER")
    sg_approver = User(tenant_id=sg_tenant.tenant_id, email="approver@sg-talent.local", full_name="Daniel Koh (Compliance Approver)", password_hash=pw_hash, role="APPROVER")
    eu_admin = User(tenant_id=eu_tenant.tenant_id, email="admin@eu-cloud.local", full_name="Elena Weber (EU Admin)", password_hash=pw_hash, role="CLIENT_ADMIN")
    db.add_all([superuser, sg_admin, sg_recruiter, sg_sales, sg_approver, eu_admin])
    await db.flush()

    # 5. Categories
    cat_sg_hiring = Category(
        tenant_id=sg_tenant.tenant_id,
        slug="sg-tech-hiring",
        name="SG Tech Hiring",
        description="Singapore engineering & security hiring intelligence (Job Offerings + Candidates).",
        default_jurisdiction="SG-PDPA",
        created_by=sg_admin.user_id,
    )
    cat_apac_sales = Category(
        tenant_id=sg_tenant.tenant_id,
        slug="apac-saas-sales",
        name="APAC SaaS Sales",
        description="APAC B2B vendor & sales leader intelligence (Product Offerings + Sales Professionals).",
        default_jurisdiction="SG-PDPA",
        created_by=sg_admin.user_id,
    )
    cat_eu_outbound = Category(
        tenant_id=eu_tenant.tenant_id,
        slug="eu-saas-outbound",
        name="EU SaaS Outbound",
        description="EU/UK GDPR-governed B2B SaaS outbound category.",
        default_jurisdiction="EU-GDPR",
        created_by=eu_admin.user_id,
    )
    db.add_all([cat_sg_hiring, cat_apac_sales, cat_eu_outbound])
    await db.flush()

    # 6. User Groups & Memberships
    grp_recruiting = UserGroup(tenant_id=sg_tenant.tenant_id, name="SG Recruiting Squad", description="Handles SG Tech Hiring")
    grp_sales = UserGroup(tenant_id=sg_tenant.tenant_id, name="Enterprise Sales", description="Handles APAC SaaS Sales")
    grp_approvers = UserGroup(tenant_id=sg_tenant.tenant_id, name="Compliance Approvers", description="HITL approvers across SG categories")
    db.add_all([grp_recruiting, grp_sales, grp_approvers])
    await db.flush()

    db.add_all([
        UserGroupMember(group_id=grp_recruiting.group_id, user_id=sg_recruiter.user_id, assigned_by=sg_admin.user_id),
        UserGroupMember(group_id=grp_sales.group_id, user_id=sg_sales.user_id, assigned_by=sg_admin.user_id),
        UserGroupMember(group_id=grp_approvers.group_id, user_id=sg_approver.user_id, assigned_by=sg_admin.user_id),
    ])

    # 7. Category-Group Permission Matrix (Strict Group Isolation!)
    db.add_all([
        CategoryGroupPermission(
            tenant_id=sg_tenant.tenant_id,
            category_id=cat_sg_hiring.category_id,
            group_id=grp_recruiting.group_id,
            can_view_records=True,
            can_run_discovery=True,
            can_draft_outreach=True,
            can_approve_outreach=False,
            can_unmask_pii=True,
            can_manage_category_kb=True,
            can_export_csv=True,
            can_delete_records=False,
        ),
        CategoryGroupPermission(
            tenant_id=sg_tenant.tenant_id,
            category_id=cat_apac_sales.category_id,
            group_id=grp_sales.group_id,
            can_view_records=True,
            can_run_discovery=True,
            can_draft_outreach=True,
            can_approve_outreach=False,
            can_unmask_pii=False,
            can_manage_category_kb=True,
            can_export_csv=False,
            can_delete_records=False,
        ),
        CategoryGroupPermission(
            tenant_id=sg_tenant.tenant_id,
            category_id=cat_sg_hiring.category_id,
            group_id=grp_approvers.group_id,
            can_view_records=True,
            can_approve_outreach=True,
            can_unmask_pii=True,
        ),
        CategoryGroupPermission(
            tenant_id=sg_tenant.tenant_id,
            category_id=cat_apac_sales.category_id,
            group_id=grp_approvers.group_id,
            can_view_records=True,
            can_approve_outreach=True,
            can_unmask_pii=True,
        ),
    ])
    await db.flush()

    # 8. Category-Scoped Playbook KB + EU LIA
    await ingest_kb_document(
        db,
        tenant_id=sg_tenant.tenant_id,
        category_id=cat_sg_hiring.category_id,
        namespace="CATEGORY_PLAYBOOK",
        title="SG Tech Hiring — Cloud & AI Security ICP Playbook",
        jurisdiction="SG-PDPA",
        created_by=sg_admin.user_id,
        content=(
            "Target engineering directors and hiring managers in Singapore fintech and cloud startups "
            "seeking AI Security Architects, Kubernetes Platform Leads, and Staff Rust/Python engineers."
        ),
    )
    await ingest_kb_document(
        db,
        tenant_id=sg_tenant.tenant_id,
        category_id=cat_apac_sales.category_id,
        namespace="CATEGORY_PLAYBOOK",
        title="APAC SaaS Sales — Enterprise Procurement Playbook",
        jurisdiction="SG-PDPA",
        created_by=sg_admin.user_id,
        content=(
            "Position zero-trust API observability and compliance automation to B2B SaaS leaders "
            "expanding across Singapore, Malaysia, and Australia."
        ),
    )
    db.add(
        LIAAssessment(
            tenant_id=eu_tenant.tenant_id,
            category_id=cat_eu_outbound.category_id,
            purpose="B2B enterprise security software partnerships in DACH & UK",
            necessity_summary="Targeted B2B outreach to corporate product & sales heads is minimal and non-intrusive.",
            balancing_test="Uses strictly corporate contact data with Art. 14 provenance and immediate opt-out.",
            approved_by=eu_admin.user_id,
            retention_days=180,
        )
    )
    await db.flush()

    # 9. Seed Sample Records across all 4 Baseline Templates
    sg_admin_ctx = SignedMCPContext(
        tenant_id=sg_tenant.tenant_id,
        user_id=sg_admin.user_id,
        actor_role="CLIENT_ADMIN",
        permitted_category_ids=[cat_sg_hiring.category_id, cat_apac_sales.category_id],
        signature=sign_mcp_context(
            {
                "tenant_id": sg_tenant.tenant_id,
                "user_id": sg_admin.user_id,
                "actor_role": "CLIENT_ADMIN",
                "permitted_category_ids": sorted([cat_sg_hiring.category_id, cat_apac_sales.category_id]),
            }
        ),
    )

    # Template 1: Job Offerings -> SG Tech Hiring
    job_res = await SchemaExtractorMCP.extract_and_store(
        db,
        sg_admin_ctx,
        category_id=cat_sg_hiring.category_id,
        template=templates_by_slug["job_offerings"],
        country="SG",
        region="APAC",
        source_connector="authorized_ats_feed",
        source_provenance="Public Corporate Careers Portal (robots.txt allowed)",
        raw_items=[
            {
                "company": "LionCloud FinTech Pte Ltd",
                "hiring_manager": "Aaron Tan",
                "job_role": "Principal AI Security Architect",
                "job_description": "Lead zero-trust LLM gateway and PII vault architecture for MAS TRM workloads.",
                "requirements": "Python, PostgreSQL, AES-256-GCM, Kubernetes, PDPA compliance",
                "country": "SG",
                "region": "APAC",
                "contact_details": {
                    "email": "aaron.tan@lioncloud.sg",
                    "phone": "+65 9123 4567",
                    "linkedin_url": "https://linkedin.com/in/aarontan-sg",
                },
            }
        ],
    )

    # Template 4: Candidates -> SG Tech Hiring
    await SchemaExtractorMCP.extract_and_store(
        db,
        sg_admin_ctx,
        category_id=cat_sg_hiring.category_id,
        template=templates_by_slug["candidates"],
        country="SG",
        region="APAC",
        source_connector="licensed_talent_api",
        source_provenance="Licensed Candidate Talent Network",
        raw_items=[
            {
                "candidate_name": "Priya Nair",
                "expertise": "Distributed AI Security & LangGraph Orchestration",
                "years_of_experience": 9,
                "skills": ["Python", "FastAPI", "LangGraph", "pgvector", "AWS KMS"],
                "country": "SG",
                "region": "APAC",
                "contact_details": {
                    "email": "priya.nair@example-talent.sg",
                    "phone": "+65 9876 5432",
                    "linkedin_url": "https://linkedin.com/in/priyanair-ai",
                },
            }
        ],
    )

    # Template 2: Product & Service Offerings -> APAC SaaS Sales
    await SchemaExtractorMCP.extract_and_store(
        db,
        sg_admin_ctx,
        category_id=cat_apac_sales.category_id,
        template=templates_by_slug["product_service_offerings"],
        country="SG",
        region="APAC",
        source_connector="b2b_partner_directory",
        source_provenance="Official SaaS Partner Catalog",
        raw_items=[
            {
                "company": "Merlion DataOps",
                "offering_name": "Merlion Zero-Trust API Mesh",
                "contact_person": "Rachel Goh",
                "product_details": "API telemetry, PII redaction, and automated compliance reporting for APAC enterprises.",
                "country": "SG",
                "region": "APAC",
                "contact_details": {
                    "email": "rachel.goh@merliondata.sg",
                    "phone": "+65 8222 1100",
                    "linkedin_url": "https://linkedin.com/in/rachelgoh-merlion",
                },
            }
        ],
    )

    # Template 3: Sales Professionals -> APAC SaaS Sales
    await SchemaExtractorMCP.extract_and_store(
        db,
        sg_admin_ctx,
        category_id=cat_apac_sales.category_id,
        template=templates_by_slug["sales_professionals"],
        country="SG",
        region="APAC",
        source_connector="authorized_crm_feed",
        source_provenance="Licensed B2B Sales Directory",
        raw_items=[
            {
                "salesperson_name": "Marcus Ong",
                "company": "Pacific Cloud Solutions",
                "nature_of_sales": "Enterprise Cyber & Compliance SaaS",
                "territory": "ASEAN & ANZ",
                "country": "SG",
                "region": "APAC",
                "contact_details": {
                    "email": "marcus.ong@pacificcloud.sg",
                    "phone": "+65 8333 4455",
                    "linkedin_url": "https://linkedin.com/in/marcusong-apac",
                },
            }
        ],
    )

    # EU Tenant Sample Record (EU-GDPR)
    eu_admin_ctx = SignedMCPContext(
        tenant_id=eu_tenant.tenant_id,
        user_id=eu_admin.user_id,
        actor_role="CLIENT_ADMIN",
        permitted_category_ids=[cat_eu_outbound.category_id],
        signature=sign_mcp_context(
            {
                "tenant_id": eu_tenant.tenant_id,
                "user_id": eu_admin.user_id,
                "actor_role": "CLIENT_ADMIN",
                "permitted_category_ids": [cat_eu_outbound.category_id],
            }
        ),
    )
    await SchemaExtractorMCP.extract_and_store(
        db,
        eu_admin_ctx,
        category_id=cat_eu_outbound.category_id,
        template=templates_by_slug["product_service_offerings"],
        country="DE",
        region="EU",
        source_connector="public_web_robots",
        source_provenance="https://nordicshield.de/solutions (robots.txt permitted)",
        raw_items=[
            {
                "company": "NordicShield GmbH",
                "offering_name": "GDPR Sovereign Vault",
                "contact_person": "Lukas Meyer",
                "product_details": "EU-hosted encryption key management for regulated financial workloads.",
                "country": "DE",
                "region": "EU",
                "contact_details": {
                    "email": "lukas.meyer@nordicshield.de",
                    "phone": "+49 30 123456",
                    "linkedin_url": "https://linkedin.com/in/lukasmeyer-de",
                },
            }
        ],
    )

    # 10. Create one pending HITL Draft in SG Tech Hiring via LangGraph pipeline
    await run_langgraph_outreach_pipeline(
        db,
        mcp_ctx=sg_admin_ctx,
        category_id=cat_sg_hiring.category_id,
        template_slug="job_offerings",
        country="SG",
        region="APAC",
        domain_keywords="AI Security Architect",
        channel="email",
        source_connector="authorized_ats_feed",
        inline_records=[],
        record_ids=job_res["record_ids"],
        actor_permissions={
            "can_view_records": True,
            "can_run_discovery": True,
            "can_draft_outreach": True,
            "can_approve_outreach": True,
        },
    )

    await record_audit_event(
        db,
        action="SYSTEM_SEED_COMPLETED",
        actor_user_id=superuser.user_id,
        actor_role="SUPERUSER",
        metadata={"tenants": ["sg-talent-gtm", "eu-cloud-ventures"]},
    )

    # 11. Seed Super Admin External Enrichment API Presets (ready for token input)
    db.add_all([
        ExternalAPIConfig(
            connector="pdl_free_api",
            display_name="People Data Labs (PDL)",
            provider_type="pdl",
            base_url="https://api.peopledatalabs.com/v5/person/enrich",
            subscription_tier="FREE",
            monthly_token_limit=100,
            is_enabled=True,
            is_default=True,
            notes="Free tier: 100 credits/month (resets monthly). Provide PDL API key to activate live lookups.",
            updated_by=superuser.user_id,
        ),
        ExternalAPIConfig(
            connector="apollo_free_api",
            display_name="Apollo.io People Search",
            provider_type="apollo",
            base_url="https://api.apollo.io/api/v1/mixed_people/search",
            subscription_tier="FREE",
            monthly_token_limit=75,
            is_enabled=True,
            is_default=False,
            notes="Free tier: ~75 credits/month. Switch tier to PAID & enter API key when upgrading.",
            updated_by=superuser.user_id,
        ),
        ExternalAPIConfig(
            connector="hunter_free_api",
            display_name="Hunter.io Domain Search",
            provider_type="hunter",
            base_url="https://api.hunter.io/v2/domain-search",
            subscription_tier="FREE",
            monthly_token_limit=50,
            is_enabled=True,
            is_default=False,
            notes="Free tier: 50 requests/month.",
            updated_by=superuser.user_id,
        ),
    ])

    # 12. Seed Email Dispatch Presets (Local Sandbox, thenewgeninfotech.com HostGator, Gmail)
    db.add_all([
        EmailDispatchConfig(
            provider_preset="local_sandbox",
            display_name="Local Sandbox Queue (No External Send)",
            smtp_host="",
            smtp_port=587,
            smtp_sender="compliance-outreach@example.com",
            use_tls=False,
            use_ssl=False,
            is_active=True,
            notes="Safe local simulation mode; logs dispatches without sending external emails.",
            updated_by=superuser.user_id,
        ),
        EmailDispatchConfig(
            provider_preset="thenewgeninfotech",
            display_name="thenewgeninfotech.com (HostGator SMTP)",
            smtp_host="mail.thenewgeninfotech.com",
            smtp_port=465,
            smtp_sender="consulting@thenewgeninfotech.com",
            smtp_username="consulting@thenewgeninfotech.com",
            use_tls=False,
            use_ssl=True,
            is_active=False,
            notes="HostGator cPanel mail: port 465 SSL (or 587 STARTTLS). Enter mailbox password & activate.",
            updated_by=superuser.user_id,
        ),
        EmailDispatchConfig(
            provider_preset="gmail",
            display_name="Gmail SMTP (App Password)",
            smtp_host="smtp.gmail.com",
            smtp_port=587,
            smtp_sender="",
            smtp_username="",
            use_tls=True,
            use_ssl=False,
            is_active=False,
            notes="Requires Google 2-Step Verification + 16-char App Password.",
            updated_by=superuser.user_id,
        ),
    ])
    await db.commit()
    return {"status": "seeded"}


async def main() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as session:
        res = await seed_all(session)
        print("Seed result:", res)


if __name__ == "__main__":
    asyncio.run(main())
