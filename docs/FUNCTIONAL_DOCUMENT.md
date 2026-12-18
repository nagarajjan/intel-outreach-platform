# Functional Specification Document
**Antigravity Multi-Tenant Compliance-First Intelligence & Outreach Automation Platform**

---

## 1. Business Purpose & Scope

The platform automates B2B intelligence discovery, structured schema extraction, compliance screening, RAG-grounded outreach drafting, and human-approved communication dispatch across multiple tenants and jurisdictions while enforcing strict **team-level Category isolation** and **zero-PII leakage to external LLMs**.

---

## 2. Core Functional Capabilities

### 2.1 Dynamic Schema & Category Registry
- **Admin-Defined Categories:** Tenants organize operations into isolated Categories (e.g., `SG Tech Hiring`, `APAC SaaS Sales`, `EU SaaS Outbound`) with a default jurisdiction (`SG-PDPA`, `EU-GDPR`, `GLOBAL`).
- **4 Pre-Seeded Baseline Entity Templates:**
  1. `job_offerings`: `company`, `hiring_manager`, `job_role`, `job_description`, `requirements`, `country`, `region`, `contact_details`
  2. `product_service_offerings`: `company`, `offering_name`, `contact_person`, `product_details`, `country`, `region`, `contact_details`
  3. `sales_professionals`: `salesperson_name`, `company`, `nature_of_sales`, `territory`, `country`, `region`, `contact_details`
  4. `candidates`: `candidate_name`, `expertise`, `years_of_experience`, `skills`, `country`, `region`, `contact_details`
- **Custom Entity Templates:** Client Admins (for their tenant) and Superusers (globally/shared read-only) can register new JSON Schemas, `pii_field_paths`, and outreach prompt templates dynamically.

### 2.2 Two-Tier Authorization Model (RBAC + GBAC)

| Role | Scope & Functional Authority |
| :--- | :--- |
| **`SUPERUSER`** | Full operational & governance access across all tenants and categories (Categories, Groups, Permission Matrix, External APIs, Discovery, Hybrid RAG, Campaigns, HITL Approvals, Audit). **Tenant PII remains masked** and unmasking is blocked unless a time-limited, reason-logged `BreakGlassSession` is active. |
| **`CLIENT_ADMIN`** | Full governance within own `tenant_id`: creates/updates Categories, custom Entity Templates, User Groups, User Group Memberships, Category×Group Permission Matrix, Suppression/DNC lists, GDPR LIA records, and audit log verification. |
| **`APPROVER`** | Group-scoped HITL reviewer. Can view drafts and approve/reject/dispatch outreach **only** in categories where their group holds `can_approve_outreach`. |
| **`USER`** | Group-scoped operator. Can view records, run discovery, manage category KB, or generate drafts **only** in categories where their group holds the corresponding flag. |

**Eight Granular Category-Group Permission Flags (`category_group_permissions`):**
1. `can_view_records` — Read masked records & search category KB/entity index
2. `can_run_discovery` — Ingest batches & run schema extraction into the category
3. `can_draft_outreach` — Trigger LangGraph + Hybrid RAG outreach generation
4. `can_approve_outreach` — Approve/reject HITL drafts and mint cryptographic `approval_token`s
5. `can_unmask_pii` — Decrypt `contacts_pii_vault` fields (triggers mandatory `PII_UNMASKED` audit log)
6. `can_manage_category_kb` — Upload/index category-scoped playbooks into Hybrid RAG
7. `can_export_csv` — Export masked records as CSV
8. `can_delete_records` — Perform GDPR/PDPA crypto-shredding erasure

Any request targeting an unauthorized `category_id` returns **HTTP 403 Forbidden** and logs `SECURITY_CATEGORY_ACCESS_DENIED` or `SECURITY_CROSS_TENANT_CATEGORY_DENIED`.

---

## 3. Functional Workflows

### 3.1 Compliant Ingestion & PII Vault Separation
1. User or external integration (e.g., n8n, licensed ATS/CRM feed) submits records to `POST /api/v1/records/discover` for a target `category_id` and `template_slug`.
2. `mcp-lead-ingestion` enforces `SignedMCPContext` category containment and blocks login-walled/CAPTCHA URLs on public web fetch.
3. `mcp-schema-extractor` validates against `json_schema`, moves `pii_field_paths` into `contacts_pii_vault` (AES-256-GCM encrypted), deduplicates via `pii_hash_sha256`, stores non-PII in `extracted_records.structured_data`, and indexes non-PII summaries into `ENTITY_INDEX`.

### 3.2 Regional Compliance Gate (`mcp-compliance-guard`)
- **Jurisdiction Classification:**
  - `SG` / `Singapore` → `SG-PDPA`
  - `DE`, `UK`/`GB`, `FR`, `NL`, `IE`, `ES`, `IT`, `SE`, or region `EU`/`EMEA`/`UK`/`EEA` → `EU-GDPR`
  - All others → `GLOBAL`
- **SG-PDPA Rules:** Tags `is_business_contact_info` (Business Contact Information vs. personal data), flags phone/SMS channels for DNC screening, checks tenant `suppression_list`, and attaches sender identity + opt-out footer.
- **EU-GDPR Rules:** Verifies an active `LIAAssessment` exists for the `category_id`, checks Art. 14 `source_provenance`, enforces retention TTL (`retention_expires_at_utc`), checks `suppression_list`, and supports one-click crypto-shredding erasure.
- **Verdicts:** `PASS` (eligible for HITL), `FLAGGED` (warnings attached for human reviewer), `BLOCKED` (suppression match or erased record — cannot be approved or dispatched).

### 3.3 Agentic LangGraph Outreach Pipeline & Mandatory HITL Gate
1. **Supervisor Node:** Verifies `can_draft_outreach` and signed `permitted_category_ids`.
2. **Discovery & Extraction Node:** Loads target `record_ids` or ingests inline records into `category_id`.
3. **Context & Matching Node:** Calls `mcp-rag-retriever` (strictly filtered to `GLOBAL_COMPLIANCE` + caller's permitted categories) and calculates `fit_score`.
4. **Compliance Gatekeeper Node:** Runs `mcp-compliance-guard` per record and binds mandatory regional footer.
5. **Outreach Drafting Node:** Tokenizes PII into `{{PERSON_1}}`, `{{EMAIL_1}}`, `{{PHONE_1}}`, `{{LINKEDIN_1}}`, calls `MultiLLMGateway`, and persists `OutreachDraft` as `PENDING_APPROVAL` (or `BLOCKED`).
6. **Persistent Interrupt (`INTERRUPT_BEFORE_SEND`):** Execution halts before `dispatch_node`.
7. **HITL Approval & Dispatch:** An authorized `APPROVER` approves the draft (`POST /api/v1/outreach/drafts/{id}/decision`), minting an `approval_token` valid for 15 minutes bound to `(draft_id, tenant_id, category_id)`. `mcp-outreach-dispatcher` verifies the token, re-checks suppression, re-hydrates PII, delivers via configured channel, and logs `MCP_OUTREACH_DISPATCHED`.

---

## 4. Non-Functional & Compliance Guarantees
- **Zero-PII External LLM Prompts:** Raw names, emails, phones, and LinkedIn URLs are scrubbed before LLM calls and validated by unit tests.
- **Tamper-Evident Audit Trail:** Every security decision, permission mutation, unmask, RAG query, HITL decision, dispatch, and erasure is chained with SHA-256 hashes and protected by PostgreSQL `UPDATE`/`DELETE` blocking triggers.
