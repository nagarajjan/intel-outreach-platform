# User Manual
**Antigravity Intelligence & Outreach Automation Platform**

---

## 1. Logging In & Logging Out

### 1.1 Signing In (`/login`)
1. Open the Login page (`http://localhost:3555/login` for both local dev and Docker Compose).
2. Enter your **Email** and **Password**, or click one of the **Seeded Tenant & Group Personas** on the right to auto-fill credentials (all demo accounts use password `AntigravityDemo#2026`):

| Persona | Email | Role | Permitted Categories |
| :--- | :--- | :--- | :--- |
| **SG Client Admin** | `admin@sg-talent.local` | `CLIENT_ADMIN` | All SG tenant categories (`SG Tech Hiring`, `APAC SaaS Sales`) |
| **SG Recruiting User** | `recruiter@sg-talent.local` | `USER` | `SG Tech Hiring` only (`View`, `Discover`, `Draft`, `Unmask`, `KB`, `CSV`) |
| **SG Sales User** | `sales@sg-talent.local` | `USER` | `APAC SaaS Sales` only (`View`, `Discover`, `Draft`, `KB`; **no Unmask/CSV**) |
| **SG Compliance Approver** | `approver@sg-talent.local` | `APPROVER` | `SG Tech Hiring` & `APAC SaaS Sales` (`View`, `HITL Approve`, `Unmask`) |
| **EU Client Admin** | `admin@eu-cloud.local` | `CLIENT_ADMIN` | `EU SaaS Outbound` (`EU-GDPR`) |
| **Platform Superuser** | `superuser@antigravity.local` | `SUPERUSER` | All categories across all tenants + External API Registry (PII masked until a Break-Glass session is opened) |

### 1.2 Logging Out
Click the **Logout** button in the top-right header bar. This:
- Sends `POST /api/v1/auth/logout` to revoke your JWT `jti` on the server immediately.
- Records an immutable `AUTH_LOGOUT` audit event.
- Clears browser session state and returns you to `/login`.

---

## 2. Category Scope Switcher & Workspace Overview (`/`)
- The top header bar displays your **Tenant** and a **Category Scope** dropdown containing **only** the categories assigned to your User Groups.
- Permission badges (`Discovery`, `Draft`, `HITL Approver`, `Unmask PII`) update dynamically when you switch categories.
- The **Category Workspace** (`/`) dashboard shows:
  - Total permitted categories and active group memberships
  - Record count in the active category
  - Pending HITL drafts halted at `INTERRUPT_BEFORE_SEND`
  - Your effective **Category-Group Permission Matrix**

---

## 3. Dynamic Entity Explorer (`/explorer`)

### 3.1 Viewing Masked Records
All records displayed in **Entity Explorer** separate **Non-PII Structured Data** (company, role, country, skills) from **Masked Vault PII** (e.g., `a***@lioncloud.sg`, `+65****67`, `https://linkedin.com/in/[REDACTED]`).

### 3.2 Ingesting New Entities (4 Baseline + Custom Types)
If your group holds `can_run_discovery`:
1. Click **Ingest Entity**.
2. Choose an Entity Template (`Job Offerings`, `Product & Service Offerings`, `Sales Professionals`, `Candidates`, or any custom template created by your Client Admin).
3. Enter **Country** (e.g., `SG`, `DE`, `UK`) and **Region** (`APAC`, `EU`) — the platform automatically classifies jurisdiction (`SG-PDPA`, `EU-GDPR`, or `GLOBAL`).
4. Fill the dynamically rendered schema form and click **Ingest & Extract Record**. PII fields are encrypted immediately into `contacts_pii_vault`.

### 3.3 Unmasking PII (Audit-Logged)
If your group holds `can_unmask_pii` on the active category:
- Click **Unmask PII (Logged)** on a record card to decrypt and display the contact's full name, email, phone, and LinkedIn URL.
- An immutable `PII_UNMASKED` event (with actor, category, timestamp, and reason) is appended to `audit_logs`.
- Click **Hide PII** to re-mask the card in the UI.

### 3.4 Exporting & GDPR Crypto-Shredding
- **Export Masked CSV** (requires `can_export_csv`): downloads non-PII record fields for the active category.
- **GDPR Erase** (requires `can_delete_records`): executes one-click crypto-shredding, permanently overwriting vault ciphertext with `[CRYPTO_SHREDDED]` and marking the record `ERASED` while preserving anonymized audit hashes.

---

## 4. Campaign & Hybrid RAG Builder (`/campaigns`)

### 4.1 Category-Scoped Hybrid RAG Search
1. Enter a natural-language query (e.g., `PDPA business contact outreach` or `AI Security`).
2. Click **Search**. Results combine dense vector similarity + BM25 lexical matching + reranking across `GLOBAL_COMPLIANCE` and **only** your active/permitted `category_id`s.

### 4.2 Uploading Category Playbooks
If your group holds `can_manage_category_kb`:
- Use **Upload Category Playbook to Hybrid RAG** to index ICP briefs, messaging guidelines, or job briefs strictly isolated to the active category.

### 4.3 Running a LangGraph Campaign
If your group holds `can_draft_outreach`:
1. Select the **Entity Template**, **Country**, **Region**, **Channel** (`Email` or `LinkedIn`), and **Domain / ICP Keywords**.
2. Click **Generate Tokenized Drafts (HITL Gate)**.
3. LangGraph executes all 5 agents using PII-tokenized placeholders (`{{PERSON_1}}`) and halts at `INTERRUPT_BEFORE_SEND`, placing the resulting drafts into `PENDING_APPROVAL`.

---

## 5. HITL Approval Queue (`/approvals`)
Every AI-generated outreach draft must pass human review before any communication leaves the platform:
- **Standard Users** see the tokenized draft (`{{PERSON_1}}`), compliance verdict (`PASS` / `FLAGGED` / `BLOCKED`), compliance footer, and Hybrid RAG citations, **without** approval buttons.
- **Approvers (`can_approve_outreach`)**:
  1. Review the **LLM-Generated Tokenized Draft** alongside the **Authorized Re-Hydrated Preview** (visible if the approver also holds `can_unmask_pii`).
  2. Click **Approve & Sign Dispatch** to mint a short-lived cryptographic `approval_token` bound to `(draft_id, tenant_id, category_id)` and dispatch via `mcp-outreach-dispatcher` (including signed n8n webhook if configured), **or** click **Reject** to discard the draft.

---

## 6. Admin Governance Console (`/admin`)
- **`CLIENT_ADMIN` View:**
  1. **Create Category:** Define `slug`, display `name`, and `default_jurisdiction` (`SG-PDPA`, `EU-GDPR`, `GLOBAL`).
  2. **Create User Group & Assign Members:** Create team squads and click user pills (`+ user@domain`) to add/remove members.
  3. **Category × Group Permission Matrix:** Toggle any of the 8 granular flags (`View`, `Discover`, `Draft`, `Approve`, `Unmask`, `KB`, `CSV`, `Erase`) per `(Category, Group)` pair.
  4. **Custom Entity Schema Builder:** Define custom entity `slug`, `display_name`, comma-separated schema fields, and `pii_field_paths`.
- **`SUPERUSER` View (Super Admin — External API & Token Registry):**
  1. Select any preset external API (`pdl_free_api`, `apollo_free_api`, `hunter_free_api`) or enter a custom connector slug and endpoint URL.
  2. Paste the vendor **API Token / Key** (encrypted at rest with AES-256-GCM; masked in UI) and document **Available Token Details & Plan Notes**.
  3. Click **Test Key & Check Live Balance** (or **Test Key** on any row) to validate whether the key is active and inspect live vendor credits (`Hunter /v2/account`, `PDL X-TotalLimit-Remaining`, `Apollo /auth/health`).
  4. Choose **Subscription Tier** (`FREE` vs `PAID`), set **Monthly Token Limit** (`0` for unlimited), and toggle **Enable Connector** or **Set as Platform Default API**—taking effect immediately in Entity Explorer (`/explorer`) and API calls.
  5. Monitor per-tenant monthly usage and remaining credits in **Monthly Token Availability & Quota Tracker** (auto-resets every UTC month `YYYY-MM`, with one-click **Reset** for testing).
- **Email Dispatch Configuration & Test (`SUPERUSER` & `CLIENT_ADMIN`):**
  1. In **Admin Governance (`/admin`)**, scroll to **Email Dispatch Configuration & Test (Local / thenewgeninfotech.com / Gmail)**.
  2. Click **Configure** on `local_sandbox`, `thenewgeninfotech` (HostGator `consulting@thenewgeninfotech.com` SSL port `465`), or `gmail` (STARTTLS port `587`), or select `custom_smtp` / `resend`.
  3. Enter the SMTP password / Gmail App Password (stored encrypted with AES-256-GCM), optionally enter a **Test Recipient Email**, and click **Test Connection / Send Test Email** (or **Test Saved** on an existing row) to verify authentication and send a verification email immediately.
  4. Check **Set as Active Email Dispatcher** and click **Save Email Configuration** so post-HITL outreach approvals dispatch through that provider.

---

## 7. Immutable Audit & Erasure Explorer (`/audit`)
- View chronological, tamper-evident events (`AUTH_LOGIN_SUCCESS`, `AUTH_LOGOUT`, `SECURITY_CATEGORY_ACCESS_DENIED`, `PII_UNMASKED`, `LANGGRAPH_DRAFT_INTERRUPT_BEFORE_SEND`, `HITL_DRAFT_APPROVED`, `MCP_OUTREACH_DISPATCHED`, `GDPR_CRYPTO_SHRED_ERASURE`).
- Click **Verify SHA-256 Hash Chain** to recompute and validate every `payload_hash` and `previous_event_hash` link across the audit table.

---

## 8. Operating n8n Automations (`http://localhost:5678`)
1. Import [`inbound_lead_ingestion_workflow.json`](../integrations/n8n/inbound_lead_ingestion_workflow.json) and [`outbound_dispatch_webhook_workflow.json`](../integrations/n8n/outbound_dispatch_webhook_workflow.json) into n8n.
2. Execute the **Inbound** workflow to ingest leads from external feeds into `SG Tech Hiring` and create `PENDING_APPROVAL` drafts.
3. Approve the draft in `/approvals` to fire the signed outbound webhook (`X-Antigravity-Signature`) into n8n's `/webhook/outreach-dispatch` node.
