# External Interfaces & Dynamic Configuration Guide
**Antigravity Multi-Tenant Compliance-First Intelligence & Outreach Automation Platform**

---

## Part I — External Interface Specifications

### 1. Summary of External Interfaces

| Interface | Direction | Protocol / Auth | Module / File |
| :--- | :--- | :--- | :--- |
| **Client & Automation REST API** | Inbound | HTTPS + Bearer JWT (`HS256`) or HttpOnly cookie | [`backend/app/api/*.py`](../backend/app/api/) |
| **MCP Python SDK Server (`FastMCP`)** | Inbound (Agent/Tool) | MCP stdio + `SignedMCPContext` (HMAC-SHA256) | [`backend/app/mcp_servers/server_runner.py`](../backend/app/mcp_servers/server_runner.py) |
| **n8n Inbound Connector** | Inbound | REST `POST /auth/login` → `POST /outreach/campaigns/run` | [`integrations/n8n/inbound_lead_ingestion_workflow.json`](../integrations/n8n/inbound_lead_ingestion_workflow.json) |
| **n8n Outbound Dispatch Webhook** | Outbound (Post-HITL) | HTTPS `POST` + `X-Antigravity-Signature` (HMAC-SHA256) | [`backend/app/mcp_servers/outreach_dispatcher.py`](../backend/app/mcp_servers/outreach_dispatcher.py) |
| **Email Providers (Resend / SMTP / SendGrid)** | Outbound (Post-HITL) | HTTPS Bearer API (`api.resend.com`) or SMTP TLS | [`backend/app/mcp_servers/outreach_dispatcher.py`](../backend/app/mcp_servers/outreach_dispatcher.py) |
| **LLM Providers (OpenAI / LiteLLM / Ollama)** | Outbound (Tokenized) | HTTPS / Local HTTP (`11434`) + `X-Data-Retention: zero` | [`backend/app/ai/llm_gateway.py`](../backend/app/ai/llm_gateway.py) |
| **Public Web Fetcher (`public_web_robots`)** | Outbound | HTTP/HTTPS GET + `/robots.txt` `RobotFileParser` | [`backend/app/mcp_servers/lead_ingestion.py`](../backend/app/mcp_servers/lead_ingestion.py) |
| **Redis Semantic Cache** | Internal/External | TCP (`redis://`) | [`backend/app/ai/llm_gateway.py`](../backend/app/ai/llm_gateway.py) |

---

### 2. Inbound External Integration Contract (CRM / ATS / n8n / Enrichment APIs)

#### 2.1 Authentication Request
```http
POST /api/v1/auth/login
Content-Type: application/json

{
  "email": "recruiter@sg-talent.local",
  "password": "AntigravityDemo#2026"
}
```
Response returns `access_token` (JWT) and `user.permitted_categories[]`.

#### 2.2 Batch Discovery & Ingestion (`POST /api/v1/records/discover`)
```http
POST /api/v1/records/discover
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "category_id": "<uuid>",
  "template_slug": "job_offerings",
  "country": "SG",
  "region": "APAC",
  "source_connector": "n8n_workflow",
  "source_url": "https://careers.example.sg/roles/security-architect",
  "records": [
    {
      "company": "Straits Cyber Pte Ltd",
      "hiring_manager": "Kelvin Chua",
      "job_role": "Lead Cloud Security Architect",
      "job_description": "Architect zero-trust AI governance.",
      "requirements": "Python, PostgreSQL, PDPA",
      "contact_details": {
        "email": "kelvin.chua@straitscyber.sg",
        "phone": "+65 9112 3344",
        "linkedin_url": "https://linkedin.com/in/kelvinchua-sg"
      }
    }
  ]
}
```
- **Error Responses:** `401` (invalid/revoked JWT), `403` (missing `can_run_discovery` on `category_id`, or `robots.txt`/authwall block), `400` (JSON Schema validation error).

#### 2.3 Authorized CSV / Sales Navigator Helper (`LeadIngestionMCP`)
`LeadIngestionMCP.parse_csv_payload(csv_text)` automatically maps `email`, `phone`, `linkedin_url` columns into nested `contact_details` and splits comma-separated `skills` into an array.

---

### 3. Outbound n8n Webhook Contract (`N8N_DISPATCH_WEBHOOK_URL`)

Triggered **exclusively** after an authorized `APPROVER` approves a draft and `OutreachDispatcherMCP.dispatch` validates the cryptographic `approval_token`.

#### 3.1 Request Headers & Payload
```http
POST <N8N_DISPATCH_WEBHOOK_URL>
Content-Type: application/json
X-Antigravity-Signature: <hex(HMAC_SHA256(N8N_WEBHOOK_SECRET, canonical_json_bytes))>
```
```json
{
  "approval_token_jti": "t8K2...",
  "approved_by": "3f9a...",
  "body": "Hello Kelvin Chua,\n...\n\n---\nPDPA Notice (Singapore): ...",
  "category_id": "a1b2...",
  "channel": "email",
  "compliance_footer": "PDPA Notice (Singapore): ...",
  "draft_id": "9c4d...",
  "jurisdiction": "SG-PDPA",
  "linkedin_message": "Hi Kelvin Chua, ...",
  "recipient_email": "kelvin.chua@straitscyber.sg",
  "record_id": "7e8f...",
  "subject": "Lead Cloud Security Architect — Partnership & Intelligence Brief",
  "template_slug": "job_offerings",
  "tenant_id": "1122..."
}
```
#### 3.2 Verifying `X-Antigravity-Signature` in External Receivers
Because the payload is serialized with `json.dumps(payload, sort_keys=True, separators=(",", ":"))`, receivers verify authenticity by computing HMAC-SHA256 over the raw UTF-8 request body using `N8N_WEBHOOK_SECRET`.

---

### 4. MCP Python SDK External Tool Interface (`FastMCP`)
Run standalone via `python -m app.mcp_servers.server_runner`. Every tool requires `context_json` containing `{tenant_id, user_id, actor_role, permitted_category_ids, signature}` signed with `MCP_CONTEXT_HMAC_SECRET`:
- `mcp_lead_ingestion_batch(context_json, category_id, source_connector, records_json, source_url="")`
- `mcp_compliance_guard_classify(context_json, country, region)`
- `mcp_rag_retriever_search(context_json, query, category_id="", top_k=5)`
- `mcp_outreach_dispatcher_send(context_json, draft_id, approval_token)`

---

### 5. Free-Tier External APIs for LinkedIn & B2B Profile Extraction (Built-In)

Because direct scraping behind LinkedIn login walls/CAPTCHAs is strictly prohibited, the platform includes **three built-in free-tier enrichment connectors** inside [`LeadIngestionMCP`](../backend/app/mcp_servers/lead_ingestion.py) (`POST /api/v1/records/discover`):

| Provider | Free Tier Quota | Best Use Case | Connector Name | Env Key |
| :--- | :--- | :--- | :--- | :--- |
| **Apollo.io** | Free plan (~75 credits/mo; basic API access) | Criteria-based B2B/LinkedIn people search (`keywords`, `titles`, `location`) | `apollo_free_api` | `APOLLO_API_KEY` |
| **People Data Labs (PDL)** | **100 free credits/mo** (full API; contact fields obfuscated on free tier) | Enriching a `linkedin_url`, `email`, or `(name + company)` to structured profile JSON | `pdl_free_api` | `PDL_API_KEY` |
| **Hunter.io** | **50 free requests/mo** | Domain-based corporate email & LinkedIn handle discovery (`domain`) | `hunter_free_api` | `HUNTER_API_KEY` |
| **Coresignal** *(trial)* | 7-day trial (2,000 credits, no permanent free tier) | Job openings & headcount hiring triggers (add via custom `httpx` adapter) | Custom | Custom |

#### 5.1 Example: Enrich via People Data Labs Free Tier (`pdl_free_api`)
```http
POST /api/v1/records/discover
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "category_id": "<your-category-uuid>",
  "template_slug": "candidates",
  "country": "SG",
  "region": "APAC",
  "source_connector": "pdl_free_api",
  "criteria": {
    "linkedin_url": "https://www.linkedin.com/in/example-profile"
  }
}
```

#### 5.2 Example: Criteria Search via Apollo Free Tier (`apollo_free_api`)
```http
POST /api/v1/records/discover
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "category_id": "<your-category-uuid>",
  "template_slug": "sales_professionals",
  "country": "SG",
  "region": "APAC",
  "source_connector": "apollo_free_api",
  "criteria": {
    "keywords": "Enterprise SaaS",
    "titles": ["VP of Sales", "Head of Partnerships"],
    "location": "Singapore",
    "limit": 5
  }
}
```

#### 5.3 Example: Domain Discovery via Hunter.io Free Tier (`hunter_free_api`)
```http
POST /api/v1/records/discover
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "category_id": "<your-category-uuid>",
  "template_slug": "sales_professionals",
  "country": "SG",
  "region": "APAC",
  "source_connector": "hunter_free_api",
  "criteria": {
    "domain": "stripe.com",
    "limit": 5
  }
}
```

#### 5.4 Super Admin External API Selection, Token Storage & Monthly Reset (`FREE` → `PAID`)
- **Super Admin UI & APIs (Zero-Restart Dynamic Configuration):**
  - Log in as `superuser@antigravity.local` and open **Admin Governance** (`/admin`) → **Super Admin — External API & Token Registry**.
  - `GET /api/v1/governance/external-apis` (`SUPERUSER`): lists all configured connectors (`pdl_free_api`, `apollo_free_api`, `hunter_free_api`, or custom) with masked token previews (`api_key_masked`), `subscription_tier`, `monthly_token_limit`, `is_enabled`, `is_default`, and `notes`.
  - `PUT /api/v1/governance/external-apis/{connector}` (`SUPERUSER`): enables/disables a connector, marks it default (`default_external_api`), sets `subscription_tier` (`FREE`/`PAID`) and `monthly_token_limit` (`0` = unlimited), and stores `api_token` encrypted at rest with AES-256-GCM (`MASTER_KEK_B64`). Logs `SUPERUSER_EXTERNAL_API_CONFIGURED`.
  - `POST /api/v1/governance/external-apis/{connector}/validate` (`SUPERUSER`): validates either the saved token or an unsaved `api_token` against the vendor's non-destructive endpoint (`Hunter /v2/account`, `Apollo /v1/auth/health`, `PDL 404 probe` reading `X-TotalLimit-Remaining`) and returns `valid`, `vendor_plan`, `vendor_credits_remaining`, `vendor_credits_used`, and `vendor_reset_date`. Logs `SUPERUSER_EXTERNAL_API_VALIDATED`.
  - `GET /api/v1/governance/external-apis/available` (any authenticated user): lists currently enabled external APIs without exposing tokens so users can pick one in **Entity Explorer** (`/explorer`).
- **Automatic Monthly Reset:** Usage is tracked per `(tenant_id, connector, period_ym)` in `external_api_quota_usage` ([`enrichment_quota.py`](../backend/app/mcp_servers/enrichment_quota.py)). On the 1st of each UTC month (`YYYY-MM` rollover), a fresh `0`-usage counter begins automatically.
- **Inspecting & Testing Reset:**
  - `GET /api/v1/governance/enrichment-quotas` — returns `credits_used`, `monthly_limit`, `remaining_credits`, `tier`, and `next_reset_utc` for active connectors.
  - `POST /api/v1/governance/enrichment-quotas/reset` (`CLIENT_ADMIN`) — resets current-month counters during testing and logs `EXTERNAL_API_QUOTA_RESET`.

### 6. Adding Additional 3rd-Party Vendor Adapters
- **New Lead / Enrichment API (e.g., Coresignal, Greenhouse ATS):** Add a `source_connector` branch inside `LeadIngestionMCP.ingest_batch` in [`lead_ingestion.py`](../backend/app/mcp_servers/lead_ingestion.py) using `httpx.AsyncClient` and `_normalize_enriched_person(...)`.
- **Singapore PDPA DNC Registry API:** Add an `httpx` screening call inside `ComplianceGuardMCP.evaluate_record` in [`compliance_guard.py`](../backend/app/mcp_servers/compliance_guard.py) when `jurisdiction == "SG-PDPA"` and `phone` is present.

---

## Part II — Dynamic Configuration Guide

The platform separates **Deployment/Infrastructure Configuration** (`.env` / `Settings`) from **Zero-Restart Runtime Business Configuration** (via Governance APIs & UI).

### 1. Environment & Infrastructure Configuration ([`backend/app/config.py`](../backend/app/config.py))

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `postgresql+asyncpg://postgres:postgres@localhost:5432/intel_outreach` | PostgreSQL 16+pgvector or `sqlite+aiosqlite:///./local_dev.db` |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis semantic cache backend (falls back to in-memory cache if unreachable) |
| `JWT_SECRET_KEY` | `dev-jwt-secret...` | Signing key for user session JWTs (`HS256`) |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `120` | Session JWT lifetime |
| `MASTER_KEK_B64` | Base64 32-byte key | Master Key Encryption Key wrapping per-tenant AES-256 DEKs |
| `MCP_CONTEXT_HMAC_SECRET` | `dev-mcp-hmac...` | Signs `SignedMCPContext` propagated to all 5 MCP servers |
| `HITL_APPROVAL_HMAC_SECRET` | `dev-hitl-approval...` | Signs 15-minute `approval_token`s for `mcp-outreach-dispatcher` |
| `LLM_FRONTIER_MODEL` | `gpt-4o-mini` | Model routed for `compliance` & `reasoning` tasks |
| `LLM_FAST_MODEL` | `ollama/llama3.2` | Model routed for `extraction`, `classification`, & `drafting` |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Local Ollama endpoint for zero-data-retention inference |
| `OPENAI_API_KEY` | `""` | API key for OpenAI/LiteLLM remote calls (offline deterministic fallback used if empty) |
| `ZERO_DATA_RETENTION_MODE` | `true` | Attaches `X-Data-Retention: zero` header to LLM requests |
| `CORS_ORIGINS` | `http://localhost:3000,...,http://localhost:3555,...` | Comma-separated allowed frontend origins |
| `N8N_DISPATCH_WEBHOOK_URL` | `""` | Enables signed outbound n8n dispatch when set |
| `N8N_WEBHOOK_SECRET` | `dev-n8n-webhook...` | HMAC-SHA256 secret for `X-Antigravity-Signature` |
| `APOLLO_API_KEY` / `PDL_API_KEY` / `HUNTER_API_KEY` | `""` | Free-tier external B2B/LinkedIn enrichment API keys for `LeadIngestionMCP` |
| `ENRICHMENT_SUBSCRIPTION_TIER` | `FREE` | `FREE` (enforces monthly reset caps) or `PAID` (switches to paid tier / unlimited) |
| `PDL_MONTHLY_FREE_LIMIT` / `APOLLO_MONTHLY_FREE_LIMIT` / `HUNTER_MONTHLY_FREE_LIMIT` | `100` / `75` / `50` | Monthly per-tenant credit caps in `FREE` mode (resets automatically every UTC month `YYYY-MM`) |
| `ENRICHMENT_PAID_MONTHLY_LIMIT` | `0` | Monthly cap in `PAID` mode (`0` = unlimited / vendor-billed) |
| `RESEND_API_KEY` / `SMTP_HOST` / `SMTP_PORT` / `SMTP_SENDER` / `SMTP_USERNAME` / `SMTP_PASSWORD` / `SMTP_USE_TLS` / `SMTP_USE_SSL` | `""` / `587` | Direct email dispatch providers (supports HostGator cPanel SMTP, Gmail App Password SMTP, or Resend) |
| `NEXT_PUBLIC_API_URL` | `http://127.0.0.1:8555/api/v1` | Frontend build/runtime API base URL (`frontend/.env.local`) |

---

### 2. Runtime Dynamic Configuration (No Restart Required)

#### 2.1 Dynamic Categories (`POST/PATCH /api/v1/governance/categories`)
Client Admins create, rename, change `default_jurisdiction` (`SG-PDPA`, `EU-GDPR`, `GLOBAL`), or deactivate (`is_active: false`) categories via `/admin` or API.

#### 2.2 Dynamic User Groups & Permission Matrix (`PUT /api/v1/governance/permissions`)
Permissions are resolved dynamically on every request in `get_current_actor()` as the union across all groups a user belongs to. Toggling any of the 8 flags (`can_view_records`, `can_run_discovery`, `can_draft_outreach`, `can_approve_outreach`, `can_unmask_pii`, `can_manage_category_kb`, `can_export_csv`, `can_delete_records`) immediately changes UI actions, FastAPI route access, MCP `SignedMCPContext`, and Hybrid RAG visibility.

#### 2.3 Dynamic Entity Templates (`POST /api/v1/governance/templates`)
Register new entity types at runtime without database migrations or code edits:
```json
{
  "slug": "partner_resellers",
  "display_name": "Partner Resellers",
  "description": "Channel resellers across APAC/EU",
  "category_id": null,
  "is_shared_readonly": false,
  "json_schema": {
    "type": "object",
    "required": ["company", "partner_tier", "contact_person", "country", "region"],
    "properties": {
      "company": {"type": "string", "title": "Company"},
      "partner_tier": {"type": "string", "title": "Partner Tier"},
      "contact_person": {"type": "string", "title": "Contact Person"},
      "country": {"type": "string", "title": "Country"},
      "region": {"type": "string", "title": "Region"},
      "contact_details": {
        "type": "object",
        "properties": {
          "email": {"type": "string", "format": "email"},
          "phone": {"type": "string"},
          "linkedin_url": {"type": "string"}
        }
      }
    }
  },
  "pii_field_paths": ["contact_person", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"],
  "default_outreach_prompt_template": "Draft a channel partner note to {{PERSON_1}} at {{company}} ({{partner_tier}})."
}
```
- `DynamicRecordForm` in the UI automatically renders fields from `json_schema`.
- `split_and_tokenize_record` automatically isolates every dotted path listed in `pii_field_paths` into the encrypted PII Vault and scrubs them before LLM calls.

#### 2.4 Dynamic Hybrid RAG Playbooks & Compliance Rules
- **Category Playbooks (`POST /api/v1/rag/documents`):** Teams with `can_manage_category_kb` dynamically upload ICP briefs and messaging playbooks scoped to a single `category_id`.
- **Suppression / DNC List (`POST /api/v1/governance/suppression`):** Client Admins add hashed opt-out identifiers (`email`, `phone`, `linkedin`) that immediately block drafting and pre-send dispatch.
- **GDPR LIA Assessments (`POST /api/v1/governance/lia`):** Client Admins dynamically configure active Legitimate Interest Assessments and `retention_days` (1–730 days) per `category_id`.
- **Email Dispatch Provider Registry & Live SMTP Testing (`GET/PUT /api/v1/governance/email-configs`, `POST /api/v1/governance/email-configs/{provider_preset}/test`):** `SUPERUSER` and `CLIENT_ADMIN` can dynamically switch at runtime without restarting between:
  - `local_sandbox`: Safe in-DB local audit queue (`local-sandbox-queue`) for testing without sending real emails (or `.env` fallback if configured).
  - `thenewgeninfotech`: HostGator / cPanel SSL SMTP (`mail.thenewgeninfotech.com`, port `465`, `smtp_use_ssl: true`, `consulting@thenewgeninfotech.com`).
  - `gmail`: Gmail STARTTLS SMTP (`smtp.gmail.com`, port `587`, `smtp_use_tls: true`, 16-char Google App Password).
  - `custom_smtp` / `resend`: Custom authenticated SMTP or Resend HTTP API.
  - Passwords and API keys are encrypted at rest with AES-256-GCM (`MASTER_KEK_B64`), never returned in plaintext, and tested live via SMTP `noop()` / `send_message()` or Resend API check.
