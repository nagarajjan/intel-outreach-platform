# Detailed Technical Document
**Platform:** Antigravity Multi-Tenant Compliance-First Intelligence & Outreach Automation Platform  
**Version:** 1.0.0  

---

## 1. Technology Stack & Repository Layout

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Frontend** | Next.js 15 (App Router, TypeScript), Tailwind CSS, Lucide Icons | Multi-tenant governance console, category-scoped workspace, HITL approval queue, audit explorer |
| **Backend API** | Python 3.12+, FastAPI, Uvicorn, Pydantic v2, async SQLAlchemy 2.x | REST endpoints (`/api/v1`), RBAC+GBAC guards, cryptographic helpers, LangGraph runner |
| **Orchestration** | LangGraph (`StateGraph`, `MemorySaver` checkpointer) | Deterministic 5-node stateful workflow halting at `interrupt_before=["dispatch_node"]` |
| **LLM Gateway** | LiteLLM + OpenAI-compatible + Ollama (ZDR mode) | Task-based model routing, schema-driven PII tokenization, Redis semantic cache, circuit breaker |
| **Hybrid RAG** | PostgreSQL 16 + `pgvector` (`vector(384)`) + `tsvector` GIN + Python BM25/RRF | Dense cosine + BM25 lexical + phrase/RRF reranking with RLS category containment |
| **MCP Layer** | MCP Python SDK (`FastMCP`) + HMAC-SHA256 `SignedMCPContext` | Five category-scoped MCP servers (`server_runner.py` & direct async modules) |
| **Security & Crypto** | `cryptography` (`AESGCM`), `PyJWT` (`HS256`), PBKDF2-HMAC-SHA256 | Envelope encryption (KEK → per-tenant DEK), JWT revocation, HITL `approval_token`, SHA-256 audit chain |
| **Data & Cache** | PostgreSQL 16 (`pgvector`), SQLite (`aiosqlite` dev mode), Redis 7 | Relational metadata, PII vault, vector chunks, semantic cache |

```text
intel-outreach-platform/
├── db/init/
│   ├── 001_schema.sql               # PostgreSQL 16 + pgvector + RLS + audit_logs triggers
│   └── 002_seed_templates.sql       # 4 baseline built-in Entity Templates
├── backend/
│   ├── app/
│   │   ├── config.py                # Pydantic BaseSettings (.env)
│   │   ├── database.py              # Async SQLAlchemy engine + PostgreSQL RLS GUC injector
│   │   ├── main.py                  # FastAPI lifespan, CORS, router mounting
│   │   ├── models/tables.py         # Portable ORM models (PostgreSQL + SQLite compatible)
│   │   ├── schemas/                 # Pydantic v2 request/response contracts
│   │   ├── security/                # auth.py, rbac_gbac.py, vault.py, audit.py
│   │   ├── ai/                      # pii_tokenizer.py, llm_gateway.py, hybrid_rag.py, langgraph_pipeline.py
│   │   ├── mcp_servers/             # context.py + 5 MCP servers + server_runner.py
│   │   └── api/                     # auth, governance, records, outreach, rag, audit routers
│   ├── seeds/seed_data.py           # Idempotent multi-tenant seeder
│   └── tests/                       # Pytest async integration suite (9 tests)
├── frontend/src/
│   ├── lib/api.ts                   # Fetch wrapper + bearer token management
│   ├── components/                  # AuthProvider, AppShell, DynamicRecordForm, UI primitives
│   └── app/                         # login, page(/), explorer, campaigns, approvals, admin, audit
├── integrations/n8n/                # Ready-to-import inbound & outbound n8n workflows
├── docs/                            # Technical, Installation, User Manual, Functional & Interface docs
└── docker-compose.yml               # postgres, redis, api, worker, mcp-servers, web, ollama, n8n
```

---

## 2. Database Architecture & Row-Level Security (PostgreSQL 16 + pgvector)

Defined in [`db/init/001_schema.sql`](../db/init/001_schema.sql) and mirrored in [`backend/app/models/tables.py`](../backend/app/models/tables.py):

### 2.1 Core Tables
- **Tenancy & Crypto Keys:** `tenants`, `tenant_keys` (`encrypted_dek_b64`, `key_version`).
- **Identity & Sessions:** `users` (`workspace_role`: `SUPERUSER`, `CLIENT_ADMIN`, `APPROVER`, `USER`), `revoked_tokens` (JWT `jti` blacklist for logout), `break_glass_sessions` (time-bounded superuser access).
- **RBAC + GBAC:** `categories`, `user_groups`, `user_group_members`, `category_group_permissions` (8 granular boolean flags per `(category_id, group_id)`).
- **Dynamic Schemas & Records:** `entity_templates` (`json_schema`, `pii_field_paths`, `default_outreach_prompt_template`, `is_shared_readonly`), `contacts_pii_vault`, `extracted_records`.
- **Compliance Governance:** `suppression_list` (SHA-256 hashed channel identifiers), `lia_assessments` (GDPR Art. 6 Legitimate Interest Assessments per category).
- **Hybrid RAG:** `kb_documents`, `kb_chunks` (`embedding vector(384)`, `content_tsv tsvector GENERATED ALWAYS`).
- **Orchestration & Metering:** `outreach_drafts` (`status`: `PENDING_APPROVAL`, `APPROVED`, `REJECTED`, `DISPATCHED`, `FAILED`, `BLOCKED`), `llm_usage_ledger`.
- **External Enrichment & Quotas:** `external_api_configs` (`encrypted_api_key_b64` wrapped by `MASTER_KEK_B64`, `subscription_tier`, `monthly_token_limit`, `is_enabled`, `is_default`), `external_api_quota_usage` (`period_ym` UTC `YYYY-MM` automatic monthly reset).
- **Immutable Audit Chain:** `audit_logs` (`seq_id`, `event_id` UUIDv7, `payload_hash`, `previous_event_hash`).

### 2.2 PostgreSQL Row-Level Security (RLS)
`apply_rls_context()` in [`backend/app/database.py`](../backend/app/database.py) sets transaction-local PostgreSQL GUCs (`app.tenant_id`, `app.permitted_categories`, `app.bypass_rls`) after authenticating the user:
- `extracted_records_isolation_policy`: allows rows only where `tenant_id = current_setting('app.tenant_id')` AND `category_id` is in `app.permitted_categories`.
- `kb_chunks_isolation_policy`: allows `GLOBAL_COMPLIANCE` chunks (read-only) plus `CATEGORY_PLAYBOOK` / `ENTITY_INDEX` chunks matching `app.tenant_id` and `app.permitted_categories`.

---

## 3. Cryptography, Security & Immutable Audit Chain

### 3.1 Authentication & Logout Revocation ([`backend/app/security/auth.py`](../backend/app/security/auth.py))
- **Passwords:** PBKDF2-HMAC-SHA256 with 200,000 iterations and a 16-byte random salt (`hash_password`, `verify_password`).
- **Session JWT:** HS256 JWT containing `sub` (`user_id`), `tenant_id`, `role`, `email`, `jti`, `iat`, `exp`. Sent as `Authorization: Bearer` header and HttpOnly `access_token` cookie.
- **Logout (`POST /api/v1/auth/logout`):** Persists the token's `jti` into `revoked_tokens`, clears the cookie, and emits `AUTH_LOGOUT`. Every request checks `revoked_tokens` in `get_current_actor`.

### 3.2 Envelope Encryption for PII Vault ([`backend/app/security/vault.py`](../backend/app/security/vault.py))
- **Master KEK → Tenant DEK:** Each tenant gets a dedicated 256-bit AES-GCM Data Encryption Key (DEK) stored wrapped by `MASTER_KEK_B64` (`tenant_keys.encrypted_dek_b64`, AAD=`b"tenant-dek-v1"`).
- **Record Encryption:** PII extracted from `pii_field_paths` is encrypted with the tenant's DEK using a fresh 96-bit random nonce and AAD=`"{tenant_id}:{category_id}"`.
- **Deduplication Without Plaintext:** `pii_hash_sha256` stores a SHA-256 digest of normalized lowercase PII so `SchemaExtractorMCP` deduplicates within `(tenant_id, category_id)` without querying plaintext.
- **Masking & Unmasking:** Default API responses run `mask_pii_dict` (`a***@domain.com`, `+65****67`, `https://linkedin.com/in/[REDACTED]`). Unmasking requires `enforce_unmask_eligibility` (`can_unmask_pii` on the category, or active `BreakGlassSession` for `SUPERUSER`) and writes `PII_UNMASKED` to `audit_logs`.
- **GDPR Crypto-Shredding (`DELETE /api/v1/records/{id}/erase`):** `crypto_shred_record_pii` overwrites `ciphertext_b64` and `nonce_b64` with `"[CRYPTO_SHREDDED]"`, sets `is_erased=TRUE`, marks `extracted_records.compliance_status='ERASED'`, and appends `GDPR_CRYPTO_SHRED_ERASURE`.

### 3.3 Tamper-Evident Hash-Chained Audit Logs ([`backend/app/security/audit.py`](../backend/app/security/audit.py))
- **Database Guard:** PostgreSQL triggers `trg_audit_logs_no_update` and `trg_audit_logs_no_delete` invoke `prevent_audit_log_mutation()`, raising an exception on any `UPDATE` or `DELETE`.
- **Event ID:** Time-ordered RFC 9562 UUIDv7 (`generate_uuidv7()`).
- **Hash Chain:** Each row computes `payload_hash = SHA256(canonical_fields + previous_event_hash)` where `previous_event_hash` equals the preceding row's `payload_hash` (genesis `"0" * 64`).
- **Verification (`GET /api/v1/audit/verify`):** `verify_audit_chain` walks all rows in ascending `seq_id` order and reports any chain break or payload tampering.

---

## 4. Four Decoupled AI & MCP Infrastructure Layers

### 4.1 Multi-LLM Gateway & PII Tokenization Middleware
- **PII Tokenization ([`pii_tokenizer.py`](../backend/app/ai/pii_tokenizer.py)):**
  - `split_and_tokenize_record` isolates fields defined in `EntityTemplate.pii_field_paths` into `pii_data` and assigns ephemeral tokens (`{{PERSON_1}}`, `{{EMAIL_1}}`, `{{PHONE_1}}`, `{{LINKEDIN_1}}`).
  - `scrub_text_with_tokens` runs before every LLM call to replace known raw strings plus regex sweeps for residual emails, phone numbers, and LinkedIn URLs.
  - `rehydrate_text` restores tokens **only** inside authorized UI views (`can_unmask_pii`) or inside `OutreachDispatcherMCP` after cryptographic HITL approval.
- **Task Routing & Resilience ([`llm_gateway.py`](../backend/app/ai/llm_gateway.py)):**
  - `compliance` / `reasoning` → `LLM_FRONTIER_MODEL`; `extraction` / `classification` / `drafting` → `LLM_FAST_MODEL` (default `ollama/llama3.2` with `X-Data-Retention: zero` header when `ZERO_DATA_RETENTION_MODE=true`).
  - Enforces Pydantic `response_model` validation, Redis/in-memory prompt caching, a sliding-window `CircuitBreaker` (3 failures → 60s open), deterministic local fallback, and cost/token logging in `llm_usage_ledger`.

### 4.2 Hybrid RAG Knowledge Engine ([`hybrid_rag.py`](../backend/app/ai/hybrid_rag.py))
- **Embeddings:** Deterministic 384-dimensional unit-normalized feature-hashing vector combining unigrams, bigrams, and character trigrams (`compute_embedding`), compatible with PostgreSQL `vector(384)` HNSW index and SQLite JSON storage.
- **Two-Stage Retrieval (`hybrid_search`):**
  1. Filters strictly to `namespace='GLOBAL_COMPLIANCE'` OR (`tenant_id` match AND `category_id IN permitted_category_ids` AND `namespace IN ('CATEGORY_PLAYBOOK', 'ENTITY_INDEX')`).
  2. Scores candidates via dense cosine similarity, BM25 (`k1=1.5, b=0.75`), and exact-phrase boost: `rerank = 0.55 * dense + 0.45 * bm25_norm + phrase_boost`.

### 4.3 Five Signed-Context MCP Servers ([`backend/app/mcp_servers/`](../backend/app/mcp_servers/))
Every MCP call carries a `SignedMCPContext` signed with HMAC-SHA256 (`MCP_CONTEXT_HMAC_SECRET`) over `{tenant_id, user_id, actor_role, permitted_category_ids}`:
1. **`mcp-lead-ingestion` (`LeadIngestionMCP`):** Normalizes batch JSON/CSV/Sales Navigator exports; built-in free-tier enrichment adapters (`apollo_free_api`, `pdl_free_api`, `hunter_free_api`); optional `public_web_robots` adapter verifies `/robots.txt` (`RobotFileParser`) and aborts on HTTP `401`/`403` or wall indicators (`captcha`, `cf-turnstile`, `g-recaptcha`, `hcaptcha`, `authwall`, `sign in to continue`).
2. **`mcp-schema-extractor` (`SchemaExtractorMCP`):** Validates payloads against `EntityTemplate.json_schema`, encrypts PII into `contacts_pii_vault`, deduplicates via `pii_hash_sha256`, indexes non-PII summaries into `ENTITY_INDEX`, and writes `MCP_SCHEMA_EXTRACTOR_STORED`.
3. **`mcp-compliance-guard` (`ComplianceGuardMCP`):** Classifies `SG-PDPA`, `EU-GDPR`, or `GLOBAL`; checks `suppression_list`; validates SG Business Contact Information vs. personal data and EU `LIAAssessment` / Art. 14 provenance; generates mandatory regional opt-out footers.
4. **`mcp-rag-retriever` (`RagRetrieverMCP`):** Enforces category scope on `hybrid_search` and logs `MCP_RAG_RETRIEVER_QUERY`.
5. **`mcp-outreach-dispatcher` (`OutreachDispatcherMCP`):** Verifies `approval_token` (HS256 JWT bound to `draft_id`, `tenant_id`, `category_id`, `approver_user_id`), performs a final pre-send suppression check, re-hydrates PII, and delivers via `n8n-webhook` (with `X-Antigravity-Signature`), `resend`, `smtp`, or `local-sandbox-queue`.
- **MCP Setup & Entrypoint:** [`server_runner.py`](../backend/app/mcp_servers/server_runner.py) instantiates `FastMCP("antigravity-intel-outreach-mcp")` and exposes `mcp_lead_ingestion_batch`, `mcp_compliance_guard_classify`, `mcp_rag_retriever_search`, and `mcp_outreach_dispatcher_send` (run via `python -m app.mcp_servers.server_runner` or Docker service `mcp-servers`).

### 4.4 Agentic AI Setup — LangGraph Orchestration ([`langgraph_pipeline.py`](../backend/app/ai/langgraph_pipeline.py))
- **Setup:** `run_langgraph_outreach_pipeline()` builds a `StateGraph(PipelineState)`, attaches `MemorySaver()` checkpointing (`thread_id`), and compiles with `interrupt_before=["dispatch_node"]`.
- **Graph Execution Flow:**
  `START` → `supervisor` → `discovery_extraction` → `context_matching` → `compliance_gatekeeper` → `outreach_drafting` → *[HITL Interrupt: `PENDING_APPROVAL`]* → `dispatch_node` → `END`.
- **LLM Connection:** `outreach_drafting` invokes `MultiLLMGateway.generate_structured()` (routed to `LLM_FAST_MODEL` / `ollama/llama3.2` or OpenAI if `OPENAI_API_KEY` is set, with zero-PII scrubbing and deterministic offline fallback when no remote LLM is reachable).

---

## 5. Backend REST API Reference (`/api/v1`)

| Router | Method & Path | Purpose | Required Role / Category Permission |
| :--- | :--- | :--- | :--- |
| **Auth** | `POST /auth/login` | Authenticate & issue JWT + cookie | Public |
| | `POST /auth/logout` | Revoke JWT `jti` & audit | Authenticated |
| | `GET /auth/me` | Resolve user profile & category permissions | Authenticated |
| | `POST /auth/break-glass` | Open audited tenant PII session | `SUPERUSER` |
| **Governance** | `GET /governance/tenants` | List accessible tenant(s) | Authenticated |
| | `GET /governance/users` | List tenant users | `CLIENT_ADMIN` / `SUPERUSER` |
| | `GET/POST/PATCH /governance/categories` | List / create / update categories | `GET`: Scoped; `POST/PATCH`: `CLIENT_ADMIN` |
| | `GET/POST /governance/groups` | List / create user groups | `CLIENT_ADMIN` |
| | `POST/DELETE /governance/groups/{id}/members` | Assign / remove group members | `CLIENT_ADMIN` |
| | `GET/PUT /governance/permissions` | Read / upsert Category×Group matrix | `CLIENT_ADMIN` |
| | `GET/POST /governance/templates` | List / register custom entity templates | `GET`: Authenticated; `POST`: `CLIENT_ADMIN`/`SUPERUSER` |
| | `GET/POST /governance/suppression` | List / add hashed DNC/opt-out entries | `GET`: Admin/Approver; `POST`: `CLIENT_ADMIN` |
| | `GET/POST /governance/lia` | List / log GDPR LIA assessments | `GET`: Scoped; `POST`: `CLIENT_ADMIN` |
| | `GET /governance/enrichment-quotas` | View monthly external API quota & reset time | Authenticated |
| | `POST /governance/enrichment-quotas/reset` | Reset current-month quota counters | `CLIENT_ADMIN` |
| | `GET/PUT /governance/external-apis` | List / configure external APIs & encrypted tokens | `SUPERUSER` |
| | `GET /governance/external-apis/available` | List enabled external APIs (non-secret) | Authenticated |
| | `GET/PUT /governance/email-configs` | List / save encrypted Email Dispatch presets (`local_sandbox`, `thenewgeninfotech`, `gmail`, `custom_smtp`, `resend`) | `SUPERUSER` / `CLIENT_ADMIN` |
| | `POST /governance/email-configs/{preset}/test` | Verify SMTP/API login and optionally send a test email | `SUPERUSER` / `CLIENT_ADMIN` |
| **Records** | `POST /records/discover` | Ingest, schema-extract, vault & screen batch | `can_run_discovery` |
| | `GET /records` | List masked records in permitted categories | `can_view_records` |
| | `POST /records/{id}/unmask` | Decrypt PII from vault (logged) | `can_unmask_pii` (or active break-glass) |
| | `DELETE /records/{id}/erase` | One-click GDPR crypto-shredding | `can_delete_records` |
| | `GET /records/export/csv` | Export masked CSV for category | `can_export_csv` |
| **Outreach** | `POST /outreach/campaigns/run` | Run 5-stage LangGraph pipeline to HITL gate | `can_draft_outreach` (+ `can_run_discovery` if inline) |
| | `GET /outreach/drafts` | List drafts (re-hydrated preview if `can_unmask_pii`) | `can_view_records` / `can_approve_outreach` |
| | `POST /outreach/drafts/{id}/decision` | Approve (mint `approval_token` & dispatch) or Reject | `can_approve_outreach` |
| **Hybrid RAG** | `POST /rag/documents` | Upload & embed KB doc | `can_manage_category_kb` (`SUPERUSER` for global) |
| | `GET /rag/documents` | List accessible KB docs | `can_view_records` |
| | `POST /rag/search` | Hybrid dense + BM25 + rerank search | `can_view_records` |
| **Audit** | `GET /audit/logs` | Query category/tenant-scoped audit events | Authenticated (scoped) |
| | `GET /audit/verify` | Verify SHA-256 hash chain integrity | Authenticated |
