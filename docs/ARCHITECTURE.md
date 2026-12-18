# Platform Architecture — Phase 1 Deliverable

## 1. System Architecture Diagram (Mermaid)

```mermaid
flowchart TB
    subgraph Client["Next.js 15 UI (App Router + Tailwind + shadcn/ui)"]
        AuthUI["Login / Logout & Session Context"]
        AdminUI["Admin Governance Console<br/>(Categories, Schemas, Groups, Matrix)"]
        WorkspaceUI["Category-Scoped Workspace<br/>(Switcher, Entity Explorer, Campaign Builder)"]
        HITLUI["HITL Approval Queue & Audit Explorer"]
    end

    subgraph API["FastAPI Security & Orchestration Layer (Python 3.12)"]
        AuthGW["JWT Auth + Logout Revocation + Break-Glass"]
        RBAC["RBAC + Category-Group Guard (403 + Audit on Violation)"]
        VaultSvc["PII Vault Service (AES-256-GCM Per-Tenant DEKs)"]
        AuditSvc["Immutable Hash-Chained Audit Logger (UUIDv7 + SHA-256)"]
        LangGraph["LangGraph StateGraph<br/>Supervisor -> Discovery -> Match -> Compliance -> Draft -> INTERRUPT_BEFORE_SEND"]
    end

    subgraph Gateway["Multi-LLM & Hybrid RAG Layer"]
        LLM["Multi-LLM Gateway (LiteLLM / OpenAI / Ollama ZDR)<br/>+ PII Tokenizer + Circuit Breaker + Metering"]
        RAG["Hybrid RAG Engine<br/>pgvector Dense + BM25 Lexical + Reranker"]
    end

    subgraph MCP["5 Signed-Context MCP Servers (MCP Python SDK)"]
        M1["mcp-lead-ingestion<br/>(Authorized APIs, CSV/JSON, robots.txt)"]
        M2["mcp-schema-extractor<br/>(JSON Schema + Vault Routing + Dedup)"]
        M3["mcp-compliance-guard<br/>(SG-PDPA / EU-GDPR / DNC / LIA)"]
        M4["mcp-rag-retriever<br/>(Category + Global KB Search)"]
        M5["mcp-outreach-dispatcher<br/>(Requires Signed HITL approval_token)"]
    end

    subgraph Data["Storage & Persistence"]
        PG[("PostgreSQL 16 + pgvector + RLS<br/>Categories, Groups, Vault, Audit Chain, KB")]
        Redis[("Redis 7<br/>Semantic Cache, Revoked JWTs, Queues")]
    end

    Client -->|HTTPS + Bearer JWT| AuthGW
    AuthGW --> RBAC
    RBAC --> LangGraph
    RBAC --> VaultSvc
    RBAC --> AuditSvc
    LangGraph --> M1 & M2 & M3 & M4 & M5
    LangGraph --> LLM
    M1 & M2 & M3 & M4 & M5 -->|Signed Context Headers| RBAC
    M4 --> RAG
    LLM --> Redis
    RAG --> PG
    VaultSvc --> PG
    AuditSvc --> PG
```

## 2. ASCII Data & Trust Boundary Flow

```text
+-----------------------------------------------------------------------------------+
| 1. AUTH & RBAC+GBAC BOUNDARY                                                      |
| User -> JWT (jti, role, tenant_id) -> FastAPI Dependency                          |
|   Resolves permitted_category_ids for action (e.g. can_draft_outreach)            |
|   Unauthorized category_id -> 403 Forbidden + AuditEvent(SECURITY_ACCESS_DENIED)  |
+-----------------------------------------+-----------------------------------------+
                                          | Signed MCP Context (HMAC-SHA256)
                                          v
+-----------------------------------------------------------------------------------+
| 2. INGESTION, SCHEMA EXTRACTION & PII VAULT SEPARATION                            |
| mcp-lead-ingestion -> mcp-schema-extractor                                        |
|   Non-PII fields -> extracted_records.structured_data (JSONB)                     |
|   PII paths      -> contacts_pii_vault (AES-256-GCM encrypted with Tenant DEK)    |
+-----------------------------------------+-----------------------------------------+
                                          | Tokenized Placeholders Only
                                          v
+-----------------------------------------------------------------------------------+
| 3. HYBRID RAG & PII-TOKENIZED LLM GATEWAY                                         |
| {{PERSON_1}}, {{EMAIL_1}}, {{PHONE_1}}, {{LINKEDIN_1}}                            |
|   mcp-rag-retriever (tenant_id + category_id filter + global compliance_kb)       |
|   mcp-compliance-guard (SG-PDPA BCI/DNC, EU-GDPR LIA/Art.14/TTL)                  |
|   Multi-LLM Gateway -> Draft Email & LinkedIn message (never sees raw PII)        |
+-----------------------------------------+-----------------------------------------+
                                          | Checkpointed State
                                          v
+-----------------------------------------------------------------------------------+
| 4. MANDATORY HITL CHECKPOINT & CRYPTOGRAPHIC DISPATCH GATE                        |
| LangGraph halts at INTERRUPT_BEFORE_SEND (status = PENDING_APPROVAL)              |
|   Approver (holds can_approve_outreach on category_id) reviews & approves         |
|   Mints short-lived HMAC-signed approval_token bound to (draft_id, category_id)   |
|   mcp-outreach-dispatcher verifies approval_token -> re-hydrates PII -> sends     |
+-----------------------------------------------------------------------------------+
```

## 3. Two-Tier Authorization Matrix (RBAC + GBAC)

| Role | Tenant Scope | Category-Group Enforcement | PII Access |
| :--- | :--- | :--- | :--- |
| `SUPERUSER` | Global / Cross-tenant metadata | Manages tenants, global built-in templates, global compliance KB, MCP registry | **Blocked** from tenant PII unless an active, audited `break_glass_session` exists |
| `CLIENT_ADMIN` | Own `tenant_id` | Full admin over Categories, Custom Templates, Groups, Permission Matrix, DNC/Suppression, Audit Export | Subject to explicit group permission or admin audit logging |
| `APPROVER` | Own `tenant_id` | Strictly scoped to `category_id IN user_permitted_categories(action)` | Only if group holds `can_unmask_pii` on that `category_id` |
| `USER` | Own `tenant_id` | Strictly scoped to `category_id IN user_permitted_categories(action)` | Masked by default; unmask requires `can_unmask_pii` + audit log |

### Granular `category_group_permissions` Flags
1. `can_view_records` — Read masked records in the category
2. `can_run_discovery` — Launch ingestion/extraction jobs into the category
3. `can_draft_outreach` — Trigger Hybrid RAG + LLM drafting for the category
4. `can_approve_outreach` — Act as HITL approver and mint signed `approval_token`s
5. `can_unmask_pii` — Decrypt `contacts_pii_vault` fields for the category (logged)
6. `can_manage_category_kb` — Upload/edit RAG playbooks scoped to the category
7. `can_export_csv` — Export category records (masked unless also permitted to unmask)
8. `can_delete_records` — Trigger soft-delete or GDPR crypto-shredding erasure
