# Antigravity Intelligence & Outreach Automation Platform

A multi-tenant, compliance-first Intelligence & Outreach Automation Platform featuring:
- **Hybrid Authorization (RBAC + GBAC):** Workspace roles combined with Category-Scoped Group Permissions (`can_view_records`, `can_run_discovery`, `can_draft_outreach`, `can_approve_outreach`, `can_unmask_pii`, `can_manage_category_kb`, `can_export_csv`, `can_delete_records`).
- **Dynamic Schema & Category Registry:** Pre-seeded with 4 baseline entity templates (*Job Offerings*, *Product & Service Offerings*, *Sales Professionals*, *Candidates*) plus Client Admin custom template & category creation.
- **Compliance & Envelope-Encrypted PII Vault:** AES-256-GCM per-tenant DEKs, masked-by-default API/UI, Singapore PDPA (BCI vs. personal data, DNC hook, opt-out) & EU/UK GDPR (LIA, Art. 14 provenance, retention TTL, one-click crypto-shredding erasure).
- **4-Layer AI & MCP Architecture:**
  1. **Multi-LLM Gateway:** LiteLLM / OpenAI-compatible + local Ollama zero-data-retention mode, schema-driven PII tokenization (`{{PERSON_1}}`, `{{EMAIL_1}}`, etc.), Pydantic output validation, token/cost metering, semantic cache, and circuit breakers.
  2. **Hybrid RAG (PostgreSQL + pgvector):** Dense vector similarity + BM25 lexical search + cross-encoder/RRF reranker with `tenant_id` + `category_id` RLS and read-only global `compliance_kb`.
  3. **5 MCP Servers (`mcp` SDK):** `mcp-lead-ingestion`, `mcp-schema-extractor`, `mcp-compliance-guard`, `mcp-rag-retriever`, `mcp-outreach-dispatcher`—all enforcing signed caller context (`tenant_id`, `user_id`, `permitted_category_ids`).
  4. **Checkpointed LangGraph Pipeline:** Supervisor -> Discovery -> Context & Matching -> Compliance Gatekeeper -> Outreach Drafting -> persistent `INTERRUPT_BEFORE_SEND` HITL gate.
- **Immutable Audit Logs:** Append-only PostgreSQL `audit_logs` with `UPDATE`/`DELETE` triggers, UUIDv7 event IDs, and SHA-256 hash chaining (`payload_hash`, `previous_event_hash`).
- **Next.js 15 Governance & Operations UI:** Login/Logout, Category-Scoped Workspace, Dynamic Entity Explorer, Campaign Builder, HITL Approval Queue, Admin Governance Console, and Immutable Audit/Erasure Explorer.

## Quick Start

### Option 1: One-Click Unified Windows Launcher (`run-platform.bat`)
Double-click `run-platform.bat` for an interactive menu (Docker, Docker+n8n, Local Dev, Tests, Stop, Reset), or pass an argument directly:
```powershell
.\run-platform.bat docker   # build & start full Docker stack
.\run-platform.bat local    # start local SQLite + .venv + Next.js (use 'reseed' for clean DB)
.\run-platform.bat test     # run npx tsc --noEmit + pytest -v
```
Open `http://localhost:3555/login` (API Swagger at `http://127.0.0.1:8555/docs`).

### Option 2: Docker Compose (PostgreSQL 16 + pgvector + Redis)
```bash
cp .env.example .env
docker compose up --build -d
# Optional profiles: docker compose --profile n8n --profile ollama up --build -d
```

Open `http://localhost:3555/login` (see `.env.example` or `seed_data.py` for seeded demo accounts).

## Deliverable Phases & Documentation Suite
- **Detailed Technical Document:** [docs/TECHNICAL_DOCUMENT.md](docs/TECHNICAL_DOCUMENT.md)
- **Step-by-Step Installation Guide:** [docs/INSTALLATION_GUIDE.md](docs/INSTALLATION_GUIDE.md)
- **User Manual:** [docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- **Functional Specification Document:** [docs/FUNCTIONAL_DOCUMENT.md](docs/FUNCTIONAL_DOCUMENT.md)
- **External Interfaces & Dynamic Configuration:** [docs/EXTERNAL_INTERFACES_AND_DYNAMIC_CONFIG.md](docs/EXTERNAL_INTERFACES_AND_DYNAMIC_CONFIG.md)
- **Phase 1:** [Architecture](docs/ARCHITECTURE.md), [PostgreSQL DDL](db/init/001_schema.sql), [Baseline Templates & Regulatory KB](db/init/002_seed_templates.sql)
- **Phase 2:** [FastAPI Backend, MCP Servers, Hybrid RAG, LiteLLM Gateway & LangGraph](backend/app/)
- **Phase 3:** [Next.js 15 Governance & Category Workspace UI](frontend/src/)
- **Phase 4:** [Docker Compose](docker-compose.yml), [Seed Script](backend/seeds/seed_data.py), [Pytest Integration Suite](backend/tests/)



git clone https://github.com/nagarajjan/intel-outreach-platform.git
cd intel-outreach-platform
docker compose up --build -d
