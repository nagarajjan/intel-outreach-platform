# Step-by-Step Installation & Deployment Guide

This guide covers three ways to install and run the **Antigravity Intelligence & Outreach Automation Platform**:
1. **Option A: Local Development Setup (Python `.venv` + SQLite + Next.js)** — fastest on Windows/macOS/Linux without requiring external database servers.
2. **Option B: Full Production-Parity Stack via Docker Compose** — PostgreSQL 16 + `pgvector` + RLS + Redis 7 + FastAPI + MCP Servers + Next.js + optional Ollama & n8n profiles.
3. **Option C: Automated Integration Test Verification (`pytest`)**.

---

## 1. Prerequisites

| Component | Minimum Version | Notes |
| :--- | :--- | :--- |
| **Python** | 3.11+ (tested on 3.12 / 3.15) | Required for backend FastAPI, LangGraph, MCP SDK |
| **Node.js & npm** | Node 20+ / npm 10+ | Required for Next.js 15 frontend |
| **Docker & Docker Compose** | Docker 24+ / Compose v2 | Required for Option B (PostgreSQL + pgvector + Redis + n8n) |
| **Git** | Any modern version | Optional for source management |

Project root path:
`C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform`

---

## 2. Option A: Local Development Installation (No Docker Required)

### Fast One-Click Launcher (`run-platform.bat`)
On Windows, double-click `run-platform.bat` for an interactive menu (Docker, Docker+n8n, Local Dev, Tests, Stop, Reset), or run with arguments:
```powershell
cd C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform
.\run-platform.bat reseed   # creates .venv, seeds fresh local_dev.db, installs npm deps & opens both terminals
.\run-platform.bat local    # subsequent local runs preserving local_dev.db
.\run-platform.bat docker   # build & start Docker Compose stack
.\run-platform.bat test     # run TypeScript check + pytest -v
```

### Manual Step-by-Step Setup
#### Step 1 — Configure Backend Virtual Environment & Dependencies
Open **PowerShell Terminal 1**:
```powershell
cd C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform\backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 2 — Seed the Local Database
Initialize SQLite (`local_dev.db`) with the 4 baseline entity templates, Global PDPA/GDPR KB, SG & EU tenants, Categories, User Groups, Permission Matrix, sample records, and a pending HITL draft:
```powershell
$env:DATABASE_URL = "sqlite+aiosqlite:///./local_dev.db"
$env:LITELLM_LOCAL_MODEL_COST_MAP = "True"
.\.venv\Scripts\python.exe -m seeds.seed_data
```
Expected output:
`Seed result: {'status': 'seeded'}` (running it again safely prints `{'status': 'already_seeded'}`).

### Step 3 — Start the FastAPI Backend
*(Port `8555` is configured as the local default so it avoids common port `8000` conflicts.)*
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8555
```
Verify in browser or curl:
```powershell
curl.exe http://127.0.0.1:8555/health
```
Expected response: `{"status":"ok","service":"Antigravity Intelligence & Outreach Platform","environment":"development"}`.

### Step 4 — Install & Start the Next.js 15 Frontend
Open **PowerShell Terminal 2**:
```powershell
cd C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform\frontend
npm install
```
Confirm `frontend\.env.local` points to your backend:
```env
NEXT_PUBLIC_API_URL=http://127.0.0.1:8555/api/v1
```
Start the frontend dev server (configured on port `3555` in `frontend/package.json`):
```powershell
npm run dev
```

### Step 5 — Access the Platform
- **Web UI (Login):** `http://localhost:3555/login`
- **Interactive Swagger API Docs:** `http://127.0.0.1:8555/docs`

---

## 3. Option B: Full Stack via Docker Compose (PostgreSQL 16 + pgvector + Redis)

### Step 1 — Create Environment File
```powershell
cd C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform
Copy-Item .env.example .env
```
Edit `.env` to set production secrets before deploying beyond local testing:
- `JWT_SECRET_KEY` (32+ random bytes)
- `MASTER_KEK_B64` (base64-encoded 32-byte AES-256 Master Key Encryption Key)
- `MCP_CONTEXT_HMAC_SECRET`
- `HITL_APPROVAL_HMAC_SECRET`
- `N8N_WEBHOOK_SECRET`

### Step 2 — Launch Core Services
```powershell
docker compose up --build -d
```
This starts:
- `postgres` (`pgvector/pgvector:pg16`, auto-runs `db/init/001_schema.sql` & `002_seed_templates.sql`)
- `redis` (`redis:7-alpine`)
- `api` (FastAPI on port `8555`)
- `worker` (runs `python -m seeds.seed_data`)
- `mcp-servers` (runs `python -m app.mcp_servers.server_runner` with `stdin_open: true`)
- `web` (Next.js production standalone build mapped to port `3555:3000` with `NEXT_PUBLIC_API_URL=http://localhost:8555/api/v1`)

### Step 3 — Optional Local LLM (Ollama), MCP Runner & n8n Profiles
- **Include local zero-data-retention Ollama (Agentic AI + Multi-LLM Gateway):**
  ```powershell
  docker compose --profile ollama up -d
  docker compose exec ollama ollama pull llama3.2
  ```
- **MCP Standalone Server (`mcp-servers`):** Started automatically in Docker Compose via `python -m app.mcp_servers.server_runner`, or locally via:
  ```powershell
  cd C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform\backend
  .\.venv\Scripts\python.exe -m app.mcp_servers.server_runner
  ```
- **Hybrid RAG Vector Store:** Automatically initialized in PostgreSQL 16 (`pgvector` `vector(384)` + `HNSW` + `GIN tsvector` via `db/init/001_schema.sql`), or portable JSON vectors in local SQLite (`local_dev.db`).
- **Include self-hosted n8n (port `5678`):**
  ```powershell
  docker compose --profile n8n up -d
  ```
- **Optional Free-Tier LinkedIn / B2B Enrichment Keys:** Set any of `APOLLO_API_KEY`, `PDL_API_KEY`, or `HUNTER_API_KEY` in `.env` (or PowerShell `$env:...`) before starting `uvicorn` to enable `apollo_free_api`, `pdl_free_api`, or `hunter_free_api` in `POST /api/v1/records/discover`.

### Step 4 — Verify Deployment
```powershell
docker compose ps
docker compose logs worker
curl.exe http://localhost:8555/health
```
Open `http://localhost:3555/login` (Docker and local `npm run dev` both serve on port `3555`).

---

## 4. Option C: Running Automated Pytest Integration Suite

```powershell
cd C:\Users\Nagarajan\.gemini\antigravity\scratch\intel-outreach-platform\backend
.\.venv\Scripts\pytest.exe -v
```
All 9 tests run against an isolated in-memory SQLite database (`sqlite+aiosqlite:///:memory:`) and validate:
1. JWT login/logout revocation & SHA-256 audit hash chain verification
2. Superuser PII blocking & logged break-glass sessions
3. Cross-group & cross-tenant category isolation + Hybrid RAG containment
4. AES-256-GCM PII Vault encryption, default masking, logged unmasking, and pre-LLM tokenization
5. LangGraph `INTERRUPT_BEFORE_SEND`, cryptographic `approval_token` gating, GDPR crypto-shredding, and signed n8n webhook dispatch

---

## 5. Common Troubleshooting

| Issue | Cause | Resolution |
| :--- | :--- | :--- |
| `WinError 10048` / `EADDRINUSE` | Another service holds port `8000` or `3000` | Platform defaults are configured for API `8555` and Dev UI `3555`. Confirm `cors_origins` in `backend/app/config.py` includes your UI origin. |
| `Failed to fetch` on Login UI | Backend not running on `8555` or UI origin missing from `CORS_ORIGINS` | Verify `http://127.0.0.1:8555/health` returns `200 OK` and `NEXT_PUBLIC_API_URL` matches `http://127.0.0.1:8555/api/v1`. |
| `pytest` not recognized | `.venv` not activated or dependencies not installed | Run `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` and invoke `.\.venv\Scripts\pytest.exe -v`. |
| n8n Docker container cannot reach `127.0.0.1:8555` | `uvicorn` bound only to loopback `127.0.0.1` | Start uvicorn with `--host 0.0.0.0 --port 8555` and have n8n target `http://host.docker.internal:8555`. |
