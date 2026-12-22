-- ============================================================================
-- Phase 1 Deliverable: PostgreSQL 16 + pgvector Schema
-- Multi-Tenant Intelligence & Outreach Automation Platform
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

-- ----------------------------------------------------------------------------
-- 1. Tenants & Encryption Keys (Envelope Encryption for PII Vault)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    default_country TEXT NOT NULL DEFAULT 'SG',
    default_region  TEXT NOT NULL DEFAULT 'APAC',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_keys (
    tenant_id           UUID PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    encrypted_dek_b64   TEXT NOT NULL, -- AES-256 DEK wrapped by platform Master KEK
    key_version         INTEGER NOT NULL DEFAULT 1,
    rotated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 2. Users, Authentication & Break-Glass Sessions
-- ----------------------------------------------------------------------------
CREATE TYPE workspace_role AS ENUM ('SUPERUSER', 'CLIENT_ADMIN', 'APPROVER', 'USER');

CREATE TABLE IF NOT EXISTS users (
    user_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE, -- NULL allowed for SUPERUSER
    email           TEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    role            workspace_role NOT NULL DEFAULT 'USER',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_utc  TIMESTAMPTZ,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti             TEXT PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    expires_at_utc  TIMESTAMPTZ NOT NULL,
    revoked_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS break_glass_sessions (
    session_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    superuser_id    UUID NOT NULL REFERENCES users(user_id),
    target_tenant_id UUID NOT NULL REFERENCES tenants(tenant_id),
    reason          TEXT NOT NULL,
    approved_by     TEXT NOT NULL,
    expires_at_utc  TIMESTAMPTZ NOT NULL,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 3. Categories, User Groups & Category-Group Permission Matrix (RBAC + GBAC)
-- ----------------------------------------------------------------------------
CREATE TYPE jurisdiction_type AS ENUM ('SG-PDPA', 'EU-GDPR', 'GLOBAL');

CREATE TABLE IF NOT EXISTS categories (
    category_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id            UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    slug                 TEXT NOT NULL,
    name                 TEXT NOT NULL,
    description          TEXT NOT NULL DEFAULT '',
    default_jurisdiction jurisdiction_type NOT NULL DEFAULT 'GLOBAL',
    is_active            BOOLEAN NOT NULL DEFAULT TRUE,
    created_by           UUID REFERENCES users(user_id),
    created_at_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug)
);

CREATE TABLE IF NOT EXISTS user_groups (
    group_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS user_group_members (
    group_id        UUID NOT NULL REFERENCES user_groups(group_id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    assigned_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    assigned_by     UUID REFERENCES users(user_id),
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS category_group_permissions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id             UUID NOT NULL REFERENCES categories(category_id) ON DELETE CASCADE,
    group_id                UUID NOT NULL REFERENCES user_groups(group_id) ON DELETE CASCADE,
    can_view_records        BOOLEAN NOT NULL DEFAULT FALSE,
    can_run_discovery       BOOLEAN NOT NULL DEFAULT FALSE,
    can_draft_outreach      BOOLEAN NOT NULL DEFAULT FALSE,
    can_approve_outreach    BOOLEAN NOT NULL DEFAULT FALSE,
    can_unmask_pii          BOOLEAN NOT NULL DEFAULT FALSE,
    can_manage_category_kb  BOOLEAN NOT NULL DEFAULT FALSE,
    can_export_csv          BOOLEAN NOT NULL DEFAULT FALSE,
    can_delete_records      BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (category_id, group_id)
);

-- ----------------------------------------------------------------------------
-- 4. Extensible Entity Template Registry
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS entity_templates (
    template_id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                       UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE, -- NULL = global built-in
    category_id                     UUID REFERENCES categories(category_id) ON DELETE SET NULL, -- optional binding
    slug                            TEXT NOT NULL,
    display_name                    TEXT NOT NULL,
    description                     TEXT NOT NULL DEFAULT '',
    json_schema                     JSONB NOT NULL,
    pii_field_paths                 JSONB NOT NULL DEFAULT '[]'::jsonb,
    default_outreach_prompt_template TEXT NOT NULL,
    is_shared_readonly              BOOLEAN NOT NULL DEFAULT FALSE,
    is_builtin                      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_utc                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_entity_templates_scope
    ON entity_templates (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), slug);

-- ----------------------------------------------------------------------------
-- 5. PII Vault & Extracted Records
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS contacts_pii_vault (
    pii_vault_ref_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id         UUID NOT NULL REFERENCES categories(category_id) ON DELETE CASCADE,
    ciphertext_b64      TEXT NOT NULL,
    nonce_b64           TEXT NOT NULL,
    key_version         INTEGER NOT NULL DEFAULT 1,
    pii_hash_sha256     TEXT NOT NULL, -- For deduplication without plaintext storage
    is_erased           BOOLEAN NOT NULL DEFAULT FALSE,
    erased_at_utc       TIMESTAMPTZ,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vault_dedup
    ON contacts_pii_vault (tenant_id, category_id, pii_hash_sha256);

CREATE TYPE compliance_status_type AS ENUM ('PASS', 'FLAGGED', 'BLOCKED', 'ERASED');

CREATE TABLE IF NOT EXISTS extracted_records (
    record_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id             UUID NOT NULL REFERENCES categories(category_id) ON DELETE CASCADE,
    template_slug           TEXT NOT NULL,
    country                 TEXT NOT NULL,
    region                  TEXT NOT NULL,
    jurisdiction            jurisdiction_type NOT NULL,
    structured_data         JSONB NOT NULL DEFAULT '{}'::jsonb, -- Strictly non-PII attributes
    pii_vault_ref_id        UUID REFERENCES contacts_pii_vault(pii_vault_ref_id),
    source_connector        TEXT NOT NULL,
    source_provenance       TEXT NOT NULL DEFAULT '',
    is_business_contact_info BOOLEAN NOT NULL DEFAULT TRUE, -- SG PDPA BCI flag
    compliance_status       compliance_status_type NOT NULL DEFAULT 'PASS',
    compliance_notes        JSONB NOT NULL DEFAULT '[]'::jsonb,
    collected_at_utc        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retention_expires_at_utc TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '180 days')
);

CREATE INDEX IF NOT EXISTS idx_records_tenant_cat
    ON extracted_records (tenant_id, category_id, template_slug);

-- ----------------------------------------------------------------------------
-- 6. Compliance Controls: Suppression / DNC & GDPR LIA Assessments
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS suppression_list (
    suppression_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    channel         TEXT NOT NULL, -- email | phone | linkedin
    identifier_hash TEXT NOT NULL, -- SHA-256 of normalized lowercase email/phone/url
    reason          TEXT NOT NULL DEFAULT 'OPT_OUT',
    jurisdiction    jurisdiction_type NOT NULL DEFAULT 'GLOBAL',
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, channel, identifier_hash)
);

CREATE TABLE IF NOT EXISTS lia_assessments (
    lia_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id         UUID NOT NULL REFERENCES categories(category_id) ON DELETE CASCADE,
    purpose             TEXT NOT NULL,
    necessity_summary   TEXT NOT NULL,
    balancing_test      TEXT NOT NULL,
    approved_by         UUID REFERENCES users(user_id),
    retention_days      INTEGER NOT NULL DEFAULT 180,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 7. Hybrid RAG Knowledge Layer (pgvector + tsvector BM25 support + RLS)
-- ----------------------------------------------------------------------------
CREATE TYPE kb_namespace_type AS ENUM ('GLOBAL_COMPLIANCE', 'CATEGORY_PLAYBOOK', 'ENTITY_INDEX');

CREATE TABLE IF NOT EXISTS kb_documents (
    doc_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE, -- NULL for GLOBAL_COMPLIANCE
    category_id     UUID REFERENCES categories(category_id) ON DELETE CASCADE,
    namespace       kb_namespace_type NOT NULL,
    title           TEXT NOT NULL,
    source_uri      TEXT NOT NULL DEFAULT '',
    jurisdiction    jurisdiction_type,
    created_by      UUID REFERENCES users(user_id),
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS kb_chunks (
    chunk_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    doc_id          UUID NOT NULL REFERENCES kb_documents(doc_id) ON DELETE CASCADE,
    tenant_id       UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id     UUID REFERENCES categories(category_id) ON DELETE CASCADE,
    namespace       kb_namespace_type NOT NULL,
    record_id       UUID REFERENCES extracted_records(record_id) ON DELETE CASCADE,
    chunk_index     INTEGER NOT NULL DEFAULT 0,
    content         TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    embedding       vector(384) NOT NULL, -- Lightweight deterministic / MiniLM 384-dim embedding
    content_tsv     tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_kb_chunks_scope ON kb_chunks (namespace, tenant_id, category_id);
CREATE INDEX IF NOT EXISTS idx_kb_chunks_tsv ON kb_chunks USING GIN (content_tsv);
CREATE INDEX IF NOT EXISTS idx_kb_chunks_vec ON kb_chunks USING hnsw (embedding vector_cosine_ops);

-- Row-Level Security on kb_chunks & extracted_records
ALTER TABLE kb_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE extracted_records ENABLE ROW LEVEL SECURITY;

-- Session GUCs: app.tenant_id, app.permitted_categories (comma-separated UUIDs), app.bypass_rls ('on' for system seed/superuser global ops)
CREATE POLICY kb_chunks_isolation_policy ON kb_chunks
    USING (
        current_setting('app.bypass_rls', true) = 'on'
        OR namespace = 'GLOBAL_COMPLIANCE'
        OR (
            tenant_id::text = current_setting('app.tenant_id', true)
            AND (
                category_id IS NULL
                OR category_id::text = ANY(string_to_array(COALESCE(current_setting('app.permitted_categories', true), ''), ','))
            )
        )
    );

CREATE POLICY extracted_records_isolation_policy ON extracted_records
    USING (
        current_setting('app.bypass_rls', true) = 'on'
        OR (
            tenant_id::text = current_setting('app.tenant_id', true)
            AND category_id::text = ANY(string_to_array(COALESCE(current_setting('app.permitted_categories', true), ''), ','))
        )
    );

-- ----------------------------------------------------------------------------
-- 8. LangGraph Checkpoints & HITL Outreach Drafts
-- ----------------------------------------------------------------------------
CREATE TYPE draft_status_type AS ENUM ('PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'DISPATCHED', 'FAILED', 'BLOCKED');

CREATE TABLE IF NOT EXISTS outreach_drafts (
    draft_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id         UUID NOT NULL REFERENCES categories(category_id) ON DELETE CASCADE,
    record_id           UUID NOT NULL REFERENCES extracted_records(record_id) ON DELETE CASCADE,
    thread_id           TEXT NOT NULL,
    template_slug       TEXT NOT NULL,
    channel             TEXT NOT NULL DEFAULT 'email', -- email | linkedin
    subject_tokenized   TEXT NOT NULL DEFAULT '',
    body_tokenized      TEXT NOT NULL,
    linkedin_tokenized  TEXT NOT NULL DEFAULT '',
    compliance_footer   TEXT NOT NULL,
    compliance_verdict  compliance_status_type NOT NULL DEFAULT 'PASS',
    rag_citations       JSONB NOT NULL DEFAULT '[]'::jsonb,
    fit_score           DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    status              draft_status_type NOT NULL DEFAULT 'PENDING_APPROVAL',
    created_by          UUID REFERENCES users(user_id),
    reviewed_by         UUID REFERENCES users(user_id),
    review_note         TEXT NOT NULL DEFAULT '',
    approval_token_jti  TEXT,
    dispatched_at_utc   TIMESTAMPTZ,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS llm_usage_ledger (
    usage_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    category_id     UUID REFERENCES categories(category_id) ON DELETE SET NULL,
    task_type       TEXT NOT NULL,
    model_name      TEXT NOT NULL,
    prompt_tokens   INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd        DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    cache_hit       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS external_api_quota_usage (
    quota_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    connector       TEXT NOT NULL, -- pdl_free_api | apollo_free_api | hunter_free_api
    period_ym       TEXT NOT NULL, -- UTC YYYY-MM for automatic monthly reset
    tier            TEXT NOT NULL DEFAULT 'FREE', -- FREE | PAID
    credits_used    INTEGER NOT NULL DEFAULT 0,
    monthly_limit   INTEGER NOT NULL DEFAULT 100,
    last_reset_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, connector, period_ym)
);

CREATE TABLE IF NOT EXISTS external_api_configs (
    config_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    connector               TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    provider_type           TEXT NOT NULL DEFAULT 'pdl', -- pdl | apollo | hunter | custom
    base_url                TEXT NOT NULL DEFAULT '',
    encrypted_api_key_b64   TEXT,
    api_key_masked          TEXT NOT NULL DEFAULT '',
    subscription_tier       TEXT NOT NULL DEFAULT 'FREE', -- FREE | PAID
    monthly_token_limit     INTEGER NOT NULL DEFAULT 100, -- 0 = unlimited
    is_enabled              BOOLEAN NOT NULL DEFAULT FALSE,
    is_default              BOOLEAN NOT NULL DEFAULT FALSE,
    notes                   TEXT NOT NULL DEFAULT '',
    updated_by              UUID REFERENCES users(user_id),
    updated_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS email_dispatch_configs (
    config_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_preset         TEXT NOT NULL UNIQUE, -- local_sandbox | thenewgeninfotech | gmail | custom_smtp | resend
    display_name            TEXT NOT NULL,
    smtp_host               TEXT NOT NULL DEFAULT '',
    smtp_port               INTEGER NOT NULL DEFAULT 587,
    smtp_sender             TEXT NOT NULL DEFAULT '',
    smtp_username           TEXT NOT NULL DEFAULT '',
    encrypted_password_b64  TEXT,
    password_masked         TEXT NOT NULL DEFAULT '',
    use_tls                 BOOLEAN NOT NULL DEFAULT TRUE,
    use_ssl                 BOOLEAN NOT NULL DEFAULT FALSE,
    is_active               BOOLEAN NOT NULL DEFAULT FALSE,
    notes                   TEXT NOT NULL DEFAULT '',
    updated_by              UUID REFERENCES users(user_id),
    updated_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 9. Immutable Hash-Chained Audit Logs (Append-Only + Trigger Guard)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id              BIGSERIAL PRIMARY KEY,
    event_id            UUID NOT NULL UNIQUE, -- UUIDv7 generated by app
    timestamp_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    tenant_id           UUID REFERENCES tenants(tenant_id),
    category_id         UUID REFERENCES categories(category_id),
    group_id            UUID REFERENCES user_groups(group_id),
    actor_user_id       UUID REFERENCES users(user_id),
    actor_role          TEXT NOT NULL,
    template_slug       TEXT,
    jurisdiction        TEXT,
    action              TEXT NOT NULL,
    resource_id         TEXT NOT NULL DEFAULT '',
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload_hash        TEXT NOT NULL, -- SHA-256 of canonical event fields
    previous_event_hash TEXT NOT NULL, -- Links to prior audit_logs.payload_hash
    client_ip           TEXT NOT NULL DEFAULT '0.0.0.0'
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_logs (tenant_id, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs (action);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is immutable: % operations are strictly prohibited', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
