from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum as SQLEnum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

from app.database import Base

try:
    from pgvector.sqlalchemy import Vector
except Exception:  # pragma: no cover
    Vector = None


class PortableUUID(TypeDecorator):
    """Uses native UUID on PostgreSQL and String(36) on SQLite."""

    impl = String(36)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(UUID(as_uuid=False))
        return dialect.type_descriptor(String(36))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return str(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return str(value)


class PortableVector(TypeDecorator):
    """Uses pgvector Vector(384) on PostgreSQL and JSON array on SQLite."""

    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql" and Vector is not None:
            return dialect.type_descriptor(Vector(384))
        return dialect.type_descriptor(JSON())

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return [float(x) for x in value]

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return [float(x) for x in value]


PortableJSON = JSON().with_variant(JSONB(), "postgresql")


def portable_enum(enum_name: str, *values: str, length: int = 40):
    """Maps to native PostgreSQL ENUM under asyncpg and VARCHAR under SQLite."""
    return String(length).with_variant(
        SQLEnum(*values, name=enum_name, create_type=False, native_enum=True),
        "postgresql",
    )


WORKSPACE_ROLE_ENUM = portable_enum("workspace_role", "SUPERUSER", "CLIENT_ADMIN", "APPROVER", "USER", length=30)
JURISDICTION_ENUM = portable_enum("jurisdiction_type", "SG-PDPA", "EU-GDPR", "GLOBAL", length=20)
COMPLIANCE_STATUS_ENUM = portable_enum("compliance_status_type", "PASS", "FLAGGED", "BLOCKED", "ERASED", length=20)
KB_NAMESPACE_ENUM = portable_enum("kb_namespace_type", "GLOBAL_COMPLIANCE", "CATEGORY_PLAYBOOK", "ENTITY_INDEX", length=40)
DRAFT_STATUS_ENUM = portable_enum("draft_status_type", "PENDING_APPROVAL", "APPROVED", "REJECTED", "DISPATCHED", "FAILED", "BLOCKED", length=30)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class Tenant(Base):
    __tablename__ = "tenants"

    tenant_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    default_country: Mapped[str] = mapped_column(String(10), default="SG", nullable=False)
    default_region: Mapped[str] = mapped_column(String(50), default="APAC", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TenantKey(Base):
    __tablename__ = "tenant_keys"

    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), primary_key=True
    )
    encrypted_dek_b64: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    rotated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class User(Base):
    __tablename__ = "users"

    user_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=True
    )
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(WORKSPACE_ROLE_ENUM, default="USER", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    jti: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False
    )
    expires_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class BreakGlassSession(Base):
    __tablename__ = "break_glass_sessions"

    session_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    superuser_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=False
    )
    target_tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id"), nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by: Mapped[str] = mapped_column(String(200), nullable=False)
    expires_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Category(Base):
    __tablename__ = "categories"
    __table_args__ = (UniqueConstraint("tenant_id", "slug", name="uq_categories_tenant_slug"),)

    category_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    slug: Mapped[str] = mapped_column(String(120), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    default_jurisdiction: Mapped[str] = mapped_column(JURISDICTION_ENUM, default="GLOBAL", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserGroup(Base):
    __tablename__ = "user_groups"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_groups_tenant_name"),)

    group_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserGroupMember(Base):
    __tablename__ = "user_group_members"

    group_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("user_groups.group_id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id", ondelete="CASCADE"), primary_key=True
    )
    assigned_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    assigned_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )


class CategoryGroupPermission(Base):
    __tablename__ = "category_group_permissions"
    __table_args__ = (UniqueConstraint("category_id", "group_id", name="uq_cat_group_perm"),)

    id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    category_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=False
    )
    group_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("user_groups.group_id", ondelete="CASCADE"), nullable=False
    )
    can_view_records: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_run_discovery: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_draft_outreach: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_approve_outreach: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_unmask_pii: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_manage_category_kb: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_export_csv: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_delete_records: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class EntityTemplate(Base):
    __tablename__ = "entity_templates"

    template_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=True
    )
    category_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="SET NULL"), nullable=True
    )
    slug: Mapped[str] = mapped_column(String(120), nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    json_schema: Mapped[dict[str, Any]] = mapped_column(PortableJSON, nullable=False)
    pii_field_paths: Mapped[list[str]] = mapped_column(PortableJSON, default=list, nullable=False)
    default_outreach_prompt_template: Mapped[str] = mapped_column(Text, nullable=False)
    is_shared_readonly: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ContactsPIIVault(Base):
    __tablename__ = "contacts_pii_vault"

    pii_vault_ref_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    category_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=False
    )
    ciphertext_b64: Mapped[str] = mapped_column(Text, nullable=False)
    nonce_b64: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    pii_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    is_erased: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    erased_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExtractedRecord(Base):
    __tablename__ = "extracted_records"

    record_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    category_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=False
    )
    template_slug: Mapped[str] = mapped_column(String(120), nullable=False)
    country: Mapped[str] = mapped_column(String(60), nullable=False)
    region: Mapped[str] = mapped_column(String(60), nullable=False)
    jurisdiction: Mapped[str] = mapped_column(JURISDICTION_ENUM, nullable=False)
    structured_data: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict, nullable=False)
    pii_vault_ref_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("contacts_pii_vault.pii_vault_ref_id"), nullable=True
    )
    source_connector: Mapped[str] = mapped_column(String(100), nullable=False)
    source_provenance: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_business_contact_info: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    compliance_status: Mapped[str] = mapped_column(COMPLIANCE_STATUS_ENUM, default="PASS", nullable=False)
    compliance_notes: Mapped[list[str]] = mapped_column(PortableJSON, default=list, nullable=False)
    collected_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    retention_expires_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: utcnow() + timedelta(days=180),
        nullable=False,
    )


class SuppressionEntry(Base):
    __tablename__ = "suppression_list"
    __table_args__ = (UniqueConstraint("tenant_id", "channel", "identifier_hash", name="uq_suppression"),)

    suppression_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    channel: Mapped[str] = mapped_column(String(30), nullable=False)
    identifier_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(String(120), default="OPT_OUT", nullable=False)
    jurisdiction: Mapped[str] = mapped_column(JURISDICTION_ENUM, default="GLOBAL", nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class LIAAssessment(Base):
    __tablename__ = "lia_assessments"

    lia_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    category_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=False
    )
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    necessity_summary: Mapped[str] = mapped_column(Text, nullable=False)
    balancing_test: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    retention_days: Mapped[int] = mapped_column(Integer, default=180, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class KBDocument(Base):
    __tablename__ = "kb_documents"

    doc_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=True
    )
    category_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=True
    )
    namespace: Mapped[str] = mapped_column(KB_NAMESPACE_ENUM, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    source_uri: Mapped[str] = mapped_column(Text, default="", nullable=False)
    jurisdiction: Mapped[str | None] = mapped_column(JURISDICTION_ENUM, nullable=True)
    created_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class KBChunk(Base):
    __tablename__ = "kb_chunks"

    chunk_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    doc_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("kb_documents.doc_id", ondelete="CASCADE"), nullable=False
    )
    tenant_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=True
    )
    category_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=True
    )
    namespace: Mapped[str] = mapped_column(KB_NAMESPACE_ENUM, nullable=False)
    record_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("extracted_records.record_id", ondelete="CASCADE"), nullable=True
    )
    chunk_index: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    chunk_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", PortableJSON, default=dict, nullable=False)
    embedding: Mapped[list[float]] = mapped_column(PortableVector(), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class OutreachDraft(Base):
    __tablename__ = "outreach_drafts"

    draft_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    category_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="CASCADE"), nullable=False
    )
    record_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("extracted_records.record_id", ondelete="CASCADE"), nullable=False
    )
    thread_id: Mapped[str] = mapped_column(String(120), nullable=False)
    template_slug: Mapped[str] = mapped_column(String(120), nullable=False)
    channel: Mapped[str] = mapped_column(String(30), default="email", nullable=False)
    subject_tokenized: Mapped[str] = mapped_column(Text, default="", nullable=False)
    body_tokenized: Mapped[str] = mapped_column(Text, nullable=False)
    linkedin_tokenized: Mapped[str] = mapped_column(Text, default="", nullable=False)
    compliance_footer: Mapped[str] = mapped_column(Text, nullable=False)
    compliance_verdict: Mapped[str] = mapped_column(COMPLIANCE_STATUS_ENUM, default="PASS", nullable=False)
    rag_citations: Mapped[list[dict[str, Any]]] = mapped_column(PortableJSON, default=list, nullable=False)
    fit_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(DRAFT_STATUS_ENUM, default="PENDING_APPROVAL", nullable=False)
    created_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    reviewed_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    review_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    approval_token_jti: Mapped[str | None] = mapped_column(String(128), nullable=True)
    dispatched_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class LLMUsageLedger(Base):
    __tablename__ = "llm_usage_ledger"

    usage_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    category_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id", ondelete="SET NULL"), nullable=True
    )
    task_type: Mapped[str] = mapped_column(String(60), nullable=False)
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExternalAPIQuotaUsage(Base):
    __tablename__ = "external_api_quota_usage"
    __table_args__ = (
        UniqueConstraint("tenant_id", "connector", "period_ym", name="uq_ext_quota_period"),
    )

    quota_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False
    )
    connector: Mapped[str] = mapped_column(String(60), nullable=False)
    period_ym: Mapped[str] = mapped_column(String(7), nullable=False)
    tier: Mapped[str] = mapped_column(String(20), default="FREE", nullable=False)
    credits_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    monthly_limit: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    last_reset_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExternalAPIConfig(Base):
    __tablename__ = "external_api_configs"

    config_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    connector: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    provider_type: Mapped[str] = mapped_column(String(40), default="pdl", nullable=False)
    base_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    encrypted_api_key_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    api_key_masked: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    subscription_tier: Mapped[str] = mapped_column(String(20), default="FREE", nullable=False)
    monthly_token_limit: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class EmailDispatchConfig(Base):
    __tablename__ = "email_dispatch_configs"

    config_id: Mapped[str] = mapped_column(PortableUUID(), primary_key=True, default=new_uuid)
    provider_preset: Mapped[str] = mapped_column(String(60), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    smtp_host: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    smtp_port: Mapped[int] = mapped_column(Integer, default=587, nullable=False)
    smtp_sender: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    smtp_username: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    encrypted_password_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    password_masked: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    use_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    use_ssl: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_by: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    seq_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(PortableUUID(), unique=True, nullable=False)
    timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    tenant_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("tenants.tenant_id"), nullable=True
    )
    category_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("categories.category_id"), nullable=True
    )
    group_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("user_groups.group_id"), nullable=True
    )
    actor_user_id: Mapped[str | None] = mapped_column(
        PortableUUID(), ForeignKey("users.user_id"), nullable=True
    )
    actor_role: Mapped[str] = mapped_column(String(40), nullable=False)
    template_slug: Mapped[str | None] = mapped_column(String(120), nullable=True)
    jurisdiction: Mapped[str | None] = mapped_column(String(20), nullable=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    event_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", PortableJSON, default=dict, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    client_ip: Mapped[str] = mapped_column(String(64), default="0.0.0.0", nullable=False)
