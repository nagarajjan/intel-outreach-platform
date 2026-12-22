from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


JurisdictionType = Literal["SG-PDPA", "EU-GDPR", "GLOBAL"]


class CategoryCreate(BaseModel):
    tenant_id: str | None = None
    slug: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9][a-z0-9-_]*$")
    name: str = Field(min_length=2, max_length=200)
    description: str = ""
    default_jurisdiction: JurisdictionType = "GLOBAL"


class CategoryUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    default_jurisdiction: JurisdictionType | None = None
    is_active: bool | None = None


class CategoryOut(BaseModel):
    category_id: str
    tenant_id: str
    slug: str
    name: str
    description: str
    default_jurisdiction: str
    is_active: bool
    created_at_utc: datetime


class UserGroupCreate(BaseModel):
    tenant_id: str | None = None
    name: str = Field(min_length=2, max_length=120)
    description: str = ""


class UserGroupOut(BaseModel):
    group_id: str
    tenant_id: str
    name: str
    description: str
    member_ids: list[str] = Field(default_factory=list)
    created_at_utc: datetime


class GroupMembershipUpdate(BaseModel):
    user_id: str


class CategoryGroupPermissionUpsert(BaseModel):
    category_id: str
    group_id: str
    can_view_records: bool = False
    can_run_discovery: bool = False
    can_draft_outreach: bool = False
    can_approve_outreach: bool = False
    can_unmask_pii: bool = False
    can_manage_category_kb: bool = False
    can_export_csv: bool = False
    can_delete_records: bool = False


class CategoryGroupPermissionOut(CategoryGroupPermissionUpsert):
    id: str
    tenant_id: str
    updated_at_utc: datetime


class EntityTemplateCreate(BaseModel):
    slug: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9][a-z0-9_]*$")
    display_name: str = Field(min_length=2, max_length=200)
    description: str = ""
    category_id: str | None = None
    json_schema: dict[str, Any]
    pii_field_paths: list[str] = Field(default_factory=list)
    default_outreach_prompt_template: str = Field(min_length=10)
    is_shared_readonly: bool = False


class EntityTemplateOut(BaseModel):
    template_id: str
    tenant_id: str | None
    category_id: str | None
    slug: str
    display_name: str
    description: str
    json_schema: dict[str, Any]
    pii_field_paths: list[str]
    default_outreach_prompt_template: str
    is_shared_readonly: bool
    is_builtin: bool
    created_at_utc: datetime


class SuppressionCreate(BaseModel):
    tenant_id: str | None = None
    channel: Literal["email", "phone", "linkedin"]
    identifier_value: str = Field(min_length=3)
    reason: str = "OPT_OUT"
    jurisdiction: JurisdictionType = "GLOBAL"


class SuppressionOut(BaseModel):
    suppression_id: str
    channel: str
    identifier_hash: str
    reason: str
    jurisdiction: str
    created_at_utc: datetime


class LIACreate(BaseModel):
    category_id: str
    purpose: str = Field(min_length=10)
    necessity_summary: str = Field(min_length=10)
    balancing_test: str = Field(min_length=10)
    retention_days: int = Field(default=180, ge=1, le=730)


class LIAOut(LIACreate):
    lia_id: str
    tenant_id: str
    is_active: bool
    created_at_utc: datetime


class ExternalAPIConfigUpsert(BaseModel):
    display_name: str = Field(min_length=2, max_length=200)
    provider_type: Literal["pdl", "apollo", "hunter", "custom"] = "pdl"
    base_url: str = ""
    api_token: str | None = None  # Omit or empty to keep existing stored token
    subscription_tier: Literal["FREE", "PAID"] = "FREE"
    monthly_token_limit: int = Field(default=100, ge=0)
    is_enabled: bool = True
    is_default: bool = False
    notes: str = ""


class ExternalAPIConfigOut(BaseModel):
    config_id: str
    connector: str
    display_name: str
    provider_type: str
    base_url: str
    has_api_key: bool
    api_key_masked: str
    subscription_tier: str
    monthly_token_limit: int
    is_enabled: bool
    is_default: bool
    notes: str
    updated_at_utc: datetime


class ExternalAPIAvailableOut(BaseModel):
    connector: str
    display_name: str
    provider_type: str
    subscription_tier: str
    monthly_token_limit: int
    is_default: bool
    has_api_key: bool


class ExternalAPIValidateRequest(BaseModel):
    api_token: str | None = None  # Optional unsaved token to test before saving


class ExternalAPIValidateResponse(BaseModel):
    connector: str
    provider_type: str
    valid: bool
    status_code: int | None = None
    message: str
    vendor_plan: str | None = None
    vendor_credits_remaining: int | None = None
    vendor_credits_used: int | None = None
    vendor_reset_date: str | None = None


EmailProviderPreset = Literal[
    "local_sandbox", "thenewgeninfotech", "gmail", "custom_smtp", "resend"
]


class EmailDispatchConfigUpsert(BaseModel):
    display_name: str = Field(min_length=2, max_length=200)
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_sender: str = ""
    smtp_username: str = ""
    smtp_password: str | None = None  # Omit/blank to keep existing encrypted password/key
    use_tls: bool = True
    use_ssl: bool = False
    is_active: bool = True
    notes: str = ""


class EmailDispatchConfigOut(BaseModel):
    config_id: str
    provider_preset: str
    display_name: str
    smtp_host: str
    smtp_port: int
    smtp_sender: str
    smtp_username: str
    has_password: bool
    password_masked: str
    use_tls: bool
    use_ssl: bool
    is_active: bool
    notes: str
    updated_at_utc: datetime


class EmailDispatchTestRequest(BaseModel):
    smtp_host: str | None = None
    smtp_port: int | None = None
    smtp_sender: str | None = None
    smtp_username: str | None = None
    smtp_password: str | None = None  # Optional unsaved password/key to test before saving
    use_tls: bool | None = None
    use_ssl: bool | None = None
    test_recipient: str | None = None  # Optional: send a live test email if provided


class EmailDispatchTestResponse(BaseModel):
    provider_preset: str
    valid: bool
    delivery_mode: str
    message: str
    test_email_sent: bool = False
