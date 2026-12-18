from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


class CampaignRunRequest(BaseModel):
    category_id: str
    template_slug: str
    country: str = Field(min_length=2, max_length=60)
    region: str = Field(min_length=2, max_length=60)
    domain_keywords: str = ""
    channel: Literal["email", "linkedin"] = "email"
    record_ids: list[str] = Field(default_factory=list)
    inline_records: list[dict[str, Any]] = Field(default_factory=list)
    source_connector: str = "authorized_crm_feed"


class OutreachDraftOut(BaseModel):
    draft_id: str
    tenant_id: str
    category_id: str
    record_id: str
    thread_id: str
    template_slug: str
    channel: str
    subject_tokenized: str
    body_tokenized: str
    linkedin_tokenized: str
    compliance_footer: str
    compliance_verdict: str
    rag_citations: list[dict[str, Any]]
    fit_score: float
    status: str
    rehydrated_preview: dict[str, str] | None = None
    created_at_utc: datetime
    dispatched_at_utc: datetime | None = None


class CampaignRunResponse(BaseModel):
    thread_id: str
    category_id: str
    processed_count: int
    drafts: list[OutreachDraftOut]
    checkpoint_status: str = "INTERRUPT_BEFORE_SEND"


class HITLDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT"]
    review_note: str = ""
    edited_subject: str | None = None
    edited_body: str | None = None
    edited_linkedin: str | None = None
    dispatch_immediately: bool = True


class AuditLogOut(BaseModel):
    seq_id: int
    event_id: str
    timestamp_utc: datetime
    tenant_id: str | None
    category_id: str | None
    group_id: str | None
    actor_user_id: str | None
    actor_role: str
    template_slug: str | None
    jurisdiction: str | None
    action: str
    resource_id: str
    event_metadata: dict[str, Any]
    payload_hash: str
    previous_event_hash: str
    client_ip: str


class AuditChainVerifyResponse(BaseModel):
    valid: bool
    checked_events: int
    broken_seq_id: int | None = None
    message: str
