from __future__ import annotations

from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class DiscoveryBatchRequest(BaseModel):
    category_id: str
    template_slug: str
    country: str = Field(min_length=2, max_length=60)
    region: str = Field(min_length=2, max_length=60)
    source_connector: str = "manual_batch_json"
    source_url: str | None = None
    criteria: dict[str, Any] = Field(default_factory=dict)
    records: list[dict[str, Any]] = Field(default_factory=list)


class ExtractedRecordOut(BaseModel):
    record_id: str
    tenant_id: str
    category_id: str
    template_slug: str
    country: str
    region: str
    jurisdiction: str
    structured_data: dict[str, Any]
    masked_pii: dict[str, Any]
    unmasked_pii: dict[str, Any] | None = None
    source_connector: str
    source_provenance: str
    is_business_contact_info: bool
    compliance_status: str
    compliance_notes: list[str]
    collected_at_utc: datetime
    retention_expires_at_utc: datetime


class UnmaskRequest(BaseModel):
    reason: str = Field(default="Authorized review", min_length=3, max_length=300)


class ErasureResponse(BaseModel):
    record_id: str
    status: str
    erased_at_utc: datetime
    audit_event_id: str
