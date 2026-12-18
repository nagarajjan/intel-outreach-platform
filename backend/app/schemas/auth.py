from __future__ import annotations

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


WorkspaceRole = Literal["SUPERUSER", "CLIENT_ADMIN", "APPROVER", "USER"]


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=6)


class CategoryPermissionSummary(BaseModel):
    category_id: str
    tenant_id: str | None = None
    tenant_name: str | None = None
    slug: str
    name: str
    default_jurisdiction: str
    can_view_records: bool = False
    can_run_discovery: bool = False
    can_draft_outreach: bool = False
    can_approve_outreach: bool = False
    can_unmask_pii: bool = False
    can_manage_category_kb: bool = False
    can_export_csv: bool = False
    can_delete_records: bool = False


class UserProfile(BaseModel):
    user_id: str
    tenant_id: str | None = None
    tenant_name: str | None = None
    email: str
    full_name: str
    role: WorkspaceRole
    groups: list[str] = Field(default_factory=list)
    permitted_categories: list[CategoryPermissionSummary] = Field(default_factory=list)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at_utc: datetime
    user: UserProfile


class LogoutResponse(BaseModel):
    status: str = "logged_out"
    revoked_jti: str


class BreakGlassRequest(BaseModel):
    target_tenant_id: str
    reason: str = Field(min_length=10, max_length=500)
    approved_by: str = Field(min_length=3, max_length=200)
    duration_minutes: int = Field(default=30, ge=5, le=120)


class BreakGlassResponse(BaseModel):
    session_id: str
    target_tenant_id: str
    expires_at_utc: datetime
