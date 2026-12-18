from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


class KBDocumentCreate(BaseModel):
    category_id: str | None = None
    namespace: Literal["GLOBAL_COMPLIANCE", "CATEGORY_PLAYBOOK"] = "CATEGORY_PLAYBOOK"
    title: str = Field(min_length=3, max_length=255)
    content: str = Field(min_length=20)
    source_uri: str = ""
    jurisdiction: Literal["SG-PDPA", "EU-GDPR", "GLOBAL"] | None = None


class KBDocumentOut(BaseModel):
    doc_id: str
    tenant_id: str | None
    category_id: str | None
    namespace: str
    title: str
    source_uri: str
    jurisdiction: str | None
    chunk_count: int
    created_at_utc: datetime


class HybridSearchRequest(BaseModel):
    query: str = Field(min_length=2)
    category_id: str | None = None
    include_global_compliance: bool = True
    include_entity_index: bool = False
    top_k: int = Field(default=5, ge=1, le=20)


class HybridSearchHit(BaseModel):
    chunk_id: str
    doc_id: str
    title: str
    namespace: str
    category_id: str | None
    record_id: str | None
    content: str
    dense_score: float
    bm25_score: float
    rerank_score: float
    metadata: dict[str, Any]


class HybridSearchResponse(BaseModel):
    query: str
    scoped_category_ids: list[str]
    hits: list[HybridSearchHit]
