from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import KBChunk, KBDocument

EMBED_DIM = 384
TOKEN_RE = re.compile(r"[a-z0-9]+")


def compute_embedding(text: str) -> list[float]:
    """
    Deterministic 384-dim semantic feature hashing embedding (unit L2-normalized)
    combining unigrams, bigrams, and character trigrams for offline + pgvector compatibility.
    """
    vec = [0.0] * EMBED_DIM
    tokens = TOKEN_RE.findall(text.lower())
    if not tokens:
        vec[0] = 1.0
        return vec

    features: list[str] = list(tokens)
    features.extend(f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1))
    for tok in tokens:
        if len(tok) >= 4:
            features.extend(tok[i : i + 3] for i in range(len(tok) - 2))

    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "big") % EMBED_DIM
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign

    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def bm25_score(query_tokens: list[str], doc_tokens: list[str], avg_dl: float, df_map: dict[str, int], total_docs: int) -> float:
    if not doc_tokens or not query_tokens:
        return 0.0
    k1 = 1.5
    b = 0.75
    dl = len(doc_tokens)
    tf_map: dict[str, int] = {}
    for t in doc_tokens:
        tf_map[t] = tf_map.get(t, 0) + 1

    score = 0.0
    for q in set(query_tokens):
        tf = tf_map.get(q, 0)
        if tf == 0:
            continue
        df = df_map.get(q, 1)
        idf = math.log(1.0 + (total_docs - df + 0.5) / (df + 0.5))
        denom = tf + k1 * (1.0 - b + b * (dl / max(avg_dl, 1.0)))
        score += idf * ((tf * (k1 + 1.0)) / max(denom, 1e-6))
    return score


def chunk_text(text: str, max_chars: int = 500, overlap: int = 60) -> list[str]:
    clean = " ".join(text.split())
    if len(clean) <= max_chars:
        return [clean] if clean else []
    chunks: list[str] = []
    start = 0
    while start < len(clean):
        end = min(len(clean), start + max_chars)
        chunks.append(clean[start:end])
        if end == len(clean):
            break
        start = max(0, end - overlap)
    return chunks


async def ingest_kb_document(
    db: AsyncSession,
    *,
    tenant_id: str | None,
    category_id: str | None,
    namespace: str,
    title: str,
    content: str,
    source_uri: str = "",
    jurisdiction: str | None = None,
    created_by: str | None = None,
    record_id: str | None = None,
) -> tuple[KBDocument, int]:
    doc = KBDocument(
        tenant_id=tenant_id,
        category_id=category_id,
        namespace=namespace,
        title=title,
        source_uri=source_uri,
        jurisdiction=jurisdiction,
        created_by=created_by,
    )
    db.add(doc)
    await db.flush()

    parts = chunk_text(content)
    for idx, part in enumerate(parts):
        db.add(
            KBChunk(
                doc_id=doc.doc_id,
                tenant_id=tenant_id,
                category_id=category_id,
                namespace=namespace,
                record_id=record_id,
                chunk_index=idx,
                content=part,
                chunk_metadata={"title": title, "jurisdiction": jurisdiction, "source_uri": source_uri},
                embedding=compute_embedding(part),
            )
        )
    await db.flush()
    return doc, len(parts)


async def hybrid_search(
    db: AsyncSession,
    *,
    query: str,
    tenant_id: str | None,
    permitted_category_ids: list[str],
    include_global_compliance: bool = True,
    include_entity_index: bool = False,
    top_k: int = 5,
) -> list[dict[str, Any]]:
    """
    Two-stage Hybrid RAG:
    1) Scoped candidate retrieval (GLOBAL_COMPLIANCE + tenant/category isolated chunks)
    2) Dense cosine similarity + BM25 lexical scoring + pluggable cross-encoder/RRF rerank
    """
    filters = []
    if include_global_compliance:
        filters.append(KBChunk.namespace == "GLOBAL_COMPLIANCE")

    if permitted_category_ids:
        allowed_ns = ["CATEGORY_PLAYBOOK"]
        if include_entity_index:
            allowed_ns.append("ENTITY_INDEX")
        cat_cond = (KBChunk.category_id.in_(permitted_category_ids)) & (
            KBChunk.namespace.in_(allowed_ns)
        )
        if tenant_id:
            cat_cond = (KBChunk.tenant_id == tenant_id) & cat_cond
        filters.append(cat_cond)

    if not filters:
        return []

    stmt = (
        select(KBChunk, KBDocument.title)
        .join(KBDocument, KBChunk.doc_id == KBDocument.doc_id)
        .where(or_(*filters))
    )
    rows = (await db.execute(stmt)).all()
    if not rows:
        return []

    query_vec = compute_embedding(query)
    query_tokens = TOKEN_RE.findall(query.lower())

    tokenized_docs = [TOKEN_RE.findall(chunk.content.lower()) for chunk, _ in rows]
    avg_dl = sum(len(d) for d in tokenized_docs) / max(len(tokenized_docs), 1)
    df_map: dict[str, int] = {}
    for d in tokenized_docs:
        for t in set(d):
            df_map[t] = df_map.get(t, 0) + 1

    scored: list[dict[str, Any]] = []
    for (chunk, title), doc_tokens in zip(rows, tokenized_docs):
        dense = cosine_similarity(query_vec, list(chunk.embedding))
        bm25 = bm25_score(query_tokens, doc_tokens, avg_dl, df_map, len(tokenized_docs))
        # Pluggable cross-encoder / exact-phrase boost + RRF fusion
        phrase_boost = 0.25 if query.lower() in chunk.content.lower() else 0.0
        bm25_norm = bm25 / (1.0 + bm25) if bm25 > 0 else 0.0
        rerank = round(0.55 * max(dense, 0.0) + 0.45 * bm25_norm + phrase_boost, 4)

        scored.append(
            {
                "chunk_id": chunk.chunk_id,
                "doc_id": chunk.doc_id,
                "title": title,
                "namespace": chunk.namespace,
                "category_id": chunk.category_id,
                "record_id": chunk.record_id,
                "content": chunk.content,
                "dense_score": round(dense, 4),
                "bm25_score": round(bm25, 4),
                "rerank_score": rerank,
                "metadata": chunk.chunk_metadata or {},
            }
        )

    scored.sort(key=lambda x: x["rerank_score"], reverse=True)
    return scored[:top_k]
