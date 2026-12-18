from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import AuditLog


def generate_uuidv7() -> str:
    """Generates a time-ordered UUIDv7 string per RFC 9562."""
    unix_ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand_bytes = os.urandom(10)
    rand_a = int.from_bytes(rand_bytes[:2], "big") & 0x0FFF
    rand_b = int.from_bytes(rand_bytes[2:], "big") & ((1 << 62) - 1)

    value = (unix_ms << 80) | (0x7 << 76) | (rand_a << 64) | (0x2 << 62) | rand_b
    return str(uuid.UUID(int=value))


def compute_payload_hash(canonical_event: dict[str, Any], previous_event_hash: str) -> str:
    body = {
        **canonical_event,
        "previous_event_hash": previous_event_hash,
    }
    serialized = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


async def record_audit_event(
    db: AsyncSession,
    *,
    action: str,
    actor_user_id: str | None,
    actor_role: str,
    tenant_id: str | None = None,
    category_id: str | None = None,
    group_id: str | None = None,
    template_slug: str | None = None,
    jurisdiction: str | None = None,
    resource_id: str = "",
    metadata: dict[str, Any] | None = None,
    client_ip: str = "127.0.0.1",
) -> AuditLog:
    """Appends an immutable, SHA-256 hash-chained audit event."""
    last_row = (
        await db.execute(select(AuditLog).order_by(desc(AuditLog.seq_id)).limit(1))
    ).scalar_one_or_none()
    prev_hash = last_row.payload_hash if last_row else ("0" * 64)

    event_id = generate_uuidv7()
    ts = datetime.now(timezone.utc)
    meta = metadata or {}

    canonical = {
        "event_id": event_id,
        "timestamp_utc": ts.isoformat(),
        "tenant_id": tenant_id,
        "category_id": category_id,
        "group_id": group_id,
        "actor_user_id": actor_user_id,
        "actor_role": actor_role,
        "template_slug": template_slug,
        "jurisdiction": jurisdiction,
        "action": action,
        "resource_id": resource_id,
        "metadata": meta,
        "client_ip": client_ip,
    }
    payload_hash = compute_payload_hash(canonical, prev_hash)

    entry = AuditLog(
        event_id=event_id,
        timestamp_utc=ts,
        tenant_id=tenant_id,
        category_id=category_id,
        group_id=group_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        template_slug=template_slug,
        jurisdiction=jurisdiction,
        action=action,
        resource_id=resource_id,
        event_metadata=meta,
        payload_hash=payload_hash,
        previous_event_hash=prev_hash,
        client_ip=client_ip,
    )
    db.add(entry)
    await db.flush()
    return entry


async def verify_audit_chain(db: AsyncSession, tenant_id: str | None = None) -> tuple[bool, int, int | None, str]:
    """Verifies the global hash chain integrity across audit_logs."""
    rows = (await db.execute(select(AuditLog).order_by(AuditLog.seq_id.asc()))).scalars().all()
    if not rows:
        return True, 0, None, "Audit chain empty (0 events)."

    expected_prev = "0" * 64
    checked = 0
    for row in rows:
        if row.previous_event_hash != expected_prev:
            return (
                False,
                checked,
                row.seq_id,
                f"Hash chain link broken at seq_id={row.seq_id}: previous_event_hash mismatch.",
            )
        canonical = {
            "event_id": row.event_id,
            "timestamp_utc": row.timestamp_utc.astimezone(timezone.utc).isoformat()
            if row.timestamp_utc.tzinfo
            else row.timestamp_utc.replace(tzinfo=timezone.utc).isoformat(),
            "tenant_id": row.tenant_id,
            "category_id": row.category_id,
            "group_id": row.group_id,
            "actor_user_id": row.actor_user_id,
            "actor_role": row.actor_role,
            "template_slug": row.template_slug,
            "jurisdiction": row.jurisdiction,
            "action": row.action,
            "resource_id": row.resource_id,
            "metadata": row.event_metadata or {},
            "client_ip": row.client_ip,
        }
        recomputed = compute_payload_hash(canonical, row.previous_event_hash)
        if recomputed != row.payload_hash:
            return (
                False,
                checked,
                row.seq_id,
                f"Payload hash tamper detected at seq_id={row.seq_id}.",
            )
        expected_prev = row.payload_hash
        if tenant_id is None or row.tenant_id == tenant_id:
            checked += 1

    return True, checked, None, f"Verified {checked} immutable audit events."
