from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.tables import ContactsPIIVault, ExtractedRecord, TenantKey


def _get_master_kek() -> bytes:
    raw = base64.b64decode(get_settings().master_kek_b64)
    if len(raw) not in (16, 24, 32):
        # Derive deterministic 32-byte key if dev string wasn't exact length
        return hashlib.sha256(raw).digest()
    return raw


def wrap_dek(dek: bytes) -> str:
    kek = _get_master_kek()
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, dek, b"tenant-dek-v1")
    return base64.b64encode(nonce + ct).decode("ascii")


def unwrap_dek(wrapped_b64: str) -> bytes:
    kek = _get_master_kek()
    blob = base64.b64decode(wrapped_b64)
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(kek).decrypt(nonce, ct, b"tenant-dek-v1")


def encrypt_platform_secret(plaintext: str) -> str:
    """Encrypts a platform-level secret (e.g. external API token) using Master KEK."""
    kek = _get_master_kek()
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, plaintext.encode("utf-8"), b"platform-ext-api-v1")
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_platform_secret(wrapped_b64: str) -> str:
    kek = _get_master_kek()
    blob = base64.b64decode(wrapped_b64)
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(kek).decrypt(nonce, ct, b"platform-ext-api-v1").decode("utf-8")


def mask_secret_token(secret: str) -> str:
    s = secret.strip()
    if not s:
        return ""
    if len(s) <= 8:
        return f"{s[:2]}***"
    return f"{s[:4]}***{s[-4:]}"


async def get_or_create_tenant_dek(db: AsyncSession, tenant_id: str) -> tuple[bytes, int]:
    key_row = (
        await db.execute(select(TenantKey).where(TenantKey.tenant_id == tenant_id))
    ).scalar_one_or_none()
    if key_row is None:
        dek = AESGCM.generate_key(bit_length=256)
        key_row = TenantKey(
            tenant_id=tenant_id,
            encrypted_dek_b64=wrap_dek(dek),
            key_version=1,
        )
        db.add(key_row)
        await db.flush()
        return dek, 1
    return unwrap_dek(key_row.encrypted_dek_b64), key_row.key_version


def hash_pii_payload(pii_data: dict[str, Any]) -> str:
    normalized = json.dumps(pii_data, sort_keys=True, separators=(",", ":"), default=str).lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def hash_identifier(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()


async def encrypt_pii_to_vault(
    db: AsyncSession,
    *,
    tenant_id: str,
    category_id: str,
    pii_data: dict[str, Any],
) -> ContactsPIIVault:
    dek, key_version = await get_or_create_tenant_dek(db, tenant_id)
    nonce = os.urandom(12)
    plaintext = json.dumps(pii_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad = f"{tenant_id}:{category_id}".encode("utf-8")
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)

    vault_row = ContactsPIIVault(
        tenant_id=tenant_id,
        category_id=category_id,
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        key_version=key_version,
        pii_hash_sha256=hash_pii_payload(pii_data),
    )
    db.add(vault_row)
    await db.flush()
    return vault_row


async def decrypt_pii_from_vault(
    db: AsyncSession,
    *,
    vault_row: ContactsPIIVault,
) -> dict[str, Any]:
    if vault_row.is_erased:
        return {"erased": True, "notice": "GDPR/PDPA crypto-shredded"}
    dek, _ = await get_or_create_tenant_dek(db, vault_row.tenant_id)
    nonce = base64.b64decode(vault_row.nonce_b64)
    ciphertext = base64.b64decode(vault_row.ciphertext_b64)
    aad = f"{vault_row.tenant_id}:{vault_row.category_id}".encode("utf-8")
    plaintext = AESGCM(dek).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


async def crypto_shred_record_pii(
    db: AsyncSession,
    *,
    record: ExtractedRecord,
) -> datetime:
    """One-click GDPR crypto-shredding: wipes ciphertext and marks record ERASED."""
    now = datetime.now(timezone.utc)
    if record.pii_vault_ref_id:
        vault_row = (
            await db.execute(
                select(ContactsPIIVault).where(
                    ContactsPIIVault.pii_vault_ref_id == record.pii_vault_ref_id
                )
            )
        ).scalar_one_or_none()
        if vault_row:
            vault_row.ciphertext_b64 = "[CRYPTO_SHREDDED]"
            vault_row.nonce_b64 = "[CRYPTO_SHREDDED]"
            vault_row.is_erased = True
            vault_row.erased_at_utc = now

    record.compliance_status = "ERASED"
    notes = list(record.compliance_notes or [])
    notes.append(f"Erased via GDPR/PDPA crypto-shredding at {now.isoformat()}")
    record.compliance_notes = notes
    await db.flush()
    return now


def mask_value(key: str, val: Any) -> Any:
    if val is None or val == "":
        return val
    if isinstance(val, dict):
        return {k: mask_value(k, v) for k, v in val.items()}
    s = str(val)
    lk = key.lower()
    if "@" in s or "email" in lk:
        parts = s.split("@", 1)
        if len(parts) == 2:
            local, domain = parts
            return f"{local[:1]}***@{domain}"
    if "phone" in lk or s.startswith("+"):
        return f"{s[:3]}****{s[-2:]}" if len(s) > 5 else "****"
    if "linkedin" in lk or "linkedin.com" in s.lower():
        return "https://linkedin.com/in/[REDACTED]"
    parts = s.split()
    return " ".join(f"{p[:1]}***" for p in parts) if parts else "***"


def mask_pii_dict(pii_data: dict[str, Any]) -> dict[str, Any]:
    return {k: mask_value(k, v) for k, v in pii_data.items()}
