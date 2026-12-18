from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import HTTPException, status

from app.config import get_settings


def hash_password(password: str) -> str:
    """PBKDF2-HMAC-SHA256 password hashing with 16-byte random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256$200000${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def create_access_token(
    *,
    user_id: str,
    tenant_id: str | None,
    role: str,
    email: str,
) -> tuple[str, str, datetime]:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.access_token_expire_minutes)
    jti = secrets.token_urlsafe(24)
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "email": email,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, expires_at


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        return jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc


def mint_hitl_approval_token(
    *,
    draft_id: str,
    tenant_id: str,
    category_id: str,
    approver_user_id: str,
    ttl_minutes: int = 15,
) -> tuple[str, str]:
    """Issues a short-lived cryptographically signed approval token bound to draft + category."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    jti = secrets.token_urlsafe(18)
    payload = {
        "typ": "HITL_APPROVAL",
        "jti": jti,
        "draft_id": draft_id,
        "tenant_id": tenant_id,
        "category_id": category_id,
        "approver_user_id": approver_user_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
    }
    token = jwt.encode(payload, settings.hitl_approval_hmac_secret, algorithm="HS256")
    return token, jti


def verify_hitl_approval_token(
    token: str,
    *,
    expected_draft_id: str,
    expected_tenant_id: str,
    expected_category_id: str,
) -> dict[str, Any]:
    settings = get_settings()
    try:
        claims = jwt.decode(token, settings.hitl_approval_hmac_secret, algorithms=["HS256"])
    except jwt.InvalidTokenError as exc:
        raise ValueError(f"Invalid or expired HITL approval_token: {exc}") from exc

    if claims.get("typ") != "HITL_APPROVAL":
        raise ValueError("Token type mismatch")
    if claims.get("draft_id") != expected_draft_id:
        raise ValueError("approval_token draft_id mismatch")
    if claims.get("tenant_id") != expected_tenant_id:
        raise ValueError("approval_token tenant_id mismatch")
    if claims.get("category_id") != expected_category_id:
        raise ValueError("approval_token category_id mismatch")
    return claims


def sign_mcp_context(context: dict[str, Any]) -> str:
    """Computes HMAC-SHA256 signature over canonical MCP caller context."""
    settings = get_settings()
    canonical = json.dumps(context, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(
        settings.mcp_context_hmac_secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()


def verify_mcp_context(context: dict[str, Any], signature: str) -> bool:
    expected = sign_mcp_context(context)
    return hmac.compare_digest(expected, signature)
