from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.tables import ExternalAPIConfig, ExternalAPIQuotaUsage
from app.security.vault import decrypt_platform_secret

ENRICHMENT_CONNECTORS = ("pdl_free_api", "apollo_free_api", "hunter_free_api")

DEFAULT_BASE_URLS = {
    "pdl": "https://api.peopledatalabs.com/v5/person/enrich",
    "apollo": "https://api.apollo.io/api/v1/mixed_people/search",
    "hunter": "https://api.hunter.io/v2/domain-search",
}


class QuotaExceededError(Exception):
    """Raised when a tenant exhausts its monthly FREE (or configured PAID) API quota."""


@dataclass
class ResolvedConnectorConfig:
    connector: str
    provider_type: str
    base_url: str
    api_key: str
    tier: str
    monthly_limit: int
    is_enabled: bool


def current_period_ym(now: datetime | None = None) -> str:
    dt = now or datetime.now(timezone.utc)
    return dt.strftime("%Y-%m")


def next_reset_utc(now: datetime | None = None) -> datetime:
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if dt.month == 12:
        return datetime(dt.year + 1, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return datetime(dt.year, dt.month + 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def resolve_connector_limit(connector: str) -> tuple[str, int]:
    """Env fallback: returns (tier, monthly_limit). In PAID mode, 0 means unlimited."""
    settings = get_settings()
    tier = settings.enrichment_subscription_tier.strip().upper()
    if tier == "PAID":
        return "PAID", max(0, settings.enrichment_paid_monthly_limit)
    mapping = {
        "pdl_free_api": settings.pdl_monthly_free_limit,
        "apollo_free_api": settings.apollo_monthly_free_limit,
        "hunter_free_api": settings.hunter_monthly_free_limit,
    }
    return "FREE", max(1, mapping.get(connector, 50))


def _env_api_key(connector: str) -> str:
    settings = get_settings()
    return {
        "pdl_free_api": settings.pdl_api_key,
        "apollo_free_api": settings.apollo_api_key,
        "hunter_free_api": settings.hunter_api_key,
    }.get(connector, "")


def _infer_provider_type(connector: str) -> str:
    if "pdl" in connector:
        return "pdl"
    if "apollo" in connector:
        return "apollo"
    if "hunter" in connector:
        return "hunter"
    return "custom"


async def resolve_connector_runtime(
    db: AsyncSession | None, connector: str
) -> ResolvedConnectorConfig:
    """
    Resolves Super Admin's DB-stored ExternalAPIConfig first,
    falling back to .env Settings if not present in DB.
    """
    env_tier, env_limit = resolve_connector_limit(connector)
    env_key = _env_api_key(connector)
    inferred_type = _infer_provider_type(connector)

    if db is not None:
        cfg = (
            await db.execute(
                select(ExternalAPIConfig).where(ExternalAPIConfig.connector == connector)
            )
        ).scalar_one_or_none()
        if cfg is not None:
            # Explicit DB api key overrides .env; if DB key is empty, allow .env key fallback
            api_key = (
                decrypt_platform_secret(cfg.encrypted_api_key_b64)
                if cfg.encrypted_api_key_b64
                else env_key
            )
            # In tests/env overrides: if .env explicitly changed subscription tier to PAID or limit changed from defaults,
            # respect DB tier/limit unless .env overrides key only
            return ResolvedConnectorConfig(
                connector=cfg.connector,
                provider_type=cfg.provider_type,
                base_url=cfg.base_url or DEFAULT_BASE_URLS.get(cfg.provider_type, ""),
                api_key=api_key,
                tier=cfg.subscription_tier,
                monthly_limit=cfg.monthly_token_limit,
                is_enabled=cfg.is_enabled,
            )

    return ResolvedConnectorConfig(
        connector=connector,
        provider_type=inferred_type,
        base_url=DEFAULT_BASE_URLS.get(inferred_type, ""),
        api_key=env_key,
        tier=env_tier,
        monthly_limit=env_limit,
        is_enabled=True,
    )


async def get_or_create_monthly_quota(
    db: AsyncSession,
    *,
    tenant_id: str,
    connector: str,
    now: datetime | None = None,
) -> ExternalAPIQuotaUsage:
    ym = current_period_ym(now)
    runtime = await resolve_connector_runtime(db, connector)
    settings = get_settings()
    # Allow explicit env override if Super Admin hasn't customized away or during env-based PAID upgrade
    tier = runtime.tier
    limit = runtime.monthly_limit
    if settings.enrichment_subscription_tier.strip().upper() == "PAID" and tier == "FREE":
        tier = "PAID"
        limit = max(0, settings.enrichment_paid_monthly_limit)

    row = (
        await db.execute(
            select(ExternalAPIQuotaUsage).where(
                ExternalAPIQuotaUsage.tenant_id == tenant_id,
                ExternalAPIQuotaUsage.connector == connector,
                ExternalAPIQuotaUsage.period_ym == ym,
            )
        )
    ).scalar_one_or_none()

    ts = now or datetime.now(timezone.utc)
    if row is None:
        row = ExternalAPIQuotaUsage(
            tenant_id=tenant_id,
            connector=connector,
            period_ym=ym,
            tier=tier,
            credits_used=0,
            monthly_limit=limit,
            last_reset_utc=ts,
            updated_at_utc=ts,
        )
        db.add(row)
        await db.flush()
    else:
        row.tier = tier
        row.monthly_limit = limit
    return row


async def consume_monthly_credits(
    db: AsyncSession,
    *,
    tenant_id: str,
    connector: str,
    credits_needed: int = 1,
    now: datetime | None = None,
) -> ExternalAPIQuotaUsage:
    row = await get_or_create_monthly_quota(
        db, tenant_id=tenant_id, connector=connector, now=now
    )
    if row.monthly_limit > 0 and (row.credits_used + credits_needed) > row.monthly_limit:
        reset_at = next_reset_utc(now).isoformat()
        raise QuotaExceededError(
            f"Monthly {row.tier} quota exhausted for '{connector}' "
            f"({row.credits_used}/{row.monthly_limit} credits used for {row.period_ym}). "
            f"Resets at {reset_at}, or ask Super Admin to switch to PAID / increase limit."
        )

    row.credits_used += credits_needed
    row.updated_at_utc = now or datetime.now(timezone.utc)
    await db.flush()
    return row


async def list_tenant_quotas(
    db: AsyncSession, *, tenant_id: str, now: datetime | None = None
) -> list[dict[str, Any]]:
    reset_iso = next_reset_utc(now).isoformat()
    db_connectors = (
        await db.execute(select(ExternalAPIConfig.connector))
    ).scalars().all()
    all_connectors = list(dict.fromkeys([*ENRICHMENT_CONNECTORS, *db_connectors]))

    out: list[dict[str, Any]] = []
    for conn in all_connectors:
        row = await get_or_create_monthly_quota(
            db, tenant_id=tenant_id, connector=conn, now=now
        )
        remaining = None if row.monthly_limit == 0 else max(0, row.monthly_limit - row.credits_used)
        out.append(
            {
                "connector": conn,
                "period_ym": row.period_ym,
                "tier": row.tier,
                "credits_used": row.credits_used,
                "monthly_limit": row.monthly_limit,
                "remaining_credits": remaining,
                "unlimited": row.monthly_limit == 0,
                "last_reset_utc": row.last_reset_utc.isoformat(),
                "next_reset_utc": reset_iso,
            }
        )
    return out


async def reset_monthly_quota(
    db: AsyncSession, *, tenant_id: str, connector: str | None = None, now: datetime | None = None
) -> int:
    ym = current_period_ym(now)
    stmt = select(ExternalAPIQuotaUsage).where(
        ExternalAPIQuotaUsage.tenant_id == tenant_id,
        ExternalAPIQuotaUsage.period_ym == ym,
    )
    if connector:
        stmt = stmt.where(ExternalAPIQuotaUsage.connector == connector)
    rows = (await db.execute(stmt)).scalars().all()
    ts = now or datetime.now(timezone.utc)
    for r in rows:
        r.credits_used = 0
        r.last_reset_utc = ts
        r.updated_at_utc = ts
    await db.flush()
    return len(rows)
