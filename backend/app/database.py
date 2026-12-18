from collections.abc import AsyncGenerator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import get_settings


class Base(DeclarativeBase):
    pass


_settings = get_settings()
engine = create_async_engine(
    _settings.database_url,
    echo=False,
    pool_pre_ping=True,
)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


async def apply_rls_context(
    session: AsyncSession,
    *,
    tenant_id: str | None = None,
    permitted_categories: list[str] | None = None,
    bypass_rls: bool = False,
) -> None:
    """Propagates tenant and category scope into PostgreSQL RLS session GUCs."""
    dialect = session.bind.dialect.name if session.bind else ""
    if dialect != "postgresql":
        return
    await session.execute(
        text("SELECT set_config('app.bypass_rls', :val, true)"),
        {"val": "on" if bypass_rls else "off"},
    )
    await session.execute(
        text("SELECT set_config('app.tenant_id', :val, true)"),
        {"val": tenant_id or ""},
    )
    await session.execute(
        text("SELECT set_config('app.permitted_categories', :val, true)"),
        {"val": ",".join(permitted_categories or [])},
    )
