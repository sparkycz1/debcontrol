"""Async DB engine and session factory."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextvars import ContextVar
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import get_settings

settings = get_settings()

# pool_pre_ping checks the connection before use (Postgres/the network can
# silently drop idle connections). pool_size/max_overflow are configurable
# (DB_POOL_SIZE/DB_MAX_OVERFLOW) — see the settings' own docstring for why
# the defaults are larger than SQLAlchemy's own (5/10).
engine = create_async_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    echo=False,
    # Error texts end up in logs and on Health -> Problems: never with the
    # values a statement carried (hashes, encrypted secrets, addresses).
    hide_parameters=True,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    expire_on_commit=False,
    autoflush=False,
)


@dataclass
class _RequestSession:
    session: AsyncSession
    # A route may wait for several things at once (`asyncio.gather`); a
    # session allows only one operation at a time.
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


_request_session: ContextVar[_RequestSession | None] = ContextVar("request_session", default=None)


async def get_db() -> AsyncGenerator[AsyncSession]:
    """FastAPI dependency providing a DB session for the lifetime of one request."""
    async with AsyncSessionLocal() as session:
        _request_session.set(_RequestSession(session))
        yield session


async def release_request_connection() -> None:
    """Give the current request's connection back to the pool before a long
    wait on something other than the database (a worker, an SSH handshake).

    Ends the read transaction; loaded objects stay usable
    (`expire_on_commit=False`) and the next query takes a new connection.
    Does nothing outside a request, and nothing while the session holds
    unsaved changes: whether to keep those is the route's decision.
    """
    current = _request_session.get()
    if current is None:
        return
    async with current.lock:
        session = current.session
        if session.in_transaction() and not (session.new or session.dirty or session.deleted):
            await session.commit()
