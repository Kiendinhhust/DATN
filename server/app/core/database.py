"""
Async SQLAlchemy engine + session factory.
Uses asyncpg driver for PostgreSQL non-blocking I/O.

Timeout strategy (fail-fast to prevent cascading ReadTimeout on agents):
  connect_timeout=5   → asyncpg gives up each TCP attempt after 5 s
                        (default is 60 s — longer than agent's httpx timeout)
  pool_timeout=10     → SQLAlchemy stops waiting for a free pool slot after 10 s
                        (default is 30 s — identical to agent timeout, causes race)
  pool_pre_ping=True  → stale connections are recycled before use, not during request

Error-to-HTTP mapping in get_db:
  OSError             → HTTP 503  (asyncpg TCP-level: ECONNREFUSED, ETIMEDOUT)
  OperationalError    → HTTP 503  (SQLAlchemy wraps most asyncpg DB errors)
  SATimeoutError      → HTTP 503  (pool_timeout exceeded waiting for a free slot)
  Any other exception → re-raised (logic errors become HTTP 500 as intended)
"""
from typing import AsyncGenerator

from fastapi import HTTPException, status
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as SATimeoutError
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings

# Tuple of all exception types that indicate the DB is temporarily unreachable.
# Caught in get_db and converted to HTTP 503 so agents receive a retriable
# status code instead of a generic 500 Internal Server Error.
_DB_CONNECTIVITY_ERRORS = (OperationalError, SATimeoutError, OSError)

# ── Engine (connection pool) ───────────────────────────────────────────────────
engine = create_async_engine(
    settings.DATABASE_URL,
    pool_size=20,           # base pool — handles N concurrent agents
    max_overflow=40,        # burst capacity
    pool_pre_ping=True,     # drop stale connections automatically
    pool_timeout=10,        # fail fast: raise after 10 s waiting for pool slot
    connect_args={
        # asyncpg-specific: TCP connection timeout per attempt (seconds).
        # Without this, asyncpg inherits the OS TCP timeout (~60-120 s),
        # which outlasts the agent's httpx.Client(timeout=30) and causes ReadTimeout.
        "timeout": 5,
    },
    echo=settings.DEBUG,
)

# ── Session factory ───────────────────────────────────────────────────────────
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


# ── Base class for all ORM models ──────────────────────────────────────────────
class Base(DeclarativeBase):
    pass


# ── Dependency for FastAPI ─────────────────────────────────────────────────────
async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    Yield an async DB session; commit on success, rollback on error.

    DB connectivity errors (OSError / OperationalError / pool timeout) are
    converted to HTTP 503 Service Unavailable here — the single authoritative
    location — so every endpoint that depends on get_db automatically returns
    503 when PostgreSQL is unreachable, without any per-endpoint try/except.

    Application logic errors (ValueError, KeyError, etc.) are NOT caught here
    and continue to propagate so they surface as HTTP 500 as intended.
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except _DB_CONNECTIVITY_ERRORS as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Database is temporarily unavailable. "
                    "The server is retrying — please try again in a few seconds."
                ),
            ) from exc
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
