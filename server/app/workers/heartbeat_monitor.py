"""
Heartbeat Monitor — background asyncio task.

Runs every 60 seconds. Queries agents with status='Online' whose
last_seen timestamp is older than HEARTBEAT_TIMEOUT_SECONDS.
Marks them as Offline in PostgreSQL.

This decouples the hot-path (heartbeat API → Redis write) from
the cold-path (DB status update), enabling the system to handle
thousands of concurrent heartbeat calls without DB bottleneck.

Resilience strategy:
  - DB connection errors → WARNING log (not ERROR), exponential back-off up to 5 min.
    This avoids log spam when PostgreSQL is temporarily unavailable at startup.
  - Other unexpected errors → ERROR log, normal 60 s interval (potential bug).
  - CancelledError propagates immediately for clean shutdown.
"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.exc import OperationalError, TimeoutError as SATimeoutError

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.agent import Agent

logger = logging.getLogger(__name__)

_task: asyncio.Task | None = None

# Back-off ladder (seconds) when DB is unreachable: 15s, 30s, 60s, 120s, 300s
_BACKOFF_STEPS = [15, 30, 60, 120, 300]


async def _monitor_loop() -> None:
    """Inner loop — runs indefinitely until cancelled."""
    logger.info("Heartbeat monitor started (interval=60s, db_timeout=5s)")
    _consecutive_db_failures = 0

    while True:
        try:
            await _check_offline_agents()
            if _consecutive_db_failures > 0:
                logger.info("Heartbeat monitor: database connection restored.")
            _consecutive_db_failures = 0
            await asyncio.sleep(60)

        except asyncio.CancelledError:
            raise

        except (OperationalError, SATimeoutError, OSError, ConnectionRefusedError) as exc:
            # Database is down or unreachable — use exponential back-off.
            _consecutive_db_failures += 1
            backoff = _BACKOFF_STEPS[
                min(_consecutive_db_failures - 1, len(_BACKOFF_STEPS) - 1)
            ]
            logger.warning(
                "Heartbeat monitor: database unavailable (attempt %d), "
                "retrying in %ds. Cause: %s",
                _consecutive_db_failures,
                backoff,
                exc,
            )
            await asyncio.sleep(backoff)

        except Exception as exc:
            # Unexpected error — log as ERROR (potential application bug).
            logger.error(
                "Heartbeat monitor: unexpected error — %s: %s",
                type(exc).__name__,
                exc,
                exc_info=True,
            )
            await asyncio.sleep(60)


async def _check_offline_agents() -> None:
    """Mark agents as Offline if last_seen exceeds timeout threshold."""
    cutoff = datetime.now(timezone.utc) - timedelta(
        seconds=settings.HEARTBEAT_TIMEOUT_SECONDS
    )

    async with AsyncSessionLocal() as db:
        stmt = (
            update(Agent)
            .where(
                Agent.status == "Online",
                Agent.last_seen < cutoff,
            )
            .values(status="Offline")
            .returning(Agent.agent_id, Agent.hostname)
        )
        result = await db.execute(stmt)
        await db.commit()

        offline_agents = result.fetchall()
        if offline_agents:
            for row in offline_agents:
                logger.warning(
                    "Agent OFFLINE: %s (%s) — no heartbeat since %s",
                    row.hostname,
                    row.agent_id,
                    cutoff.isoformat(),
                )


async def start_heartbeat_monitor() -> None:
    """Launch the monitor as a background asyncio Task."""
    global _task
    _task = asyncio.create_task(_monitor_loop(), name="heartbeat_monitor")


async def stop_heartbeat_monitor() -> None:
    """Gracefully cancel the monitor on application shutdown."""
    global _task
    if _task and not _task.done():
        _task.cancel()
        try:
            await _task
        except asyncio.CancelledError:
            pass
    logger.info("Heartbeat monitor stopped")
