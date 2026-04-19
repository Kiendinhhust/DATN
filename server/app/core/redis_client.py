"""
Async Redis client — used for Heartbeat state caching.

Pattern:
  Key  : heartbeat:{agent_id}
  Value: ISO-8601 timestamp of last heartbeat
  TTL  : HEARTBEAT_TIMEOUT_SECONDS × 2  (graceful window)

A background job reads expired keys → marks agents Offline in PostgreSQL.
"""
from typing import Optional

import redis.asyncio as aioredis

from app.core.config import settings

_redis: Optional[aioredis.Redis] = None


async def get_redis() -> aioredis.Redis:
    """Return singleton async Redis connection."""
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(
            settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
            max_connections=50,
        )
    return _redis


async def close_redis() -> None:
    global _redis
    if _redis:
        await _redis.aclose()
        _redis = None


# ── Heartbeat helpers ──────────────────────────────────────────────────────────
async def record_heartbeat(agent_id: str, ts: str) -> None:
    """Write heartbeat timestamp with TTL."""
    r = await get_redis()
    ttl = settings.HEARTBEAT_TIMEOUT_SECONDS * 2
    await r.setex(f"heartbeat:{agent_id}", ttl, ts)


async def get_last_heartbeat(agent_id: str) -> Optional[str]:
    r = await get_redis()
    return await r.get(f"heartbeat:{agent_id}")


async def delete_heartbeat(agent_id: str) -> None:
    r = await get_redis()
    await r.delete(f"heartbeat:{agent_id}")
