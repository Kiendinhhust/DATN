"""
Agent Service — handles Enrollment and Heartbeat business logic.

Enrollment  : idempotent (re-enrollment re-issues token, updates metadata)
Heartbeat   : writes timestamp to Redis (fast path); DB sync via background job
"""
import hashlib
import uuid
from datetime import datetime, timezone

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis_client import record_heartbeat
from app.core.security import create_agent_token
from app.models.agent import Agent
from app.schemas.agent import AgentRegisterRequest, AgentRegisterResponse

log = structlog.get_logger(__name__)


async def enroll_agent(
    request: AgentRegisterRequest,
    db: AsyncSession,
) -> AgentRegisterResponse:
    """
    Idempotent enrollment:
    - Resolve the agent by agent_id first (fast path / known device).
    - If not found, fall back to fingerprint_hash so a re-installed OS maps
      back to its ORIGINAL agent_id instead of creating a duplicate record.
    - Otherwise → create a new Agent row.
    """
    # ── 1. Primary lookup by agent_id ──────────────────────────────────────────
    stmt = select(Agent).where(Agent.agent_id == request.uuid)
    agent: Agent | None = (await db.execute(stmt)).scalar_one_or_none()

    # ── 2. Fallback lookup by hardware fingerprint ─────────────────────────────
    if agent is None and request.fingerprint_hash:
        stmt = select(Agent).where(
            Agent.fingerprint_hash == request.fingerprint_hash
        )
        agent = (await db.execute(stmt)).scalar_one_or_none()
        if agent is not None:
            log.info(
                "AGENT_ID_LOADED",
                agent_id=str(agent.agent_id),
                matched_by="fingerprint_hash",
            )

    if agent is None:
        # ── 3. New device — create record using the agent-supplied UUID ─────────
        agent = Agent(
            agent_id=request.uuid,
            fingerprint_hash=request.fingerprint_hash,
            hostname=request.hostname,
            ip_address=request.ip_address,
            os_type=request.os_type,
            os_version=request.os_version,
            status="Online",
            last_seen=datetime.now(timezone.utc),
        )
        db.add(agent)
        await db.flush()
        log.info("AGENT_ID_CREATED", agent_id=str(agent.agent_id))
    else:
        # ── 4. Re-enrollment: refresh metadata, keep the original agent_id ──────
        agent.hostname = request.hostname
        agent.ip_address = request.ip_address
        agent.os_version = request.os_version
        agent.status = "Online"
        agent.last_seen = datetime.now(timezone.utc)
        if request.fingerprint_hash and not agent.fingerprint_hash:
            agent.fingerprint_hash = request.fingerprint_hash

    # Token subject must be the AUTHORITATIVE agent_id resolved above.
    token = create_agent_token(str(agent.agent_id))
    agent.token_hash = hashlib.sha256(token.encode()).hexdigest()

    await db.flush()
    log.info("AGENT_REGISTERED", agent_id=str(agent.agent_id),
             hostname=agent.hostname)

    return AgentRegisterResponse(agent_id=agent.agent_id, token=token)


async def process_heartbeat(agent_id: str, db: AsyncSession) -> None:
    """
    Fast path: write heartbeat timestamp to Redis (O(1)).
    DB status update is handled by the background Heartbeat Monitor job
    to avoid per-heartbeat DB writes at scale.
    """
    ts = datetime.now(timezone.utc).isoformat()
    await record_heartbeat(agent_id, ts)

    # Ensure status=Online in DB (only update if currently Offline)
    stmt = select(Agent).where(
        Agent.agent_id == uuid.UUID(agent_id),
        Agent.status == "Offline",
    )
    result = await db.execute(stmt)
    agent: Agent | None = result.scalar_one_or_none()
    if agent:
        agent.status = "Online"
        agent.last_seen = datetime.now(timezone.utc)
        await db.flush()
