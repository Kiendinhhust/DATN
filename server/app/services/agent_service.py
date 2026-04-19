"""
Agent Service — handles Enrollment and Heartbeat business logic.

Enrollment  : idempotent (re-enrollment re-issues token, updates metadata)
Heartbeat   : writes timestamp to Redis (fast path); DB sync via background job
"""
import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis_client import record_heartbeat
from app.core.security import create_agent_token
from app.models.agent import Agent
from app.schemas.agent import AgentRegisterRequest, AgentRegisterResponse


async def enroll_agent(
    request: AgentRegisterRequest,
    db: AsyncSession,
) -> AgentRegisterResponse:
    """
    Idempotent enrollment:
    - If agent UUID already exists → re-issue token, update metadata
    - Else → create new Agent row
    """
    stmt = select(Agent).where(Agent.agent_id == request.uuid)
    result = await db.execute(stmt)
    agent: Agent | None = result.scalar_one_or_none()

    token = create_agent_token(str(request.uuid))
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    if agent is None:
        agent = Agent(
            agent_id=request.uuid,
            hostname=request.hostname,
            ip_address=request.ip_address,
            os_type=request.os_type,
            os_version=request.os_version,
            status="Online",
            last_seen=datetime.now(timezone.utc),
            token_hash=token_hash,
        )
        db.add(agent)
    else:
        # Re-enrollment: refresh metadata
        agent.hostname = request.hostname
        agent.ip_address = request.ip_address
        agent.os_version = request.os_version
        agent.status = "Online"
        agent.last_seen = datetime.now(timezone.utc)
        agent.token_hash = token_hash

    await db.flush()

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
