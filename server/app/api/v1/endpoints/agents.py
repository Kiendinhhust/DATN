"""
Agent management endpoints (UC01).

Public  : POST /register   (no auth — first contact)
Agent   : POST /heartbeat  (agent JWT required)
Admin   : GET  /           (admin JWT required)
Admin   : GET  /{agent_id} (admin JWT required)
Admin   : DELETE /{agent_id}/revoke
"""
import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_admin, get_current_agent_id
from app.models.agent import Agent
from app.models.audit_log import AuditLog
from app.schemas.agent import (
    AgentListResponse,
    AgentOut,
    AgentRegisterRequest,
    AgentRegisterResponse,
    HeartbeatResponse,
)
from app.services.agent_service import enroll_agent, process_heartbeat

router = APIRouter(prefix="/agents", tags=["Agents"])


# ── Enrollment (public, no JWT) ────────────────────────────────────────────────
@router.post(
    "/register",
    response_model=AgentRegisterResponse,
    status_code=status.HTTP_200_OK,
    summary="Agent self-enrollment (UC01)",
)
async def register_agent(
    body: AgentRegisterRequest,
    db: AsyncSession = Depends(get_db),
) -> AgentRegisterResponse:
    return await enroll_agent(body, db)


# ── Heartbeat (agent JWT) ──────────────────────────────────────────────────────
@router.post(
    "/heartbeat",
    response_model=HeartbeatResponse,
    summary="Agent heartbeat ping (UC01)",
)
async def heartbeat(
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
) -> HeartbeatResponse:
    await process_heartbeat(agent_id, db)
    return HeartbeatResponse(server_time=datetime.now(timezone.utc))


# ── List agents (admin JWT) ────────────────────────────────────────────────────
@router.get(
    "/",
    response_model=AgentListResponse,
    summary="List all agents (Dashboard)",
)
async def list_agents(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    skip: int = 0,
    limit: int = 50,
) -> AgentListResponse:
    result = await db.execute(
        select(Agent).order_by(Agent.created_at.desc()).offset(skip).limit(limit)
    )
    agents = result.scalars().all()
    total_result = await db.execute(select(Agent))
    total = len(total_result.scalars().all())
    return AgentListResponse(total=total, items=[AgentOut.model_validate(a) for a in agents])


# ── Get single agent ───────────────────────────────────────────────────────────
@router.get("/{agent_id}", response_model=AgentOut)
async def get_agent(
    agent_id: uuid.UUID,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> AgentOut:
    result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return AgentOut.model_validate(agent)


# ── Revoke agent ───────────────────────────────────────────────────────────────
@router.delete("/{agent_id}/revoke", status_code=status.HTTP_200_OK)
async def revoke_agent(
    agent_id: uuid.UUID,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    agent.status = "Revoked"
    db.add(AuditLog(
        admin_username=admin.username,
        agent_id=agent_id,
        action_type="AGENT_REVOKE",
        target_reference=str(agent_id),
        execution_status="SUCCESS",
    ))
    return {"message": f"Agent {agent.hostname} revoked"}
