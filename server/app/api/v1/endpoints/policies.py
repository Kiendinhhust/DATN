"""
Policy distribution endpoint (policy-driven SCA).

Agent (agent JWT):
  GET /policies/active   — active rules the agent must collect & evaluate

The agent uses each rule's check_type + config_file_path to decide how to
collect data (read file / run command / read registry), then ships the raw
content back to the server's SCA Engine for regex evaluation.
"""
from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_agent_id
from app.models.policy import Policy
from app.schemas.scan import PolicyActiveOut

router = APIRouter(prefix="/policies", tags=["Policies"])


@router.get("/active", response_model=List[PolicyActiveOut])
async def list_active_policies(
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
    os_target: Optional[str] = Query(
        None, description="Filter to this OS (plus 'Any'); omit for all active"
    ),
) -> List[PolicyActiveOut]:
    stmt = select(Policy).where(Policy.is_active == True)  # noqa: E712
    if os_target:
        stmt = stmt.where(Policy.os_target.in_([os_target, "Any"]))
    rows = (await db.execute(stmt)).scalars().all()
    return [PolicyActiveOut.model_validate(p) for p in rows]
