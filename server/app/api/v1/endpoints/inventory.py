"""
Software Inventory endpoints.

Agent (agent JWT):
  POST /inventory/software            — push installed software list

Admin (admin JWT):
  GET  /agents/{agent_id}/software    — inventory of one agent
  GET  /software/search               — system-wide software search
"""
import uuid
from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_admin, get_current_agent_id
from app.models.agent import Agent
from app.models.installed_software import InstalledSoftware
from app.schemas.inventory import (
    SoftwareInventoryRequest,
    SoftwareInventoryResponse,
    SoftwareOut,
    SoftwareSearchOut,
)
from app.services.inventory_service import sync_inventory

router = APIRouter(tags=["Inventory"])


# ── Submit inventory (agent) ───────────────────────────────────────────────────
@router.post("/inventory/software", response_model=SoftwareInventoryResponse)
async def submit_inventory(
    body: SoftwareInventoryRequest,
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
) -> SoftwareInventoryResponse:
    if str(body.agent_id) != agent_id:
        raise HTTPException(status_code=403, detail="Token/agent_id mismatch")
    return await sync_inventory(body, db)


# ── Per-agent inventory (admin) ────────────────────────────────────────────────
@router.get("/agents/{agent_id}/software", response_model=List[SoftwareOut])
async def list_agent_software(
    agent_id: uuid.UUID,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    q: Optional[str] = None,
    limit: int = Query(100, le=500),
    offset: int = 0,
) -> List[SoftwareOut]:
    stmt = (
        select(InstalledSoftware)
        .where(InstalledSoftware.agent_id == agent_id)
        .order_by(InstalledSoftware.name)
    )
    if q:
        stmt = stmt.where(InstalledSoftware.name.ilike(f"%{q.lower()}%"))
    stmt = stmt.offset(offset).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [SoftwareOut.model_validate(r) for r in rows]


# ── System-wide search (admin) ─────────────────────────────────────────────────
@router.get("/software/search", response_model=List[SoftwareSearchOut])
async def search_software(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    q: Optional[str] = None,
    os_type: Optional[str] = None,
    limit: int = Query(100, le=500),
    offset: int = 0,
) -> List[SoftwareSearchOut]:
    stmt = (
        select(InstalledSoftware, Agent.hostname)
        .join(Agent, Agent.agent_id == InstalledSoftware.agent_id)
        .order_by(InstalledSoftware.name)
    )
    if q:
        stmt = stmt.where(InstalledSoftware.name.ilike(f"%{q.lower()}%"))
    if os_type:
        stmt = stmt.where(InstalledSoftware.os_type == os_type)
    stmt = stmt.offset(offset).limit(limit)

    rows = (await db.execute(stmt)).all()
    return [
        SoftwareSearchOut(
            **SoftwareOut.model_validate(sw).model_dump(),
            hostname=hostname,
        )
        for sw, hostname in rows
    ]
