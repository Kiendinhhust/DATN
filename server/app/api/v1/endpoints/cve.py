"""
CVE scan endpoints (server-side, inventory-driven).

Admin (admin JWT):
  POST /scans/cve/{agent_id}          — trigger a scan over the agent's inventory
  GET  /agents/{agent_id}/cve-results — list detected vulnerabilities
"""
import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.database import get_db
from app.core.deps import get_current_admin
from app.models.agent import Agent
from app.models.audit_log import AuditLog
from app.models.scan_result import ScanResult
from app.schemas.scan import ScanResultOut, ScanSubmitResponse
from app.services.cve_engine import run_cve_scan_from_inventory

router = APIRouter(tags=["CVE"])


# ── Trigger inventory-driven CVE scan (admin) ──────────────────────────────────
@router.post("/scans/cve/{agent_id}", response_model=ScanSubmitResponse)
async def trigger_cve_scan(
    agent_id: uuid.UUID,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> ScanSubmitResponse:
    agent = (
        await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    ).scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    result = await run_cve_scan_from_inventory(agent_id, db)
    db.add(AuditLog(
        admin_username=admin.username,
        agent_id=agent_id,
        action_type="SCAN_MANUAL",
        target_reference=str(agent_id),
        execution_status="SUCCESS",
    ))
    return result


# ── List CVE findings for an agent (admin) ─────────────────────────────────────
@router.get("/agents/{agent_id}/cve-results", response_model=List[ScanResultOut])
async def list_cve_results(
    agent_id: uuid.UUID,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    limit: int = Query(200, le=500),
    offset: int = 0,
) -> List[ScanResultOut]:
    stmt = (
        select(ScanResult)
        .options(joinedload(ScanResult.agent))
        .where(
            ScanResult.agent_id == agent_id,
            ScanResult.scan_type == "CVE",
        )
        .order_by(ScanResult.scan_date.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = (await db.execute(stmt)).unique().scalars().all()
    return [
        ScanResultOut(
            result_id=r.result_id,
            agent_id=r.agent_id,
            hostname=r.agent.hostname if r.agent else "unknown",
            ip_address=r.agent.ip_address if r.agent else "unknown",
            scan_type=r.scan_type,
            reference_id=r.reference_id,
            status=r.status,
            details=r.details,
            scan_date=r.scan_date,
        )
        for r in rows
    ]
