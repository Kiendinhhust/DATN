"""
Scan submission and result query endpoints (UC02).

Agent endpoints (agent JWT):
  POST /scans/sca/results   — push raw config data
  POST /scans/cve/results   — push installed software list

Admin endpoints (admin JWT):
  GET  /scans/results       — query results with filters
  GET  /scans/results/{id}
  GET  /scans/policies      — manage CIS Benchmark rules
  POST /scans/policies
  GET  /scans/cve-database
"""
import uuid
from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.database import get_db
from app.core.deps import get_current_admin, get_current_agent_id
from app.models.agent import Agent
from app.models.cve import CVEEntry
from app.models.policy import Policy
from app.models.scan_result import ScanResult
from app.schemas.scan import (
    AgentScanSummary,
    CVEScanRequest,
    CVEOut,
    PolicyOut,
    SCAScanRequest,
    ScanResultOut,
    ScanSession,
    ScanSubmitResponse,
)
from app.services.cve_engine import run_cve_engine
from app.services.sca_engine import run_sca_engine

router = APIRouter(prefix="/scans", tags=["Scans"])


# ── SCA submission (agent) ─────────────────────────────────────────────────────
@router.post(
    "/sca/results",
    response_model=ScanSubmitResponse,
    summary="Agent pushes SCA config data (UC02)",
)
async def submit_sca(
    body: SCAScanRequest,
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
) -> ScanSubmitResponse:
    if str(body.agent_id) != agent_id:
        raise HTTPException(status_code=403, detail="Token/agent_id mismatch")
    return await run_sca_engine(body, db)


# ── CVE submission (agent) ─────────────────────────────────────────────────────
@router.post(
    "/cve/results",
    response_model=ScanSubmitResponse,
    summary="Agent pushes installed software for CVE check (UC02)",
)
async def submit_cve(
    body: CVEScanRequest,
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
) -> ScanSubmitResponse:
    if str(body.agent_id) != agent_id:
        raise HTTPException(status_code=403, detail="Token/agent_id mismatch")
    return await run_cve_engine(body, db)


# ── Agent-centric summary (admin) ─────────────────────────────────────────────
@router.get("/summary", response_model=List[AgentScanSummary])
async def agent_scan_summary(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> List[AgentScanSummary]:
    """
    Returns one row per agent with aggregated scan statistics.
    Used by the Agent-centric overview (Level 1) in the Dashboard.
    Single query with GROUP BY — no N+1.
    """
    stmt = (
        select(
            Agent.agent_id,
            Agent.hostname,
            Agent.ip_address,
            Agent.os_type,
            Agent.status.label("agent_status"),
            func.count(ScanResult.result_id).label("total_results"),
            func.sum(
                case((ScanResult.status == "FAIL", 1), else_=0)
            ).label("fail_count"),
            func.sum(
                case((ScanResult.status == "PASS", 1), else_=0)
            ).label("pass_count"),
            func.max(ScanResult.scan_date).label("last_scan"),
        )
        .outerjoin(ScanResult, ScanResult.agent_id == Agent.agent_id)
        .group_by(
            Agent.agent_id,
            Agent.hostname,
            Agent.ip_address,
            Agent.os_type,
            Agent.status,
        )
        .order_by(
            func.sum(case((ScanResult.status == "FAIL", 1), else_=0)).desc().nullslast()
        )
    )
    rows = (await db.execute(stmt)).all()
    return [
        AgentScanSummary(
            agent_id=r.agent_id,
            hostname=r.hostname,
            ip_address=r.ip_address,
            os_type=r.os_type,
            agent_status=r.agent_status,
            total_results=r.total_results or 0,
            fail_count=int(r.fail_count or 0),
            pass_count=int(r.pass_count or 0),
            last_scan=r.last_scan,
        )
        for r in rows
    ]


# ── Scan sessions per agent (admin) ────────────────────────────────────────────
@router.get("/sessions", response_model=List[ScanSession])
async def scan_sessions(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    agent_id: uuid.UUID = Query(...),
    scan_type: Optional[Literal["SCA", "CVE"]] = None,
) -> List[ScanSession]:
    """
    Returns time-bucketed scan sessions for one agent.
    Each session = all results within the same 5-minute window.
    Used by the Session History view (Level 2) in the Dashboard.
    """
    # 5-minute bucket: floor(epoch/300)*300 seconds since Unix epoch
    bucket = func.to_timestamp(
        func.floor(func.extract("epoch", ScanResult.scan_date) / 300) * 300
    ).label("session_time")

    stmt = (
        select(
            bucket,
            func.count(ScanResult.result_id).label("total"),
            func.sum(
                case((ScanResult.status == "FAIL", 1), else_=0)
            ).label("fail_count"),
            func.sum(
                case((ScanResult.status == "PASS", 1), else_=0)
            ).label("pass_count"),
        )
        .where(ScanResult.agent_id == agent_id)
        .group_by("session_time")
        .order_by(func.min(ScanResult.scan_date).desc())
    )
    if scan_type:
        stmt = stmt.where(ScanResult.scan_type == scan_type)

    rows = (await db.execute(stmt)).all()
    return [
        ScanSession(
            session_time=r.session_time,
            total=r.total,
            fail_count=int(r.fail_count or 0),
            pass_count=int(r.pass_count or 0),
        )
        for r in rows
    ]


# ── Query results (admin) ──────────────────────────────────────────────────────
@router.get("/results", response_model=List[ScanResultOut])
async def list_results(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    agent_id: Optional[uuid.UUID] = None,
    scan_type: Optional[Literal["SCA", "CVE"]] = None,
    scan_status: Optional[Literal["PASS", "FAIL", "ERROR"]] = Query(None, alias="status"),
    limit: int = Query(100, le=500),
    offset: int = 0,
) -> List[ScanResultOut]:
    # joinedload fetches agents in a single SQL JOIN so hostname/ip_address
    # are available on r.agent without extra round-trips per row.
    # result.unique() is required when using joinedload to deduplicate rows
    # that SQLAlchemy may expand due to the collection join.
    stmt = (
        select(ScanResult)
        .options(joinedload(ScanResult.agent))
        .order_by(ScanResult.scan_date.desc())
    )
    if agent_id:
        stmt = stmt.where(ScanResult.agent_id == agent_id)
    if scan_type:
        stmt = stmt.where(ScanResult.scan_type == scan_type)
    if scan_status:
        stmt = stmt.where(ScanResult.status == scan_status)
    stmt = stmt.offset(offset).limit(limit)

    result = await db.execute(stmt)
    rows = result.unique().scalars().all()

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


# ── Policies CRUD (admin) ──────────────────────────────────────────────────────
@router.get("/policies", response_model=List[PolicyOut])
async def list_policies(
    admin=Depends(get_current_admin), db: AsyncSession = Depends(get_db)
) -> List[PolicyOut]:
    result = await db.execute(select(Policy).order_by(Policy.created_at.desc()))
    return [PolicyOut.model_validate(p) for p in result.scalars().all()]


@router.get("/cve-database", response_model=List[CVEOut])
async def list_cves(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    software: Optional[str] = None,
    limit: int = Query(100, le=500),
) -> List[CVEOut]:
    stmt = select(CVEEntry).limit(limit)
    if software:
        stmt = stmt.where(CVEEntry.software_name == software.lower())
    result = await db.execute(stmt)
    return [CVEOut.model_validate(c) for c in result.scalars().all()]
