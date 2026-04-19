"""
Remediation endpoints (UC04).

Admin:
  POST   /remediate               — trigger 1-Click Fix
  GET    /remediate/jobs          — list all jobs
  GET    /remediate/jobs/{job_id}

Agent:
  GET    /remediate/pending       — agent polls for pending jobs
  POST   /remediate/callback      — agent reports execution result

Audit:
  GET    /audit-logs              — (admin) immutable action ledger
"""
import hashlib
import uuid
from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import String, cast, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.database import get_db
from app.core.deps import get_current_admin, get_current_agent_id
from app.models.agent import Agent
from app.models.audit_log import AuditLog
from app.models.policy import Policy
from app.models.remediation_job import RemediationJob
from app.schemas.remediation import (
    AuditLogOut,
    RemediationCallbackRequest,
    RemediationCallbackResponse,
    RemediationJobOut,
    RemediationTriggerRequest,
    RemediationTriggerResponse,
)
from app.services.remediation_service import handle_callback, trigger_remediation

router = APIRouter(tags=["Remediation & Audit"])


# ── Trigger (admin) ────────────────────────────────────────────────────────────
@router.post(
    "/remediate",
    response_model=RemediationTriggerResponse,
    summary="Admin triggers 1-Click Fix (UC04)",
)
async def trigger(
    body: RemediationTriggerRequest,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> RemediationTriggerResponse:
    try:
        return await trigger_remediation(body, admin.username, db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ── Agent polls for pending jobs ───────────────────────────────────────────────
@router.get(
    "/remediate/pending",
    summary="Agent fetches its pending remediation job",
)
async def get_pending_job(
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
) -> dict:
    stmt = (
        select(RemediationJob, Policy)
        .join(Policy, RemediationJob.policy_id == Policy.policy_id.cast(String), isouter=True)
        .where(
            RemediationJob.agent_id == uuid.UUID(agent_id),
            RemediationJob.status == "PENDING",
        )
        .limit(1)
    )
    result = await db.execute(stmt)
    row = result.first()

    if not row:
        return {"has_job": False}

    job, policy = row
    job.status = "RUNNING"
    await db.flush()

    script = policy.remediation_cmd if policy else None
    # Compute SHA-256 of the script so the agent can verify integrity in transit.
    # The agent rejects execution if the hash does not match (MITM protection).
    script_hash = (
        hashlib.sha256(script.encode("utf-8")).hexdigest() if script else None
    )

    return {
        "has_job": True,
        "job_id": str(job.job_id),
        "remediation_cmd": script,
        "script_hash": script_hash,
    }


# ── Callback (agent) ───────────────────────────────────────────────────────────
@router.post("/remediate/callback", response_model=RemediationCallbackResponse)
async def callback(
    body: RemediationCallbackRequest,
    agent_id: Annotated[str, Depends(get_current_agent_id)],
    db: AsyncSession = Depends(get_db),
) -> RemediationCallbackResponse:
    try:
        return await handle_callback(body, agent_id, db)
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ── List jobs (admin) ──────────────────────────────────────────────────────────
@router.get("/remediate/jobs", response_model=List[RemediationJobOut])
async def list_jobs(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    agent_id: Optional[uuid.UUID] = None,
) -> List[RemediationJobOut]:
    # joinedload fetches the related Agent in a single SQL JOIN so hostname and
    # ip_address are available as j.agent.hostname without N+1 queries.
    # result.unique() deduplicates rows that SQLAlchemy may expand due to the join.
    stmt = (
        select(RemediationJob)
        .options(joinedload(RemediationJob.agent))
        .order_by(RemediationJob.created_at.desc())
    )
    if agent_id:
        stmt = stmt.where(RemediationJob.agent_id == agent_id)
    result = await db.execute(stmt)
    rows = result.unique().scalars().all()

    return [
        RemediationJobOut(
            job_id=j.job_id,
            agent_id=j.agent_id,
            hostname=j.agent.hostname if j.agent else "unknown",
            ip_address=j.agent.ip_address if j.agent else "unknown",
            policy_id=j.policy_id,
            status=j.status,
            exit_code=j.exit_code,
            error_message=j.error_message,
            backup_path=j.backup_path,
            created_at=j.created_at,
            completed_at=j.completed_at,
        )
        for j in rows
    ]


# ── Audit logs (admin) ─────────────────────────────────────────────────────────
@router.get("/audit-logs", response_model=List[AuditLogOut])
async def list_audit_logs(
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    limit: int = 200,
    offset: int = 0,
) -> List[AuditLogOut]:
    # Step 1 — fetch audit logs; joinedload brings agent hostname/ip in one JOIN
    stmt = (
        select(AuditLog)
        .options(joinedload(AuditLog.agent))
        .order_by(AuditLog.timestamp.desc())
        .limit(limit)
        .offset(offset)
    )
    result = await db.execute(stmt)
    logs = result.unique().scalars().all()

    # Step 2 — bulk-resolve target_reference → human-readable name
    # target_reference stores either a policy_id (REMEDIATION_TRIGGER, POLICY_*)
    # or a job_id (REMEDIATION_CALLBACK). We try both lookups in two passes.
    all_refs = list({log.target_reference for log in logs if log.target_reference})
    name_map: dict[str, str] = {}

    if all_refs:
        # Pass A: try matching refs directly as policy_id
        p_rows = await db.execute(
            select(Policy.policy_id, Policy.name).where(
                cast(Policy.policy_id, String).in_(all_refs)
            )
        )
        name_map = {str(pid): pname for pid, pname in p_rows.all()}

        # Pass B: refs that didn't match any policy_id → try as job_id
        job_refs = [r for r in all_refs if r not in name_map]
        if job_refs:
            j_rows = await db.execute(
                select(RemediationJob.job_id, RemediationJob.policy_id).where(
                    cast(RemediationJob.job_id, String).in_(job_refs)
                )
            )
            job_to_policy = {str(jid): str(pid) for jid, pid in j_rows.all()}

            # Resolve the policy names for those job → policy mappings
            policy_ids_via_job = list(set(job_to_policy.values()))
            if policy_ids_via_job:
                p2_rows = await db.execute(
                    select(Policy.policy_id, Policy.name).where(
                        cast(Policy.policy_id, String).in_(policy_ids_via_job)
                    )
                )
                pol_name_map = {str(pid): pname for pid, pname in p2_rows.all()}
                for jid, pol_id in job_to_policy.items():
                    name_map[jid] = pol_name_map.get(pol_id, f"Job {jid[:8]}…")

    return [
        AuditLogOut(
            log_id=log.log_id,
            admin_username=log.admin_username,
            agent_id=log.agent_id,
            hostname=log.agent.hostname if log.agent else "unknown",
            ip_address=log.agent.ip_address if log.agent else "unknown",
            action_type=log.action_type,
            target_reference=log.target_reference,
            target_name=name_map.get(log.target_reference or "", "—"),
            execution_status=log.execution_status,
            timestamp=log.timestamp,
        )
        for log in logs
    ]
