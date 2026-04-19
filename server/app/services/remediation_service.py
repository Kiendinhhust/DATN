"""
Remediation Service — orchestrates 1-Click Fix workflow.

- All actions logged to audit_logs for non-repudiation.
- backup_path ghi lại đường dẫn file sao lưu agent tạo trước khi vá.
- No free-form CLI input accepted from web UI.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent
from app.models.audit_log import AuditLog
from app.models.policy import Policy
from app.models.remediation_job import RemediationJob
from app.schemas.remediation import (
    RemediationCallbackRequest,
    RemediationCallbackResponse,
    RemediationTriggerRequest,
    RemediationTriggerResponse,
)


async def trigger_remediation(
    request: RemediationTriggerRequest,
    triggered_by: str,
    db: AsyncSession,
) -> RemediationTriggerResponse:
    """
    Admin triggers a fix. Creates a PENDING job.
    The agent picks this up on next poll (GET /api/v1/remediate/pending).
    """
    # Validate agent exists and is Online
    agent_stmt = select(Agent).where(Agent.agent_id == request.agent_id)
    agent: Optional[Agent] = (await db.execute(agent_stmt)).scalar_one_or_none()
    if not agent:
        raise ValueError(f"Agent {request.agent_id} not found")
    if agent.status != "Online":
        raise ValueError(f"Agent {request.agent_id} is {agent.status}, cannot remediate")

    # Fetch policy
    policy_stmt = select(Policy).where(Policy.policy_id == request.policy_id)
    policy: Optional[Policy] = (await db.execute(policy_stmt)).scalar_one_or_none()
    if not policy:
        raise ValueError(f"Policy {request.policy_id} not found")
    if not policy.remediation_cmd:
        raise ValueError(f"Policy {policy.name} has no remediation script")

    job = RemediationJob(
        agent_id=request.agent_id,
        policy_id=str(request.policy_id),
        status="PENDING",
    )
    db.add(job)

    # Audit trail
    db.add(AuditLog(
        admin_username=triggered_by,
        agent_id=request.agent_id,
        action_type="REMEDIATION_TRIGGER",
        target_reference=str(request.policy_id),
        execution_status="PENDING",
    ))

    await db.flush()
    return RemediationTriggerResponse(job_id=job.job_id)


async def handle_callback(
    request: RemediationCallbackRequest,
    agent_id: str,
    db: AsyncSession,
) -> RemediationCallbackResponse:
    """Agent reports back after executing the remediation script."""
    stmt = select(RemediationJob).where(RemediationJob.job_id == request.job_id)
    job: Optional[RemediationJob] = (await db.execute(stmt)).scalar_one_or_none()

    if not job:
        raise ValueError(f"Job {request.job_id} not found")
    if str(job.agent_id) != agent_id:
        raise PermissionError("Job does not belong to this agent")

    job.exit_code = request.exit_code
    job.error_message = request.error_message
    job.backup_path = request.backup_path
    job.completed_at = datetime.now(timezone.utc)
    job.status = "SUCCESS" if request.exit_code == 0 else "FAILED"

    # Audit callback
    db.add(AuditLog(
        admin_username="agent_callback",
        agent_id=job.agent_id,
        action_type="REMEDIATION_CALLBACK",
        target_reference=str(request.job_id),
        execution_status=job.status,
    ))

    await db.flush()
    return RemediationCallbackResponse(job_id=job.job_id, status=job.status)
