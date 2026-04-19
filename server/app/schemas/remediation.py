"""Pydantic v2 schemas for Remediation and Auth endpoints."""
import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


# ── Remediation trigger (Admin → Server) ───────────────────────────────────────
class RemediationTriggerRequest(BaseModel):
    agent_id: uuid.UUID
    policy_id: uuid.UUID


class RemediationTriggerResponse(BaseModel):
    job_id: uuid.UUID
    status: str = "PENDING"
    message: str = "Remediation job queued"


# ── Callback (Agent → Server after execution) ──────────────────────────────────
class RemediationCallbackRequest(BaseModel):
    job_id: uuid.UUID
    exit_code: int
    error_message: Optional[str] = None
    backup_path: Optional[str] = Field(
        None, description="Path to the backup created before patching"
    )


class RemediationCallbackResponse(BaseModel):
    job_id: uuid.UUID
    status: str
    message: str = "Callback recorded"


# ── Job read (Dashboard) ───────────────────────────────────────────────────────
class RemediationJobOut(BaseModel):
    """
    Remediation job enriched with agent identity fields.
    hostname and ip_address resolved server-side via joinedload — no extra
    round-trips needed from the frontend.
    """

    model_config = {"from_attributes": True}

    job_id: uuid.UUID
    agent_id: uuid.UUID
    # Machine identity — resolved from agents table via joinedload
    hostname: str = Field(default="unknown", description="Hostname of the target machine")
    ip_address: str = Field(default="unknown", description="IP address of the target machine")
    policy_id: str
    status: str
    exit_code: Optional[int]
    error_message: Optional[str]
    backup_path: Optional[str]
    created_at: datetime
    completed_at: Optional[datetime]


# ── Admin Auth ─────────────────────────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str
    # No min_length here — authentication must accept any string and let bcrypt
    # decide. Enforcing length at login leaks password policy to attackers and
    # blocks valid short passwords that were hashed correctly at creation time.
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Seconds until expiry")


# ── Audit Log read ─────────────────────────────────────────────────────────────
class AuditLogOut(BaseModel):
    """
    Audit log entry enriched with:
      - hostname / ip_address  — resolved from agents table via joinedload
      - target_name            — human-readable policy/job name resolved from
                                 target_reference UUID (policy_id or job_id)
    """

    model_config = {"from_attributes": True}

    log_id: uuid.UUID
    admin_username: str
    agent_id: Optional[uuid.UUID]
    # Machine identity — resolved from agents table via joinedload
    hostname: str = Field(default="unknown", description="Hostname of the affected machine")
    ip_address: str = Field(default="unknown", description="IP address of the affected machine")
    action_type: str
    target_reference: Optional[str]
    # Human-readable name resolved from target_reference UUID
    # e.g. "SSH-001: Disable Root Login" instead of "45ab2d0e-e38c-..."
    target_name: str = Field(default="—", description="Policy or job name from target_reference")
    execution_status: str
    timestamp: datetime
