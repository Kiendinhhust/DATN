"""Pydantic v2 schemas for Agent endpoints."""
from uuid import UUID
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field, IPvAnyAddress


# ── Enrollment ─────────────────────────────────────────────────────────────────
class AgentRegisterRequest(BaseModel):
    """Payload sent by agent on first-time enrollment (UC01)."""

    uuid: UUID = Field(..., description="Hardware-derived UUID (MAC+CPU hash)")
    hostname: str = Field(..., max_length=255)
    ip_address: str = Field(..., description="Agent's primary IP address")
    os_type: Literal["Linux", "Windows"]
    os_version: str = Field(..., max_length=255)
    fingerprint_hash: Optional[str] = Field(
        None,
        max_length=64,
        description="SHA-256 of MAC+CPU ID for idempotent re-enrollment",
    )


class AgentRegisterResponse(BaseModel):
    agent_id: UUID
    token: str = Field(..., description="Long-lived JWT for subsequent API calls")
    message: str = "Enrollment successful"


# ── Heartbeat ──────────────────────────────────────────────────────────────────
class HeartbeatResponse(BaseModel):
    status: str = "OK"
    server_time: datetime


# ── Agent read (Dashboard) ─────────────────────────────────────────────────────
class AgentOut(BaseModel):
    model_config = {"from_attributes": True}

    agent_id: UUID
    hostname: str
    ip_address: str
    os_type: str
    os_version: str
    status: str
    last_seen: Optional[datetime]
    created_at: datetime


class AgentListResponse(BaseModel):
    total: int
    items: list[AgentOut]
