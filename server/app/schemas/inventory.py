"""Pydantic v2 schemas for the Software Inventory feature."""
import uuid
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


# ── Submission (agent → server) ────────────────────────────────────────────────
class SoftwareItem(BaseModel):
    """One installed package reported by the agent."""

    name: str = Field(..., max_length=255)
    version: str = Field(..., max_length=100)
    vendor: Optional[str] = Field(None, max_length=255)
    architecture: Optional[str] = Field(None, max_length=50)
    source: str = Field(..., description="dpkg | rpm | registry", max_length=20)
    os_type: str = Field(..., max_length=20)
    collected_at: Optional[datetime] = None


class SoftwareInventoryRequest(BaseModel):
    """Agent pushes its full installed-software list."""

    agent_id: uuid.UUID
    software: List[SoftwareItem] = Field(..., min_length=1)


class SoftwareInventoryResponse(BaseModel):
    received: int
    upserted: int
    message: str = "Inventory synchronized"


# ── Read (server → dashboard) ──────────────────────────────────────────────────
class SoftwareOut(BaseModel):
    model_config = {"from_attributes": True}

    software_id: uuid.UUID
    agent_id: uuid.UUID
    name: str
    version: str
    vendor: Optional[str]
    architecture: Optional[str]
    source: str
    os_type: str
    collected_at: Optional[datetime]
    last_seen: datetime


class SoftwareSearchOut(SoftwareOut):
    """Search result enriched with the owning agent's hostname."""

    hostname: str = "unknown"
