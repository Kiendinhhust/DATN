"""Pydantic v2 schemas for SCA and CVE scan submission and results."""
import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


# ── SCA submission ─────────────────────────────────────────────────────────────
class RawConfigItem(BaseModel):
    """One config file/command output collected from the target machine."""

    file_path: str
    raw_content: str = ""
    error: Optional[str] = Field(
        None,
        description="Collection error code, e.g. FILE_TOO_LARGE / READ_ERROR",
    )


class SCAScanRequest(BaseModel):
    """
    Agent pushes raw config file content; SCA Engine applies regex matching
    server-side against all matching policies for that OS.
    """

    agent_id: uuid.UUID
    os_target: Literal["Linux", "Windows"]
    configs_collected: List[RawConfigItem] = Field(..., min_length=1)


# ── CVE submission ─────────────────────────────────────────────────────────────
class InstalledSoftware(BaseModel):
    name: str = Field(..., description="Normalized software name (lowercase)")
    version: str = Field(..., description="Installed version string (SemVer)")


class CVEScanRequest(BaseModel):
    """Agent pushes installed software list; CVE Engine checks against NVD DB."""

    agent_id: uuid.UUID
    installed_software: List[InstalledSoftware] = Field(..., min_length=1)


# ── Agent-centric summary (for grouped dashboard view) ────────────────────────
class AgentScanSummary(BaseModel):
    """
    Per-agent aggregated scan statistics for the Agent-centric overview.
    Returned by GET /scans/summary — one row per registered agent.
    """

    agent_id: uuid.UUID
    hostname: str
    ip_address: str
    os_type: str
    agent_status: str = Field(description="Online | Offline | Revoked")
    total_results: int
    fail_count: int
    pass_count: int
    last_scan: Optional[datetime] = None


# ── Scan session (time-bucketed group of results) ──────────────────────────────
class ScanSession(BaseModel):
    """
    A logical scan session = all results produced within the same 5-minute window.
    Used in GET /scans/sessions?agent_id=... to show the scan history timeline.
    """

    session_time: datetime   # floor(epoch/300)*300 bucket — closest 5-minute mark
    total: int
    fail_count: int
    pass_count: int


# ── Shared result output ───────────────────────────────────────────────────────
class ScanResultOut(BaseModel):
    """
    Scan result enriched with agent identity fields.
    hostname and ip_address are resolved server-side via JOIN so the
    frontend never needs a second round-trip to the /agents endpoint.
    """

    model_config = {"from_attributes": True}

    result_id: uuid.UUID
    agent_id: uuid.UUID
    # Machine identity — resolved from agents table via JOIN in list_results()
    hostname: str = Field(default="unknown", description="Hostname of the scanned machine")
    ip_address: str = Field(default="unknown", description="IP address of the scanned machine")
    scan_type: str
    reference_id: Optional[str]
    status: str
    details: Optional[Dict[str, Any]]
    scan_date: datetime


class ScanSubmitResponse(BaseModel):
    received: int = Field(..., description="Number of items received")
    processed: int = Field(..., description="Number of items matched against rules")
    findings: int = Field(..., description="FAIL results found")
    message: str = "Scan processed successfully"


# ── Policy schema (read) ───────────────────────────────────────────────────────
class PolicyOut(BaseModel):
    model_config = {"from_attributes": True}

    policy_id: uuid.UUID
    name: str
    description: Optional[str]
    os_target: str
    check_type: str = "file"
    config_file_path: Optional[str]
    regex_pattern: str
    remediation_cmd: Optional[str] = None   # ← exposed for Info popover in Dashboard
    is_active: bool
    created_at: datetime


# ── Active policy (pushed to agent for policy-driven collection) ───────────────
class PolicyActiveOut(BaseModel):
    """Minimal rule set the agent needs to perform collection."""

    model_config = {"from_attributes": True}

    policy_id: uuid.UUID
    name: str
    os_target: str
    check_type: str = "file"
    config_file_path: Optional[str]
    regex_pattern: str


# ── CVE schema (read) ──────────────────────────────────────────────────────────
class CVEOut(BaseModel):
    model_config = {"from_attributes": True}

    cve_id: str
    software_name: str
    vulnerable_version_range: str
    fixed_version: Optional[str]
    cvss_score: Optional[float]
    severity: Optional[str]
    description: Optional[str]
    published_at: Optional[datetime]
