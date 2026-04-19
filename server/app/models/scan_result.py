"""
ScanResult — Polymorphic table storing both SCA and CVE findings.

Design decision (per project requirements):
  - scan_type  : Enum('SCA', 'CVE') differentiates engine source
  - reference_id : UUID string pointing to policy_id (SCA) or cve_id (CVE)
  - No hard FK on reference_id to preserve flexibility (accepted trade-off)
  - Compound index on (agent_id, scan_type, scan_date) for Dashboard queries

details (JSONB) stores engine-specific extras:
  SCA → { "file_path": "...", "matched_line": "..." }
  CVE → { "installed_version": "...", "fixed_version": "..." }
"""
import uuid
from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.core.database import Base


class ScanResult(Base):
    __tablename__ = "scan_results"
    __table_args__ = (
        # Compound index — primary Dashboard filter pattern
        Index(
            "ix_scan_results_agent_type_date",
            "agent_id",
            "scan_type",
            "scan_date",
        ),
        Index("ix_scan_results_status", "status"),
    )

    result_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.agent_id", ondelete="CASCADE"),
        nullable=False,
    )
    # Polymorphic discriminator ─────────────────────────────────────────────────
    scan_type: Mapped[str] = mapped_column(
        Enum("SCA", "CVE", name="scan_type_enum"), nullable=False
    )
    # Flexible FK: points to policy_id (UUID) for SCA, cve_id (str) for CVE
    reference_id: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
        comment="policy_id (UUID) for SCA | cve_id (CVE-YYYY-NNNNN) for CVE",
    )
    status: Mapped[str] = mapped_column(
        Enum("PASS", "FAIL", "ERROR", name="scan_status_enum"),
        nullable=False,
        index=True,
    )
    # JSON payload — avoids extra JOIN for dashboard cards
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSONB, nullable=True
    )
    scan_date: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # ── Relationships ──────────────────────────────────────────────────────────
    agent: Mapped["Agent"] = relationship(back_populates="scan_results")  # noqa: F821

    def __repr__(self) -> str:
        return f"<ScanResult {self.scan_type} {self.status} agent={self.agent_id}>"
