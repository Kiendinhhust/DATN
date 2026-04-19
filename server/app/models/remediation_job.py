"""
RemediationJob — tracks async 1-Click Fix operations.

Flow:
  1. Admin POST /api/v1/remediate  → job created (PENDING)
  2. Agent polls or receives push  → executes script
  3. Agent POST /api/v1/remediate/callback → job updated (SUCCESS / FAILED)
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.core.database import Base


class RemediationJob(Base):
    __tablename__ = "remediation_jobs"

    job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.agent_id", ondelete="CASCADE"),
        nullable=False,
    )
    # References policy_id — the rule that triggered the fix
    policy_id: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("PENDING", "RUNNING", "SUCCESS", "FAILED", "ROLLBACK",
             name="job_status_enum"),
        nullable=False,
        default="PENDING",
        index=True,
    )
    exit_code: Mapped[Optional[int]] = mapped_column(nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    backup_path: Mapped[Optional[str]] = mapped_column(
        String(512), nullable=True, comment="Đường dẫn file backup agent tạo trước khi vá"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ── Relationships ──────────────────────────────────────────────────────────
    agent: Mapped["Agent"] = relationship(back_populates="remediation_jobs")  # noqa: F821

    def __repr__(self) -> str:
        return f"<RemediationJob {self.job_id} [{self.status}]>"
