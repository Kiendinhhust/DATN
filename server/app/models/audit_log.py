"""
AuditLog — immutable ledger for all admin-initiated actions.

Guarantees Non-Repudiation: every mutation to an agent or
remediation job is recorded with actor identity + outcome.
Rows are never UPDATE'd or DELETE'd by application logic.
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.core.database import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    log_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # Actor ────────────────────────────────────────────────────────────────────
    admin_username: Mapped[str] = mapped_column(
        String(100), nullable=False, index=True
    )
    # Subject ──────────────────────────────────────────────────────────────────
    agent_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.agent_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # Action ───────────────────────────────────────────────────────────────────
    action_type: Mapped[str] = mapped_column(
        Enum(
            "AGENT_REVOKE",
            "REMEDIATION_TRIGGER",
            "REMEDIATION_CALLBACK",
            "SCAN_MANUAL",
            "POLICY_CREATE",
            "POLICY_UPDATE",
            "POLICY_DELETE",
            "CVE_IMPORT",
            name="audit_action_enum",
        ),
        nullable=False,
        index=True,
    )
    target_reference: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True,
        comment="e.g. policy_id, job_id, cve_id",
    )
    execution_status: Mapped[str] = mapped_column(
        Enum("SUCCESS", "FAILED", "PENDING", name="audit_exec_enum"),
        nullable=False,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )

    # ── Relationships ──────────────────────────────────────────────────────────
    agent: Mapped[Optional["Agent"]] = relationship(back_populates="audit_logs")  # noqa: F821

    def __repr__(self) -> str:
        return f"<AuditLog {self.action_type} by {self.admin_username}>"
