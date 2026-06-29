"""
Agent model — manages the lifecycle of each enrolled endpoint.

UUID primary key prevents IDOR (Insecure Direct Object Reference) attacks
compared to sequential integer IDs.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, Enum, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.core.database import Base


class Agent(Base):
    __tablename__ = "agents"

    agent_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        comment="Hardware-derived UUID (MAC+CPU hash) from the agent",
    )
    fingerprint_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=True,
        unique=True,
        index=True,
        comment="SHA-256 of MAC+CPU ID; maps a re-installed OS back to this agent",
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    os_type: Mapped[str] = mapped_column(
        Enum("Linux", "Windows", name="os_type_enum"), nullable=False
    )
    os_version: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("Online", "Offline", "Revoked", name="agent_status_enum"),
        nullable=False,
        default="Offline",
        index=True,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment="Updated on every successful heartbeat",
    )
    token_hash: Mapped[str] = mapped_column(
        Text,
        nullable=True,
        comment="SHA-256 hash of issued JWT for revocation checks",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # ── Relationships ──────────────────────────────────────────────────────────
    scan_results: Mapped[list["ScanResult"]] = relationship(  # noqa: F821
        back_populates="agent", cascade="all, delete-orphan"
    )
    remediation_jobs: Mapped[list["RemediationJob"]] = relationship(  # noqa: F821
        back_populates="agent", cascade="all, delete-orphan"
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship(  # noqa: F821
        back_populates="agent"
    )
    installed_software: Mapped[list["InstalledSoftware"]] = relationship(  # noqa: F821
        back_populates="agent", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Agent {self.hostname} ({self.status})>"
