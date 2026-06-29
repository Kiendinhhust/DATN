"""
InstalledSoftware — per-agent software inventory used by the CVE Engine.

One row per (agent, package name, version, source). The UniqueConstraint lets
the inventory endpoint upsert (ON CONFLICT DO UPDATE) so repeated submissions
refresh `last_seen` instead of inserting duplicates.
"""
import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime, ForeignKey, Index, String, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.core.database import Base


class InstalledSoftware(Base):
    __tablename__ = "installed_software"
    __table_args__ = (
        UniqueConstraint(
            "agent_id", "name", "version", "source",
            name="uq_software_agent_name_version_source",
        ),
        Index("ix_installed_software_name", "name"),
    )

    software_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.agent_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    vendor: Mapped[str] = mapped_column(String(255), nullable=True)
    architecture: Mapped[str] = mapped_column(String(50), nullable=True)
    source: Mapped[str] = mapped_column(
        String(20), nullable=False,
        comment="dpkg | rpm | registry",
    )
    os_type: Mapped[str] = mapped_column(String(20), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True,
        comment="Timestamp reported by the agent at collection time",
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        comment="Updated on every inventory submission (server clock)",
    )

    # ── Relationships ──────────────────────────────────────────────────────────
    agent: Mapped["Agent"] = relationship(  # noqa: F821
        back_populates="installed_software"
    )

    def __repr__(self) -> str:
        return f"<InstalledSoftware {self.name}={self.version} agent={self.agent_id}>"
