"""
CVE Entry model — local mirror of NVD/OVAL vulnerability database.
Seeded from JSON feeds; queried by CVE Engine using Semantic Versioning.
"""
from datetime import datetime

from sqlalchemy import DateTime, Float, String, Text
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class CVEEntry(Base):
    __tablename__ = "cve_database"

    # CVE-YYYY-NNNNN format (PK as string to match NVD canonical ID)
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)

    software_name: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True,
        comment="Normalized lowercase software name (e.g. 'openssl')"
    )
    # Semantic version range stored as PEP-440 specifier string
    # Examples: ">=1.0.0,<1.0.2"  |  "==2.4.49"  |  "<7.74.0"
    vulnerable_version_range: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="PEP-440 / npm-style version specifier for CVE Engine",
    )
    fixed_version: Mapped[str] = mapped_column(
        String(100), nullable=True, comment="First safe version if available"
    )
    cvss_score: Mapped[float] = mapped_column(
        Float, nullable=True, comment="CVSS v3 base score (0.0 – 10.0)"
    )
    severity: Mapped[str] = mapped_column(
        String(20),
        nullable=True,
        comment="CRITICAL / HIGH / MEDIUM / LOW / NONE",
    )
    description: Mapped[str] = mapped_column(Text, nullable=True)
    published_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<CVE {self.cve_id} [{self.software_name}]>"
