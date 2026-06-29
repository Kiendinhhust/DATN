"""
Policy model — CIS Benchmark rules used by the SCA Engine.

regex_pattern : compiled at query time for Regex Matching
remediation_cmd : Bash / PowerShell stored safely in DB;
                  pushed to agent only after admin explicit trigger.
"""
import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class Policy(Base):
    __tablename__ = "policies"

    policy_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    os_target: Mapped[str] = mapped_column(
        Enum("Linux", "Windows", "Any", name="policy_os_enum"),
        nullable=False,
        default="Any",
        index=True,
    )
    # SCA collection strategy on the agent side
    check_type: Mapped[str] = mapped_column(
        Enum("file", "command", "registry", name="policy_check_type_enum"),
        nullable=False,
        default="file",
        comment="How the agent collects data: read file | run command | read registry",
    )
    # SCA Engine: file path / registry path / command target to inspect.
    # Also used as the lookup key when correlating agent-collected content.
    config_file_path: Mapped[str] = mapped_column(
        String(512),
        nullable=True,
        comment="File path, registry path, or command depending on check_type",
    )
    # SCA Engine: Python-compatible regex; PASS if match found, FAIL otherwise
    regex_pattern: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment="Regex applied to raw file content; match = PASS",
    )
    # Remediation: Bash (Linux) or PowerShell (Windows) snippet
    remediation_cmd: Mapped[str] = mapped_column(
        Text,
        nullable=True,
        comment="Script executed on agent after admin approval (1-Click Fix)",
    )
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<Policy {self.name}>"
