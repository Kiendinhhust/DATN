"""inventory + persistent identity + policy-driven SCA

Adds:
  - agents.fingerprint_hash       (unique, indexed) — stable identity
  - installed_software table       — per-agent software inventory
  - policies.check_type           — file | command | registry collection strategy

Revision ID: a1b2c3d4e5f6
Revises: 1606f4fba343
Create Date: 2026-06-26 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "1606f4fba343"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ── 1. Persistent identity: agents.fingerprint_hash ────────────────────────
    op.add_column(
        "agents",
        sa.Column(
            "fingerprint_hash",
            sa.String(length=64),
            nullable=True,
            comment="SHA-256 of MAC+CPU ID; maps a re-installed OS back to this agent",
        ),
    )
    op.create_index(
        op.f("ix_agents_fingerprint_hash"),
        "agents",
        ["fingerprint_hash"],
        unique=True,
    )

    # ── 2. Software Inventory table ────────────────────────────────────────────
    op.create_table(
        "installed_software",
        sa.Column("software_id", sa.UUID(), nullable=False),
        sa.Column("agent_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=100), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("architecture", sa.String(length=50), nullable=True),
        sa.Column(
            "source", sa.String(length=20), nullable=False,
            comment="dpkg | rpm | registry",
        ),
        sa.Column("os_type", sa.String(length=20), nullable=False),
        sa.Column(
            "collected_at", sa.DateTime(timezone=True), nullable=True,
            comment="Timestamp reported by the agent at collection time",
        ),
        sa.Column(
            "last_seen", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
            comment="Updated on every inventory submission (server clock)",
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["agents.agent_id"], ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("software_id"),
        sa.UniqueConstraint(
            "agent_id", "name", "version", "source",
            name="uq_software_agent_name_version_source",
        ),
    )
    op.create_index(
        "ix_installed_software_name", "installed_software", ["name"], unique=False,
    )
    op.create_index(
        op.f("ix_installed_software_agent_id"),
        "installed_software",
        ["agent_id"],
        unique=False,
    )

    # ── 3. Policy-driven SCA: policies.check_type ──────────────────────────────
    check_type_enum = postgresql.ENUM(
        "file", "command", "registry", name="policy_check_type_enum",
    )
    check_type_enum.create(op.get_bind(), checkfirst=True)
    op.add_column(
        "policies",
        sa.Column(
            "check_type",
            check_type_enum,
            nullable=False,
            server_default="file",
            comment="How the agent collects data: read file | run command | read registry",
        ),
    )


def downgrade() -> None:
    op.drop_column("policies", "check_type")
    postgresql.ENUM(name="policy_check_type_enum").drop(
        op.get_bind(), checkfirst=True,
    )

    op.drop_index(
        op.f("ix_installed_software_agent_id"), table_name="installed_software",
    )
    op.drop_index(
        "ix_installed_software_name", table_name="installed_software",
    )
    op.drop_table("installed_software")

    op.drop_index(op.f("ix_agents_fingerprint_hash"), table_name="agents")
    op.drop_column("agents", "fingerprint_hash")
