"""
Inventory Service — persists agent software inventory with idempotent upsert.

Uses PostgreSQL INSERT ... ON CONFLICT DO UPDATE keyed on the
(agent_id, name, version, source) unique constraint so repeated submissions
refresh metadata (last_seen) instead of creating duplicate rows.
"""
from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.installed_software import InstalledSoftware
from app.schemas.inventory import SoftwareInventoryRequest, SoftwareInventoryResponse


async def sync_inventory(
    request: SoftwareInventoryRequest,
    db: AsyncSession,
) -> SoftwareInventoryResponse:
    """Bulk-upsert the agent's reported software list."""
    now = datetime.now(timezone.utc)

    rows = [
        {
            "agent_id": request.agent_id,
            "name": item.name.strip(),
            "version": (item.version or "unknown").strip(),
            "vendor": item.vendor,
            "architecture": item.architecture,
            "source": item.source,
            "os_type": item.os_type,
            "collected_at": item.collected_at,
            "last_seen": now,
        }
        for item in request.software
    ]

    if not rows:
        return SoftwareInventoryResponse(received=0, upserted=0)

    stmt = pg_insert(InstalledSoftware).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_software_agent_name_version_source",
        set_={
            "vendor": stmt.excluded.vendor,
            "architecture": stmt.excluded.architecture,
            "os_type": stmt.excluded.os_type,
            "collected_at": stmt.excluded.collected_at,
            "last_seen": stmt.excluded.last_seen,
        },
    )
    await db.execute(stmt)
    await db.flush()

    return SoftwareInventoryResponse(received=len(rows), upserted=len(rows))
