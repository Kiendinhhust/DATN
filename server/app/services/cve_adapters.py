"""
CVE data-source adapters.

The CVE Engine matches installed versions against a list of CVEEntry records.
Where those records come from is abstracted behind BaseCVEAdapter so the
matching logic stays identical whether the source is the local seeded
database (MVP) or a live NVD API feed (future).

  BaseCVEAdapter   — interface
  LocalDemoCveAdapter — reads the seeded `cve_database` table (default, offline)
  NvdApiAdapter    — skeleton for live https://services.nvd.nist.gov sync
"""
from abc import ABC, abstractmethod
from typing import List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cve import CVEEntry


class BaseCVEAdapter(ABC):
    """Interface every CVE source must implement."""

    @abstractmethod
    async def get_cve_entries(
        self, software_name: str, db: AsyncSession
    ) -> List[CVEEntry]:
        """Return all known CVEEntry records for a normalized software name."""
        raise NotImplementedError


class LocalDemoCveAdapter(BaseCVEAdapter):
    """
    Offline adapter backed by the locally seeded `cve_database` table
    (see database/seeds/02_seed_cve.sql — ~11 demo CVEs). No network access.
    """

    async def get_cve_entries(
        self, software_name: str, db: AsyncSession
    ) -> List[CVEEntry]:
        stmt = select(CVEEntry).where(
            CVEEntry.software_name == software_name.strip().lower()
        )
        return list((await db.execute(stmt)).scalars().all())


class NvdApiAdapter(BaseCVEAdapter):
    """
    Skeleton for a live NVD (National Vulnerability Database) adapter.

    Intended flow (future work):
      1. Query https://services.nvd.nist.gov/rest/json/cves/2.0
         with a cpeName / keyword filter for `software_name`.
      2. Map each CVE's CPE version ranges to a PEP-440 specifier string.
      3. Cache results into `cve_database` and return them as CVEEntry rows.
    """

    def __init__(self, api_key: str | None = None, timeout: float = 15.0) -> None:
        self.api_key = api_key
        self.timeout = timeout

    async def get_cve_entries(
        self, software_name: str, db: AsyncSession
    ) -> List[CVEEntry]:
        raise NotImplementedError(
            "NvdApiAdapter is a planned integration; use LocalDemoCveAdapter."
        )


def get_default_adapter() -> BaseCVEAdapter:
    """Factory — returns the adapter used by the CVE scan endpoints."""
    return LocalDemoCveAdapter()
