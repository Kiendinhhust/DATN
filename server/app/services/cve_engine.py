"""
CVE Engine — Vulnerability detection via Semantic Versioning.

Algorithm:
  For each installed_software(name, version):
    1. Normalize software name to lowercase for lookup
    2. SELECT all CVEEntry WHERE software_name = name
    3. Parse installed version with packaging.version.Version (PEP-440)
    4. Evaluate vulnerable_version_range (PEP-440 specifier string)
       using packaging.specifiers.SpecifierSet
    5. FAIL (vulnerable) if installed version is IN the specifier set
    6. Persist ScanResult with scan_type='CVE', reference_id=cve_id

The `packaging` library is the same engine used by pip — it handles
pre-releases, epochs, and local version labels correctly.
"""
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cve import CVEEntry
from app.models.installed_software import InstalledSoftware
from app.models.scan_result import ScanResult
from app.schemas.scan import CVEScanRequest, InstalledSoftware as InstalledSoftwareSchema, ScanSubmitResponse
from app.services.cve_adapters import BaseCVEAdapter, get_default_adapter


async def run_cve_engine(
    request: CVEScanRequest,
    db: AsyncSession,
) -> ScanSubmitResponse:
    """Main entry — called by scan handler after agent pushes software list."""

    findings = 0
    processed = 0
    scan_results: List[ScanResult] = []

    for software in request.installed_software:
        name_normalized = software.name.strip().lower()

        # ── 1. Fetch all CVEs for this software name ───────────────────────────
        stmt = select(CVEEntry).where(
            CVEEntry.software_name == name_normalized
        )
        result = await db.execute(stmt)
        cve_entries: List[CVEEntry] = result.scalars().all()

        if not cve_entries:
            continue

        processed += 1

        # ── 2. Parse installed version ─────────────────────────────────────────
        try:
            installed_ver = Version(software.version)
        except InvalidVersion:
            # Non-standard version string → skip with ERROR record
            scan_results.append(
                _build_result(
                    agent_id=request.agent_id,
                    cve_id="PARSE-ERROR",
                    status="ERROR",
                    details={
                        "software": software.name,
                        "version": software.version,
                        "error": "Non-parsable version string",
                    },
                )
            )
            continue

        # ── 3. Check each CVE specifier ────────────────────────────────────────
        for cve in cve_entries:
            try:
                spec = SpecifierSet(cve.vulnerable_version_range, prereleases=True)
                is_vulnerable = installed_ver in spec
            except InvalidSpecifier:
                continue  # Skip malformed CVE specifier silently

            status = "FAIL" if is_vulnerable else "PASS"
            if is_vulnerable:
                findings += 1

            scan_results.append(
                _build_result(
                    agent_id=request.agent_id,
                    cve_id=cve.cve_id,
                    status=status,
                    details={
                        "software": software.name,
                        "installed_version": software.version,
                        "vulnerable_range": cve.vulnerable_version_range,
                        "fixed_version": cve.fixed_version,
                        "cvss_score": cve.cvss_score,
                        "severity": cve.severity,
                    },
                )
            )

    # ── 4. Bulk-insert ─────────────────────────────────────────────────────────
    if scan_results:
        db.add_all(scan_results)
        await db.flush()

    return ScanSubmitResponse(
        received=len(request.installed_software),
        processed=processed,
        findings=findings,
    )


def _build_result(
    agent_id: uuid.UUID, cve_id: str, status: str, details: dict
) -> ScanResult:
    return ScanResult(
        agent_id=agent_id,
        scan_type="CVE",
        reference_id=cve_id,
        status=status,
        details=details,
        scan_date=datetime.now(timezone.utc),
    )


async def run_cve_scan_from_inventory(
    agent_id: uuid.UUID,
    db: AsyncSession,
    adapter: Optional[BaseCVEAdapter] = None,
) -> ScanSubmitResponse:
    """
    Server-side CVE scan triggered for an agent (UC02).

    Reads the agent's latest stored Software Inventory and matches each package
    against CVE records supplied by `adapter` (defaults to LocalDemoCveAdapter).
    Only vulnerable matches (FAIL) are persisted to keep the result set focused.
    """
    adapter = adapter or get_default_adapter()

    stmt = select(InstalledSoftware).where(
        InstalledSoftware.agent_id == agent_id
    )
    inventory: List[InstalledSoftware] = list(
        (await db.execute(stmt)).scalars().all()
    )

    findings = 0
    processed = 0
    scan_results: List[ScanResult] = []

    for sw in inventory:
        cve_entries = await adapter.get_cve_entries(sw.name, db)
        if not cve_entries:
            continue
        processed += 1

        try:
            installed_ver = Version(sw.version)
        except InvalidVersion:
            continue  # non-parsable versions are skipped for inventory scans

        for cve in cve_entries:
            try:
                spec = SpecifierSet(cve.vulnerable_version_range, prereleases=True)
            except InvalidSpecifier:
                continue
            if installed_ver not in spec:
                continue

            findings += 1
            scan_results.append(
                _build_result(
                    agent_id=agent_id,
                    cve_id=cve.cve_id,
                    status="FAIL",
                    details={
                        "software": sw.name,
                        "installed_version": sw.version,
                        "vulnerable_range": cve.vulnerable_version_range,
                        "fixed_version": cve.fixed_version,
                        "cvss_score": cve.cvss_score,
                        "severity": cve.severity,
                        "description": cve.description,
                        "recommendation": (
                            f"Upgrade {sw.name} to {cve.fixed_version} or later"
                            if cve.fixed_version
                            else f"Patch or remove vulnerable {sw.name}"
                        ),
                    },
                )
            )

    if scan_results:
        db.add_all(scan_results)
        await db.flush()

    return ScanSubmitResponse(
        received=len(inventory),
        processed=processed,
        findings=findings,
    )
