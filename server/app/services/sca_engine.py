"""
SCA Engine — Security Configuration Assessment via Regex Matching.

Algorithm:
  For each (config_file collected by agent):
    1. Find all active policies matching  os_target AND config_file_path
    2. Apply policy.regex_pattern  against raw_content  (re.search)
    3. PASS if match found, FAIL otherwise
    4. Persist ScanResult with polymorphic scan_type='SCA'

Complexity: O(P × C) where P = policies, C = configs_collected
For typical deployments (P<500, C<50) this completes in <100ms per agent.
"""
import re
import uuid
from datetime import datetime, timezone
from typing import List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.policy import Policy
from app.models.scan_result import ScanResult
from app.schemas.scan import RawConfigItem, SCAScanRequest, ScanSubmitResponse


async def run_sca_engine(
    request: SCAScanRequest,
    db: AsyncSession,
) -> ScanSubmitResponse:
    """
    Main entry point called by the scan handler.
    Returns a summary response; persists all findings to DB.
    """
    # ── 1. Load active policies for this OS ────────────────────────────────────
    stmt = select(Policy).where(
        Policy.is_active == True,  # noqa: E712
        Policy.os_target.in_([request.os_target, "Any"]),
    )
    result = await db.execute(stmt)
    policies: List[Policy] = result.scalars().all()

    if not policies:
        return ScanSubmitResponse(
            received=len(request.configs_collected),
            processed=0,
            findings=0,
            message="No active policies for this OS target",
        )

    # ── 2. Build config lookup: path → collected item ──────────────────────────
    config_map = {item.file_path: item for item in request.configs_collected}

    # ── 3. Apply each policy via Regex Matching ────────────────────────────────
    scan_results: List[ScanResult] = []
    findings = 0

    for policy in policies:
        # Skip if the required config file was not collected
        item = config_map.get(policy.config_file_path)
        if item is None:
            continue

        # Agent reported a collection error (e.g. file exceeded size limit)
        if item.error:
            scan_results.append(
                _build_result(
                    agent_id=request.agent_id,
                    policy=policy,
                    status="ERROR",
                    details={
                        "error": item.error,
                        "file_path": policy.config_file_path,
                    },
                )
            )
            findings += 1
            continue

        raw = item.raw_content

        try:
            matched = bool(re.search(policy.regex_pattern, raw, re.MULTILINE))
        except re.error:
            # Malformed regex in DB → log as ERROR, skip
            scan_results.append(
                _build_result(
                    agent_id=request.agent_id,
                    policy=policy,
                    status="ERROR",
                    details={
                        "error": "Invalid regex pattern",
                        "file_path": policy.config_file_path,
                    },
                )
            )
            continue

        status = "PASS" if matched else "FAIL"
        if status == "FAIL":
            findings += 1

        detail_payload = {
            "file_path": policy.config_file_path,
            "policy_name": policy.name,
        }
        if not matched:
            # Include a snippet for diagnosis (first 200 chars)
            detail_payload["raw_snippet"] = raw[:200]

        scan_results.append(
            _build_result(
                agent_id=request.agent_id,
                policy=policy,
                status=status,
                details=detail_payload,
            )
        )

    # ── 4. Bulk-insert results ─────────────────────────────────────────────────
    if scan_results:
        db.add_all(scan_results)
        await db.flush()

    return ScanSubmitResponse(
        received=len(request.configs_collected),
        processed=len(scan_results),
        findings=findings,
    )


def _build_result(
    agent_id: uuid.UUID,
    policy: Policy,
    status: str,
    details: dict,
) -> ScanResult:
    return ScanResult(
        agent_id=agent_id,
        scan_type="SCA",
        reference_id=str(policy.policy_id),
        status=status,
        details=details,
        scan_date=datetime.now(timezone.utc),
    )
