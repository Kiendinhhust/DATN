"""
Policy fetch service — pulls active SCA rules from the server.

Replaces the agent's former hard-coded file list: the server is now the single
source of truth for what to collect (check_type + config_file_path).
"""
import logging
from typing import List

import httpx

from agent.config import config

logger = logging.getLogger(__name__)


def fetch_active_policies(token: str) -> List[dict]:
    """
    GET /api/v1/policies/active?os_target=<OS>.
    Returns a list of policy dicts, or [] on any failure (non-fatal).
    """
    headers = {"Authorization": f"Bearer {token}"}
    try:
        with httpx.Client(
            base_url=config.SERVER_URL, timeout=15.0, verify=config.VERIFY_TLS
        ) as client:
            resp = client.get(
                "/api/v1/policies/active",
                headers=headers,
                params={"os_target": config.OS_TYPE},
            )
        if resp.status_code != 200:
            logger.error(
                "Policy fetch FAILED: HTTP %s — %s",
                resp.status_code, resp.text[:200],
            )
            return []
        policies = resp.json()
        logger.info("Fetched %d active policies for %s",
                    len(policies), config.OS_TYPE)
        return policies
    except httpx.HTTPError as exc:
        logger.error("Policy fetch error: %s", exc)
        return []
