"""
Heartbeat service — maintains agent Online status on the server (UC01).

Uses httpx with retry logic. A failed heartbeat is non-fatal:
the server uses TTL-based timeout to detect genuinely offline agents.
"""
import logging
import time

import httpx

from agent.config import config

logger = logging.getLogger(__name__)

_MAX_RETRIES = 3
_RETRY_DELAY = 5  # seconds between retries


def send_heartbeat(token: str) -> bool:
    """
    POST /api/v1/agents/heartbeat with Bearer token.
    Returns True on success, False on failure (after retries).
    """
    headers = {"Authorization": f"Bearer {token}"}

    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            with httpx.Client(
                base_url=config.SERVER_URL,
                timeout=10.0,
                verify=config.VERIFY_TLS,
            ) as client:
                response = client.post(
                    "/api/v1/agents/heartbeat",
                    headers=headers,
                )
                if response.status_code == 200:
                    logger.debug("Heartbeat OK (attempt %d)", attempt)
                    return True
                elif response.status_code == 401:
                    logger.error("Heartbeat rejected: token invalid/expired")
                    return False
                else:
                    logger.warning(
                        "Heartbeat HTTP %d (attempt %d/%d)",
                        response.status_code,
                        attempt,
                        _MAX_RETRIES,
                    )
        except httpx.ConnectError:
            logger.warning("Heartbeat: server unreachable (attempt %d)", attempt)
        except httpx.TimeoutException:
            logger.warning("Heartbeat: timeout (attempt %d)", attempt)
        except Exception as exc:
            logger.error("Heartbeat unexpected error: %s", exc)
            return False

        if attempt < _MAX_RETRIES:
            time.sleep(_RETRY_DELAY)

    logger.error("Heartbeat failed after %d attempts", _MAX_RETRIES)
    return False
