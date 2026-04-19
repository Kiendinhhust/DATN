"""
Enrollment service — registers this machine with the Server (UC01).

Flow:
  1. Derive Machine UUID from hardware (MAC + CPU)
  2. POST /api/v1/agents/register with system metadata
  3. Receive JWT token → persist to agent.env for subsequent calls
  4. Idempotent: safe to call on every startup (server handles re-enrollment)

Retry strategy:
  - Network errors (ConnectError, ReadTimeout) → retry up to MAX_RETRIES times
    with exponential back-off. These are transient: server may be starting up
    or the database may be recovering.
  - HTTP 5xx (server-side DB not ready) → retry, same back-off ladder.
  - HTTP 4xx (bad request / auth) → fail immediately (not retriable).
"""
import logging
import socket
import time

import httpx

from agent.config import config, AgentConfig, _env_path as _ENV_FILE

logger = logging.getLogger(__name__)

# Retry configuration for enrollment
_MAX_RETRIES = 5
_BACKOFF_SECONDS = [5, 10, 20, 40, 60]   # per-attempt wait before next retry


def get_primary_ip() -> str:
    """Detect the primary outbound IP without requiring admin privileges."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def enroll() -> str:
    """
    Perform enrollment with the server.
    Returns the agent JWT token on success.
    Raises RuntimeError after all retries are exhausted.
    """
    machine_uuid = AgentConfig.get_machine_uuid()
    hostname = AgentConfig.get_hostname()
    ip = get_primary_ip()

    payload = {
        "uuid": str(machine_uuid),
        "hostname": hostname,
        "ip_address": ip,
        "os_type": config.OS_TYPE,
        "os_version": config.OS_VERSION,
    }

    logger.info("Enrolling agent: UUID=%s, hostname=%s", machine_uuid, hostname)
    logger.info("[ENROLL] Connecting to base_url=%s", config.SERVER_URL)

    tls_config: dict = {}
    if config.CA_CERT_PATH:
        tls_config["verify"] = config.CA_CERT_PATH
    elif not config.VERIFY_TLS:
        tls_config["verify"] = False

    last_exc: Exception = RuntimeError("Enrollment did not attempt any requests.")

    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            with httpx.Client(
                base_url=config.SERVER_URL,
                timeout=15.0,   # 15 s per attempt (server-side pool_timeout=10 s + margin)
                **tls_config,
            ) as client:
                logger.info(
                    "[ENROLL] Attempt %d/%d → POST /api/v1/agents/register",
                    attempt,
                    _MAX_RETRIES,
                )
                response = client.post("/api/v1/agents/register", json=payload)

            # 4xx → not retriable (bad payload, auth rejected)
            if 400 <= response.status_code < 500:
                response.raise_for_status()   # raises immediately, no retry

            # 5xx → server-side error (DB may be recovering), retry
            if response.status_code >= 500:
                raise httpx.HTTPStatusError(
                    f"Server error {response.status_code}",
                    request=response.request,
                    response=response,
                )

            # 2xx success path
            data = response.json()
            token: str = data["token"]
            _persist_token(token)
            logger.info("Enrollment successful. Agent ID: %s", data["agent_id"])
            return token

        except (httpx.ConnectError, httpx.ReadTimeout, httpx.WriteTimeout) as exc:
            last_exc = exc
            logger.warning(
                "[ENROLL] Network error on attempt %d/%d: %s",
                attempt, _MAX_RETRIES, exc,
            )
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            logger.warning(
                "[ENROLL] HTTP %d on attempt %d/%d",
                exc.response.status_code, attempt, _MAX_RETRIES,
            )

        if attempt < _MAX_RETRIES:
            wait = _BACKOFF_SECONDS[min(attempt - 1, len(_BACKOFF_SECONDS) - 1)]
            logger.info("[ENROLL] Retrying in %ds...", wait)
            time.sleep(wait)

    raise RuntimeError(
        f"Enrollment failed after {_MAX_RETRIES} attempts. "
        f"Last error: {last_exc}"
    )


def _persist_token(token: str) -> None:
    """Write AGENT_TOKEN to agent.env file (append/update)."""
    lines: list[str] = []
    if _ENV_FILE.exists():
        lines = _ENV_FILE.read_text().splitlines()

    new_lines = [l for l in lines if not l.startswith("AGENT_TOKEN=")]
    new_lines.append(f"AGENT_TOKEN={token}")

    _ENV_FILE.write_text("\n".join(new_lines) + "\n")
    logger.debug("Token persisted to %s", _ENV_FILE)
