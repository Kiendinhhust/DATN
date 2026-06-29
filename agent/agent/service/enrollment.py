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
from agent.service.state import load_state, save_state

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
    hostname = AgentConfig.get_hostname()
    ip = get_primary_ip()
    fingerprint_hash = AgentConfig.get_fingerprint_hash()

    # Identity resolution: prefer a previously persisted agent_id (survives
    # restarts); otherwise derive a deterministic UUID from the hardware.
    state = load_state()
    if state:
        agent_uuid = state["agent_id"]
    else:
        agent_uuid = str(AgentConfig.get_machine_uuid())
        logger.info("AGENT_ID_CREATED agent_id=%s fingerprint=%s",
                    agent_uuid, fingerprint_hash[:16])

    payload = {
        "uuid": agent_uuid,
        "hostname": hostname,
        "ip_address": ip,
        "os_type": config.OS_TYPE,
        "os_version": config.OS_VERSION,
        "fingerprint_hash": fingerprint_hash,
    }

    logger.info("Enrolling agent: UUID=%s, hostname=%s", agent_uuid, hostname)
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
            server_agent_id = str(data["agent_id"])
            _persist_token(token)
            # Persist the SERVER-authoritative agent_id so re-enrollment after an
            # OS re-install resolves back to the same record via fingerprint_hash.
            save_state(server_agent_id, fingerprint_hash, config.SERVER_URL)
            logger.info("AGENT_REGISTERED agent_id=%s hostname=%s",
                        server_agent_id, hostname)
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
    """
    Write AGENT_TOKEN to agent.env file (append/update).

    Critical for avoiding duplicate Agent records: if this write fails,
    the next startup will re-enroll with a fresh token, creating a new
    or orphaned record in the agents table even though the UUID is the same.

    Priority for finding env file location (same logic as config._find_env_file):
      1. Same directory as binary (PyInstaller one-file: sys.executable parent)
      2. Source root directory (agent/agent.env when running from source)
      3. Current working directory (CWD fallback)
    """
    # Always log where we are trying to write so failures are diagnosable
    logger.info("[ENROLL] Persisting token to: %s", _ENV_FILE)

    try:
        lines: list[str] = []
        if _ENV_FILE.exists():
            lines = _ENV_FILE.read_text(encoding="utf-8").splitlines()

        # Replace existing AGENT_TOKEN line (idempotent update)
        new_lines = [ln for ln in lines if not ln.startswith("AGENT_TOKEN=")]
        new_lines.append(f"AGENT_TOKEN={token}")
        content = "\n".join(new_lines) + "\n"

        # Ensure parent directory exists (e.g., first run in a new location)
        _ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
        _ENV_FILE.write_text(content, encoding="utf-8")

        logger.info("[ENROLL] Token saved successfully → %s", _ENV_FILE)

    except PermissionError:
        logger.error(
            "[ENROLL] PERMISSION DENIED writing to %s\n"
            "  ► On Linux run: chmod 644 %s  (or run agent as the file owner)\n"
            "  ► Token NOT saved — next restart will re-enroll!",
            _ENV_FILE, _ENV_FILE,
        )
    except OSError as exc:
        logger.error(
            "[ENROLL] OS error writing token to %s: %s\n"
            "  ► Token NOT saved — next restart will re-enroll!",
            _ENV_FILE, exc,
        )
