"""
Agent state persistence — keeps agent_id stable across restarts / OS re-installs.

State file location (created on first successful enrollment):
  Linux  : /var/lib/sca-agent/agent_state.json
  Windows: C:\\ProgramData\\SCAAgent\\agent_state.json

Schema:
  {
    "agent_id": "<uuid>",
    "fingerprint_hash": "<sha256 hex>",
    "first_enrolled_at": "<iso-8601>",
    "server_url": "http://..."
  }

If the file is missing or unreadable, the agent re-derives identity from the
hardware fingerprint and re-enrolls — the server maps it back to the same
agent_id via fingerprint_hash, so no duplicate record is created.
"""
import json
import logging
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


def _state_path() -> Path:
    """Return the OS-appropriate state file path."""
    if platform.system() == "Windows":
        base = Path("C:/ProgramData/SCAAgent")
    else:
        base = Path("/var/lib/sca-agent")
    return base / "agent_state.json"


def load_state() -> Optional[dict]:
    """
    Load persisted agent state. Returns the parsed dict, or None when the
    file does not exist or cannot be parsed (treated as first run).
    """
    path = _state_path()
    try:
        if not path.exists():
            logger.info("[STATE] No state file at %s (first run)", path)
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not data.get("agent_id"):
            logger.warning("[STATE] State file missing agent_id: %s", path)
            return None
        logger.info("AGENT_ID_LOADED agent_id=%s path=%s", data["agent_id"], path)
        return data
    except (json.JSONDecodeError, OSError) as exc:
        logger.error("[STATE] Failed to read state file %s: %s", path, exc)
        return None


def get_agent_id() -> Optional[str]:
    """
    Resolve the active agent_id: the server-authoritative id persisted at
    enrollment when available, else None (caller falls back to the hardware UUID).
    """
    state = load_state()
    return state.get("agent_id") if state else None


def save_state(
    agent_id: str,
    fingerprint_hash: str,
    server_url: str,
) -> None:
    """
    Persist agent identity to the state file. Idempotent: preserves the
    original first_enrolled_at when the file already exists.
    """
    path = _state_path()
    existing = load_state() or {}
    first_enrolled_at = existing.get(
        "first_enrolled_at", datetime.now(timezone.utc).isoformat()
    )

    payload = {
        "agent_id": agent_id,
        "fingerprint_hash": fingerprint_hash,
        "first_enrolled_at": first_enrolled_at,
        "server_url": server_url,
    }

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        logger.info("[STATE] Saved agent state → %s", path)
    except PermissionError:
        logger.error(
            "[STATE] PERMISSION DENIED writing %s\n"
            "  ► Linux: run agent as root or pre-create /var/lib/sca-agent (chmod 755)\n"
            "  ► Windows: run as Administrator (writes to C:\\ProgramData)\n"
            "  ► agent_id NOT persisted — next restart will re-enroll by fingerprint.",
            path,
        )
    except OSError as exc:
        logger.error("[STATE] OS error writing state file %s: %s", path, exc)
