"""
SCA Collector — policy-driven collection of config data for server-side
Regex Matching.

The server is the single source of truth: the agent receives a list of active
policies (check_type + config_file_path) and collects accordingly:
  - file     : read the file content (skipped if larger than MAX_FILE_BYTES)
  - command  : run the command and capture stdout
  - registry : run the PowerShell registry query and capture stdout (Windows)

Each result keys on the policy's config_file_path so the SCA Engine can
correlate content back to the originating rule. Oversized files are reported
with error code FILE_TOO_LARGE instead of being shipped.
"""
import logging
import platform
import subprocess
from pathlib import Path
from typing import Dict, List

logger = logging.getLogger(__name__)

# Per-file payload guard — files above this are skipped (reported as error).
MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MB


def _read_file(target: str) -> Dict[str, str]:
    """Read a file with a size guard; returns a config item dict."""
    path = Path(target)
    try:
        if not path.exists():
            return {"file_path": target, "raw_content": "", "error": "NOT_FOUND"}
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            logger.warning("Skipping oversized file %s (%d bytes)", target, size)
            return {"file_path": target, "raw_content": "", "error": "FILE_TOO_LARGE"}
        content = path.read_text(errors="replace")
        return {"file_path": target, "raw_content": content}
    except PermissionError:
        logger.warning("Permission denied: %s (run agent as root/SYSTEM)", target)
        return {"file_path": target, "raw_content": "", "error": "PERMISSION_DENIED"}
    except Exception as exc:  # noqa: BLE001 — never crash the agent on a bad rule
        logger.error("Error reading %s: %s", target, exc)
        return {"file_path": target, "raw_content": "", "error": "READ_ERROR"}


def _run_command(target: str) -> Dict[str, str]:
    """Execute a shell/PowerShell command and capture stdout."""
    try:
        if platform.system() == "Windows":
            cmd = ["powershell", "-NonInteractive", "-Command", target]
        else:
            cmd = ["bash", "-c", target]
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30,
        )
        return {"file_path": target, "raw_content": proc.stdout or proc.stderr}
    except subprocess.TimeoutExpired:
        logger.warning("Command timeout: %s", target)
        return {"file_path": target, "raw_content": "", "error": "CMD_TIMEOUT"}
    except Exception as exc:  # noqa: BLE001
        logger.error("Error running command %s: %s", target, exc)
        return {"file_path": target, "raw_content": "", "error": "CMD_ERROR"}


def collect_for_policies(policies: List[dict]) -> List[Dict[str, str]]:
    """
    Collect raw content for every active policy. Targets are de-duplicated so a
    file referenced by multiple policies is only read once.
    """
    results: List[Dict[str, str]] = []
    seen: set[str] = set()

    for policy in policies:
        target = policy.get("config_file_path")
        if not target or target in seen:
            continue
        seen.add(target)
        check_type = (policy.get("check_type") or "file").lower()

        if check_type in ("command", "registry"):
            results.append(_run_command(target))
        else:
            results.append(_read_file(target))

    logger.info("SCA collector: %d items for %d policies",
                len(results), len(policies))
    return results
