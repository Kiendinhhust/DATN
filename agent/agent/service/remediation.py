"""
Remediation Executor — polls for pending jobs and executes fix scripts (UC04).

Security measures:
  1. Verify script_hash (SHA-256) before execution — prevents MITM tampering
  2. Backup current config before patching (Rollback support)
  3. Execute with timeout to prevent hung scripts
  4. Report exit_code + backup_path to server via callback API
"""
import hashlib
import logging
import platform
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

from agent.config import config

logger = logging.getLogger(__name__)

_BACKUP_DIR = Path(tempfile.gettempdir()) / "datn_backups"
_EXEC_TIMEOUT = 120  # seconds


def _verify_script_hash(script: str, expected_hash: str) -> bool:
    actual = hashlib.sha256(script.encode("utf-8")).hexdigest()
    if actual != expected_hash:
        logger.error(
            "Script hash mismatch! Expected %s, got %s. ABORTING.",
            expected_hash[:16],
            actual[:16],
        )
        return False
    return True


def _backup_sshd_config() -> Optional[str]:
    """Backup common config files before patching."""
    _BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backed_up = []

    candidates = (
        ["/etc/ssh/sshd_config", "/etc/sudoers"]
        if platform.system() != "Windows"
        else ["C:\\Windows\\System32\\drivers\\etc\\hosts"] 
    )
    for src in candidates:
        src_path = Path(src)
        if src_path.exists():
            dst = _BACKUP_DIR / f"{src_path.name}.{ts}.bak"
            shutil.copy2(src_path, dst)
            backed_up.append(str(dst))

    return str(_BACKUP_DIR / f"backup_{ts}") if backed_up else None


def _execute_script(script: str) -> tuple[int, str]:
    """
    Execute remediation script in a subprocess.
    Returns (exit_code, stderr_output).
    """
    if platform.system() == "Windows":
        proc = subprocess.run(
            ["powershell", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=_EXEC_TIMEOUT,
        )
    else:
        proc = subprocess.run(
            ["bash", "-c", script],
            capture_output=True,
            text=True,
            timeout=_EXEC_TIMEOUT,
        )
    return proc.returncode, proc.stderr


def poll_and_execute(token: str) -> None:
    """
    Poll server for a pending remediation job; execute if found.
    Called periodically by the main agent loop.
    """
    headers = {"Authorization": f"Bearer {token}"}

    with httpx.Client(
        base_url=config.SERVER_URL, timeout=15.0, verify=config.VERIFY_TLS
    ) as client:
        # ── Poll for pending job ───────────────────────────────────────────────
        resp = client.get("/api/v1/remediate/pending", headers=headers)
        if resp.status_code != 200:
            return
        data = resp.json()
        if not data.get("has_job"):
            return

        job_id = data["job_id"]
        script = data.get("remediation_cmd", "")
        expected_hash = data.get("script_hash", "")

        logger.info("Remediation job received: %s", job_id)

        # ── Security: verify script integrity ─────────────────────────────────
        if not _verify_script_hash(script, expected_hash):
            client.post("/api/v1/remediate/callback", headers=headers, json={
                "job_id": job_id, "exit_code": -1,
                "error_message": "Hash verification failed — script rejected",
            })
            return

        # ── Backup before patching ─────────────────────────────────────────────
        backup_path = _backup_sshd_config()
        logger.info("Backup created: %s", backup_path)

        # ── Execute ────────────────────────────────────────────────────────────
        try:
            exit_code, stderr = _execute_script(script)
        except subprocess.TimeoutExpired:
            exit_code, stderr = -2, "Script execution timed out"

        logger.info("Remediation exit_code=%d", exit_code)

        # ── Report back ────────────────────────────────────────────────────────
        client.post("/api/v1/remediate/callback", headers=headers, json={
            "job_id": job_id,
            "exit_code": exit_code,
            "error_message": stderr if exit_code != 0 else None,
            "backup_path": backup_path,
        })
