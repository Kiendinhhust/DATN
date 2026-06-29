"""
Agent configuration.

Priority (highest to lowest):
  1. Environment variables
  2. agent.env file in the same directory as the binary
  3. Hardcoded defaults (development only)

In production, set SERVER_URL and AGENT_TOKEN via env before running.
"""
import os
import platform
import sys
import uuid
import hashlib
from pathlib import Path
from dotenv import load_dotenv


def _find_env_file() -> Path:
    """
    Locate agent.env với độ ưu tiên:
      1. Cùng thư mục với binary (PyInstaller one-file: sys.executable)
      2. Cùng thư mục với source gốc (chạy từ python source)
      3. Thư mục làm việc hiện tại (CWD fallback)

    PyInstaller one-file: __file__ trỏ vào /tmp/_MEIxxxxxx/ (temp dir),
    không phải thư mục chứa binary → phải dùng sys.executable.
    """
    candidates = [
        Path(sys.executable).parent / "agent.env",   # binary dir (PyInstaller)
        Path(__file__).parent.parent / "agent.env",  # source dir (dev/run from src)
        Path.cwd() / "agent.env",                    # current working directory
    ]
    for path in candidates:
        if path.exists():
            return path
    # Trả về candidate đầu tiên (cạnh binary) để _persist_token ghi vào đúng chỗ
    return candidates[0]


_env_path = _find_env_file()
if _env_path.exists():
    load_dotenv(_env_path)


class AgentConfig:
    # ── Server connection ──────────────────────────────────────────────────────
    SERVER_URL: str = os.getenv("SERVER_URL", "http://localhost:8000")
    AGENT_TOKEN: str = os.getenv("AGENT_TOKEN", "")          # Set after enrollment

    # ── Timing intervals ───────────────────────────────────────────────────────
    HEARTBEAT_INTERVAL_SECONDS: int = int(os.getenv("HEARTBEAT_INTERVAL", "180"))   # 3 min
    SCAN_INTERVAL_SECONDS: int = int(os.getenv("SCAN_INTERVAL", "3600"))             # 1 hr
    REMEDIATION_POLL_SECONDS: int = int(os.getenv("REMEDIATION_POLL", "60"))         # 1 min

    # ── TLS ────────────────────────────────────────────────────────────────────
    VERIFY_TLS: bool = os.getenv("VERIFY_TLS", "true").lower() == "true"
    CA_CERT_PATH: str = os.getenv("CA_CERT_PATH", "")

    # ── OS detection ───────────────────────────────────────────────────────────
    OS_TYPE: str = "Windows" if platform.system() == "Windows" else "Linux"
    OS_VERSION: str = platform.platform()

    # ── Hardware fingerprint (deterministic, based on MAC + CPU info) ─────────
    @staticmethod
    def _hardware_fingerprint() -> bytes:
        """Raw fingerprint material: MAC address + CPU/processor string."""
        mac = hex(uuid.getnode()).encode()
        cpu = platform.processor().encode() or b"unknown-cpu"
        return mac + b":" + cpu

    @staticmethod
    def get_fingerprint_hash() -> str:
        """
        Full SHA-256 hex digest of the hardware fingerprint (MAC + CPU ID).
        Sent to the server on enrollment so a re-installed OS maps back to the
        same agent_id instead of creating a duplicate record.
        """
        return hashlib.sha256(AgentConfig._hardware_fingerprint()).hexdigest()

    @staticmethod
    def get_machine_uuid() -> uuid.UUID:
        """
        Generate a stable UUID from hardware fingerprint.
        Uses MAC address + processor string to survive reboots.
        Non-root friendly — no kernel access needed.
        """
        digest = hashlib.sha256(AgentConfig._hardware_fingerprint()).hexdigest()
        # Convert first 32 hex chars to a valid UUID
        return uuid.UUID(digest[:32])

    @staticmethod
    def get_hostname() -> str:
        return platform.node()


config = AgentConfig()
