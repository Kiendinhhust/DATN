"""
SCA Collector — reads config files from the OS for server-side Regex Matching.

Design:
  - Reads file content only (no exec, no regex here — done server-side)
  - Supports Linux (direct file read) and Windows (PowerShell Get-Content)
  - Non-destructive: read-only, no system modification
  - Runs as the user that launched the agent (ideally root/SYSTEM for full access)

The list of files to collect is driven by the server's active policies,
but for efficiency the agent pre-collects a known common set.
If a file is inaccessible, it is skipped (ERROR detail reported in payload).
"""
import logging
import platform
import subprocess
from pathlib import Path
from typing import Dict, List

logger = logging.getLogger(__name__)

# Common Linux config files for CIS Benchmark checks
LINUX_CONFIG_PATHS: List[str] = [
    "/etc/ssh/sshd_config",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sysctl.conf",
    "/etc/hosts.allow",
    "/etc/hosts.deny",
    "/etc/security/limits.conf",
    "/etc/login.defs",
    "/etc/audit/auditd.conf",
]

# Common Windows config collection via PowerShell
WINDOWS_PS_COMMANDS: Dict[str, str] = {
    "C:\\Windows\\System32\\drivers\\etc\\hosts": "Get-Content 'C:\\Windows\\System32\\drivers\\etc\\hosts'",
    "HKLM_SMB1": (
        "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters'"
        " | Select-Object SMB1 | ConvertTo-Json"
    ),
    "RDP_Status": (
        "Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server'"
        " | Select-Object fDenyTSConnections | ConvertTo-Json"
    ),
}


def collect_linux() -> List[Dict[str, str]]:
    """Read config file contents on Linux."""
    results = []
    for path_str in LINUX_CONFIG_PATHS:
        path = Path(path_str)
        try:
            content = path.read_text(errors="replace")
            results.append({"file_path": path_str, "raw_content": content})
            logger.debug("Collected: %s (%d bytes)", path_str, len(content))
        except PermissionError:
            logger.warning("Permission denied: %s (run agent as root)", path_str)
        except FileNotFoundError:
            logger.debug("Not found: %s", path_str)
        except Exception as exc:
            logger.error("Error reading %s: %s", path_str, exc)
    return results


def collect_windows() -> List[Dict[str, str]]:
    """Collect config data on Windows via PowerShell (non-interactive, hidden)."""
    results = []
    for label, ps_cmd in WINDOWS_PS_COMMANDS.items():
        try:
            proc = subprocess.run(
                ["powershell", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=15,
            )
            content = proc.stdout or proc.stderr
            results.append({"file_path": label, "raw_content": content})
            logger.debug("Collected: %s", label)
        except subprocess.TimeoutExpired:
            logger.warning("Timeout collecting: %s", label)
        except Exception as exc:
            logger.error("Error collecting %s: %s", label, exc)
    return results


def collect() -> List[Dict[str, str]]:
    """Dispatch to OS-appropriate collector."""
    if platform.system() == "Windows":
        return collect_windows()
    return collect_linux()
