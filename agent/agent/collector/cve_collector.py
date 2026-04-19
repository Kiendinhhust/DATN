"""
CVE Collector — enumerates installed software on the endpoint.

Linux  : Queries dpkg (Debian/Ubuntu) or rpm (RHEL/CentOS)
Windows: Queries Win32_Product via PowerShell Get-Package

Output format: [{"name": "openssl", "version": "1.1.1f"}, ...]
Names are normalized to lowercase for CVE DB lookup.
"""
import logging
import platform
import subprocess
import json
import re
from typing import Dict, List

logger = logging.getLogger(__name__)


def _normalize_name(name: str) -> str:
    """Lowercase, strip version suffixes like ':amd64'."""
    return name.split(":")[0].strip().lower()


def collect_linux_dpkg() -> List[Dict[str, str]]:
    """Enumerate packages via dpkg-query (Debian/Ubuntu)."""
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
            capture_output=True, text=True, timeout=30,
        )
        packages = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split("\t")
            if len(parts) == 2 and parts[1]:
                packages.append({
                    "name": _normalize_name(parts[0]),
                    "version": parts[1].split("-")[0],  # strip debian revision
                })
        return packages
    except FileNotFoundError:
        return []


def collect_linux_rpm() -> List[Dict[str, str]]:
    """Enumerate packages via rpm (RHEL/CentOS/Fedora)."""
    try:
        proc = subprocess.run(
            ["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}\n"],
            capture_output=True, text=True, timeout=30,
        )
        packages = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split("\t")
            if len(parts) == 2 and parts[1]:
                packages.append({
                    "name": _normalize_name(parts[0]),
                    "version": parts[1],
                })
        return packages
    except FileNotFoundError:
        return []


def collect_windows() -> List[Dict[str, str]]:
    """Enumerate installed software on Windows via PowerShell Get-Package."""
    ps_cmd = (
        "Get-Package | Select-Object Name, Version | ConvertTo-Json -Depth 1"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=60,
        )
        data = json.loads(proc.stdout or "[]")
        if isinstance(data, dict):
            data = [data]  # Single result unwrap
        return [
            {
                "name": _normalize_name(str(pkg.get("Name", ""))),
                "version": str(pkg.get("Version", "0.0.0")),
            }
            for pkg in data
            if pkg.get("Name") and pkg.get("Version")
        ]
    except (json.JSONDecodeError, FileNotFoundError, Exception) as exc:
        logger.error("Windows CVE collection error: %s", exc)
        return []


def collect() -> List[Dict[str, str]]:
    """Collect installed packages, trying all available package managers."""
    if platform.system() == "Windows":
        return collect_windows()

    # Linux: try dpkg first, fall back to rpm
    packages = collect_linux_dpkg()
    if not packages:
        packages = collect_linux_rpm()

    logger.info("CVE collector: %d packages found", len(packages))
    return packages
