"""
Software Inventory Collector — enumerates installed software cross-platform.

Linux (Debian/Ubuntu) : dpkg-query -W -f='${Package}|${Version}|${Architecture}\\n'
Linux (RHEL/CentOS)   : rpm -qa --queryformat '%{NAME}|%{VERSION}|%{ARCH}|%{VENDOR}\\n'
Windows               : HKLM Uninstall registry keys (no WMI — far faster)

Normalized output schema (one dict per package):
  {
    "name": str, "version": str, "vendor": str | None,
    "architecture": str | None, "source": str,        # dpkg | rpm | registry
    "os_type": "Linux" | "Windows", "collected_at": ISO-8601
  }

Every system call is wrapped in try/except so a failing package manager can
never crash the agent — it simply returns an empty list.
"""
import logging
import platform
import subprocess
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

_OS_TYPE = "Windows" if platform.system() == "Windows" else "Linux"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row(name: str, version: str, source: str,
         vendor: Optional[str] = None,
         architecture: Optional[str] = None) -> Dict[str, Optional[str]]:
    return {
        "name": name.strip(),
        "version": (version or "").strip() or "unknown",
        "vendor": (vendor or "").strip() or None,
        "architecture": (architecture or "").strip() or None,
        "source": source,
        "os_type": _OS_TYPE,
        "collected_at": _now(),
    }


def collect_dpkg() -> List[Dict]:
    """Debian/Ubuntu via dpkg-query."""
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}|${Version}|${Architecture}\n"],
            capture_output=True, text=True, timeout=60,
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        logger.debug("dpkg-query unavailable: %s", exc)
        return []
    rows: List[Dict] = []
    for line in proc.stdout.splitlines():
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] and parts[1]:
            rows.append(_row(parts[0], parts[1], "dpkg",
                             architecture=parts[2] if len(parts) > 2 else None))
    return rows


def collect_rpm() -> List[Dict]:
    """RHEL/CentOS/Fedora via rpm."""
    try:
        proc = subprocess.run(
            ["rpm", "-qa", "--queryformat",
             "%{NAME}|%{VERSION}|%{ARCH}|%{VENDOR}\n"],
            capture_output=True, text=True, timeout=60,
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        logger.debug("rpm unavailable: %s", exc)
        return []
    rows: List[Dict] = []
    for line in proc.stdout.splitlines():
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] and parts[1]:
            rows.append(_row(parts[0], parts[1], "rpm",
                             architecture=parts[2] if len(parts) > 2 else None,
                             vendor=parts[3] if len(parts) > 3 else None))
    return rows


def collect_windows() -> List[Dict]:
    """Windows via HKLM Uninstall registry keys (32-bit + 64-bit views)."""
    rows: List[Dict] = []
    try:
        import winreg  # noqa: WPS433 — Windows-only stdlib module
    except ImportError:
        logger.debug("winreg unavailable (not Windows)")
        return []

    hives = [
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, path in hives:
        try:
            base = winreg.OpenKey(hive, path)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(base)[0]):
            try:
                sub = winreg.OpenKey(base, winreg.EnumKey(base, i))
                name = _reg_value(winreg, sub, "DisplayName")
                if not name:
                    continue
                rows.append(_row(
                    name,
                    _reg_value(winreg, sub, "DisplayVersion") or "unknown",
                    "registry",
                    vendor=_reg_value(winreg, sub, "Publisher"),
                ))
            except OSError:
                continue
    return rows


def _reg_value(winreg, key, name: str) -> Optional[str]:
    try:
        value, _ = winreg.QueryValueEx(key, name)
        return str(value) if value else None
    except OSError:
        return None


def collect() -> List[Dict]:
    """Dispatch to the OS-appropriate collector(s)."""
    if _OS_TYPE == "Windows":
        rows = collect_windows()
    else:
        rows = collect_dpkg() or collect_rpm()
    logger.info("Software inventory: %d packages collected (%s)",
                len(rows), _OS_TYPE)
    return rows
