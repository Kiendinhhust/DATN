# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec file for DATN Security Agent
#
# Build commands:
#   Linux  : pyinstaller agent.spec
#   Windows: pyinstaller agent.spec
#
# Output: dist/datn-agent  (Linux) or dist/datn-agent.exe (Windows)
#
# The single-file binary includes all Python dependencies.
# No Python installation required on target machines.

import platform
import sys

block_cipher = None
is_windows = platform.system() == "Windows"

a = Analysis(
    ["agent/main.py"],
    pathex=["."],
    binaries=[],
    datas=[
        # Include agent.env template if it exists
        ("agent.env.example", "."),
    ],
    hiddenimports=[
        "agent.config",
        "agent.service.enrollment",
        "agent.service.heartbeat",
        "agent.service.remediation",
        "agent.collector.sca_collector",
        "agent.collector.cve_collector",
        "httpx",
        "psutil",
        "packaging",
        "packaging.version",
        "packaging.specifiers",
        "dotenv",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "PIL"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="datn-agent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,   # Keep console for logging; set False for silent service
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
