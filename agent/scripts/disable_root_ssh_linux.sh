#!/bin/bash
# Remediation: Disable SSH root login (CIS Benchmark 5.2.8)
# Backup is handled by the agent BEFORE calling this script.
set -euo pipefail

SSHD_CONFIG="/etc/ssh/sshd_config"

echo "[DATN] Disabling SSH root login..."

# Apply setting (idempotent)
if grep -qE "^#?PermitRootLogin" "$SSHD_CONFIG"; then
    sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' "$SSHD_CONFIG"
else
    echo "PermitRootLogin no" >> "$SSHD_CONFIG"
fi

# Validate syntax before reloading
if sshd -t 2>/dev/null; then
    systemctl reload sshd || service ssh reload
    echo "[DATN] SSH root login disabled successfully."
else
    echo "[DATN] ERROR: sshd_config validation failed. Reload skipped." >&2
    exit 1
fi
