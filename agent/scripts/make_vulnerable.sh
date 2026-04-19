#!/bin/bash
# =============================================================================
# make_vulnerable.sh — DATN SCA Test: Giả lập 11 cấu hình sai (FAIL state)
#
# Mục đích : Tạo trạng thái vi phạm CIS Benchmark có kiểm soát để xác nhận
#            SCA Engine phát hiện đúng trạng thái FAIL cho tất cả 11 policy.
# Chạy     : sudo bash make_vulnerable.sh
# Khôi phục: Dùng lệnh restore in ở cuối output, hoặc xem $BACKUP_DIR
#
# CẢNH BÁO : Chỉ chạy trên máy ảo/lab — KHÔNG dùng trên production!
# =============================================================================

set -euo pipefail

# ── Kiểm tra quyền root ───────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "[LỖI] Script phải chạy với quyền root:"
    echo "      sudo bash make_vulnerable.sh"
    exit 1
fi

# ── Đường dẫn file cấu hình ───────────────────────────────────────────────────
SSHD="/etc/ssh/sshd_config"
LOGIN_DEFS="/etc/login.defs"
SYSCTL="/etc/sysctl.conf"
LIMITS="/etc/security/limits.conf"
BACKUP_DIR="/tmp/datn_backup_$(date +%Y%m%d_%H%M%S)"

# ── Tạo backup đầy đủ ─────────────────────────────────────────────────────────
echo "=== DATN SCA TEST: Giả lập cấu hình sai ================================"
echo ""
mkdir -p "$BACKUP_DIR"
cp "$SSHD"       "$BACKUP_DIR/sshd_config.bak"
cp "$LOGIN_DEFS" "$BACKUP_DIR/login.defs.bak"
cp "$SYSCTL"     "$BACKUP_DIR/sysctl.conf.bak"
cp "$LIMITS"     "$BACKUP_DIR/limits.conf.bak"
echo "[✓] Backup tạo tại: $BACKUP_DIR"
echo ""

# ── Hàm tiện ích ──────────────────────────────────────────────────────────────

# Set một biến trong /etc/login.defs (xử lý dòng đã có hoặc chưa có)
set_login_defs() {
    local key="$1" val="$2"
    if grep -qE "^${key}[[:space:]]" "$LOGIN_DEFS"; then
        sed -i -E "s/^${key}[[:space:]].*/${key}    ${val}/" "$LOGIN_DEFS"
    else
        echo "${key}    ${val}" >> "$LOGIN_DEFS"
    fi
}

# Set một tham số kernel trong /etc/sysctl.conf
set_sysctl_val() {
    local key="$1" val="$2"
    local escaped_key
    escaped_key=$(printf '%s' "$key" | sed 's/\./\\./g')
    if grep -qE "^#?${escaped_key}[[:space:]]*=" "$SYSCTL"; then
        sed -i -E "s@^#?${escaped_key}[[:space:]]*=.*@${key} = ${val}@" "$SYSCTL"
    else
        echo "${key} = ${val}" >> "$SYSCTL"
    fi
}

# ── Hàm set SSH option: grep tìm key (có hoặc không có #) → sed thay; không có → append
set_sshd_fail() {
    local key="$1" val="$2"
    if grep -qE "^#?${key}[[:space:]]" "$SSHD"; then
        sed -i -E "s/^#?${key}[[:space:]].*/${key} ${val}/" "$SSHD"
    else
        echo "${key} ${val}" >> "$SSHD"
    fi
}

# ═════════════════════════════════════════════════════════════════════════════
# NHÓM SSH — /etc/ssh/sshd_config (5 policy: SSH-001 → SSH-005)
# ═════════════════════════════════════════════════════════════════════════════
echo "[SSH] Cấu hình sai sshd_config..."

# SSH-001: FAIL — PermitRootLogin yes (policy yêu cầu: no)
set_sshd_fail "PermitRootLogin" "yes"
echo "  [SSH-001] PermitRootLogin → yes         ❌ (cần: no)"

# SSH-002: FAIL — PasswordAuthentication yes (policy yêu cầu: no)
set_sshd_fail "PasswordAuthentication" "yes"
echo "  [SSH-002] PasswordAuthentication → yes  ❌ (cần: no)"

# SSH-003: FAIL — X11Forwarding yes (policy yêu cầu: no)
set_sshd_fail "X11Forwarding" "yes"
echo "  [SSH-003] X11Forwarding → yes           ❌ (cần: no)"

# SSH-004: FAIL — MaxAuthTries 6 (policy yêu cầu: [1-4])
set_sshd_fail "MaxAuthTries" "6"
echo "  [SSH-004] MaxAuthTries → 6              ❌ (cần: ≤ 4)"

# SSH-005: FAIL — LogLevel QUIET (policy yêu cầu: INFO hoặc VERBOSE)
set_sshd_fail "LogLevel" "QUIET"
echo "  [SSH-005] LogLevel → QUIET              ❌ (cần: INFO|VERBOSE)"

# Reload SSH (không restart để giữ session SSH hiện tại)
systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || true
echo "  [OK] sshd reloaded"
echo ""

# ═════════════════════════════════════════════════════════════════════════════
# NHÓM PASSWORD — /etc/login.defs (3 policy: PASS-001 → PASS-003)
# ═════════════════════════════════════════════════════════════════════════════
echo "[PWD] Cấu hình sai password policy..."

# PASS-001: FAIL — PASS_MAX_DAYS 99999 (policy yêu cầu: ≤ 90)
set_login_defs "PASS_MAX_DAYS" "99999"
echo "  [PASS-001] PASS_MAX_DAYS → 99999    ❌ (cần: ≤ 90)"

# PASS-002: FAIL — PASS_MIN_DAYS 0 (policy yêu cầu: ≥ 7)
set_login_defs "PASS_MIN_DAYS" "0"
echo "  [PASS-002] PASS_MIN_DAYS → 0        ❌ (cần: ≥ 7)"

# PASS-003: FAIL — PASS_WARN_AGE 0 (policy yêu cầu: ≥ 7)
set_login_defs "PASS_WARN_AGE" "0"
echo "  [PASS-003] PASS_WARN_AGE → 0        ❌ (cần: ≥ 7)"
echo ""

# ═════════════════════════════════════════════════════════════════════════════
# NHÓM NETWORK — /etc/sysctl.conf (2 policy: NET-001 → NET-002)
# ═════════════════════════════════════════════════════════════════════════════
echo "[NET] Cấu hình sai kernel network params..."

# NET-001: FAIL — ip_forward = 1 (policy yêu cầu: = 0)
set_sysctl_val "net.ipv4.ip_forward" "1"
echo "  [NET-001] net.ipv4.ip_forward → 1   ❌ (cần: 0)"

# NET-002: FAIL — accept_redirects = 1 (policy yêu cầu: = 0)
set_sysctl_val "net.ipv4.conf.all.accept_redirects" "1"
echo "  [NET-002] net.ipv4.conf.all.accept_redirects → 1  ❌ (cần: 0)"

# Áp dụng ngay vào kernel đang chạy
sysctl -p "$SYSCTL" 2>/dev/null || true
echo "  [OK] sysctl applied"
echo ""

# ═════════════════════════════════════════════════════════════════════════════
# NHÓM SYSTEM — /etc/security/limits.conf (1 policy: SYS-001)
# ═════════════════════════════════════════════════════════════════════════════
echo "[SYS] Xóa giới hạn core dump..."

# SYS-001: FAIL — xóa dòng "* hard core 0" nếu có
sed -i '/^\* hard core 0/d' "$LIMITS"
echo "  [SYS-001] Đã xóa '* hard core 0' khỏi limits.conf  ❌"
echo ""

# ═════════════════════════════════════════════════════════════════════════════
# KẾT QUẢ & HƯỚNG DẪN KHÔI PHỤC
# ═════════════════════════════════════════════════════════════════════════════
echo "============================================================"
echo " ✅ Đã giả lập FAIL cho tất cả 11 policy CIS Benchmark."
echo ""
echo " Bước tiếp theo — Chạy SCA scan:"
echo "   ./datn-agent   (agent tự động scan sau SCAN_INTERVAL)"
echo "   hoặc đặt SCAN_INTERVAL=10 trong agent.env để test nhanh"
echo ""
echo " Kết quả mong đợi:"
echo "   - Dashboard /scans  : 11 dòng FAIL"
echo "   - Dashboard /alerts : 11 cảnh báo"
echo ""
echo " Khôi phục cấu hình gốc:"
echo "   sudo cp $BACKUP_DIR/sshd_config.bak /etc/ssh/sshd_config"
echo "   sudo cp $BACKUP_DIR/login.defs.bak  /etc/login.defs"
echo "   sudo cp $BACKUP_DIR/sysctl.conf.bak /etc/sysctl.conf"
echo "   sudo cp $BACKUP_DIR/limits.conf.bak /etc/security/limits.conf"
echo "   sudo systemctl reload sshd && sudo sysctl -p"
echo "============================================================"
