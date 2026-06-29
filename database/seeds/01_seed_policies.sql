-- ============================================================
-- CIS Benchmark Policies — 11 luật cho Linux Ubuntu
-- Schema v2: KHÔNG có cột severity (đã xóa khỏi model)
--
-- Nhóm SSH   (5): SSH-001 → SSH-005  /etc/ssh/sshd_config
-- Nhóm PASS  (3): PASS-001 → PASS-003  /etc/login.defs
-- Nhóm NET   (2): NET-001 → NET-002    /etc/sysctl.conf
-- Nhóm SYS   (1): SYS-001              /etc/security/limits.conf
--
-- Regex dùng cú pháp Python re (ERE), khớp với re.search(..., re.MULTILINE)
-- Chạy SAU khi đã thực hiện: alembic upgrade head
-- ============================================================

INSERT INTO policies (
    policy_id, name, description,
    os_target, config_file_path,
    regex_pattern, remediation_cmd, is_active
)
VALUES

-- ═══════════════════════════════════════════════════════════
-- NHÓM SSH — /etc/ssh/sshd_config
-- ═══════════════════════════════════════════════════════════

-- SSH-001: Vô hiệu hóa đăng nhập root qua SSH
-- PASS khi: dòng "PermitRootLogin no" tồn tại và không bị comment
(
  gen_random_uuid(),
  'SSH-001: Disable Root Login',
  'CIS Benchmark v8 5.2.10 — SSH root login phải bị vô hiệu hóa để ngăn tấn công brute-force trực tiếp vào root.',
  'Linux',
  '/etc/ssh/sshd_config',
  '^PermitRootLogin\s+no\s*$',
  'sed -i -E ''s/^#?PermitRootLogin\s.*/PermitRootLogin no/'' /etc/ssh/sshd_config && (systemctl reload sshd 2>/dev/null || service ssh reload)',
  true
),

-- SSH-002: Vô hiệu hóa xác thực bằng mật khẩu
-- PASS khi: dòng "PasswordAuthentication no" tồn tại
(
  gen_random_uuid(),
  'SSH-002: Disable Password Authentication',
  'CIS Benchmark v8 5.2.12 — Chỉ cho phép xác thực bằng key, ngăn brute-force mật khẩu qua SSH.',
  'Linux',
  '/etc/ssh/sshd_config',
  '^PasswordAuthentication\s+no\s*$',
  'sed -i -E ''s/^#?PasswordAuthentication\s.*/PasswordAuthentication no/'' /etc/ssh/sshd_config && (systemctl reload sshd 2>/dev/null || service ssh reload)',
  true
),

-- SSH-003: Vô hiệu hóa X11 Forwarding
-- PASS khi: dòng "X11Forwarding no" tồn tại
(
  gen_random_uuid(),
  'SSH-003: Disable X11 Forwarding',
  'CIS Benchmark v8 5.2.6 — X11 Forwarding tạo nguy cơ leo thang đặc quyền và rò rỉ dữ liệu hiển thị.',
  'Linux',
  '/etc/ssh/sshd_config',
  '^X11Forwarding\s+no\s*$',
  'sed -i -E ''s/^#?X11Forwarding\s.*/X11Forwarding no/'' /etc/ssh/sshd_config && (systemctl reload sshd 2>/dev/null || service ssh reload)',
  true
),

-- SSH-004: Giới hạn số lần xác thực tối đa <= 4
-- PASS khi: MaxAuthTries có giá trị 1, 2, 3 hoặc 4
(
  gen_random_uuid(),
  'SSH-004: Set MaxAuthTries <= 4',
  'CIS Benchmark v8 5.2.7 — Giới hạn số lần thử đăng nhập để giảm thiểu tấn công brute-force SSH.',
  'Linux',
  '/etc/ssh/sshd_config',
  '^MaxAuthTries\s+[1-4]\s*$',
  'sed -i -E ''s/^#?MaxAuthTries\s.*/MaxAuthTries 4/'' /etc/ssh/sshd_config && (systemctl reload sshd 2>/dev/null || service ssh reload)',
  true
),

-- SSH-005: Đặt mức log SSH là INFO hoặc VERBOSE
-- PASS khi: LogLevel được set tường minh là INFO hoặc VERBOSE
(
  gen_random_uuid(),
  'SSH-005: Set LogLevel to INFO or VERBOSE',
  'CIS Benchmark v8 5.2.5 — Ghi log đầy đủ hỗ trợ điều tra sự cố và phát hiện truy cập bất thường.',
  'Linux',
  '/etc/ssh/sshd_config',
  '^LogLevel\s+(INFO|VERBOSE)\s*$',
  'grep -qE ''^LogLevel'' /etc/ssh/sshd_config && sed -i -E ''s/^#?LogLevel\s.*/LogLevel INFO/'' /etc/ssh/sshd_config || echo ''LogLevel INFO'' >> /etc/ssh/sshd_config; (systemctl reload sshd 2>/dev/null || service ssh reload)',
  true
),

-- ═══════════════════════════════════════════════════════════
-- NHÓM PASSWORD — /etc/login.defs
-- ═══════════════════════════════════════════════════════════

-- PASS-001: Số ngày tối đa mật khẩu có hiệu lực <= 90
-- PASS khi: PASS_MAX_DAYS là số nguyên từ 1 đến 90
-- (
--   gen_random_uuid(),
--   'PASS-001: PASS_MAX_DAYS <= 90',
--   'CIS Benchmark v8 5.4.1.1 — Mật khẩu phải hết hạn trong vòng 90 ngày để hạn chế sử dụng lâu dài.',
--   'Linux',
--   '/etc/login.defs',
--   '^PASS_MAX_DAYS\s+([1-9]|[1-8][0-9]|90)\s*$',
--   'sed -i ''s/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/'' /etc/login.defs',
--   true
-- ),

-- PASS-002: Số ngày tối thiểu giữa 2 lần đổi mật khẩu >= 7
-- PASS khi: PASS_MIN_DAYS >= 7
(
  gen_random_uuid(),
  'PASS-002: PASS_MIN_DAYS >= 7',
  'CIS Benchmark v8 5.4.1.2 — Đặt thời gian tối thiểu giữa 2 lần đổi mật khẩu ngăn người dùng đổi rồi đổi lại ngay.',
  'Linux',
  '/etc/login.defs',
  '^PASS_MIN_DAYS\s+([7-9]|[1-9][0-9]+)\s*$',
  'sed -i ''s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/'' /etc/login.defs',
  true
),

-- PASS-003: Số ngày cảnh báo trước khi hết hạn >= 7
-- PASS khi: PASS_WARN_AGE >= 7
(
  gen_random_uuid(),
  'PASS-003: PASS_WARN_AGE >= 7',
  'CIS Benchmark v8 5.4.1.3 — Cảnh báo trước khi hết hạn ít nhất 7 ngày để người dùng kịp thay đổi.',
  'Linux',
  '/etc/login.defs',
  '^PASS_WARN_AGE\s+([7-9]|[1-9][0-9]+)\s*$',
  'sed -i ''s/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/'' /etc/login.defs',
  true
),

-- ═══════════════════════════════════════════════════════════
-- NHÓM NETWORK — /etc/sysctl.conf
-- ═══════════════════════════════════════════════════════════

-- NET-001: Tắt IP Forwarding
-- PASS khi: net.ipv4.ip_forward = 0 được set tường minh
(
  gen_random_uuid(),
  'NET-001: Disable IP Forwarding',
  'CIS Benchmark v8 3.1.1 — Tắt IP forwarding ngăn máy hoạt động như router, hạn chế lan truyền tấn công.',
  'Linux',
  '/etc/sysctl.conf',
  '^net\.ipv4\.ip_forward\s*=\s*0\s*$',
  'grep -q ''net.ipv4.ip_forward'' /etc/sysctl.conf && sed -i -E ''s/^#?net\.ipv4\.ip_forward\s*=.*/net.ipv4.ip_forward = 0/'' /etc/sysctl.conf || echo ''net.ipv4.ip_forward = 0'' >> /etc/sysctl.conf; sysctl -p',
  true
),

-- NET-002: Tắt chấp nhận ICMP Redirect
-- PASS khi: net.ipv4.conf.all.accept_redirects = 0 được set tường minh
(
  gen_random_uuid(),
  'NET-002: Disable ICMP Redirect Acceptance',
  'CIS Benchmark v8 3.2.2 — ICMP redirect có thể bị kẻ tấn công lợi dụng để thay đổi bảng định tuyến của máy.',
  'Linux',
  '/etc/sysctl.conf',
  '^net\.ipv4\.conf\.all\.accept_redirects\s*=\s*0\s*$',
  'grep -q ''net.ipv4.conf.all.accept_redirects'' /etc/sysctl.conf && sed -i -E ''s/^#?net\.ipv4\.conf\.all\.accept_redirects\s*=.*/net.ipv4.conf.all.accept_redirects = 0/'' /etc/sysctl.conf || echo ''net.ipv4.conf.all.accept_redirects = 0'' >> /etc/sysctl.conf; sysctl -p',
  true
),

-- ═══════════════════════════════════════════════════════════
-- NHÓM SYSTEM — /etc/security/limits.conf
-- ═══════════════════════════════════════════════════════════

-- SYS-001: Vô hiệu hóa core dump
-- PASS khi: dòng "* hard core 0" tồn tại trong limits.conf
(
  gen_random_uuid(),
  'SYS-001: Disable Core Dumps',
  'CIS Benchmark v8 1.5.1 — Core dump có thể chứa thông tin nhạy cảm (mật khẩu, key) từ bộ nhớ tiến trình.',
  'Linux',
  '/etc/security/limits.conf',
  '^\*\s+hard\s+core\s+0\s*$',
  'grep -q ''^\* hard core 0'' /etc/security/limits.conf || echo ''* hard core 0'' >> /etc/security/limits.conf',
  true
)
-- ON CONFLICT (name) DO UPDATE SET
--   description      = EXCLUDED.description,
--   os_target        = EXCLUDED.os_target,
--   config_file_path = EXCLUDED.config_file_path,
--   regex_pattern    = EXCLUDED.regex_pattern,
--   remediation_cmd  = EXCLUDED.remediation_cmd,
--   is_active        = EXCLUDED.is_active;
