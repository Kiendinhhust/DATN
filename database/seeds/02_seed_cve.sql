-- ============================================================
-- Sample CVE database entries (NVD-sourced)
-- Version ranges use PEP-440 specifier syntax
-- compatible with Python `packaging.specifiers.SpecifierSet`
-- ============================================================

INSERT INTO cve_database (cve_id, software_name, vulnerable_version_range,
                           fixed_version, cvss_score, severity, description, published_at)
VALUES
-- OpenSSL vulnerabilities
('CVE-2022-0778',  'openssl', '>=1.0.2,<1.0.2zd', '1.0.2zd', 7.5, 'HIGH',
 'Infinite loop in BN_mod_sqrt() — causes denial of service via specially crafted cert.',
 '2022-03-15'),
('CVE-2021-3449',  'openssl', '>=1.1.1,<1.1.1k',  '1.1.1k',  5.9, 'MEDIUM',
 'NULL pointer dereference in signature_algorithms extension processing (TLSv1.2 server).',
 '2021-03-25'),
('CVE-2014-0160',  'openssl', '>=1.0.1,<1.0.1g',  '1.0.1g',  7.5, 'HIGH',
 'Heartbleed — information disclosure via crafted TLS heartbeat extension packet.',
 '2014-04-07'),

-- Log4j vulnerabilities
('CVE-2021-44228', 'log4j',   '>=2.0,<2.15.0',    '2.15.0', 10.0, 'CRITICAL',
 'Log4Shell — JNDI injection leading to Remote Code Execution.',
 '2021-12-10'),
('CVE-2021-45046', 'log4j',   '>=2.0,<2.16.0',    '2.16.0',  9.0, 'CRITICAL',
 'Incomplete fix for CVE-2021-44228 allowing denial of service.',
 '2021-12-14'),

-- Apache HTTP Server
('CVE-2021-41773', 'httpd',   '==2.4.49',          '2.4.50',  9.8, 'CRITICAL',
 'Path traversal and RCE via mod_cgi in Apache 2.4.49.',
 '2021-10-05'),
('CVE-2021-42013', 'httpd',   '>=2.4.49,<=2.4.50', '2.4.51',  9.8, 'CRITICAL',
 'Path traversal not fully fixed in Apache 2.4.50.',
 '2021-10-07'),

-- curl / libcurl
('CVE-2023-38545', 'curl',    '<8.4.0',            '8.4.0',   9.8, 'CRITICAL',
 'Heap-based buffer overflow in SOCKS5 proxy handshake.',
 '2023-10-11'),

-- OpenSSH
('CVE-2023-38408', 'openssh', '<9.3p2',            '9.3p2',   9.8, 'CRITICAL',
 'Remote code execution via ssh-agent forwarding (PKCS#11 provider abuse).',
 '2023-07-19'),
('CVE-2024-6387',  'openssh', '>=8.5p1,<9.8p1',   '9.8p1',   8.1, 'HIGH',
 'regreSSHion — race condition in signal handler allows unauthenticated RCE.',
 '2024-07-01'),

-- Python (runtime itself)
('CVE-2023-24329', 'python',  '<3.11.4',           '3.11.4',  7.5, 'HIGH',
 'urllib.parse.urlparse() bypass of blocklist via blank scheme.',
 '2023-02-17');
