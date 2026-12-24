# TP-Link Archer C20 V6 Firmware Security Assessment

**Risk Level**: HIGH (Score: 8)
**Scan Date**: 2026-12-24
**Rootfs Path**: targets/tplink/rootfs_c20

## Summary

| Category | Count |
|----------|-------|
| Credentials | 0 |
| EOL Components | 4 |
| Shell Injection Patterns | 0 |
| Component Versions Detected | 4 |
| Filesystem Issues | 3 |

## EOL / Vulnerable Components

| Component | Version | Severity | Note |
|-----------|---------|----------|------|
| busybox | 1.19.2 | MEDIUM | busybox <1.30 has CVE-2022-48174 (stack overflow in ash) |
| curl | 7.79.0 | HIGH | curl <8.0 has CVE-2023-38545 (SOCKS5 heap BOF, CVSS 9.8) |
| dropbear | 2020.80 | MEDIUM | dropbear <2022.83 has known auth bypass vulnerabilities |
| openssl | 1.0.2u | HIGH | OpenSSL 1.0.x EOL Jan 2020, 1.1.0 EOL Sep 2019, 1.1.1 EOL Sep 2023 |

## Detected Components

| Component | Version |
|-----------|---------|
| busybox | 1.19.2 |
| curl | 7.79.0 |
| dropbear | 2020.80 |
| openssl | 1.0.2u |
