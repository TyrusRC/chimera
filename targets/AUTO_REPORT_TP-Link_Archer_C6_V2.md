# TP-Link Archer C6 V2 Firmware Security Assessment

**Risk Level**: CRITICAL (Score: 61)
**Scan Date**: 2026-12-24
**Rootfs Path**: targets/tplink/rootfs_c6

## Summary

| Category | Count |
|----------|-------|
| Credentials | 4 |
| EOL Components | 8 |
| Shell Injection Patterns | 50 |
| Component Versions Detected | 9 |
| Filesystem Issues | 43 |

## EOL / Vulnerable Components

| Component | Version | Severity | Note |
|-----------|---------|----------|------|
| busybox | 1.19.4 | MEDIUM | busybox <1.30 has CVE-2022-48174 (stack overflow in ash) |
| curl | 7.29.0 | HIGH | curl <8.0 has CVE-2023-38545 (SOCKS5 heap BOF, CVSS 9.8) |
| dnsmasq | 2.83 | MEDIUM | dnsmasq <2.90 has CVE-2026-4892 (heap OOB write in DHCPv6) |
| miniupnpd | 1.8 | MEDIUM | miniupnpd <2.0 has known parsing vulnerabilities |
| openssl | 1.0.2u | HIGH | OpenSSL 1.0.x EOL Jan 2020, 1.1.0 EOL Sep 2019, 1.1.1 EOL Sep 2023 |
| openssl | 1.1.1 | HIGH | OpenSSL 1.0.x EOL Jan 2020, 1.1.0 EOL Sep 2019, 1.1.1 EOL Sep 2023 |
| openssl | 1.0.1 | HIGH | OpenSSL 1.0.x EOL Jan 2020, 1.1.0 EOL Sep 2019, 1.1.1 EOL Sep 2023 |
| uclibc | 0.9.33 | LOW | uClibc <1.0 is unmaintained (uClibc-ng is the successor) |

## Hardcoded Credentials

- **[HIGH]** `etc/services:142` — mysql-proxy	
- **[HIGH]** `etc/services:143` — mysql-proxy	
- **[HIGH]** `lib/wifi/wpa_supplicant.sh:175` — password="password=\"
- **[MEDIUM]** `lib/wifi/wpa_supplicant.sh:175` — password="password

## Detected Components

| Component | Version |
|-----------|---------|
| busybox | 1.19.4 |
| curl | 7.29.0 |
| dnsmasq | 2.83 |
| glibc | 2.0 |
| miniupnpd | 1.8 |
| openssl | 1.0.2u |
| openssl | 1.1.1 |
| openssl | 1.0.1 |
| uclibc | 0.9.33 |
