# Tenda AC15 Firmware Security Assessment

**Risk Level**: HIGH (Score: 10)
**Scan Date**: 2026-12-24
**Rootfs Path**: targets/tenda/fw-v15.03.05.19/rootfs

## Summary

| Category | Count |
|----------|-------|
| Credentials | 2 |
| EOL Components | 4 |
| Shell Injection Patterns | 19 |
| Component Versions Detected | 7 |
| Filesystem Issues | 5 |

## EOL / Vulnerable Components

| Component | Version | Severity | Note |
|-----------|---------|----------|------|
| busybox | 1.19.2 | MEDIUM | busybox <1.30 has CVE-2022-48174 (stack overflow in ash) |
| dnsmasq | 2.52 | MEDIUM | dnsmasq <2.90 has CVE-2026-4892 (heap OOB write in DHCPv6) |
| miniupnpd | 1.4 | MEDIUM | miniupnpd <2.0 has known parsing vulnerabilities |
| openssl | 1.0.0 | HIGH | OpenSSL 1.0.x EOL Jan 2020, 1.1.0 EOL Sep 2019, 1.1.1 EOL Sep 2023 |

## Hardcoded Credentials

- **[MEDIUM]** `bin/dhttpd:1572` — password=admin
- **[HIGH]** `webroot_ro/pem/privkeySrv.pem:1` — -----BEGIN RSA PRIVATE KEY-----

## Detected Components

| Component | Version |
|-----------|---------|
| busybox | 1.19.2 |
| dnsmasq | 2.52 |
| glibc | 2.0 |
| minidlna | 1.1.4 |
| miniupnpd | 1.4 |
| nginx | 1.2.2 |
| openssl | 1.0.0 |
