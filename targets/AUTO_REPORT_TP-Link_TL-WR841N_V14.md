# TP-Link TL-WR841N V14 Firmware Security Assessment

**Risk Level**: LOW (Score: 2)
**Scan Date**: 2026-12-24
**Rootfs Path**: targets/tplink/rootfs_wr841n

## Summary

| Category | Count |
|----------|-------|
| Credentials | 0 |
| EOL Components | 2 |
| Shell Injection Patterns | 0 |
| Component Versions Detected | 2 |
| Filesystem Issues | 3 |

## EOL / Vulnerable Components

| Component | Version | Severity | Note |
|-----------|---------|----------|------|
| busybox | 1.19.2 | MEDIUM | busybox <1.30 has CVE-2022-48174 (stack overflow in ash) |
| dropbear | 2012.55 | MEDIUM | dropbear <2022.83 has known auth bypass vulnerabilities |

## Detected Components

| Component | Version |
|-----------|---------|
| busybox | 1.19.2 |
| dropbear | 2012.55 |
