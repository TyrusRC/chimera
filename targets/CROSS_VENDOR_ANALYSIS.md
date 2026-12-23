# Cross-Vendor IoT Firmware Security Analysis

**Date**: 2026-12-24
**Methodology**: Static firmware analysis using Chimera RE tools

## Executive Summary

| Vendor | Model | Risk | Score | CRITICAL | HIGH | MEDIUM |
|--------|-------|------|-------|----------|------|--------|
| **TP-Link** | Archer C6 V2 | **CRITICAL** | 61 | 1 | 4 | 8 |
| **QNAP** | QTS TS-X64 5.2.11 | HIGH | N/A | 0 | 3 | 4 |
| **Tenda** | AC15 | HIGH | 10 | 0 | 0 | (known CVEs) |
| **Netgear** | RAX50 | HIGH | N/A | 0 | 1 | 3 |

## Binary Hardening Comparison

| Feature | TP-Link C6 | QNAP QTS | Tenda AC15 | Netgear RAX50 |
|---------|-----------|----------|------------|---------------|
| NX (stack non-exec) | **0/236** (0%) | 499/503 (99%) | Partial | Partial |
| Stack Canary | **0/236** (0%) | 188/503 (37%) | Partial | Partial |
| PIE (ASLR) | **0/236** (0%) | 243/503 (48%) | Partial | Partial |
| FORTIFY_SOURCE | 0/236 (0%) | Low | 0% | 0% |
| Score 0 (zero protections) | **236/236 (100%)** | 4/503 (1%) | 0/239 (0%) | N/A |

**TP-Link Archer C6 V2 is by far the worst** — 100% of binaries have zero protections.

## Command Execution Patterns

| Vendor | system() | exec-style | Shell wrappers |
|--------|----------|-----------|----------------|
| TP-Link C6 | Direct `system()` in uhttpd | `execl()` | None |
| QNAP | None (CGI) | `qnap_exec` (fork+execve) | `_qnap_secure_popen` |
| Tenda | Direct `system()` in httpd | None | `doSystemCmd()` |
| Netgear | None (CGI) | fork+exec | `twsystem()` |

**QNAP has the best command execution security** — exec-style with separate arguments prevents shell injection.

## Critical Findings

1. **TP-Link uhttpd pre-auth stack BOF** (CRITICAL): strcpy of URL path into 288-byte stack buffer in TP-Link-specific `uh_check_gzip_file_exist` function. NX disabled, no canary. Trivially exploitable for RCE via single HTTP GET.

2. **QNAP MariaDB hardcoded password** (HIGH): Root password `qnapqnap` used for system DB on port 3306.

3. **QNAP SNMP rwcommunity public** (HIGH): Default read-write SNMP community string allows LAN attackers to modify device config.

4. **TP-Link OpenSSL 1.0.2u** (HIGH): 6+ years EOL with hundreds of unpatched CVEs.

5. **Netgear ippd pre-auth stack BOF** (HIGH): strcpy of URI token in IPP daemon without bounds check.

## Firmware Encryption

| Vendor | Encrypted | Method | Key Available |
|--------|-----------|--------|---------------|
| QNAP | Body: yes, CGIs: partial | Custom symmetric (key QNAPNASVERSION4) | Yes |
| TP-Link (AX) | Full | AES (fw-type:Cloud) | No |
| TP-Link (C/N) | No | SquashFS plaintext | N/A |
| Synology | Full | XChaCha20-Poly1305 | Via scemd tool |
| Netgear | Partial (UBI) | LZMA layers | N/A |
| Tenda | No | SquashFS plaintext | N/A |

## Recommendations

1. **TP-Link**: Enable NX, canary, PIE, RELRO on ALL binaries. Fix uhttpd strcpy BOF.
2. **QNAP**: Change default MariaDB password, SNMP community, SSH/SSL keys per device.
3. **Netgear**: Add canary/PIE to network daemons.
4. **All vendors**: Update third-party components (OpenSSL, curl, dnsmasq, busybox).
