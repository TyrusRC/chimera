# Email gửi TP-Link Security Team

**To**: security@tp-link.com
**Subject**: Security Vulnerability Report — Archer C6 V2 Firmware 1.2.1 (12 Findings, 1 CRITICAL + 4 HIGH)

---

Dear TP-Link Security Team,

I am a security researcher and I have identified multiple vulnerabilities in the TP-Link Archer C6 V2 firmware version 1.2.1 Build 20260902 (latest available for V2 hardware). I would like to responsibly disclose these findings.

## Summary of Findings

| # | Finding | Severity | CWE |
|---|---------|----------|-----|
| **0** | **uhttpd pre-auth stack BOF in `uh_check_gzip_file_exist` — strcpy(288-byte stack, URL)** | **CRITICAL** | **CWE-121** |
| 1 | uhttpd uses `sprintf()` + `system()` with shell pipes for guest network check | HIGH | CWE-78 |
| 2 | uhttpd and client_mgmt compiled with zero security protections (NX off, no canary/PIE/RELRO) | HIGH | CWE-693 |
| 3 | Outdated OpenSSL 1.0.2u — EOL since Jan 2020, 6+ years of unpatched CVEs | HIGH | CWE-1104 |
| 4 | Outdated curl 7.29.0 — CRITICAL CVE-2023-38545 (SOCKS5 heap BOF) | HIGH | CWE-1104 |
| 5-11 | PPTP default creds, weak RSA, guest empty password, backup path traversal, outdated dnsmasq/busybox/miniupnpd | MEDIUM | Various |

## Most Critical: Finding 0

The function `uh_check_gzip_file_exist` in uhttpd copies the full HTTP request path to a 288-byte stack buffer via `strcpy()`. Combined with **NX disabled** (stack executable) and **no canary**, this is a trivially exploitable pre-auth RCE:
```
GET /webpages/AAAA...(>274 chars)...AAAA.html HTTP/1.1
Accept-Encoding: gzip
```

## Questions Before Full Disclosure

1. Is this the correct channel for security vulnerability reports?
2. What is your expected timeline for acknowledgment?
3. These findings likely affect other Archer C6 V2 firmware variants (non-US). Can you confirm scope?

I follow coordinated disclosure practices with a 90-day deadline.

Best regards,
[Your Name]
[Your Email]
