# Email gửi TP-Link Security Team

**To**: security@tp-link.com
**Subject**: Security Vulnerability Report — Archer C6 V2 Pre-Auth RCE + 12 Additional Findings

---

Dear TP-Link Security Team,

I am a security researcher reporting multiple vulnerabilities in the TP-Link Archer C6 V2 firmware version 1.2.1 Build 20260902 (latest available). These were identified through static firmware analysis.

## CRITICAL Finding: Pre-Auth Stack Buffer Overflow in uhttpd (CWE-121)

The function `uh_check_gzip_file_exist` in uhttpd copies the full HTTP request URL path into a **288-byte stack buffer** using `strcpy()` without bounds checking. This function is TP-Link-specific code, not present in upstream OpenWrt uhttpd.

**Attack**: A single HTTP GET request with a URL path > 274 bytes and `Accept-Encoding: gzip` header achieves stack buffer overflow.

**Binary protections**: uhttpd has **NO NX** (stack executable), **NO canary**, **NO PIE**, **NO RELRO**. In fact, **all 236 ELF binaries** in the firmware have zero security protections.

**Impact**: Pre-authenticated remote code execution from the LAN via direct shellcode injection.

```
GET /webpages/AAAA...(>274 bytes)...AAAA.html HTTP/1.1
Host: 192.168.0.1
Accept-Encoding: gzip
```

**Precise layout**: Stack frame 0x138 bytes, buffer at sp+0x18, saved RA at sp+0x134. 270 bytes of user-controlled overflow before return address overwrite.

## Summary of All Findings (13 total)

| # | Finding | Severity |
|---|---------|----------|
| 0 | **uhttpd pre-auth stack BOF in uh_check_gzip_file_exist** | **CRITICAL** |
| 1 | uhttpd sprintf+system with shell pipes (guest network check) | HIGH |
| 2 | 236/236 binaries with zero security protections (NO NX/canary/PIE/RELRO) | HIGH |
| 3 | OpenSSL 1.0.2u — EOL since Jan 2020 | HIGH |
| 4 | curl 7.29.0 — CRITICAL CVE-2023-38545 | HIGH |
| 5 | miniupnpd 1.8 — outdated | MEDIUM |
| 6 | PPTP VPN default admin:admin | MEDIUM |
| 7 | 1024-bit RSA HTTPS certificate | MEDIUM |
| 8 | Auth bypass when no password set | MEDIUM |
| 9 | Guest user empty password | MEDIUM |
| 10 | Backup restore arbitrary file overwrite | MEDIUM |
| 11 | Outdated dnsmasq 2.83 | MEDIUM |
| 12 | Outdated busybox 1.19.4 | MEDIUM |

## Disclosure Policy

- 90-day disclosure deadline from this notification
- I will not publish details before TP-Link releases a fix or the deadline passes
- Happy to provide additional information or assist with verification

## Questions

1. Is this the correct channel for security vulnerability reports?
2. What is your expected timeline for acknowledgment?
3. These findings likely affect other Archer models using the same uhttpd. Can you confirm scope?

Best regards,
[Your Name]
[Your Email]

---

*Full technical report attached: REPORT_tplink_archer_c6.md*
