# Email gửi TP-Link Security Team

**To:** security@tp-link.com
**Subject:** Security Vulnerability Report — Archer C6 V2 Pre-Auth RCE + 12 Additional Findings

---

Dear TP-Link Security Team,

I am a security researcher and I have identified multiple vulnerabilities in the TP-Link Archer C6 V2 firmware version 1.2.1 Build 20260902 (the latest available). I would like to responsibly disclose these findings and coordinate a fix before any public disclosure.

## Summary of Findings

I have identified **13 vulnerabilities** in the Archer C6 V2, including **1 CRITICAL pre-auth RCE**:

1. **[CRITICAL — NOVEL] Pre-Auth Stack Buffer Overflow in uhttpd** — The TP-Link-specific function `uh_check_gzip_file_exist` copies the full HTTP URL path into a 288-byte stack buffer via `strcpy()` without bounds checking. With NX disabled and no stack canary, a single HTTP GET request achieves remote code execution. This code is NOT in upstream OpenWrt uhttpd.

2. **[HIGH] 236/236 binaries with zero security protections** — No NX, canary, PIE, RELRO, or FORTIFY on any ELF binary in the firmware. This is the worst binary security posture across all vendors tested.

3. **[HIGH] Critically Outdated Components** — OpenSSL 1.0.2u (EOL since 2020), curl 7.29.0 (CVE-2023-38545 SOCKS5 heap BOF, CVSS 9.8), busybox 1.19.4.

4. **[MEDIUM] Multiple Configuration Issues** — PPTP VPN default admin:admin, 1024-bit RSA HTTPS cert, auth bypass when no password set, guest user empty password, backup restore arbitrary file overwrite.

## Questions Before Full Disclosure

Before I send the detailed technical report with exact addresses, decompiled code, and PoC:

1. Is this the correct channel for security vulnerability reports? Does TP-Link have a bug bounty or acknowledgment program?

2. What is your preferred report format and expected timeline for acknowledgment?

3. The uhttpd pre-auth BOF likely affects other Archer models using the same uhttpd fork. Can you confirm scope?

4. Can you confirm whether firmware updates will be issued for the Archer C6 V2?

I am committed to responsible disclosure and will not publish these findings until we have agreed on a disclosure timeline or 90 days have elapsed.

Thank you for your time. I look forward to your response.

Best regards,
[Your Name]
[Your Email]
