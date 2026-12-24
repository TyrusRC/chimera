# Email gửi D-Link Security Team

**To:** security@dlink.com
**Subject:** Security Vulnerability Report — DIR-882 Rev A Novel Command Injection + Outdated Components

---

Dear D-Link Security Incident Response Team,

I am a security researcher and I have identified multiple vulnerabilities in the D-Link DIR-882 Rev A firmware v1.30B07 (the latest available firmware as of December 2026). I would like to responsibly disclose these findings and coordinate before any public disclosure.

## Summary of Findings

I have identified **10 vulnerabilities** in the DIR-882 Rev A, including **2 novel findings** not covered by existing CVEs:

1. **[HIGH — NOVEL] Command Injection via SetUsersSettings → chpasswd.sh** — The SetUsersSettings HNAP1 handler stores user-supplied username and password to NVRAM without sanitization. The storage.sh script passes these values unquoted to chpasswd.sh, allowing an authenticated attacker to execute arbitrary commands as root.

2. **[HIGH — NOVEL] Systemic Unquoted NVRAM Variables in 11+ Shell Scripts** — Multiple shell scripts (ddns.sh, internet.sh, lan.sh, wan.sh, storage.sh, etc.) read NVRAM values set by HNAP1 handlers and use them unquoted in shell commands. This extends the command injection attack surface beyond the handlers covered by existing CVEs (CVE-2024-48629 through 48638, CVE-2025-60697/700, CVE-2026-5844).

3. **[HIGH] Critically Outdated Components** — OpenSSL 1.0.2j (EOL since 2020), BusyBox 1.12.1 (from 2008, CVE-2022-48174), curl 7.57.0 (CVE-2023-38545, CVSS 9.8), proftpd 1.3.1, miniupnpd 1.6.

4. **[MEDIUM] Configuration Issues** — Default wireless password "admin", zero binary security protections on all ELF binaries, dnsmasq 2.79 (CVE-2026-4892).

## Questions Before Full Disclosure

Before I send the detailed technical report with exact file paths, line numbers, and proof-of-concept details:

1. Is this the correct channel for security vulnerability submissions? Does D-Link have a bug bounty or acknowledgment program?

2. Has the DIR-882 Rev A reached end-of-life? If so, do you still issue security advisories for EOL products?

3. What is your preferred report format and expected timeline for acknowledgment?

4. The systemic NVRAM-to-shell injection pattern likely affects other D-Link models using the same SDK (RT288x/MT7621). Can you confirm scope?

I am committed to responsible disclosure and will not publish these findings until we have agreed on a disclosure timeline or 90 days have elapsed (deadline: 2027-03-24).

Thank you for your time. I look forward to your response.

Best regards,
[Your Name]
[Your Email]
