# Email gửi Netgear Security Team

**To:** security@netgear.com
**Subject:** Security Vulnerability Report — RAX50 Pre-Authentication Stack Buffer Overflow in ippd (ReadySHARE)

---

Dear NETGEAR Product Security Team,

I am a security researcher and I have identified multiple vulnerabilities in the NETGEAR RAX50 router firmware (V1.0.18.146, the latest release as of December 2026). I would like to responsibly disclose these findings and coordinate a fix before any public disclosure.

## Summary of Findings

I have identified **three (3) vulnerabilities** affecting the RAX50, with potential impact on other models in the same firmware family (RAX43, RAX48):

1. **[HIGH] Pre-Authentication Stack Buffer Overflow in ippd** — The IPP (Internet Printing Protocol) daemon contains a stack-based buffer overflow in its HTTP request-line parser. An unauthenticated attacker on the LAN can achieve remote code execution. The binary lacks stack canaries and PIE.

2. **[MEDIUM] Heap Buffer Overflow in ippd Printer Configuration Parser** — Three consecutive `strcpy()` calls copy printer attributes into a fixed-size heap struct without bounds checking. A malicious USB printer with oversized descriptor strings can trigger heap corruption.

3. **[MEDIUM] Bitdefender Armor Agent Update URL Injection via NVRAM** — The Bitdefender update script (`bdupd_start.sh`) reads its download URL from an unsanitized NVRAM variable. Combined with the ability to disable TLS verification via a second NVRAM flag, this enables a supply chain attack vector.

## Questions Before Full Disclosure

Before I send the detailed technical reports with proof-of-concept code, I would like to clarify:

1. Is this the correct channel for vulnerability submissions that may be eligible for the NETGEAR Bug Bounty? Or must I submit through Bugcrowd exclusively to be considered for a monetary reward?

2. What is your preferred report format? I have detailed write-ups with affected addresses, decompiled code snippets, and PoC scripts ready.

3. Can you confirm whether the RAX43 and RAX48 (same firmware family V1.0.18.146) are also in scope?

4. What is your expected timeline for acknowledgment and triage?

I am committed to responsible disclosure and will not publish these findings until we have agreed on a disclosure timeline or 90 days have elapsed, whichever comes first.

Thank you for your time. I look forward to your response.

Best regards,
[Your Name]
[Your Email]
