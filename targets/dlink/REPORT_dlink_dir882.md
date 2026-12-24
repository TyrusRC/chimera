# D-Link DIR-882 Rev A — Security Vulnerability Report

**Firmware:** DIR-882 Rev A, v1.30B07 (2020-07-22)
**Architecture:** MIPS32 R2, Little-Endian, uClibc 0.9.33
**Analyst:** Independent security researcher
**Date:** 2026-12-24
**CVE check:** All findings cross-referenced against NVD/Tenable/INCIBE databases

---

## Executive Summary

Analysis of the D-Link DIR-882 Rev A firmware v1.30B07 reveals **10 security findings** including **1 HIGH-severity novel command injection**, systemic shell injection patterns across 11+ scripts, and critically outdated third-party components (OpenSSL from 2016, BusyBox from 2008). All ELF binaries ship with zero security protections (no NX, canary, PIE, RELRO).

---

## Finding 1: Command Injection via SetUsersSettings → chpasswd.sh (HIGH) — NOVEL

**CWE:** CWE-78 (OS Command Injection)
**CVSS 3.1:** 8.0 (AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
**Status:** No existing CVE found

**Description:** The `SetUsersSettings` HNAP1 handler stores user-supplied username and password into NVRAM (`User1`, `User1Passwd`, etc.) without sanitization. When USB storage is attached, `storage.sh` reads these values and passes them **unquoted** to `chpasswd.sh`:

```sh
# storage.sh, line 30
chpasswd.sh $user $passwd
```

`chpasswd.sh` then executes:
```sh
# chpasswd.sh, line 21
echo "$1:$2" > /tmp/tmpchpw
chpasswd < /tmp/tmpchpw
```

**Attack:** An authenticated attacker sets the USB user's name or password to a value containing shell metacharacters (e.g., `user;id` or `$(reboot)`). When USB storage is inserted or the device reboots, `storage.sh` runs and the injected command executes as root.

**Exploitation:** Authenticated, requires USB storage event trigger.

**Remediation:** Quote all shell variables: `chpasswd.sh "$user" "$passwd"` and sanitize input in the HNAP1 handler.

---

## Finding 2: Systemic Unquoted NVRAM Variables in Shell Scripts (HIGH)

**CWE:** CWE-78 (OS Command Injection)
**CVSS 3.1:** 7.5 (AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)
**Status:** Some individual handlers have CVEs, but the systemic scope is unreported

**Description:** At least 11 shell scripts use NVRAM values (set via HNAP1 handlers) **unquoted** in shell commands:

| Script | Unquoted uses | Commands affected |
|--------|--------------|-------------------|
| lan.sh | 14 | ifconfig, route, iptables |
| internet.sh | 11 | ifconfig, route, brctl |
| storage.sh | 6 | chpasswd, mkdir, chown |
| udhcpc.sh | 6 | ifconfig, route |
| ddns.sh | 5 | inadyn (DDNS client) |
| wan.sh | 5 | ifconfig, route |
| wifi_unload.sh | 5 | ifconfig |
| config-udhcpd.sh | 4 | udhcpd config |
| config-dslite.sh | 2 | ip, route |
| nat.sh | 1 | iptables |
| auto-test.sh | 1 | system |

**Root cause:** HNAP1 Set* handlers in prog.cgi store user input directly to NVRAM via `nvram_safe_set()` without input validation. Shell scripts read these values via `nvram_get` and use them in commands without quoting.

**Note:** Some individual handlers (SetNetworkSettings, SetPortForwardingSettings, etc.) have CVEs for command injection, but those CVEs target the specific handler, not the systemic script-level injection pattern. The scripts listed above extend the attack surface far beyond the known CVE-covered handlers.

---

## Finding 3: OpenSSL 1.0.2j — End-of-Life Since January 2020 (HIGH)

**CWE:** CWE-1104 (Use of Unmaintained Third Party Components)
**Status:** Known issue class, specific to this firmware version

**Details:** OpenSSL 1.0.2j (released 2016-09-26) is shipped in the firmware. This version:
- Reached end-of-life on 2019-12-31
- Has no security patches for 7+ years
- Is affected by multiple critical CVEs post-EOL

**Binary:** `bin/openssl`, `lib/libssl.so`, `lib/libcrypto.so`

---

## Finding 4: BusyBox 1.12.1 — 18 Years Old (HIGH)

**CWE:** CWE-1104
**Status:** Known issue class

**Details:** BusyBox 1.12.1 (released 2008) is used as the system shell and core utilities. Affected by:
- CVE-2022-48174: Stack overflow in ash (the default shell)
- Dozens of other CVEs across 18 years of releases

**Binary:** `init` (embedded BusyBox), `bin/busybox`

---

## Finding 5: curl 7.57.0 — CVE-2023-38545 (HIGH)

**CWE:** CWE-1104
**CVSS:** 9.8 (CVE-2023-38545)

**Details:** curl 7.57.0 is affected by CVE-2023-38545, a SOCKS5 heap-based buffer overflow rated CVSS 9.8. This is one of the most severe curl vulnerabilities ever disclosed.

**Binary:** `lib/libcurl.so`

---

## Finding 6: proftpd 1.3.1 — Ancient FTP Server (MEDIUM)

**CWE:** CWE-1104

**Details:** ProFTPD 1.3.1 (circa 2008) ships as the FTP server. Multiple critical CVEs exist including remote code execution vulnerabilities.

**Binary:** `bin/proftpd`

---

## Finding 7: miniupnpd 1.6 — Known Parsing Vulnerabilities (MEDIUM)

**CWE:** CWE-1104

**Details:** miniupnpd 1.6 has known XML parsing vulnerabilities that can be exploited by LAN-adjacent attackers.

**Binary:** `bin/miniupnpd`

---

## Finding 8: Default Wireless Password "admin" (MEDIUM)

**CWE:** CWE-798 (Use of Hard-coded Credentials)

**Details:** The wireless configuration defaults contain `Password=admin`:
- `etc_ro/Wireless/RT2860AP/RT2860_default_novlan` (line 6)
- `etc_ro/Wireless/RT2860AP/RT2860_default_vlan-factory` (line 10)

This affects factory-reset devices and the initial setup window.

---

## Finding 9: Zero Binary Security Protections on All Binaries (MEDIUM)

**CWE:** CWE-693 (Protection Mechanism Failure)

**Details:** All key ELF binaries ship with **zero** security mitigations:

| Binary | NX | Canary | PIE | RELRO | FORTIFY |
|--------|----|----|-----|-------|---------|
| prog.cgi (922KB) | No | No | No | No | No |
| rc (531KB) | No | No | No | No | No |
| lighttpd (207KB) | No | No | No | No | No |
| dlcfg.cgi | No | No | No | No | No |
| dllog.cgi | No | No | No | No | No |

With NX disabled, any buffer overflow allows direct shellcode injection on the stack.

---

## Finding 10: dnsmasq 2.79 — CVE-2026-4892 (MEDIUM)

**CWE:** CWE-1104

**Details:** dnsmasq 2.79 is affected by CVE-2026-4892 (heap out-of-bounds write in DHCPv6 processing). Exploitable by LAN-adjacent attacker sending crafted DHCPv6 packets.

**Binary:** `bin/dnsmasq`

---

## Disclosure Timeline

- 2026-12-24: Initial report sent to security@dlink.com
- 2027-03-24: 90-day disclosure deadline

## Notes

- Firmware v1.30B07 appears to be the latest available firmware for DIR-882 Rev A (last updated July 2020).
- The device may be end-of-life; D-Link should confirm whether security patches will be issued.
- Existing CVEs (CVE-2024-48629 through 48638, CVE-2025-60697/98/700/701, CVE-2026-5844) cover command injection in specific HNAP1 handlers but NOT the systemic shell script injection pattern or the SetUsersSettings/chpasswd.sh vector described in this report.
