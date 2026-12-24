# Chimera — Current State

## Bug Bounty Research (2026-12-23 / 2026-12-24)

### Active Targets
| Vendor | Model | Firmware | Findings | Status |
|--------|-------|----------|----------|--------|
| Netgear | RAX50 | V1.0.18.146 | 4 (1 HIGH) | Email sent 2026-12-23 |
| QNAP | QTS TS-X64 | 5.2.11.3683 | 10 (3 HIGH) | Email sent 2026-12-23 |
| TP-Link | Archer C6 V2 | 1.2.1 Build 260902 | 12 (1 CRITICAL + 4 HIGH) | Report ready |
| D-Link | DIR-882 Rev A | 1.30B07 (2020-07-22) | 10 (2 HIGH novel) | Email ready |

### Key Findings
1. **TP-Link uhttpd pre-auth stack BOF** (CRITICAL) — strcpy(288-byte stack, URL) in uh_check_gzip_file_exist, NX disabled, no canary
2. **QNAP MariaDB hardcoded password** (HIGH) — `qnapqnap` for system DB, port 3306 exposed
3. **QNAP SNMP rwcommunity public** (HIGH) — allows LAN attacker to modify NAS config
4. **TP-Link 236/236 binaries with zero protections** (HIGH) — no NX, no canary, no PIE on any binary
5. **TP-Link OpenSSL 1.0.2u** (HIGH) — EOL since 2020, 6+ years unpatched
6. **TP-Link curl 7.29.0** (HIGH) — from 2013, CVE-2023-38545 SOCKS5 heap BOF

7. **D-Link DIR-882 chpasswd.sh command injection** (HIGH) — SetUsersSettings → nvram → unquoted $user/$passwd in shell
8. **D-Link 11+ scripts with unquoted nvram** (HIGH) — systemic CWE-78 across ddns.sh, internet.sh, lan.sh, wan.sh, etc.
9. **D-Link OpenSSL 1.0.2j** (HIGH) — from 2016, 7+ years past EOL
10. **D-Link BusyBox 1.12.1** (HIGH) — from 2008, CVE-2022-48174

### Firmware Encryption Barriers
- TP-Link AX21: `fw-type:Cloud` encrypted (AES)
- Synology DSM: `0xBFADBEEF` magic (XChaCha20-Poly1305)
- QNAP authLogin.cgi: .text section encrypted (entropy 8.0)
- Decryptable: QNAP firmware body (key QNAPNASVERSION4), TP-Link C6 V2 (SquashFS unencrypted)
- D-Link DIR-882: SHRS encrypted, decrypted with dlink-decrypt (AES, keys from imgdecrypt binary)

## Chimera Improvements
- firmware_scan.py: credential/component/shell/entropy/EOL/batch_checksec scanner
- 7 new vuln patterns for IoT web servers
- Enhanced checksec with encrypted section detection
- vuln_scan import reload fix
- xrefs auto-escalate to aaaa for MIPS/ARM
- fw_scan MCP tool registered

## Open Questions
- Netgear/QNAP/TP-Link/D-Link email replies pending (90-day deadlines: 2027-03-23/24)
- Synology firmware decryption without Docker — needs vendor keys
- MIPS PIC xrefs still unreliable — fundamental r2 limitation
- TP-Link Lua bytecode: modified 4-byte int format, needs custom decompiler
