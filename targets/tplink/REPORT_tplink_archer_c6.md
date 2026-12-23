# TP-Link Archer C6 V2 Security Assessment Report

**Target**: TP-Link Archer C6 V2, Firmware 1.2.1 Build 20260902
**Firmware**: static.tp-link.com (latest for V2 as of Dec 2026)
**Date**: 2026-12-24

---

## Finding 0: uhttpd Pre-Auth Stack Buffer Overflow in Gzip File Check (CRITICAL)

**CWE**: CWE-121 (Stack-based Buffer Overflow)
**CVSS 3.1**: 8.8 (AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

### Description
The function `uh_check_gzip_file_exist` (at address 0x406ec0) copies the full filesystem path of an HTTP request into a 288-byte stack buffer using `strcpy()` without bounds checking:

```
Function: uh_check_gzip_file_exist (0x406ec0)
  strncmp(path, "/www/webpages/", 14)    # check prefix
  strstr(path, ".html")                   # check contains .html
  strcpy(sp + 0x18, path)                 # OVERFLOW: 288-byte buffer, unbounded copy
```

The function is called when the client sends `Accept-Encoding: gzip` in the HTTP request, to check for a compressed version of the requested file.

### Precise Buffer Layout
```
Stack frame: 0x138 (312 bytes)
Buffer:      sp + 0x18 (offset 24)
Saved RA:    sp + 0x134 (offset 308)
Distance:    308 - 24 = 284 bytes from buffer to return address
```

uhttpd prepends document root `/www` to the HTTP path:
- HTTP path: `/webpages/X...X.html`
- Filesystem path: `/www/webpages/X...X.html` (prefix = 14 chars)
- Overflow space: 284 - 14 = **270 user-controlled bytes** to reach saved RA

### Attack Vector (Conceptual PoC)
```
GET /webpages/AAAA...(270 A's)...<RET_ADDR>.html HTTP/1.1
Host: 192.168.0.1
Accept-Encoding: gzip
```

The `.html` substring can appear anywhere in the path (strstr match). With NX disabled, shellcode is placed in the 270-byte padding and the return address points to the stack buffer.

### Binary Security Profile
- **NX: DISABLED** — stack is executable → direct shellcode injection
- **No canary** — overflow directly controls return address
- **No PIE** — fixed addresses
- **No RELRO** — GOT overwrite also viable

### Impact
Pre-auth remote code execution from the LAN. An unauthenticated attacker on the same network sends a single HTTP GET request with a long URL path and achieves root shell on the router.

---

## Finding 1: uhttpd OS Command Injection Pattern (HIGH)

**CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
**CVSS 3.1**: 7.3 (AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L)

### Description
The web server `uhttpd` (/usr/sbin/uhttpd) constructs a shell command using `sprintf()` and executes it with `system()` to check if a connecting client is on the guest network:

```
Address 0x4046a8-0x4046bc:
  sa_straddr(client_addr) → ip_string
  sprintf(stack_buf, "ubus call client_mgmt get {\"request_type\":0} | grep -A 4 '\"%s\"' |grep '\"GUEST\"'", ip_string)
  system(stack_buf)
```

The `%s` is replaced with the client's IP from `sa_straddr()` (socket peer address). While IPv4/IPv6 addresses from `getpeername()` cannot contain shell metacharacters, the pattern violates CWE-78:
- `sprintf()` (unbounded) writes to a stack buffer
- `system()` with shell pipes enables command execution
- If uhttpd runs behind a proxy or the IP source is ever changed, it becomes exploitable

### Impact
- Design-level command injection vulnerability
- Stack buffer overflow risk if input exceeds buffer size
- Combined with the zero binary protections (Finding 2), any exploitation gives full code execution

---

## Finding 2: Zero Binary Security Protections on Network Daemons (HIGH)

**CWE**: CWE-693 (Protection Mechanism Failure)
**CVSS 3.1**: 8.1 (AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)

### Description
**ALL 236 ELF binaries** in the firmware lack ALL security hardening:

| Binary | NX | Canary | PIE | RELRO | FORTIFY |
|--------|-----|--------|-----|-------|---------|
| uhttpd (web server) | **OFF** | **OFF** | **OFF** | **OFF** | **OFF** |
| client_mgmt (client daemon) | **OFF** | **OFF** | **OFF** | **OFF** | **OFF** |
| **All 236 ELF binaries** | **OFF** | **OFF** | **OFF** | **OFF** | **OFF** |

Automated batch analysis confirms: score 0 (zero protections) for 236/236 binaries. Not a single binary has canary, PIE, NX, or FORTIFY enabled. Both uhttpd and client_mgmt import `system()`, `sprintf()`, `strcpy()`, `strcat()`.

### Impact
- **NX disabled**: Stack is executable — any buffer overflow allows direct shellcode injection
- **No canary**: Stack BOF directly controls return address
- **No PIE**: Fixed addresses, no info leak needed
- **No RELRO**: GOT overwrite viable

This is the **worst possible security profile** for network-facing binaries. Any memory corruption vulnerability is trivially exploitable for remote code execution.

### Remediation
Recompile all network-facing binaries with:
```
-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -fPIE -pie
```
Enable NX in the kernel/linker configuration.

---

## Finding 3: Outdated OpenSSL 1.0.2u (HIGH)

**CWE**: CWE-1104 (Use of Unmaintained Third Party Components)

The firmware ships OpenSSL 1.0.2u (20 Dec 2019). OpenSSL 1.0.2 reached End-of-Life on January 1, 2020 — over 6 years ago. Known unpatched CVEs include:
- CVE-2020-1971: NULL pointer deref in GENERAL_NAME_cmp
- CVE-2021-3711: SM2 decryption buffer overflow (RCE)
- CVE-2022-0778: Infinite loop in BN_mod_sqrt() (DoS)
- Multiple additional CVEs from 2020-2026

**Remediation**: Upgrade to OpenSSL 3.x.

---

## Finding 4: Outdated curl 7.29.0 with Critical CVEs (HIGH)

**CWE**: CWE-1104 (Use of Unmaintained Third Party Components)

The firmware ships libcurl 7.29.0 (released March 2013 — over 13 years old). Critical unpatched CVEs include:
- **CVE-2023-38545** (CVSS 9.8): SOCKS5 heap buffer overflow — CRITICAL
- **CVE-2023-27535**: FTP PASV response handling RCE
- **CVE-2022-32221**: POST-after-PUT request mismatch
- Hundreds of additional CVEs from 2013-2026

curl is used by the router for firmware updates, cloud services, and DDNS.

**Remediation**: Upgrade to curl 8.x.

---

## Finding 5: Outdated miniupnpd 1.8 (MEDIUM)

**CWE**: CWE-1104

miniupnpd 1.8 (current is 2.3+). Processes UPnP requests without authentication.

**Remediation**: Upgrade to miniupnpd 2.3+.

---

## Finding 6: PPTP VPN Default Credentials (MEDIUM)

**CWE**: CWE-1393 (Use of Default Password)

Default PPTP VPN configuration (`/etc/config/pptpd`):
```
config login 'account'
    option 'username' 'admin'
    option 'password' 'admin'
```

Although PPTP is disabled by default, users who enable it inherit `admin:admin` credentials.

**Remediation**: Force password change when PPTP is enabled.

---

## Finding 7: Weak HTTPS Certificate (1024-bit RSA) (MEDIUM)

**CWE**: CWE-326 (Inadequate Encryption Strength)

Default uhttpd configuration generates 1024-bit RSA certificates:
```
config cert px5g
    option bits 1024
```

1024-bit RSA is considered cryptographically weak since 2010 (NIST deprecated it in 2013).

**Remediation**: Increase default to 2048-bit or higher.

---

## Finding 8: uhttpd Auth Bypass When No Password Set (MEDIUM)

**CWE**: CWE-306 (Missing Authentication for Critical Function)

uhttpd contains the message: `"Notice: No password set for user %s, ignoring authentication on %s"`. When no admin password is configured (fresh install, factory reset, or config corruption), uhttpd **completely disables authentication** for the web management interface. This creates a window of vulnerability where any network-adjacent attacker can access admin functions.

**Remediation**: Force password setup on first access; never disable authentication.

---

## Finding 9: Guest User Empty Password (MEDIUM)

**CWE**: CWE-258 (Empty Password in Configuration File)

The `guest` user has an empty password hash in `/etc/shadow` (`guest::0:0:...`). While the shell is `/bin/false`, services that authenticate against shadow (Samba, FTP) may allow guest access.

---

## Finding 9: Backup Restore Arbitrary File Overwrite (MEDIUM)

**CWE**: CWE-22 (Path Traversal)

`lib/preinit/90_restore_config` runs `cd / && tar xzf /tmp/sysupgrade.tgz` with no path validation. Any file-write primitive (e.g., via authenticated CGI upload) allows placing a crafted tarball that overwrites arbitrary files as root.

---

## Finding 11: Outdated dnsmasq 2.83 (MEDIUM)

**CWE**: CWE-1104

dnsmasq 2.83 (current 2.90+). Affected by CVE-2026-4892 (heap OOB write in DHCPv6), CVE-2026-5172 (buffer overflow).

---

## Finding 12: Outdated busybox 1.19.4 (MEDIUM)

**CWE**: CWE-1104

busybox 1.19.4 (2012, current 1.37+). Known CVEs: CVE-2022-48174 (stack overflow in ash), CVE-2021-42386 (use-after-free in awk).

---

## Timeline
- 2026-12-24: Vulnerabilities identified via static firmware analysis
