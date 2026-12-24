# QNAP QTS 5.2.11 (initrd) Firmware Security Assessment

**Risk Level**: CRITICAL (Score: 140)
**Scan Date**: 2026-12-24
**Rootfs Path**: targets/qnap/fw_extracted/initrd

## Summary

| Category | Count |
|----------|-------|
| Credentials | 50 |
| EOL Components | 2 |
| Shell Injection Patterns | 50 |
| Component Versions Detected | 29 |
| Filesystem Issues | 195 |

## EOL / Vulnerable Components

| Component | Version | Severity | Note |
|-----------|---------|----------|------|
| busybox | 1.24.1 | MEDIUM | busybox <1.30 has CVE-2022-48174 (stack overflow in ash) |
| dnsmasq | 2.85 | MEDIUM | dnsmasq <2.90 has CVE-2026-4892 (heap OOB write in DHCPv6) |

## Hardcoded Credentials

- **[HIGH]** `etc/config/my.cnf:83` — PASSWORD='secret'
- **[MEDIUM]** `etc/config/snmpd.conf:3` — rwcommunity public
- **[MEDIUM]** `etc/config/snmpd.conf:4` — rocommunity public
- **[MEDIUM]** `etc/config/ups/upsd.users:58` — password = 123456
- **[HIGH]** `etc/default_config/my.cnf:83` — PASSWORD='secret'
- **[MEDIUM]** `etc/default_config/snmpd.conf:3` — rwcommunity public
- **[MEDIUM]** `etc/default_config/snmpd.conf:4` — rocommunity public
- **[HIGH]** `etc/default_config/stunnel/backup.key:1` — -----BEGIN PRIVATE KEY-----
- **[HIGH]** `etc/default_config/stunnel/stunnel.pem:1` — -----BEGIN PRIVATE KEY-----
- **[MEDIUM]** `etc/default_config/ups/upsd.users:58` — password = 123456
- **[HIGH]** `etc/init.d/check_ddns_external_ip.sh:20` — Password = "`/sbin/getcfg "
- **[HIGH]** `etc/init.d/ddns_update_for_cgi.sh:34` — Password = "$_epass_tmp >> ${DDNS_TMP_FILE}
			fi
		else
			/bin/echo "
- **[HIGH]** `etc/init.d/ddns_update_for_cgi.sh:37` — Password = "$_epass_tmp >> ${DDNS_TMP_FILE}
		fi
		/bin/echo "
- **[HIGH]** `etc/init.d/login.sh:128` — passwd="/etc/config/passwd"
- **[HIGH]** `etc/init.d/mariadb.sh:152` — mysqladmin -u root -pqnapqnap 
- **[HIGH]** `etc/init.d/pp_qcoolie.sh:109` — mysqladmin -u root -pqnapqnap 
- **[HIGH]** `etc/init.d/pp_qcoolie.sh:149` — mysqladmin -u root -pqnapqnap 
- **[HIGH]** `etc/init.d/pp_qcoolie.sh:156` — mysqladmin -u root -pqnapqnap 
- **[HIGH]** `etc/init.d/pp_qcoolie.sh:191` — mysqladmin -f -u root -pqnapqnap 
- **[HIGH]** `etc/init.d/pp_qcoolie.sh:177` — --password=qnapqnap

## Detected Components

| Component | Version |
|-----------|---------|
| busybox | 1.24.1 |
| busybox | 1.38.0 |
| dnsmasq | 2.85 |
| glibc | 2.2 |
| glibc | 2.3 |
| glibc | 2.14 |
| glibc | 2.4 |
| glibc | 2.17 |
| glibc | 2.10 |
| glibc | 2.6 |
| glibc | 2.7 |
| glibc | 2.15 |
| glibc | 2.8 |
| glibc | 2.5 |
| glibc | 2.9 |
| glibc | 2.11 |
| glibc | 2.12 |
| glibc | 2.13 |
| glibc | 2.16 |
| glibc | 2.18 |
| glibc | 2.1 |
| glibc | 2.0 |
| glibc | 2.25 |
| glibc | 2.28 |
| glibc | 2.33 |
| glibc | 2.34 |
| glibc | 2.42 |
| glibc | 2.38 |
| linux | 2.6.32 |
