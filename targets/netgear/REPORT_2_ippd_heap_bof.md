# Netgear RAX50 — Heap Buffer Overflow in ippd Printer Configuration Parser

## Summary

A heap-based buffer overflow exists in the `ippd` binary's printer configuration parser on the Netgear RAX50 router (firmware V1.0.18.146). Three consecutive `strcpy()` calls copy printer attributes (name, make, device URI) into a heap-allocated struct of fixed size (0x908 bytes) with field slots of approximately 0x50 bytes each, without bounds checking. A malicious USB printer device providing oversized descriptor strings can trigger heap corruption, potentially leading to code execution.

## Affected Product

- **Model:** Netgear RAX50 (likely also RAX43, RAX48 — same firmware family)
- **Firmware:** V1.0.18.146 (latest as of December 2026)
- **Binary:** `/bin/ippd` (ARM32, ELF, stripped)
- **Feature:** ReadySHARE USB Printer (IPP service)

## Severity

**Medium (CVSS 3.1: 6.8)**
- Attack Vector: Physical (USB) or Adjacent Network (if printer config can be influenced remotely)
- Attack Complexity: Low
- Privileges Required: None (physical USB access)
- User Interaction: None
- Impact: High (Confidentiality, Integrity, Availability)

## Vulnerability Details

### Root Cause

In the printer configuration parsing function at address `0x12178`, a printer struct is allocated on the heap with `calloc(1, 0x908)`. Printer attributes are then copied into fixed-offset fields using `strcpy()`:

```c
// Pseudocode from decompilation at 0x123a4:
printer = calloc(1, 0x908);           // heap allocation
strcpy(printer + 0x00, name);         // field slot ~0x50 bytes
strcpy(printer + 0x50, make);         // adjacent field — overflow from name overwrites this
strcpy(printer + 0xa0, device_uri);   // adjacent field
```

Each field has approximately 0x50 bytes before the next field begins. Any value exceeding this length corrupts adjacent heap data.

### Attack Scenario

1. Attacker connects a malicious USB device (emulated printer) to the router's USB port
2. The device advertises oversized manufacturer/model/device-URI strings via USB descriptors
3. `ippd` reads these strings and passes them to the vulnerable parser
4. `strcpy()` overflows the field slot, corrupting adjacent heap metadata or function pointers

## Steps to Reproduce

### Prerequisites
- Physical access to the Netgear RAX50 USB port, OR
- Ability to influence printer definition files via another vulnerability

### Concept
Using a USB Rubber Ducky or Raspberry Pi Zero configured as a USB printer gadget with oversized descriptor strings:

```
Manufacturer: "A" * 256   (exceeds 0x50 field slot)
Model:        "B" * 256
Device URI:   "C" * 256
```

## Impact

- Heap corruption leading to potential code execution as root
- Denial of service (crash of `ippd` daemon)
- Combined with other vulnerabilities, could enable persistent compromise via USB

## Remediation

1. Replace `strcpy()` with `strncpy()` using the field slot size as the limit
2. Validate USB descriptor string lengths before processing
3. Enable heap hardening (ASLR, stack canaries)

## References

- No existing CVE found for this vulnerability as of December 2026
- Related: NCC Group's BrokenPrint research on Netgear printer daemons
