"""Tests for TLS JA3/JA4 fingerprinting (chimera.dynamic.pcap_extract).

Builds a real TLS ClientHello inside a real pcap and asserts the adapter returns
the JA3/JA4 fingerprints. JA3 is validated INDEPENDENTLY against the spec: the
`ja3` hash must equal MD5 of the `ja3_full` string (that is the JA3 definition),
so the check doesn't just echo the tool back to itself.
"""
from __future__ import annotations

import hashlib
import struct

import pytest

from chimera.dynamic.pcap_extract import tls_fingerprints, tshark_available

pytestmark = pytest.mark.skipif(not tshark_available(), reason="tshark not installed")


def _client_hello() -> bytes:
    client_version = b"\x03\x03"                       # TLS 1.2 -> JA3 version 771
    rnd = b"\x11" * 32
    ciphers = [0xC02B, 0x009C, 0x1301]
    cs = b"".join(struct.pack(">H", c) for c in ciphers)
    groups = [0x001D, 0x0017]                           # x25519, secp256r1

    def ext(t, body):
        return struct.pack(">HH", t, len(body)) + body

    sg = struct.pack(">H", len(groups) * 2) + b"".join(struct.pack(">H", g) for g in groups)
    exts = (
        ext(10, sg)                                     # supported_groups
        + ext(11, b"\x01\x00")                          # ec_point_formats
        + ext(0, b"\x00\x0a\x00\x00\x07example")        # server_name = "example"
        + ext(13, b"\x00\x02\x04\x03")                  # signature_algorithms
    )
    hello = (
        client_version + rnd + b"\x00"
        + struct.pack(">H", len(cs)) + cs
        + b"\x01\x00"
        + struct.pack(">H", len(exts)) + exts
    )
    hs = b"\x01" + struct.pack(">I", len(hello))[1:] + hello
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _pcap(tmp_path):
    rec = _client_hello()
    eth = b"\x00" * 12 + b"\x08\x00"
    tcp = struct.pack(">HHIIBBHHH", 12345, 443, 0, 0, 0x50, 0x18, 8192, 0, 0) + rec
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     b"\xc0\xa8\x00\x0a", b"\x5d\xb8\xd8\x22") + tcp
    pkt = eth + ip
    p = tmp_path / "hello.pcap"
    with p.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack("<IIII", 0, 0, len(pkt), len(pkt)))
        f.write(pkt)
    return str(p)


def test_ja3_matches_md5_of_full_string(tmp_path):
    rows = tls_fingerprints(_pcap(tmp_path))
    assert len(rows) == 1
    r = rows[0]
    assert r["ja3_full"] == "771,49195-156-4865,10-11-0-13,29-23,0"
    # The spec: JA3 == MD5(ja3_full). Compute it ourselves, don't trust the tool.
    assert r["ja3"] == hashlib.md5(r["ja3_full"].encode()).hexdigest()


def test_endpoints_and_sni_parsed(tmp_path):
    r = tls_fingerprints(_pcap(tmp_path))[0]
    assert r["src"] == "192.168.0.10" and r["dst"] == "93.184.216.34"
    assert r["sni"] == "example"


def test_ja4_present_when_supported(tmp_path):
    r = tls_fingerprints(_pcap(tmp_path))[0]
    if r["ja4"] is None:
        pytest.skip("tshark build has no JA4 (<4.6)")
    # JA4 for a TLS1.2 ClientHello over TCP with SNI starts 't12...'.
    assert r["ja4"].startswith("t12")
