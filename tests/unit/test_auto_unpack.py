"""Tests for generic PE unpacking (chimera.unpacking.auto_unpack, unipacker).

The PE32 gate is a pure function and always runs. The real unpack compiles a
32-bit PE, UPX-packs it, and asserts unipacker emulates it to OEP and dumps a
rebuilt PE — skipped where unipacker / a mingw toolchain / upx is absent.
"""
from __future__ import annotations

import shutil
import subprocess

import pytest

from chimera.unpacking.auto_unpack import _is_pe32, auto_unpack, unipacker_available

_HAVE_UNIP = unipacker_available()
_HAVE_MINGW = shutil.which("i686-w64-mingw32-gcc") is not None
_HAVE_UPX = shutil.which("upx") is not None


def test_gate_rejects_non_pe(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"\x7fELF" + b"\x00" * 60)
    ok, why = _is_pe32(p)
    assert ok is False and "MZ" in why


def test_gate_rejects_mz_without_pe_signature(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"MZ" + b"\x00" * 0x40)
    ok, why = _is_pe32(p)
    assert ok is False and "PE signature" in why


def test_gate_rejects_64bit_pe(tmp_path):
    # Minimal PE header with machine=0x8664 (AMD64) at e_lfanew.
    buf = bytearray(0x60)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\x00\x00"
    buf[0x44:0x46] = (0x8664).to_bytes(2, "little")
    p = tmp_path / "x64.exe"
    p.write_bytes(buf)
    ok, why = _is_pe32(p)
    assert ok is False and "32-bit" in why


def test_missing_file_reported():
    r = auto_unpack("/definitely/not/here.exe")
    assert r["ok"] is False and "not found" in r["error"]


@pytest.mark.skipif(
    not (_HAVE_UNIP and _HAVE_MINGW and _HAVE_UPX),
    reason="needs unipacker + i686-w64-mingw32-gcc + upx",
)
def test_unpacks_upx_packed_pe32(tmp_path):
    src = tmp_path / "w.c"
    src.write_text('#include <stdio.h>\nint main(void){printf("UNPACK_ME_99\\n");return 0;}\n')
    exe = tmp_path / "w.exe"
    rc = subprocess.run(["i686-w64-mingw32-gcc", "-O2", "-o", str(exe), str(src)])
    if rc.returncode != 0:
        pytest.skip("mingw build failed on this host")
    subprocess.run(["upx", "-q", "--best", str(exe)], stdout=subprocess.DEVNULL, check=True)

    out = tmp_path / "w_unpacked.exe"
    r = auto_unpack(str(exe), out_path=str(out), timeout=180)
    assert r["ok"] is True, r
    assert r["reached_oep"] is True
    assert str(r["packer"]).upper().startswith("UPX")
    assert out.exists() and out.stat().st_size > 0
