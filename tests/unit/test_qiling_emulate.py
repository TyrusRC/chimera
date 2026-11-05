"""Tests for OS-level emulation (chimera.dynamic.qiling_emulate, Qiling).

Argument validation runs unconditionally. The real emulation builds a static
Linux ELF and asserts Qiling runs it to completion and captures its stdout —
skipped where qiling or a C toolchain is absent.
"""
from __future__ import annotations

import shutil
import subprocess

import pytest

from chimera.dynamic.qiling_emulate import qiling_available, qiling_run

_HAVE_QILING = qiling_available()
_HAVE_GCC = shutil.which("gcc") is not None


@pytest.mark.skipif(not _HAVE_QILING, reason="qiling not installed")
def test_rejects_both_path_and_code():
    r = qiling_run(path="/bin/true", code=b"\x90")
    assert r["ok"] is False and "exactly one" in r["error"]


@pytest.mark.skipif(not _HAVE_QILING, reason="qiling not installed")
def test_code_requires_arch_and_os():
    r = qiling_run(code=b"\x90\x90", archtype="x8664")  # missing ostype
    assert r["ok"] is False and "ostype" in r["error"]


@pytest.mark.skipif(not (_HAVE_QILING and _HAVE_GCC), reason="needs qiling + gcc")
def test_runs_static_elf_and_captures_stdout(tmp_path):
    src = tmp_path / "h.c"
    src.write_text('#include <stdio.h>\nint main(void){puts("QILING_OK_42");return 0;}\n')
    exe = tmp_path / "h"
    rc = subprocess.run(["gcc", "-static", "-O0", "-o", str(exe), str(src)])
    if rc.returncode != 0:
        pytest.skip("static linking unavailable on this host")

    r = qiling_run(path=str(exe), timeout=60)
    assert r["completed"] is True, r.get("fault")
    assert "QILING_OK_42" in (r.get("stdout") or "")
