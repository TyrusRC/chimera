"""Tests for struct-layout recovery (chimera.struct_recover).

Compiles a C struct with a known layout and asserts the recovered field offsets
and widths match — at -O0 (pointer spilled/reloaded) and -O2 (direct accesses),
the two cases the alias tracking has to get right. Skipped without gcc / radare2.
"""
from __future__ import annotations

import shutil
import subprocess

import pytest

from chimera.struct_recover import recover_struct

_HAVE_GCC = shutil.which("gcc") is not None
_HAVE_R2 = shutil.which("r2") is not None or shutil.which("radare2") is not None
pytestmark = pytest.mark.skipif(not (_HAVE_GCC and _HAVE_R2), reason="needs gcc + radare2")


def _build(tmp_path, src: str, opt: str) -> str:
    c = tmp_path / "s.c"
    c.write_text(src)
    out = tmp_path / "s.elf"
    rc = subprocess.run(["gcc", opt, "-g0", "-o", str(out), str(c)])
    if rc.returncode != 0:
        pytest.skip("compile failed on this host")
    return str(out)


_READER = """
#include <stdint.h>
typedef struct { uint8_t a; uint32_t b; uint64_t c; char *d; } S;
long f(S *s){ return (long)s->a + s->b + (long)s->c + (long)s->d; }
int main(void){ return 0; }
"""


def test_recovers_reader_layout_O0(tmp_path):
    # -O0 spills rdi to [rbp-8] and reloads into rax before each access.
    r = recover_struct(_build(tmp_path, _READER, "-O0"), "sym.f")
    assert r["ok"] is True, r.get("error")
    got = {(f["offset"], f["width"]) for f in r["fields"]}
    assert got == {(0, 1), (4, 4), (8, 8), (16, 8)}
    assert all(f["read"] and not f["written"] for f in r["fields"])


_WRITER = """
#include <stdint.h>
typedef struct { uint32_t x; uint64_t y; uint8_t z; } T;
void g(T *t){ t->x = 1; t->y = 2; t->z = 3; }
int main(void){ return 0; }
"""


def test_recovers_writer_layout_O2(tmp_path):
    r = recover_struct(_build(tmp_path, _WRITER, "-O2"), "sym.g")
    assert r["ok"] is True, r.get("error")
    got = {(f["offset"], f["width"]) for f in r["fields"]}
    assert got == {(0, 4), (8, 8), (16, 1)}
    assert all(f["written"] for f in r["fields"])


def test_bad_function_is_reported(tmp_path):
    r = recover_struct(_build(tmp_path, _READER, "-O0"), "sym.does_not_exist")
    assert r["ok"] is False and "error" in r


def test_c_rendering_has_padding(tmp_path):
    r = recover_struct(_build(tmp_path, _READER, "-O0"), "sym.f")
    # a(+0,1) then b(+4,4) leaves a 3-byte hole the renderer must pad.
    assert "_pad" in r["struct_c"] and "field_4" in r["struct_c"]
