"""Recover a struct's field layout from how a function touches a pointer arg.

The gap this fills: chimera had no struct/type-layout recovery (the ledger's #4).
A decompiler shows `*(int*)(a1 + 8)` scattered through a function; an analyst
wants that lifted to a struct {+0; +8: int; ...}. Ghidra's auto-struct does this
with full type propagation, but that needs Ghidra. r2 (already a dependency) gives
the disassembly, and the layout is recoverable from it directly: find every memory
access based on the struct pointer and cluster them by displacement.

The one subtlety that makes a naive scan wrong is that at -O0 the pointer is spilled
and reloaded (`rdi -> [rbp-8] -> rax -> [rax+disp]`), so the accesses are NOT off the
argument register. This does light intra-procedural alias tracking: seed the set of
locations equal to the struct pointer with the argument register, propagate it through
mov/spill/reload, and record `[alias + disp]` accesses with the width from the operand
size keyword. Handles -O0 and -O2.

NOTE (deliberate ceiling): x86-64, Intel syntax, SINGLE function, intra-procedural
alias tracking only. It does not follow the pointer into callees, nor infer nested
structs / unions / array element counts — it reports the flat (offset, width, r/w)
field map, which is the 90% an analyst wants. Upgrade path: r2 `aoj` ESIL dataflow
or a Ghidra DataType pass for cross-function propagation.
"""
from __future__ import annotations

import re
import shutil

# x86-64 SysV integer/pointer argument registers, in order (arg0..arg5).
_SYSV_ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
# Operand size keyword -> width in bytes.
_WIDTH = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}
# Frame registers are never a struct pointer (they base locals/spills).
_FRAME = {"rbp", "rsp", "ebp", "esp"}

# `[base + disp]`, `[base - disp]`, or `[base]`. disp may be hex (0x..) or decimal.
_MEM = re.compile(r"\[([a-z0-9]+)\s*(?:([+\-])\s*(0x[0-9a-fA-F]+|\d+))?\]")
# A full memory operand with its size keyword, e.g. "dword [rax + 4]".
_SIZED_MEM = re.compile(
    r"(byte|word|dword|qword|xmmword)\s+\[([a-z0-9]+)\s*(?:([+\-])\s*(0x[0-9a-fA-F]+|\d+))?\]"
)


class StructRecoverError(Exception):
    pass


def _reg64(r: str) -> str:
    """Normalise a 32/16/8-bit register name to its 64-bit container."""
    m = {
        "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi",
        "edi": "rdi", "ebp": "rbp", "esp": "rsp",
    }
    if r in m:
        return m[r]
    if re.fullmatch(r"r\d+d", r):      # r8d -> r8
        return r[:-1]
    return r


def _type_for(width: int) -> str:
    return {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t",
            16: "__m128"}.get(width, f"byte[{width}]")


def _disp_val(sign: str | None, num: str | None) -> int:
    if num is None:
        return 0
    v = int(num, 16) if num.lower().startswith("0x") else int(num)
    return -v if sign == "-" else v


def recover_struct(
    binary_path: str,
    function: str,
    *,
    arg_index: int = 0,
    pointer_reg: str | None = None,
    max_offset: int = 1 << 16,
) -> dict:
    """Infer the layout of the struct pointed to by one argument of `function`.

    `function` is an r2 symbol name or address. The struct pointer is argument
    `arg_index` (x86-64 SysV; default arg0 = rdi) unless `pointer_reg` overrides
    it. Returns the ordered field list and a C-style struct rendering.
    """
    if shutil.which("r2") is None and shutil.which("radare2") is None:
        return {"ok": False, "error": "radare2 not found on PATH"}

    import r2pipe

    seed = pointer_reg or (_SYSV_ARGS[arg_index] if arg_index < len(_SYSV_ARGS) else None)
    if seed is None:
        return {"ok": False, "error": f"arg_index {arg_index} out of range (0..5)"}

    r2 = r2pipe.open(binary_path, flags=["-2"])
    try:
        r2.cmd(f"af @ {function}")
        import json as _json
        try:
            data = _json.loads(r2.cmd(f"pdfj @ {function}") or "{}")
        except (ValueError, TypeError):
            return {"ok": False, "error": f"r2 could not disassemble {function!r}"}
        ops = data.get("ops") if isinstance(data, dict) else None
        if not ops:
            return {"ok": False, "error": f"no instructions at {function!r} (bad symbol/addr?)"}

        alias: set[str] = {seed}               # locations currently == the struct ptr
        fields: dict[int, dict] = {}

        for op in ops:
            text = (op.get("disasm") or "").strip()
            if not text or " " not in text:
                continue
            mnem, _, rest = text.partition(" ")
            operands = [o.strip() for o in rest.split(",")]

            # 1) record a field access off any aliased register
            for od in operands:
                sm = _SIZED_MEM.search(od)
                if not sm:
                    continue
                kw, base, sign, num = sm.groups()
                base64 = _reg64(base)
                if base64 in _FRAME or base64 not in alias:
                    continue
                off = _disp_val(sign, num)
                if off < 0 or off > max_offset:
                    continue
                width = _WIDTH[kw]
                is_write = bool(_SIZED_MEM.search(operands[0])) if operands else False
                f = fields.setdefault(off, {"offset": off, "width": width,
                                            "read": False, "written": False})
                f["width"] = max(f["width"], width)
                f["written" if is_write else "read"] = True

            # 2) propagate the alias set through this instruction
            if mnem != "mov" or len(operands) != 2:
                # any non-mov write to a register invalidates it as an alias
                dstreg = _reg64(operands[0]) if operands and _MEM.search(operands[0]) is None else None
                if dstreg in alias and mnem not in ("nop", "cmp", "test", "push"):
                    alias.discard(dstreg)
                continue

            dst, src = operands
            dst_mem, src_mem = _MEM.search(dst), _MEM.search(src)
            if dst_mem is None and src_mem is None:
                # reg <- reg
                sreg, dreg = _reg64(src), _reg64(dst)
                (alias.add if sreg in alias else alias.discard)(dreg)
            elif dst_mem is not None and src_mem is None:
                # spill: [frame] <- reg
                sreg = _reg64(src)
                slot = _slot_key(dst_mem)
                if slot is not None:
                    (alias.add if sreg in alias else alias.discard)(slot)
            elif dst_mem is None and src_mem is not None:
                # load: reg <- [mem]; reg aliases iff the slot does
                dreg = _reg64(dst)
                slot = _slot_key(src_mem)
                (alias.add if (slot is not None and slot in alias) else alias.discard)(dreg)

        if not fields:
            return {"ok": False, "error": (
                f"no pointer-based field accesses found off {seed} in {function!r} "
                "(wrong arg_index/pointer_reg, or the pointer isn't dereferenced here?)")}

        ordered = [fields[o] for o in sorted(fields)]
        return {
            "ok": True,
            "function": function,
            "pointer_reg": seed,
            "fields": ordered,
            "struct_c": _render_c(ordered),
        }
    finally:
        r2.quit()


def _slot_key(m: re.Match) -> str | None:
    """A canonical key for a frame stack slot like `[rbp - 8]`, else None."""
    base, sign, num = m.group(1), m.group(2), m.group(3)
    if _reg64(base) not in _FRAME:
        return None
    return f"{_reg64(base)}{sign or '+'}{_disp_val(sign, num)}"


def _render_c(fields: list[dict]) -> str:
    lines = ["struct recovered {"]
    cursor = 0
    pad = 0
    for f in fields:
        if f["offset"] > cursor:
            lines.append(f"    char _pad{pad}[{f['offset'] - cursor}];  // +0x{cursor:x}")
            pad += 1
        acc = "".join(c for c, k in (("r", f["read"]), ("w", f["written"])) if k)
        lines.append(f"    {_type_for(f['width'])} field_{f['offset']:x};"
                     f"  // +0x{f['offset']:x} ({acc})")
        cursor = f["offset"] + f["width"]
    lines.append("};")
    return "\n".join(lines)
