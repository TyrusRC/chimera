"""Radare2 adapter — fast triage, disassembly, binary info, strings."""

from __future__ import annotations

import json
import shutil
from typing import Any

import r2pipe

from chimera.adapters.base import BackendAdapter, ResourceRequirement, ToolCategory


class Radare2Adapter(BackendAdapter):
    def name(self) -> str:
        return "radare2"

    def is_available(self) -> bool:
        return shutil.which("r2") is not None or shutil.which("radare2") is not None

    def supported_formats(self) -> list[str]:
        return ["elf", "elf_standalone", "macho", "dex", "fat", "dylib",
                "pe", "pe32", "pe64", "dotnet_pe", "wasm"]

    def resource_estimate(self, binary_path: str) -> ResourceRequirement:
        return ResourceRequirement(memory_mb=512, category=ToolCategory.LIGHT, estimated_seconds=10)

    async def analyze(self, binary_path: str, options: dict) -> dict:
        mode = options.get("mode", "triage")
        # `-2` quiets r2's stderr chatter — stripped Android `.so` files
        # always trip "Cannot determine entrypoint" and the relocs warning,
        # which were leaking into our analyst-facing log on every run. We
        # surface real backend failures via the per-cmd JSON checks instead.
        r2 = r2pipe.open(binary_path, flags=["-2"])
        try:
            if mode == "triage":
                return self._triage(r2)
            elif mode == "triage_with_disasm":
                return self._triage_with_disasm(r2)
            elif mode == "strings":
                return self._strings(r2)
            elif mode == "functions":
                return self._functions(r2)
            elif mode == "imports":
                return self._imports(r2)
            elif mode == "decompile":
                return self._decompile_one(r2, options)
            elif mode == "disasm_at":
                return self._disasm_at(r2, options)
            elif mode == "xrefs":
                return self._xrefs(r2, options)
            elif mode == "sections":
                return self._sections(r2)
            elif mode == "exports":
                return self._exports(r2)
            elif mode == "full":
                return self._full(r2)
            else:
                return self._triage(r2)
        finally:
            r2.quit()

    def _decompile_one(self, r2, options: dict) -> dict:
        """Decompile a single function to C, preferring r2ghidra `pdg`.

        `pdg` (the r2ghidra plugin) is the real Ghidra decompiler and emits
        genuine C — far better than r2's built-in `pdc` poor-man's decompiler.
        We prefer it and fall back to `pdc` when the plugin isn't installed
        (`pdg` then returns empty). `options["decompiler"]` can force "pdg" or
        "pdc". We do a *targeted* `af` at the address rather than a full `aaa`
        so the call returns fast even on multi-MB binaries. Errors are returned,
        never raised, so callers degrade gracefully.
        """
        addr = options.get("address")
        if not addr:
            return {"ok": False, "error": "address required for decompile mode"}
        prefer = options.get("decompiler")  # "pdg" | "pdc" | None (auto)
        try:
            r2.cmd(f"af @ {addr}")  # function-scope analysis, no aaa
            code, backend = "", ""
            if prefer in (None, "pdg"):
                try:
                    code = r2.cmd(f"pdg @ {addr}") or ""
                except Exception:
                    code = ""
                if code.strip():
                    backend = "r2ghidra (pdg)"
            if not code.strip() and prefer != "pdg":
                code = r2.cmd(f"pdc @ {addr}") or ""
                backend = "radare2 (pdc)"
        except Exception as exc:  # r2pipe surfaces as RuntimeError on stale pipes
            return {"ok": False, "error": f"r2 pipe error: {exc!s}"}
        if not isinstance(code, str) or not code.strip():
            hint = ("install r2ghidra for Ghidra-quality C: `r2pm -ci r2ghidra`"
                    if prefer == "pdg" else "")
            return {"ok": False, "error": "decompiler returned empty output", "hint": hint}
        return {
            "ok": True,
            "backend": backend,
            "address": str(addr),
            "code": code,
            "lines": code.count("\n") + 1,
        }

    def _disasm_at(self, r2, options: dict) -> dict:
        """Disassemble at a raw address, even with no symbol there.

        For stripped binaries an analyst often has an address from elsewhere
        (an .init_array entry, an xref, a crash) that never became a named
        function, so the discovered-function map has no entry for it. This
        runs a targeted `af` to give r2 a function boundary, then `pdfj`; if
        that yields nothing (address mid-code, or af declined), it falls back
        to a fixed-count linear `pdj`. No `aaa` — stays sub-second.

        `options["address"]` is a hex string; `options["count"]` bounds the
        linear fallback (default 64 instructions).
        """
        addr = options.get("address")
        if not addr:
            return {"ok": False, "error": "address required"}
        count = int(options.get("count", 64))
        try:
            r2.cmd(f"af @ {addr}")
            raw = _cmd_json(r2, f"pdfj @ {addr}")
            ops = raw.get("ops") if isinstance(raw, dict) else None
            name = raw.get("name") if isinstance(raw, dict) else None
            if not ops:
                lin = _cmd_json(r2, f"pdj {count} @ {addr}")
                ops = lin if isinstance(lin, list) else []
                name = None
        except Exception as exc:
            return {"ok": False, "error": f"r2 pipe error: {exc!s}"}
        instructions = [
            {
                # r2 versions disagree on the key: `pdfj` emits "addr",
                # `pdj` emits "offset". Accept whichever is present.
                "offset": hex(op.get("offset") or op.get("addr") or 0),
                "bytes": op.get("bytes", ""),
                "disasm": (op.get("disasm") or op.get("opcode") or "").strip(),
            }
            for op in ops
        ]
        # r2 will seek anywhere and "disassemble" unmapped memory or data as a
        # run of `invalid` ops (bytes read back as 0xff). Reject that so a bad
        # address reports not-found instead of a screen of garbage.
        if not instructions or all(
                i["disasm"] in ("", "invalid") for i in instructions):
            return {"ok": False, "address": str(addr),
                    "error": "no valid instructions at address "
                             "(unmapped, or not code)"}
        return {
            "ok": True,
            "address": str(addr),
            "name": name,
            "instruction_count": len(instructions),
            "instructions": instructions,
        }

    async def cleanup(self) -> None:
        pass

    def _triage(self, r2) -> dict:
        info = _cmd_json(r2, "ij")
        strings = _cmd_json(r2, "izj")
        imports = _cmd_json(r2, "iij")
        # Quick function list without full analysis (uses symbol table)
        funcs_raw = _cmd_json(r2, "isj")
        funcs_list = funcs_raw if isinstance(funcs_raw, list) else []

        return {
            "info": info.get("bin", {}),
            "core": info.get("core", {}),
            "strings": strings if isinstance(strings, list) else [],
            "imports": imports if isinstance(imports, list) else [],
            "functions": [f for f in funcs_list if f.get("type") == "FUNC"],
        }

    def _triage_with_disasm(self, r2) -> dict:
        """Extended triage: base triage + per-function disasm + ObjC enrichment.

        Heavier than `_triage` because it runs `aa` and walks every FUNC symbol
        with `pdfj`. Use only when the SP8 callsite extractor needs the data.
        """
        result = self._triage(r2)
        strings = result["strings"]
        # Re-pull the full symbol list (incl. non-FUNC) for ObjC class enrichment.
        funcs_raw = _cmd_json(r2, "isj")
        funcs_list = funcs_raw if isinstance(funcs_raw, list) else []

        # ObjC enrichment for SP8 callsite extraction.
        class_symbols: dict[str, str] = {}
        cstring_pool: dict[str, str] = {}
        for sym in funcs_list:
            name = sym.get("name", "")
            if name.startswith("_OBJC_CLASS_$_"):
                class_name = name[len("_OBJC_CLASS_$_"):]
                class_symbols[class_name] = hex(sym.get("vaddr", 0))
        if isinstance(strings, list):
            for s in strings:
                section = s.get("section", "")
                if section in ("__objc_methname", "__cstring") and s.get("string"):
                    cstring_pool[hex(s.get("vaddr", 0))] = s["string"]

        # Light analysis pass so `pdfj` against `isj` symbols actually returns
        # ops. `aa` is the auto-analyze prelude; `aaa` is too heavy here.
        r2.cmd("aa")

        # Per-function disassembly walked via pdfj.
        per_function_disasm: dict[str, dict] = {}
        for sym in funcs_list:
            if sym.get("type") != "FUNC":
                continue
            vaddr = sym.get("vaddr", 0)
            if vaddr == 0:
                continue
            offset_hex = hex(vaddr)
            raw = _cmd_json(r2, f"pdfj @ {offset_hex}")
            if not isinstance(raw, dict) or not raw.get("ops"):
                continue
            ops_raw = raw["ops"]
            normalized_ops = []
            for op in ops_raw:
                normalized_ops.append(_normalize_op(op))
            per_function_disasm[offset_hex] = {
                "name": raw.get("name", sym.get("name", "")),
                "ops": normalized_ops,
            }

        result["per_function_disasm"] = per_function_disasm
        result["class_symbols"] = class_symbols
        result["cstring_pool"] = cstring_pool
        return result

    def _strings(self, r2) -> dict:
        strings = _cmd_json(r2, "izj")
        return {"strings": strings if isinstance(strings, list) else []}

    def _functions(self, r2) -> dict:
        r2.cmd("aaa")
        funcs = _cmd_json(r2, "aflj")
        return {"functions": funcs if isinstance(funcs, list) else []}

    def _imports(self, r2) -> dict:
        imports = _cmd_json(r2, "iij")
        return {"imports": imports if isinstance(imports, list) else []}

    def _xrefs(self, r2, options: dict) -> dict:
        """Get cross-references to/from an address.

        Auto-escalates analysis depth: aa → aaa → aaaa.  The deepest
        pass resolves GP-relative GOT loads on MIPS PIC, indirect calls
        via PLT stubs on ARM/AArch64, and ILT thunks on MSVC PE.
        """
        addr = options.get("address")
        if not addr:
            return {"ok": False, "error": "address required"}
        direction = options.get("direction", "to")
        cmd = f"axfj @ {addr}" if direction == "from" else f"axtj @ {addr}"

        for depth in ("aa", "aaa", "aaaa"):
            r2.cmd(depth)
            raw = _cmd_json(r2, cmd)
            refs = raw if isinstance(raw, list) else []
            if refs:
                break

        return {
            "ok": True, "address": str(addr), "direction": direction,
            "count": len(refs),
            "analysis_depth": depth,
            "xrefs": [
                {"from": hex(x.get("from", 0)), "to": hex(x.get("addr", 0)),
                 "type": x.get("type", ""), "opcode": x.get("opcode", "")}
                for x in refs
            ],
        }

    def _sections(self, r2) -> dict:
        """Get binary sections with flags and entropy."""
        sections = _cmd_json(r2, "iSj")
        slist = sections if isinstance(sections, list) else []
        return {
            "sections": [
                {"name": s.get("name", ""), "size": s.get("size", 0),
                 "vsize": s.get("vsize", 0), "vaddr": hex(s.get("vaddr", 0)),
                 "paddr": hex(s.get("paddr", 0)),
                 "flags": s.get("perm", ""), "entropy": s.get("entropy", 0)}
                for s in slist
            ],
        }

    def _exports(self, r2) -> dict:
        """Get binary exports."""
        exports = _cmd_json(r2, "iEj")
        elist = exports if isinstance(exports, list) else []
        return {
            "exports": [
                {"name": e.get("name", ""), "vaddr": hex(e.get("vaddr", 0)),
                 "type": e.get("type", ""), "bind": e.get("bind", "")}
                for e in elist
            ],
        }

    def _full(self, r2) -> dict:
        # Tune analysis knobs before running deep analysis.
        r2.cmd("e anal.hasnext=true")
        r2.cmd("e anal.pushret=true")
        r2.cmd("e anal.nonull=true")
        # Deep analysis pass + prelude scan + call-xref pass + import table.
        r2.cmd("aaaa")
        r2.cmd("aap")
        r2.cmd("aac")
        r2.cmd("aai")
        # Signature scan (soft-skip if no zignatures configured).
        try:
            r2.cmd("zfs")
        except Exception:
            pass
        result = self._triage(r2)
        result.update(self._strings(r2))
        result.update(self._imports(r2))
        funcs = _cmd_json(r2, "aflj")
        result["functions"] = funcs if isinstance(funcs, list) else []
        return result


def _cmd_json(r2, cmd: str) -> Any:
    try:
        raw = r2.cmd(cmd)
        return json.loads(raw) if raw.strip() else {}
    except (json.JSONDecodeError, ValueError, OSError):
        return {}


def _normalize_op(op: dict) -> dict:
    """Convert an r2 pdfj op dict into the extractor's expected shape.

    Output: {"offset": int, "opcode": str, "operands": [str|int, ...],
             "target_sym": str | None}
    """
    disasm = op.get("disasm", op.get("opcode", "")).strip()
    parts = disasm.replace(",", "").split()
    opcode = parts[0] if parts else ""
    operands: list = []
    for tok in parts[1:]:
        # Strip square brackets ([x0, 0x40] -> x0, 0x40) and leading '#'
        # (capstone-style immediate prefix) before classifying.
        cleaned = tok.strip("[]").lstrip("#")
        # Hex immediate: 0x... or -0x...
        sign = ""
        body = cleaned
        if body.startswith("-"):
            sign, body = "-", body[1:]
        if body.startswith("0x") or body.startswith("0X"):
            try:
                operands.append(int(sign + body, 16))
                continue
            except ValueError:
                pass
        # Bare decimal (possibly negative).
        if cleaned.lstrip("-").isdigit():
            try:
                operands.append(int(cleaned))
                continue
            except ValueError:
                pass
        # Otherwise: register/symbol token (already cleaned of brackets/'#').
        operands.append(cleaned)
    return {
        "offset": op.get("offset", 0),
        "opcode": opcode,
        "operands": operands,
        "target_sym": op.get("fcn_call") or op.get("flag") or None,
    }
