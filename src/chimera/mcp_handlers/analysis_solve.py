"""Path-based solving primitives that need no loaded model: dispatch-table
and CFG recovery, string/byte recovery, symbolic execution, decompilation,
crypto (decrypt/RSA/AES-keyfind/yara-solve), core-dump triage, patching,
and on-demand yara/capa/floss scans.
"""
from __future__ import annotations

from pathlib import Path

from mcp.types import TextContent

from chimera import mcp_session as mcpstate


async def dispatch(name: str, arguments: dict) -> list[TextContent] | None:

    # ── find_dispatch_tables (path-based, no loaded model needed) ─────────
    if name == "find_dispatch_tables":
        from chimera.parsers.pe_dispatch import find_dispatch_tables

        path = arguments["path"]
        if not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        tables = find_dispatch_tables(path)
        # The biggest tables are what matter; small runs in .text are mostly
        # noise, so cap the payload and report the total.
        reply = {"total_candidates": len(tables), "tables": tables[:50]}
        # When there is no strong plain pointer-table, the binary may still be a
        # dispatch-driven VM whose successors are *computed* per block (MBA /
        # pointer-encrypted `jmp rax`) — which this scan cannot see. Point at
        # recover_cfg, which resolves those by emulating each block's footer.
        biggest = tables[0]["count"] if tables else 0
        if biggest < 32:
            reply["hint"] = ("No large plain dispatch table. If this is a "
                             "control-flow-flattened / MBA-obfuscated VM, the edges "
                             "are computed per block (jmp rax) and invisible here — "
                             "use recover_cfg(path, entry=<func>) to resolve them.")
        return mcpstate.json_reply(reply)

    # ── recover_cmp_string (hidden string from a cmp cascade) ────────────
    if name == "recover_cmp_string":
        from chimera.parsers.cmp_strings import recover_compare_string

        path = arguments.get("path")
        if not path or not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        addr = arguments.get("address") or arguments.get("va")
        if addr is None:
            return mcpstate.error("recover_cmp_string needs address=<function VA> (hex).")
        va = int(addr, 16) if isinstance(addr, str) else int(addr)
        result = recover_compare_string(
            path, va,
            max_bytes=int(arguments.get("max_bytes", 2048)),
            min_run=int(arguments.get("min_run", 4)),
            gap=int(arguments.get("gap", 128)))
        if not result.get("available"):
            return mcpstate.error(result.get("error", "recover_cmp_string failed"))
        return mcpstate.json_reply(result)

    # ── recover_data_bytes (byte array from inline immediate stores) ─────
    if name == "recover_data_bytes":
        from chimera.parsers.cmp_strings import recover_data_bytes

        path = arguments.get("path")
        if not path or not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        addr = arguments.get("address") or arguments.get("va")
        if addr is None:
            return mcpstate.error("recover_data_bytes needs address=<function VA> (hex).")
        va = int(addr, 16) if isinstance(addr, str) else int(addr)
        gt = arguments.get("gadget_target")
        if isinstance(gt, str):
            gt = int(gt, 16) if gt.lower().startswith("0x") else int(gt)
        result = recover_data_bytes(
            path, va,
            max_bytes=int(arguments.get("max_bytes", 4096)),
            max_stores=int(arguments.get("max_stores", 512)),
            gadget_target=gt)
        if not result.get("available"):
            return mcpstate.error(result.get("error", "recover_data_bytes failed"))
        return mcpstate.json_reply(result)

    # ── decrypt_blob (RC4 / XOR symmetric decrypt with a known key) ──────
    if name == "decrypt_blob":
        from chimera.symcrypt import run as sym_run

        data = arguments.get("data")
        key = arguments.get("key")
        if data is None or key is None:
            return mcpstate.error("decrypt_blob needs data=<ciphertext> and key=<key>.")
        result = sym_run(
            data, key,
            algo=str(arguments.get("algo", "rc4")),
            in_encoding=str(arguments.get("in_encoding", "raw")),
            key_encoding=str(arguments.get("key_encoding", "raw")),
            nonce=arguments.get("nonce") or b"",
            nonce_encoding=str(arguments.get("nonce_encoding", "hex")),
            counter=int(arguments.get("counter", 0)))
        if result.get("error"):
            return mcpstate.error(result["error"])
        return mcpstate.json_reply(result)

    if name == "crypto_triage":
        from chimera.crypto_triage import run as triage_run

        inputs = arguments.get("ciphertexts") or []
        if len(inputs) < 2:
            return mcpstate.error("crypto_triage needs ciphertexts=[>=2 blobs].")
        result = triage_run([str(s) for s in inputs],
                            enc=str(arguments.get("enc", "hex")),
                            crib=arguments.get("crib"))
        if result.get("error"):
            return mcpstate.error(result["error"])
        return mcpstate.json_reply(result)

    # ── rsa_recover (modpow from N/e/c, + optional d/p/q or Fermat) ──────
    if name == "rsa_recover":
        from chimera.rsatool import RsaError, parse_int, rsa_recover
        base = str(arguments.get("base", "hex"))
        try:
            n = parse_int(arguments.get("n"), base=base)
            c = parse_int(arguments.get("c"), base=base)
            if n is None or c is None:
                return mcpstate.error("rsa_recover needs n=<modulus> and c=<ciphertext>.")
            def _ints(key):
                vals = arguments.get(key) or []
                return [parse_int(v, base=base) for v in vals]
            r = rsa_recover(
                n=n, c=c,
                e=parse_int(arguments.get("e"), base=base) or 0x10001,
                d=parse_int(arguments.get("d"), base=base),
                p=parse_int(arguments.get("p"), base=base),
                q=parse_int(arguments.get("q"), base=base),
                factor=bool(arguments.get("factor", False)),
                wiener=bool(arguments.get("wiener", False)),
                e2=parse_int(arguments.get("e2"), base=base),
                c2=parse_int(arguments.get("c2"), base=base),
                moduli=_ints("moduli") or None,
                ciphertexts=_ints("ciphertexts") or None)
        except RsaError as exc:
            return mcpstate.error(str(exc))
        return mcpstate.json_reply(r.to_dict())

    # ── crack_prng (recover an LCG from its outputs; predict next) ───────
    if name == "crack_prng":
        from chimera.prng import PrngError, crack_lcg
        outputs = arguments.get("outputs") or []
        if len(outputs) < 4:
            return mcpstate.error("crack_prng needs outputs=[>=4 consecutive LCG values].")
        try:
            result = crack_lcg(
                [int(x) for x in outputs],
                modulus=arguments.get("modulus"),
                multiplier=arguments.get("multiplier"),
                increment=arguments.get("increment"))
        except PrngError as exc:
            return mcpstate.error(str(exc))
        return mcpstate.json_reply(result)

    # ── simplify_mba (prove a linear MBA back to plain arithmetic) ───────
    if name == "simplify_mba":
        from chimera.mba import MbaError, simplify_mba
        expr = arguments.get("expr")
        if not expr:
            return mcpstate.error("simplify_mba needs expr=<MBA expression>.")
        try:
            result = simplify_mba(str(expr), bits=int(arguments.get("bits", 64)),
                                  variables=arguments.get("variables"))
        except MbaError as exc:
            return mcpstate.error(str(exc))
        return mcpstate.json_reply(result)

    # ── recover_cfg (deflatten computed-goto / MBA VMs) ──────────────────
    if name == "recover_cfg":
        from chimera.parsers.cfg_deflatten import recover_cfg

        path = arguments["path"]
        if not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        result = recover_cfg(path, arguments["entry"],
                             max_blocks=int(arguments.get("max_blocks", 4000)))
        if not result.get("available"):
            return mcpstate.error(result.get("error", "recover_cfg failed"))
        # The DOT can be large; return it but cap blocks in the JSON payload.
        blocks = result.pop("blocks")
        result["blocks"] = blocks[:400]
        result["blocks_truncated"] = len(blocks) > 400
        return mcpstate.json_reply(result)

    # ── symexec (angr: find the input that reaches a target) ─────────────
    if name == "symexec":
        from chimera.dynamic.symexec import solve_input, angr_available
        target = arguments.get("path")
        if not target and mcpstate.require_model():
            target = mcpstate.analysis_config.get("path") or str(mcpstate.current_model.binary.path)
        if not target or not Path(target).exists():
            return mcpstate.error("symexec needs path=<binary> (or a loaded analysis).")
        if not angr_available():
            return mcpstate.error("angr not installed — pip install angr")
        result = solve_input(
            target, find=arguments.get("find"), avoid=arguments.get("avoid"),
            find_stdout=arguments.get("find_stdout"), avoid_stdout=arguments.get("avoid_stdout"),
            stdin_len=arguments.get("stdin_len"), sym_argv=arguments.get("sym_argv"),
            timeout_s=int(arguments.get("timeout", 120)))
        return mcpstate.json_reply(result)

    # ── decompile (single function to C, r2ghidra pdg → pdc, bare path) ──
    if name == "decompile":
        from chimera.adapters.radare2 import Radare2Adapter
        target = arguments.get("path")
        if not target and mcpstate.require_model():
            target = mcpstate.analysis_config.get("path") or str(mcpstate.current_model.binary.path)
        if not target or not Path(target).exists():
            return mcpstate.error("decompile needs path=<binary> (or a loaded analysis).")
        if arguments.get("decompiler") == "ida":
            from chimera.adapters.ida import IdaAdapter
            ida = IdaAdapter()
            if not ida.is_available():
                return mcpstate.error(
                    "IDA not found — install IDA Pro and set IDA_PATH (or put "
                    "idat64 on PATH); pdg/pdc remain available.")
            result = await ida.analyze(target, {
                "mode": "decompile", "address": arguments["address"]})
            return mcpstate.json_reply(result)
        if arguments.get("decompiler") == "ghidra":
            from chimera.adapters.ghidra import GhidraAdapter
            g = GhidraAdapter()
            if not g.is_available():
                return mcpstate.error(
                    "Ghidra not found — set GHIDRA_HOME (or install to /opt/ghidra); "
                    "pdg/pdc remain available.")
            result = await g.analyze(target, {
                "mode": "decompile", "address": arguments["address"],
                "analysis_timeout": int(arguments.get("analysis_timeout", 300))})
            return mcpstate.json_reply(result)
        adapter = Radare2Adapter()
        if not adapter.is_available():
            return mcpstate.error("radare2 not found on PATH.")
        result = await adapter.analyze(target, {
            "mode": "decompile", "address": arguments["address"],
            "decompiler": arguments.get("decompiler")})
        return mcpstate.json_reply(result)

    # ── get_xrefs (cross-references to/from an address via r2) ────────────
    if name == "get_xrefs":
        from chimera.adapters.radare2 import Radare2Adapter
        address = arguments.get("address")
        if not address:
            return mcpstate.error("get_xrefs needs address=<VA or symbol>.")
        target = arguments.get("path")
        if not target and mcpstate.require_model():
            target = mcpstate.analysis_config.get("path") or str(mcpstate.current_model.binary.path)
        if not target or not Path(target).exists():
            return mcpstate.error("get_xrefs needs path=<binary> (or a loaded analysis).")
        adapter = Radare2Adapter()
        if not adapter.is_available():
            return mcpstate.error("radare2 not found on PATH.")
        result = await adapter.analyze(target, {
            "mode": "xrefs", "address": address,
            "direction": arguments.get("direction", "to")})
        if not result.get("ok", True):
            return mcpstate.error(result.get("error", "get_xrefs failed"))
        return mcpstate.json_reply(result)

    # ── recover_struct (infer a struct layout from a function's ptr accesses) ─
    if name == "recover_struct":
        from chimera.struct_recover import recover_struct
        function = arguments.get("function")
        if not function:
            return mcpstate.error("recover_struct needs function=<symbol or VA>.")
        target = arguments.get("path")
        if not target and mcpstate.require_model():
            target = mcpstate.analysis_config.get("path") or str(mcpstate.current_model.binary.path)
        if not target or not Path(target).exists():
            return mcpstate.error("recover_struct needs path=<binary> (or a loaded analysis).")
        result = recover_struct(
            target, str(function),
            arg_index=int(arguments.get("arg_index", 0)),
            pointer_reg=arguments.get("pointer_reg"),
        )
        if not result.get("ok"):
            return mcpstate.error(result.get("error", "recover_struct failed"))
        return mcpstate.json_reply(result)

    # ── core_triage (ELF process core dump: maps/regs/addr→module/search) ──
    if name == "core_triage":
        from chimera.parsers.coredump import CoreDump
        path = arguments.get("path")
        if not path or not Path(path).exists():
            return mcpstate.error("core_triage needs path=<ELF core dump>.")
        try:
            c = CoreDump(path)
        except ValueError as exc:
            return mcpstate.error(str(exc))
        try:
            result = c.triage()
            ra = arguments.get("resolve_addr")
            if ra is not None:
                a = int(ra, 16) if isinstance(ra, str) else int(ra)
                r = c.address_to_module(a)
                result["resolved"] = {"address": hex(a),
                                      "module": r[0] if r else None,
                                      "offset": hex(r[1]) if r else None}
            if arguments.get("search_hex"):
                try:
                    hits = c.search(bytes.fromhex(arguments["search_hex"]))
                except ValueError:
                    return mcpstate.error("search_hex must be a hex string.")
                result["search_hits"] = [hex(h) for h in hits]
            dump = arguments.get("dump")
            if dump:
                a = dump.get("address")
                a = int(a, 16) if isinstance(a, str) else int(a)
                data = c.read(a, int(dump.get("length", 64)))
                result["dump"] = {"address": hex(a),
                                  "hex": data.hex() if data else None}
            return mcpstate.json_reply(result)
        finally:
            c.close()

    # ── patch (in-place PE/ELF/Mach-O byte + asm patcher, dry-run default) ──
    if name == "patch":
        from chimera.patching import (
            AssembleError, BinaryPatcher, PatchError, PatchPlan)
        from chimera.patching.disasm import DisasmError
        from chimera.patching.recipes import apply_recipe, load_bundled_recipes
        target = arguments.get("path")
        if not target and mcpstate.require_model():
            target = mcpstate.analysis_config.get("path") or str(mcpstate.current_model.binary.path)
        if not target or not Path(target).exists():
            return mcpstate.error("patch needs path=<binary> (or a loaded analysis).")
        patches = arguments.get("patches") or []
        recipe_names = arguments.get("recipes") or []
        if not patches and not recipe_names:
            return mcpstate.error("patch needs 'patches' and/or 'recipes'.")
        try:
            patcher = BinaryPatcher.open(target)
            for p in patches:
                addr = p.get("address")
                va = int(addr, 16) if isinstance(addr, str) else int(addr)
                if p.get("nop"):
                    patcher.nop(va, count=int(p.get("count", 1)),
                                description=p.get("description", ""))
                elif p.get("asm"):
                    patcher.patch_asm(va, p["asm"], arch=p.get("arch"),
                                      description=p.get("description", "asm"))
                elif p.get("bytes_hex"):
                    patcher.apply(PatchPlan(
                        bytes_=bytes.fromhex(p["bytes_hex"]), virtual_address=va,
                        description=p.get("description", "bytes")))
                else:
                    return mcpstate.error("each patch needs 'nop', 'asm', or 'bytes_hex'.")
            if recipe_names:
                db = load_bundled_recipes()
                for rn in recipe_names:
                    if rn not in db:
                        return mcpstate.error(f"unknown recipe {rn!r}")
                    apply_recipe(patcher, db[rn])
        except (PatchError, AssembleError, DisasmError, ValueError) as exc:
            return mcpstate.error(f"patch: {exc}")
        dry_run = bool(arguments.get("dry_run", True))
        out = patcher.save(arguments.get("out"), dry_run=dry_run)
        return mcpstate.json_reply({
            "binary": target, "machine_arch": patcher.machine_arch(),
            "patches_applied": len(patcher.results), "diff": patcher.diff_summary(),
            "dry_run": dry_run, "output_path": str(out),
            "note": "dry_run — nothing written; set dry_run=false to save" if dry_run else "written",
        })

    # ── yara_solve (synthesise a file that matches a rule; z3) ───────────
    if name == "yara_solve":
        from chimera.detection_engineering.yara_solve import solve_yara, z3_available
        if not z3_available():
            return mcpstate.error('z3 not installed — pip install "chimera[solve]"')
        src = arguments.get("source")
        if not src:
            p = arguments.get("path")
            if not p or not Path(p).exists():
                return mcpstate.error("yara_solve needs source=<rule text> or path=<.yara file>.")
            src = Path(p).read_text(errors="replace")
        result = solve_yara(
            src, size=arguments.get("size"),
            max_hash_len=int(arguments.get("max_hash_len", 3)),
            printable=not bool(arguments.get("binary", False)))
        return mcpstate.json_reply(result)

    # ── yara_scan (binary pattern / family / IOC matching, on demand) ────
    if name == "yara_scan":
        from chimera.adapters.yara_adapter import YaraAdapter
        target = arguments["target"]
        if not Path(target).exists():
            return mcpstate.error(f"file not found: {target}")
        rules_dir = arguments.get("rules_dir")
        adapter = YaraAdapter(extra_rules_dir=Path(rules_dir) if rules_dir else None)
        if not adapter.is_available():
            return mcpstate.error('yara-python not installed — pip install yara-python')
        result = await adapter.analyze(target, {})
        return mcpstate.json_reply(result)

    # ── detect_capabilities (capa → ATT&CK / MBC, on demand) ─────────────
    if name == "detect_capabilities":
        from chimera.adapters.capa_adapter import CapaAdapter
        target = arguments["target"]
        if not Path(target).exists():
            return mcpstate.error(f"file not found: {target}")
        adapter = CapaAdapter(rules_dir=arguments.get("rules_dir"))
        if not adapter.is_available():
            return mcpstate.error('capa not found — pip install flare-capa')
        result = await adapter.analyze(target, {"backend": arguments.get("backend")})
        return mcpstate.json_reply(result)

    # ── deobfuscate_strings (FLOSS stack/tight/decoded strings) ──────────
    if name == "deobfuscate_strings":
        from chimera.adapters.floss import FlossAdapter
        target = arguments["target"]
        if not Path(target).exists():
            return mcpstate.error(f"file not found: {target}")
        adapter = FlossAdapter()
        if not adapter.is_available():
            return mcpstate.error('floss not found — pip install flare-floss')
        result = await adapter.analyze(target, {"timeout": int(arguments.get("timeout", 90))})
        return mcpstate.json_reply(result)

    # ── find_aes_keys (schedule scan of a file / pid / hex blob) ──────────
    if name == "find_aes_keys":
        from chimera.aes_keyfind import find_in_file, find_in_pid, find_key_schedules

        if arguments.get("pid") is not None:
            hits = find_in_pid(int(arguments["pid"]))
        elif arguments.get("file"):
            path = arguments["file"]
            if not Path(path).exists():
                return mcpstate.error(f"file not found: {path}")
            hits = find_in_file(path)
        elif arguments.get("hex"):
            try:
                data = bytes.fromhex(arguments["hex"])
            except ValueError:
                return mcpstate.error("hex is not valid hexadecimal")
            hits = find_key_schedules(data)
        else:
            return mcpstate.error("find_aes_keys needs one of: file, pid, hex")
        return mcpstate.json_reply({"count": len(hits), "keys": hits})

    # ── pathfind (pure graph search; no binary at all) ────────────────────
    if name == "pathfind":
        from chimera.pathfind import pathfind

        raw_edges = arguments.get("edges", {})
        edges = {k: [tuple(e) for e in v] for k, v in raw_edges.items()}
        accept = arguments.get("accept")
        if accept is None:
            return mcpstate.error("pathfind needs an 'accept' node or list")
        result = pathfind(
            edges, arguments.get("start"), accept,
            max_depth=arguments.get("max_depth"),
            exact_length=arguments.get("exact_length"),
        )
        if result is None:
            return mcpstate.json_reply({"found": False})
        return mcpstate.json_reply({"found": True, **result.to_dict()})
    return None
