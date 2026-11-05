"""Dynamic execution: fuzzing, .NET runtime tracing, and server config.

Returns None when the tool is not one of this module's, so the server can
try the next handler group.
"""
from __future__ import annotations

import logging
from pathlib import Path

from mcp.types import TextContent

from chimera import mcp_session as mcpstate

logger = logging.getLogger(__name__)


async def dispatch(name: str, arguments: dict) -> list[TextContent] | None:
    engine = mcpstate.get_engine()
    if name == "flutter_patch":
        from chimera.adapters.reflutter_adapter import ReflutterAdapter

        apk = arguments["apk"]
        if not Path(apk).exists():
            return mcpstate.error(f"file not found: {apk}")
        mode = arguments.get("mode", "traffic")
        proxy_ip = arguments.get("proxy_ip")
        if mode == "traffic" and not proxy_ip:
            return mcpstate.error("traffic mode requires 'proxy_ip'")
        adapter = ReflutterAdapter(binary_path=arguments.get("reflutter_bin"))
        if not adapter.is_available():
            return mcpstate.error(
                "reflutter not found — `pip install reflutter`, put it on PATH, "
                "or set CHIMERA_REFLUTTER_BIN."
            )
        out_dir = arguments["out_dir"]
        res = adapter.patch(apk, out_dir, mode=mode, proxy_ip=proxy_ip)
        return mcpstate.json_reply({
            "ok": res.success, "mode": res.mode,
            "patched_apk": res.patched_apk, "hint": res.hint,
            "error": None if res.success else (res.stderr or "")[:500],
        })

    if name == "start_fuzz":
        afl = engine.registry.get("afl++")
        if not afl or not afl.is_available():
            return mcpstate.error("AFL++ (afl-fuzz) is not installed.")
        result = await afl.analyze(arguments["binary"], {
            "input_dir": arguments["input_dir"],
            "output_dir": arguments["output_dir"],
            "duration": arguments.get("duration", 300),
            "qemu": arguments.get("qemu", True),
        })
        return mcpstate.json_reply(result)

    # ── fuzz_status ─────────────────────────────────────────────────────
    if name == "fuzz_status":
        afl = engine.registry.get("afl++")
        if not afl or not afl.is_available():
            return mcpstate.error("AFL++ not installed.")
        result = await afl.get_campaign_status(arguments["campaign_id"])
        return mcpstate.json_reply(result)

    # ── get_config ──────────────────────────────────────────────────────
    if name == "get_config":
        updates = arguments.get("set")
        if updates:
            config = engine.config
            allowed = {"skip_dynamic", "skip_fuzzing", "ghidra_max_mem", "adb_device", "ios_udid", "ghidra_home"}
            applied = {}
            for k, v in updates.items():
                if k in allowed and hasattr(config, k):
                    setattr(config, k, v)
                    applied[k] = v
            return mcpstate.json_reply({"updated": applied})
        # Read config
        config = engine.config
        return mcpstate.json_reply({
            "project_dir": str(config.project_dir),
            "cache_dir": str(config.cache_dir),
            "ghidra_home": config.ghidra_home,
            "ghidra_max_mem": config.ghidra_max_mem,
            "skip_dynamic": config.skip_dynamic,
            "skip_fuzzing": config.skip_fuzzing,
            "adb_device": config.adb_device,
            "ios_udid": config.ios_udid,
        })

    # ── dotnet_trace ────────────────────────────────────────────────────
    if name == "dotnet_trace":
        import tempfile
        from chimera.dotnet.tracer import trace, dotnet_available

        path = arguments["path"]
        if not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        if not dotnet_available():
            return mcpstate.error(
                "the .NET SDK is not installed — `dotnet` not found on PATH.")

        methods = arguments.get("methods") or []
        inputs = arguments.get("inputs") or []
        wd = Path(tempfile.mkdtemp(prefix="chimera_dotnet_mcp_"))
        result = trace(
            Path(path), list(methods),
            stdin_lines=list(inputs) if inputs else None,
            neutralize_pinvoke=arguments.get("neutralize_pinvoke", True),
            work_dir=wd, timeout=int(arguments.get("timeout", 120)),
        )
        if not result.available:
            return mcpstate.error(result.error or "tracer unavailable")

        streams = {
            method: {
                chan: {
                    "ascii": result.reconstruct_ascii(vals),
                    "ints": vals,
                }
                for chan, vals in chans.items() if vals
            }
            for method, chans in result.numeric_streams().items()
        }
        return mcpstate.json_reply({
            "traced": Path(path).name,
            "hooks_installed": result.hooks_installed,
            "inputs": list(inputs),
            "note": result.error,
            "byte_values": [
                {"method": m, "ascii": a, "hex": h}
                for m, a, h in result.byte_values()
            ],
            "strings": [{"method": m, "value": v} for m, v in result.strings_seen()],
            "numeric_streams": streams,
        })

    # ── emulate_function ────────────────────────────────────────────────
    if name == "emulate_function":
        from chimera.dynamic.emulate import emulate_function, unicorn_available
        from chimera.dynamic.emulate_image import emulate_pe_function
        if not unicorn_available():
            return mcpstate.error(
                'unicorn not installed — pip install "chimera[emulate]"')
        # An explicit `path` runs against a bare file with no prior analyze();
        # otherwise fall back to the loaded model's binary.
        path = arguments.get("path")
        arch = arguments.get("arch")
        if not path:
            if not mcpstate.require_model():
                return mcpstate.error(
                    "No analysis loaded. Pass path=... for a bare binary, "
                    "or call analyze(path=...) first.")
            model = mcpstate.current_model
            path = mcpstate.analysis_config.get("path") or str(model.binary.path)
            arch = arch or model.binary.arch.value
        if arch and arch.startswith("arm64"):
            arch = "arm64"          # arm64e emulates as arm64
        try:
            args = tuple(int(a) for a in (arguments.get("args") or []))
        except (TypeError, ValueError):
            return mcpstate.error("'args' must be a list of integers.")
        read_back = []
        for r in (arguments.get("read_back") or []):
            addr = r.get("address")
            addr = int(addr, 16) if isinstance(addr, str) else int(addr)
            read_back.append((addr, int(r.get("length", 16))))
        input_buffers = []
        for b in (arguments.get("input_buffers") or []):
            addr = b.get("address")
            addr = int(addr, 16) if isinstance(addr, str) else int(addr)
            try:
                data = bytes.fromhex(b.get("hex", ""))
            except ValueError:
                return mcpstate.error("input_buffers[].hex must be a hex string.")
            input_buffers.append((addr, data))
        if arguments.get("full_image"):
            # Whole-PE emulation for obfuscated computed-goto/MBA VMs: maps
            # every section, stubs calls leaving the code sections, lazily
            # backs faults, and captures printable writes (a decrypted flag).
            # With input_buffers it is also a buffer-in/buffer-out oracle for a
            # decompress/decrypt/hash routine (point an arg at the scratch VA,
            # read_back the output).
            result = emulate_pe_function(
                path, arguments["address"], args=args, read_back=tuple(read_back),
                input_buffers=tuple(input_buffers),
                this_ptr=None if input_buffers else 0x10000000,
                max_insns=int(arguments.get("max_insns", 2_000_000)))
            return mcpstate.json_reply(result)
        result = emulate_function(
            path, arguments["address"], arch=arch or "x86_64", args=args,
            read_back=tuple(read_back),
            max_insns=int(arguments.get("max_insns", 200_000)))
        return mcpstate.json_reply(result)

    if name == "eth_fetch":
        from chimera.dynamic.eth_rpc import eth_call, get_transaction
        rpc = arguments.get("rpc")
        if not rpc:
            return mcpstate.error("eth_fetch needs rpc=<JSON-RPC URL>.")
        allow = bool(arguments.get("allow_network", False))
        if arguments.get("tx_hash"):
            result = get_transaction(rpc, arguments["tx_hash"], allow_network=allow)
        elif arguments.get("to") and arguments.get("method_id"):
            result = eth_call(
                rpc, arguments["to"], arguments["method_id"],
                arguments.get("param_types") or [], arguments.get("args") or [],
                block=arguments.get("block", "latest"),
                return_type=arguments.get("return_type"), allow_network=allow)
        else:
            return mcpstate.error("eth_fetch needs tx_hash, or to + method_id.")
        return mcpstate.json_reply(result)

    if name == "qemu_boot":
        from chimera.dynamic.qemu_boot import qemu_boot
        result = qemu_boot(
            bios=arguments.get("bios"), disk=arguments.get("disk"),
            input_lines=tuple(arguments.get("input_lines") or ()),
            boot_wait=float(arguments.get("boot_wait", 8.0)),
            line_delay=float(arguments.get("line_delay", 1.5)),
            timeout=int(arguments.get("timeout", 90)),
            net=bool(arguments.get("net", False)))
        return mcpstate.json_reply(result)

    if name == "hdl_sim":
        from chimera.dynamic.hdl_sim import hdl_sim
        sources = arguments.get("sources") or []
        if not sources:
            return mcpstate.error("hdl_sim needs a non-empty 'sources' list of .v files.")
        result = hdl_sim(
            [str(s) for s in sources], top=arguments.get("top"),
            extra_flags=tuple(arguments.get("flags") or ("-g2012",)),
            vvp_flags=tuple(arguments.get("vvp_flags") or ()),
            iverilog=arguments.get("iverilog", "iverilog"),
            vvp=arguments.get("vvp", "vvp"),
            timeout=int(arguments.get("timeout", 120)))
        return mcpstate.json_reply(result)

    if name == "pcap_extract":
        from pathlib import Path as _P

        from chimera.dynamic.pcap_extract import (
            PcapError, conversations, extract_http_bodies, follow_tcp_stream,
            list_http, tls_fingerprints, tshark_available,
        )
        path = arguments.get("path")
        if not path or not _P(path).exists():
            return mcpstate.error(f"capture not found: {path}")
        if not tshark_available():
            return mcpstate.error("tshark not found — `apt install tshark`")
        action = arguments.get("action", "http")
        try:
            if action == "http":
                bodies = extract_http_bodies(path, out_dir=arguments.get("out_dir"))
                return mcpstate.json_reply({"requests": list_http(path), "bodies": bodies})
            if action == "follow":
                if arguments.get("stream") is None:
                    return mcpstate.error("follow needs stream=<tcp.stream index>")
                data = follow_tcp_stream(path, int(arguments["stream"]),
                                         arguments.get("direction", "both"))
                return mcpstate.json_reply({"stream": arguments["stream"], "size": len(data),
                                            "hex": data[:8192].hex()})
            if action == "conversations":
                return mcpstate.json_reply({"conversations": conversations(path)})
            if action == "tls":
                return mcpstate.json_reply({"tls_fingerprints": tls_fingerprints(path)})
            return mcpstate.error(f"unknown action {action!r} (http|follow|conversations|tls)")
        except PcapError as exc:
            return mcpstate.error(str(exc))

    if name == "native_oracle":
        from pathlib import Path as _P

        from chimera.dynamic.native_oracle import run_native_oracle
        binary = arguments.get("binary")
        body = arguments.get("body")
        if not binary or not _P(binary).exists():
            return mcpstate.error(f"binary not found: {binary}")
        if not body:
            return mcpstate.error("native_oracle needs a 'body' (C run inside main()).")
        result = run_native_oracle(
            binary, body,
            preamble=arguments.get("preamble", ""),
            cflags=tuple(arguments.get("cflags") or ("-O2",)),
            timeout=float(arguments.get("timeout", 300)),
            confine=bool(arguments.get("confine", True)),
            net=bool(arguments.get("net", False)))
        return mcpstate.json_reply(result)

    if name == "run_under_wine":
        from chimera.dynamic.wine import run_under_wine

        exe = arguments["exe"]
        if not Path(exe).exists():
            return mcpstate.error(f"file not found: {exe}")
        result = run_under_wine(
            exe,
            arguments.get("args") or (),
            prefix=arguments.get("prefix"),
            headless=not arguments.get("xvfb", False),
            xvfb=bool(arguments.get("xvfb", False)),
            timeout=float(arguments.get("timeout", 30)),
            memory_scan=arguments.get("memory_scan"),
        )
        return mcpstate.json_reply(result)

    if name == "run_sandboxed":
        from chimera.dynamic.sandbox import run_sandboxed

        argv = arguments.get("argv") or []
        if not argv:
            return mcpstate.error("run_sandboxed needs a non-empty argv")
        res = run_sandboxed(
            [str(a) for a in argv],
            ro_binds=tuple(arguments.get("ro_binds") or ()),
            rw_binds=tuple(arguments.get("rw_binds") or ()),
            workdir=arguments.get("workdir"),
            workspace=arguments.get("workspace"),
            net=bool(arguments.get("net", False)),
            wine=bool(arguments.get("wine", False)),
            timeout=float(arguments.get("timeout", 30)),
        )
        return mcpstate.json_reply(res)

    if name == "run_with_breakpoints":
        from chimera.dynamic.ptrace_bp import PtraceUnsupported, run_with_breakpoints

        argv = arguments.get("argv") or []
        if not argv:
            return mcpstate.error("run_with_breakpoints needs a non-empty argv")
        bps = []
        for b in arguments.get("breakpoints") or []:
            spec = {"dumps": b.get("dumps") or []}
            if "signature" in b:
                spec["signature"] = b["signature"]
                d = b.get("delta", 0)
                spec["delta"] = int(d, 0) if isinstance(d, str) else int(d)
            else:
                addr = b["addr"]
                spec["addr"] = int(addr, 16) if isinstance(addr, str) else int(addr)
            bps.append(spec)
        try:
            result = run_with_breakpoints(
                [str(a) for a in argv], bps,
                env=arguments.get("env"),
                timeout=float(arguments.get("timeout", 30)),
                max_hits=int(arguments.get("max_hits", 1)),
            )
        except PtraceUnsupported as exc:
            return mcpstate.error(str(exc))
        # hex-encode register ints for a clean JSON payload
        for h in result.get("hits", []):
            h["registers"] = {k: hex(v) for k, v in h.get("registers", {}).items()}
        return mcpstate.json_reply(result)

    if name == "qiling_run":
        from chimera.dynamic.qiling_emulate import qiling_available, qiling_run

        if not qiling_available():
            return mcpstate.error("qiling not installed — pip install qiling")
        code_hex = arguments.get("code")
        code = None
        if code_hex:
            try:
                code = bytes.fromhex(code_hex[2:] if code_hex.startswith("0x") else code_hex)
            except ValueError:
                return mcpstate.error("code= must be a hex string of the shellcode bytes")
        result = qiling_run(
            path=arguments.get("path"),
            code=code,
            rootfs=arguments.get("rootfs"),
            argv=arguments.get("args"),
            archtype=arguments.get("archtype"),
            ostype=arguments.get("ostype"),
            env=arguments.get("env"),
            timeout=int(arguments.get("timeout", 20)),
            stop_at=arguments.get("stop_at"),
            reads=arguments.get("reads"),
        )
        return mcpstate.json_reply(result)

    if name == "x64dbg":
        from chimera.dynamic.x64dbg import x64dbg_call

        action = arguments.get("action")
        if not action:
            return mcpstate.error("x64dbg needs action=... (e.g. 'is_debugging').")
        result = x64dbg_call(
            action,
            arguments.get("params") or {},
            endpoint=arguments.get("endpoint"),
            method=arguments.get("method"),
            url=arguments.get("url"),
            timeout=float(arguments.get("timeout", 10)),
        )
        return mcpstate.json_reply(result)

    return None
