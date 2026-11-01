"""Static-analysis and model-query tools.

Everything that reads the currently loaded binary: triage, functions,
strings, manifests, protections, framework/SDK detection.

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
    if name == "mantis_audit":
        path = arguments["path"]
        if not Path(path).exists():
            return mcpstate.error(f"path not found: {path}")
        try:
            from mantis import audit as _mantis_audit
        except Exception:
            return mcpstate.error("mantis not installed \u2014 pip install 'chimera[sast]' (from github.com/TyrusRC/mantis)")
        try:
            import inspect
            # Pass only kwargs the installed mantis.audit accepts, so this works
            # across mantis versions (engines/engines_offline arrived in mantis 0.2).
            params = inspect.signature(_mantis_audit).parameters
            opts = {
                "mode": arguments.get("mode"),
                "packs": arguments.get("packs"),
                "decompiled": arguments.get("decompiled", True),
                "language": arguments.get("language"),
                "llm": arguments.get("llm", False),
                "engines": arguments.get("engines"),
                "engines_offline": arguments.get("engines_offline", False),
                "timeout": arguments.get("timeout"),
            }
            findings = _mantis_audit(path, **{k: v for k, v in opts.items() if k in params})
        except Exception as exc:  # noqa: BLE001 - surface mantis errors cleanly
            return mcpstate.error(f"mantis audit failed: {exc}")
        return mcpstate.json_reply({"count": len(findings), "findings": findings[:200]})

    if name == "centurion_tools":
        try:
            from centurion.registry import default_registry
        except Exception:
            return mcpstate.error("centurion not installed \u2014 pip install 'chimera[mobile]' (from github.com/TyrusRC/centurion)")
        return mcpstate.json_reply([s.to_dict() for s in default_registry().doctor()])

    if name == "centurion_run":
        try:
            import centurion.mcp.server as _cs
        except Exception:
            return mcpstate.error("centurion not installed \u2014 pip install 'chimera[mobile]' (from github.com/TyrusRC/centurion)")
        command = arguments["command"]
        target = arguments.get("target", "default")
        extra = arguments.get("args") or {}
        # Centurion's MCP server module exposes each tool as a plain function;
        # call it directly rather than going through FastMCP's async manager.
        try:
            fn = getattr(_cs, command, None)
            if fn is None:
                return mcpstate.error(f"centurion has no tool named '{command}'")
            # Build kwargs: most centurion tools take 'target' as a param.
            import inspect
            params = inspect.signature(fn).parameters
            kwargs = {}
            if "target" in params:
                kwargs["target"] = target
            kwargs.update({k: v for k, v in extra.items() if k in params})
            result = fn(**kwargs)
            # result is dict/list/str \u2014 serialise it.
            if hasattr(result, "to_dict"):
                result = result.to_dict()
            elif isinstance(result, list) and result and hasattr(result[0], "to_dict"):
                result = [r.to_dict() if hasattr(r, "to_dict") else r for r in result]
            return mcpstate.json_reply(result)
        except Exception as exc:
            return mcpstate.error(f"centurion {command} failed: {exc}")

    if name == "rust_decompile":
        from chimera.adapters.oxidizer_adapter import OxidizerAdapter

        path = arguments["path"]
        if not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        adapter = OxidizerAdapter()
        if not adapter.is_available():
            return mcpstate.error("angr not installed — `pip install angr` to enable Oxidizer.")
        res = await adapter.analyze(path, {
            "limit": arguments.get("limit", 20),
            "addresses": arguments.get("addresses") or None,
            "force": arguments.get("force", False),
        })
        if not res.get("available", True):
            return mcpstate.error(res.get("error") or "oxidizer unavailable")
        if not res.get("is_rust", True) and not arguments.get("force"):
            return mcpstate.error(
                res.get("error") or "binary does not look like Rust (pass force=true to override)"
            )
        return mcpstate.json_reply(res)

    if name == "vmp_devirt":
        from chimera.adapters.mergen_adapter import MergenAdapter

        path = arguments["path"]
        if not Path(path).exists():
            return mcpstate.error(f"file not found: {path}")
        start = arguments.get("start")
        if not start:
            return mcpstate.error(
                "vmp_devirt requires 'start' (VM-entry address, e.g. 0x140001000)"
            )
        adapter = MergenAdapter(binary=arguments.get("mergen_bin"))
        if not adapter.is_available():
            return mcpstate.error(
                "mergen not found — install from https://github.com/NaC-L/Mergen, "
                "put it on PATH, or set CHIMERA_MERGEN_BIN."
            )
        out_dir = arguments.get("out_dir") or f"{Path(path).with_suffix('')}_mergen"
        res = await adapter.analyze(path, {
            "start": start, "out_dir": out_dir,
            "timeout": arguments.get("timeout", 600),
        })
        if res.get("error"):
            return mcpstate.error(f"mergen failed: {res['error']}")
        return mcpstate.json_reply({
            "ok": True,
            "output_dir": res.get("output_dir"),
            "lifted_functions": res.get("lifted_functions") or [],
            "devirt_output": res.get("devirt_output"),
        })

    if name == "status":
        available = [a.name() for a in engine.registry.all_available()]
        unavailable = [a.name() for a in engine.registry.all_registered() if not a.is_available()]
        loaded_count = len(mcpstate._models)
        result = {
            "loaded": mcpstate.current_model is not None,
            "loaded_count": loaded_count,
            "backends_available": available,
            "backends_missing": unavailable,
        }
        if mcpstate.current_model:
            b = mcpstate.current_model.binary
            result.update({
                "binary": b.path.name,
                "platform": b.platform.value,
                "framework": b.framework.value,
                "sha256": b.sha256[:16],
                "functions": len(mcpstate.current_model.functions),
                "strings": len(mcpstate.current_model.get_strings()),
                "analysis_config": mcpstate.analysis_config,
            })
            # Active Frida sessions
            frida = engine.registry.get("frida")
            if frida and hasattr(frida, "active_sessions"):
                result["frida_sessions"] = frida.active_sessions()
            # Active fuzzing campaigns
            afl = engine.registry.get("afl++")
            if afl and hasattr(afl, "_campaigns"):
                result["fuzz_campaigns"] = [
                    {"id": c.campaign_id, "status": c.status}
                    for c in afl._campaigns.values()
                ]
        else:
            result["hint"] = "Call analyze(path=...) to load a binary."
        return mcpstate.json_reply(result)

    # ── list_binaries ──────────────────────────────────────────────────
    if name == "list_binaries":
        models = mcpstate.list_models()
        return mcpstate.json_reply({"count": len(models), "binaries": models})

    # ── switch_binary ──────────────────────────────────────────────────
    if name == "switch_binary":
        sha = arguments["sha"]
        try:
            model = mcpstate.switch_model(sha)
        except ValueError as e:
            return mcpstate.error(str(e))
        b = model.binary
        return mcpstate.json_reply({
            "status": "switched",
            "sha256": b.sha256[:16],
            "path": str(b.path),
            "platform": b.platform.value,
            "format": b.format.value,
            "framework": b.framework.value,
            "functions": len(model.functions),
            "strings": len(model.get_strings()),
        })

    # ── analyze ─────────────────────────────────────────────────────────
    if name == "analyze":
        path = arguments["path"]
        mapping_file = arguments.get("mapping_file")
        engine.config.mapping_file = Path(mapping_file) if mapping_file else None
        model = await engine.analyze(path)
        mcpstate.add_model(model, {
            "path": str(Path(path).resolve()),
            "backends_used": [a.name() for a in engine.registry.all_available()],
        })
        return mcpstate.json_reply({
            "status": "ok",
            "platform": model.binary.platform.value,
            "format": model.binary.format.value,
            "framework": model.binary.framework.value,
            "sha256": model.binary.sha256[:16],
            "size_bytes": model.binary.size_bytes,
            "functions": len(model.functions),
            "strings": len(model.get_strings()),
            "hint": "Next: detect_protections, get_functions, list_source_files, detect_protocols",
        })

    # ── get_functions ───────────────────────────────────────────────────
    if name == "get_functions":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        funcs = mcpstate.current_model.functions
        search = arguments.get("search")
        classification = arguments.get("classification")
        layer = arguments.get("layer")
        if search:
            sl = search.lower()
            funcs = [f for f in funcs if sl in f.name.lower()]
        if classification:
            funcs = [f for f in funcs if f.classification == classification]
        if layer:
            funcs = [f for f in funcs if f.layer == layer]
        offset = arguments.get("offset", 0)
        limit = arguments.get("limit", 50)
        page = funcs[offset:offset + limit]
        return mcpstate.json_reply({
            "total": len(funcs), "offset": offset, "limit": limit,
            "has_more": offset + limit < len(funcs),
            "functions": [
                {"address": f.address, "name": f.name, "classification": f.classification,
                 "layer": f.layer, "language": f.language,
                 "has_decompiled": f.decompiled is not None}
                for f in page
            ],
        })

    # ── get_function ────────────────────────────────────────────────────
    if name == "get_function":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        func = mcpstate.current_model.get_function(arguments["address"])
        if not func:
            # Stripped binary: no symbol at this address (e.g. an .init_array
            # constructor). Disassemble it raw so it is still reachable.
            reply = await mcpstate.raw_disasm_reply(
                arguments["address"], {"layer": "native"})
            return reply or mcpstate.error(
                f"Function {arguments['address']} not found.")
        callees = mcpstate.current_model.get_callees(func.address)
        callers = mcpstate.current_model.get_callers(func.address)
        return mcpstate.json_reply({
            "address": func.address, "name": func.name, "language": func.language,
            "classification": func.classification, "layer": func.layer,
            "source_backend": func.source_backend,
            "decompiled": func.decompiled,
            "signature": func.signature,
            "callees": [{"address": c.address, "name": c.name} for c in callees],
            "callers": [{"address": c.address, "name": c.name} for c in callers],
        })

    # ── get_strings ─────────────────────────────────────────────────────
    if name == "get_strings":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        pattern = arguments.get("pattern")
        limit = arguments.get("limit", 100)
        offset = arguments.get("offset", 0)
        all_strings = mcpstate.current_model.get_strings(pattern=pattern)
        page = all_strings[offset:offset + limit]
        return mcpstate.json_reply({
            "total": len(all_strings), "offset": offset, "limit": limit,
            "has_more": offset + limit < len(all_strings),
            "strings": [{"address": s.address, "value": s.value, "section": s.section}
                        for s in page],
        })

    # ── get_imports ─────────────────────────────────────────────────────
    if name == "get_imports":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded. Call analyze first.")
        import re as _re
        pattern = arguments.get("pattern")
        dll_filter = arguments.get("dll", "").lower()
        limit = arguments.get("limit", 100)
        offset = arguments.get("offset", 0)
        all_imports = mcpstate.current_model.imports
        if dll_filter:
            all_imports = [i for i in all_imports if dll_filter in (i.dll or "").lower()]
        if pattern:
            try:
                rx = _re.compile(pattern, _re.IGNORECASE)
                all_imports = [i for i in all_imports if rx.search(i.name)]
            except _re.error as exc:
                return mcpstate.error(f"invalid filter regex {pattern!r}: {exc}")
        page = all_imports[offset:offset + limit]
        return mcpstate.json_reply({
            "total": len(all_imports), "offset": offset, "limit": limit,
            "has_more": offset + limit < len(all_imports),
            "imports": [
                {"dll": i.dll, "name": i.name, "address": i.address,
                 "ordinal": i.ordinal, "bucket": i.bucket}
                for i in page
            ],
        })

    # ── get_sections ───────────────────────────────────────────────────
    if name == "get_sections":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded. Call analyze first.")
        sha = mcpstate.current_model.binary.sha256
        # Try ELF header cache first, then PE header cache
        elf_hdr = engine.cache.get_json(sha, "elf_header") or {}
        pe_hdr = engine.cache.get_json(sha, "pe_header") or {}
        sections = elf_hdr.get("sections") or pe_hdr.get("sections") or []
        return mcpstate.json_reply({"sections": sections})

    # ── get_callgraph ───────────────────────────────────────────────────
    if name == "get_callgraph":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        address = arguments["address"]
        depth = min(arguments.get("depth", 2), 10)
        # Cap the node count so a deep/high-fanout graph can't blow up the
        # caller's context — matters most when a small model drives.
        max_nodes = min(arguments.get("max_nodes", 200), 1000)
        nodes, edges = [], []
        visited = set()
        def walk(addr, d):
            if addr in visited or d > depth or len(nodes) >= max_nodes:
                return
            visited.add(addr)
            func = mcpstate.current_model.get_function(addr)
            if not func:
                return
            nodes.append({"address": addr, "name": func.name, "classification": func.classification})
            for c in mcpstate.current_model.get_callees(addr):
                edges.append({"from": addr, "to": c.address, "type": "calls"})
                walk(c.address, d + 1)
            for c in mcpstate.current_model.get_callers(addr):
                edges.append({"from": c.address, "to": addr, "type": "called_by"})
                if d < 1:
                    walk(c.address, d + 1)
        walk(address, 0)
        return mcpstate.json_reply({"nodes": nodes, "edges": edges, "center": address,
                                    "truncated": len(nodes) >= max_nodes})

    # ── get_manifest ────────────────────────────────────────────────────
    if name == "get_manifest":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        if mcpstate.current_model.binary.platform.value != "android":
            return mcpstate.error("get_manifest is only available for Android binaries.")
        # Try jadx decoded manifest first
        config = engine.config
        sha = mcpstate.current_model.binary.sha256[:12]
        jadx_manifest = config.project_dir / "jadx" / sha / "resources" / "AndroidManifest.xml"
        if jadx_manifest.exists():
            return mcpstate.json_reply({"source": "jadx", "xml": jadx_manifest.read_text(errors="replace")})
        raw_manifest = config.project_dir / "unpacked" / sha / "AndroidManifest.xml"
        if raw_manifest.exists():
            content = raw_manifest.read_text(errors="replace")
            if content.lstrip().startswith("<?xml") or content.lstrip().startswith("<manifest"):
                return mcpstate.json_reply({"source": "raw", "xml": content})
            return mcpstate.error("Manifest is binary-encoded. Install jadx to decode it.")
        return mcpstate.error("AndroidManifest.xml not found in unpacked directory.")

    # ── get_manifest_findings ───────────────────────────────────────────
    if name == "get_manifest_findings":
        if mcpstate.current_model is None:
            return mcpstate.json_reply({"error": "no project loaded; call analyze(path=...) first"})
        from chimera.parsers.android_manifest import parse_manifest as _pm
        from chimera.parsers.network_security_config import parse_nsc as _pn
        from chimera.detection_engineering.manifest_findings import (
            build_findings_from_models,
        )
        import tempfile
        from pathlib import Path as _P

        cache = engine.cache
        sha = mcpstate.current_model.binary.sha256
        mxml = cache.get(sha, "manifest_xml")
        if mxml is None:
            return mcpstate.json_reply({"findings": [], "hint": "no manifest_xml in cache (non-Android binary?)"})
        with tempfile.TemporaryDirectory() as td:
            mp = _P(td) / "AndroidManifest.xml"
            mp.write_bytes(mxml)
            manifest_model = _pm(mp)
            nsc_model = None
            nxml = cache.get(sha, "nsc_xml")
            if nxml:
                np = _P(td) / "network_security_config.xml"
                np.write_bytes(nxml)
                nsc_model = _pn(np)
            findings = build_findings_from_models(manifest_model, nsc=nsc_model)
        return mcpstate.json_reply({"findings": [f.to_dict() for f in findings]})

    # ── diff_projects ───────────────────────────────────────────────────
    if name == "diff_projects":
        from chimera.diff import (
            ProjectNotInCacheError, diff_projects as _diff,
            load_project, render_json,
        )
        a_spec = arguments["a"]
        b_spec = arguments["b"]
        try:
            snap_a = load_project(a_spec, engine.cache)
            snap_b = load_project(b_spec, engine.cache)
        except ProjectNotInCacheError as e:
            return mcpstate.json_reply({"error": f"project not in cache: {e}"})
        except ValueError as e:
            return mcpstate.json_reply({"error": str(e)})
        return mcpstate.json_reply(render_json(_diff(snap_a, snap_b)))

    # ── diff_functions ─────────────────────────────────────────────────
    if name == "diff_functions":
        from chimera.diff.function_similarity import diff_models
        from chimera.diff.loader import ProjectNotInCacheError, _resolve_sha
        from chimera.model.binary import BinaryInfo, BinaryFormat, Framework, Architecture
        from chimera.model.program import UnifiedProgramModel
        from chimera.pipelines.common import _rehydrate_from_cache

        def _model_from_cache(spec: str) -> UnifiedProgramModel:
            sha = _resolve_sha(spec, engine.cache)
            info = engine.cache.get_json(sha, "triage") or {}
            bi = BinaryInfo(path="<cached>", sha256=sha, size_bytes=0)
            try:
                bi.format = BinaryFormat(info.get("format", "elf_standalone"))
            except ValueError:
                pass
            try:
                bi.framework = Framework(info.get("framework", "native"))
            except ValueError:
                pass
            try:
                bi.arch = Architecture(info.get("arch", "x86_64"))
            except ValueError:
                pass
            m = UnifiedProgramModel(bi)
            _rehydrate_from_cache(m, engine.cache, sha, language="c", layer="native")
            return m

        a_spec = arguments["a"]
        b_spec = arguments["b"]
        try:
            model_a = _model_from_cache(a_spec)
            model_b = _model_from_cache(b_spec)
        except ProjectNotInCacheError as e:
            return mcpstate.json_reply({"error": f"project not in cache: {e}"})
        except ValueError as e:
            return mcpstate.json_reply({"error": str(e)})
        result = diff_models(
            model_a, model_b,
            threshold=arguments.get("threshold", 0.85),
            heuristic=arguments.get("heuristic", "jaccard"),
        )
        return mcpstate.json_reply(result)

    # ── get_info ────────────────────────────────────────────────────────
    if name == "get_info":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded. Call analyze first.")
        b = mcpstate.current_model.binary
        return mcpstate.json_reply({
            "path": str(b.path), "sha256": b.sha256,
            "platform": b.platform.value, "format": b.format.value,
            "arch": b.arch.value, "framework": b.framework.value,
            "size_bytes": b.size_bytes, "package_name": b.package_name,
            "functions": len(mcpstate.current_model.functions),
            "strings": len(mcpstate.current_model.get_strings()),
        })

    # ── detect_protections ──────────────────────────────────────────────
    if name == "detect_protections":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded. Call analyze first.")
        from chimera.bypass.detector import ProtectionDetector
        from chimera.cli.protection import merge_native_profile
        strings = [s.value for s in mcpstate.current_model.get_strings()]
        profile = ProtectionDetector().detect_from_strings(strings, mcpstate.current_model.binary.platform.value)
        # The mobile string detector never sees a PE/ELF import table, so on a
        # native (incl. .NET) target it misses anti-debug imports like
        # CheckRemoteDebuggerPresent. Fold in the PE/ELF pipeline's cached
        # native_detector profile, exactly as the `protection` CLI does.
        native = engine.cache.get_json(
            mcpstate.current_model.binary.sha256, "native_protection") or {}
        merge_native_profile(profile, native)
        # .NET method-body encryption: ILSpy decompiles only the valid-CIL
        # stubs, so warn that the C# is partial and the real bodies are
        # runtime-reconstructed (cached by the PE pipeline's ilspy phase).
        dotnet_obf = engine.cache.get_json(
            mcpstate.current_model.binary.sha256, "dotnet_obfuscation") or {}
        # Anti-analysis detection (anti-VM, anti-sandbox, timing, debug tools).
        # Folded from the former standalone detect_anti_analysis exploit tool.
        anti_analysis = {}
        try:
            from chimera.exploit.anti_analysis import detect_anti_analysis as _aa
            import_names = [i.name for i in mcpstate.current_model.imports]
            anti_analysis = _aa(strings, imports=import_names or None)
        except Exception as exc:  # noqa: BLE001 - report, don't fake "nothing found"
            anti_analysis = {"error": str(exc)}

        # Enhanced packer detection (section entropy, overlay, protector names).
        # Folded from the former standalone detect_packer exploit tool.
        packer_detail = {}
        try:
            from chimera.exploit.packer_detect import detect_packer as _pd
            packer_detail = _pd(str(mcpstate.current_model.binary.path))
        except Exception as exc:  # noqa: BLE001 - report, don't fake "nothing found"
            packer_detail = {"error": str(exc)}

        return mcpstate.json_reply({
            "root_detection": profile.has_root_detection,
            "jailbreak_detection": profile.has_jailbreak_detection,
            "anti_frida": profile.has_anti_frida,
            "anti_debug": profile.has_anti_debug,
            "ssl_pinning": profile.has_ssl_pinning,
            "integrity": profile.has_integrity_check,
            "packer": profile.has_packer or bool(packer_detail.get("packer")),
            "packer_name": profile.packer_name or packer_detail.get("packer"),
            "hardening": native.get("hardening") or {},
            "has_any_protection": profile.has_any_protection,
            "bypass_order": profile.bypass_order(),
            "details": profile.details[:20],
            "dotnet_obfuscation": dotnet_obf or None,
            # Enhanced packer detail (section entropy, overlay, confidence).
            "packer_detail": packer_detail if packer_detail.get("packer") else None,
            # Anti-analysis: anti-VM, anti-sandbox, timing, debug tool detection.
            "anti_vm": anti_analysis.get("anti_vm", []),
            "anti_sandbox": anti_analysis.get("anti_sandbox", []),
            "timing_checks": anti_analysis.get("timing_checks", []),
            "debug_tool_detection": anti_analysis.get("debug_tool_detection", []),
            "hardware_checks": anti_analysis.get("hardware_checks", []),
            # A failed sub-check must not read as "nothing detected".
            "check_errors": {k: d["error"] for k, d in
                             (("anti_analysis", anti_analysis), ("packer", packer_detail))
                             if "error" in d} or None,
        })

    # ── detect_sdks ─────────────────────────────────────────────────────
    if name == "detect_sdks":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        from chimera.sdk.analyzer import SDKAnalyzer
        packages = set()
        for func in mcpstate.current_model.functions:
            if "." in func.name:
                packages.add(func.name.rsplit(".", 1)[0])
        analyzer = SDKAnalyzer()
        detected = analyzer.detect_from_packages(list(packages))
        return mcpstate.json_reply(analyzer.summarize(detected))

    # ── detect_framework ────────────────────────────────────────────────
    if name == "detect_framework":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        return mcpstate.json_reply({"framework": mcpstate.current_model.binary.framework.value})

    # ── detect_protocols ────────────────────────────────────────────────
    if name == "detect_protocols":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        from chimera.protocol.analyzer import ProtocolAnalyzer
        strings = [s.value for s in mcpstate.current_model.get_strings()]
        analyzer = ProtocolAnalyzer()
        protocols = analyzer.detect_protocols(strings)
        endpoints = analyzer.extract_endpoints(strings)
        return mcpstate.json_reply({
            **protocols,
            "endpoints_found": len(endpoints),
            "endpoints": endpoints[:50],
        })

    # ── get_bypass_scripts ──────────────────────────────────────────────
    if name == "get_bypass_scripts":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded. Call analyze first.")
        from chimera.bypass.detector import ProtectionDetector
        from chimera.bypass.orchestrator import BypassOrchestrator
        strings = [s.value for s in mcpstate.current_model.get_strings()]
        platform = mcpstate.current_model.binary.platform.value
        profile = ProtectionDetector().detect_from_strings(strings, platform)
        if not profile.has_any_protection:
            return mcpstate.json_reply({"has_protections": False, "message": "No protections detected."})
        orchestrator = BypassOrchestrator()
        chain = orchestrator.build_bypass_chain(profile, platform)
        combined = orchestrator.get_combined_script(profile, platform)
        return mcpstate.json_reply({
            "has_protections": True,
            "bypass_order": profile.bypass_order(),
            "scripts": [{"name": s["name"], "type": s["type"]} for s in chain],
            "combined_script": combined,
        })

    # ── get_dynamic_hooks ───────────────────────────────────────────────
    if name == "get_dynamic_hooks":
        if not mcpstate.require_model():
            return mcpstate.error("No analysis loaded.")
        from chimera.dynamic.code_capture import DynamicCodeCapture
        platform = mcpstate.current_model.binary.platform.value
        capture = DynamicCodeCapture()
        script = capture.get_capture_script(platform)
        return mcpstate.json_reply({
            "platform": platform,
            "description": f"Frida script to intercept runtime code loading on {platform}. "
                           "Hooks DexClassLoader, InMemoryDexClassLoader, System.load/loadLibrary (Android) "
                           "or dlopen, NSBundle.load (iOS).",
            "script": script,
        })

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
            r = rsa_recover(
                n=n, c=c,
                e=parse_int(arguments.get("e"), base=base) or 0x10001,
                d=parse_int(arguments.get("d"), base=base),
                p=parse_int(arguments.get("p"), base=base),
                q=parse_int(arguments.get("q"), base=base),
                factor=bool(arguments.get("factor", False)))
        except RsaError as exc:
            return mcpstate.error(str(exc))
        return mcpstate.json_reply(r.to_dict())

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
