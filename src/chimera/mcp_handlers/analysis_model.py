"""Tools that read the currently loaded binary model (and the engine
cache): triage/info, functions, strings, imports, sections, callgraph,
manifests, protection/SDK/framework/protocol detection, and project diff.
"""
from __future__ import annotations

from pathlib import Path

from mcp.types import TextContent

from chimera import mcp_session as mcpstate


async def dispatch(name: str, arguments: dict) -> list[TextContent] | None:
    engine = mcpstate.get_engine()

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
    return None
