"""External-tool bridges: mantis (SAST), centurion (mobile), Oxidizer
(Rust/angr) and Mergen (VMProtect devirt). Each shells out to an
optional sibling package and returns None when the tool is not ours.
"""
from __future__ import annotations

from pathlib import Path

from mcp.types import TextContent

from chimera import mcp_session as mcpstate


async def dispatch(name: str, arguments: dict) -> list[TextContent] | None:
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
    return None
