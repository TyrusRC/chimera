"""Regressions for MCP handler bugs found in the 2026-11 codebase review."""
from __future__ import annotations

import json
import shutil
import sys
import types

import pytest

import chimera.mcp_session as mcpstate
from chimera import mcp_server

LS, CAT = shutil.which("ls"), shutil.which("cat")
needs_bins = pytest.mark.skipif(not (LS and CAT), reason="needs /bin/ls and /bin/cat")


@pytest.fixture
def fresh_session(tmp_path, monkeypatch):
    monkeypatch.setenv("CHIMERA_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("CHIMERA_PROJECT_DIR", str(tmp_path / "proj"))
    monkeypatch.setattr(mcpstate, "engine", None)
    monkeypatch.setattr(mcpstate, "current_model", None)
    monkeypatch.setattr(mcpstate, "_models", {})
    monkeypatch.setattr(mcpstate, "_configs", {})
    monkeypatch.setattr(mcpstate, "analysis_config", {})
    yield tmp_path


async def _call(name, args=None):
    res = await mcp_server.call_tool(name, args or {})
    return json.loads(res[0].text)


@needs_bins
async def test_got_plt_does_not_crash(fresh_session):
    out = await _call("got_plt", {"path": LS})
    assert "error" not in out, out


@needs_bins
async def test_switch_binary_retargets_path_tools(fresh_session):
    from chimera.mcp_handlers.exploit import _resolve_path

    a = await _call("analyze", {"path": LS})
    await _call("analyze", {"path": CAT})
    await _call("switch_binary", {"sha": a["sha256"]})
    assert _resolve_path({}) == str(mcpstate.current_model.binary.path.resolve())
    assert mcpstate.current_model.binary.path.name == "ls"
    assert mcpstate.analysis_config["path"].endswith("/ls")


@needs_bins
async def test_imports_survive_warm_cache(fresh_session, monkeypatch):
    await _call("analyze", {"path": LS})
    cold = await _call("get_imports", {})
    monkeypatch.setattr(mcpstate, "engine", None)  # new engine, same on-disk cache
    await _call("analyze", {"path": LS})
    warm = await _call("get_imports", {})
    assert cold["total"] > 0
    assert warm["total"] == cold["total"]


@needs_bins
async def test_get_sections_not_empty(fresh_session):
    await _call("analyze", {"path": LS})
    out = await _call("get_sections", {})
    names = {s["name"] for s in out["sections"]}
    assert ".text" in names


async def test_list_source_files_pattern_cannot_escape(fresh_session, monkeypatch):
    from chimera.mcp_handlers import artifacts

    class _Bin:
        sha256 = "a" * 64

    model = types.SimpleNamespace(binary=_Bin())
    monkeypatch.setattr(mcpstate, "current_model", model)
    src = fresh_session / "proj" / "jadx" / ("a" * 12) / "sources"
    src.mkdir(parents=True)
    (src / "A.java").write_text("class A {}")
    (fresh_session / "proj" / "secret.txt").write_text("x")
    res = await artifacts.dispatch("list_source_files", {"pattern": "../../../*"})
    out = json.loads(res[0].text)
    assert "error" in out or all(".." not in e["path"] for e in out["entries"])


async def test_centurion_run_dispatches_to_tool_function(monkeypatch):
    server = types.ModuleType("centurion.mcp.server")
    server.mcp = types.SimpleNamespace(_tool_manager=object())  # FastMCP always has one
    server.doctor = lambda target="default", verbose=False: {"target": target, "verbose": verbose}
    pkg = types.ModuleType("centurion")
    sub = types.ModuleType("centurion.mcp")
    pkg.mcp, sub.server = sub, server
    monkeypatch.setitem(sys.modules, "centurion", pkg)
    monkeypatch.setitem(sys.modules, "centurion.mcp", sub)
    monkeypatch.setitem(sys.modules, "centurion.mcp.server", server)
    out = await _call("centurion_run", {"command": "doctor", "target": "t", "args": {"verbose": True}})
    assert out == {"target": "t", "verbose": True}


def test_oversized_reply_spills_to_file(fresh_session, monkeypatch):
    monkeypatch.setattr(mcpstate, "MAX_REPLY_BYTES", 1000)
    out = json.loads(mcpstate.json_reply({"items": list(range(1000))})[0].text)
    assert out["truncated"] is True
    from pathlib import Path
    assert json.loads(Path(out["full_reply"]).read_text())["items"][-1] == 999


def test_tool_families_filter(monkeypatch):
    from chimera.mcp_schemas import all_tools

    monkeypatch.setenv("CHIMERA_MCP_FAMILIES", "solving")
    names = {t.name for t in all_tools()}
    assert {"symexec", "analyze", "get_skill"} <= names
    assert "frida_spawn" not in names
