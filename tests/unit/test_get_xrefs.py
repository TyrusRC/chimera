"""Tests for the get_xrefs MCP tool (cross-references to/from an address).

The radare2 backend (_xrefs via axtj/axfj) already existed; these cover the
newly-surfaced MCP handler: argument validation, that mode/direction are
forwarded to the adapter, and a real end-to-end xref resolution gated on
radare2 + gcc being present.
"""
from __future__ import annotations

import shutil
import subprocess
import textwrap
from unittest.mock import AsyncMock, MagicMock

import pytest

from chimera import mcp_session as mcpstate
from chimera.mcp_handlers import analysis


def _text(reply):
    return reply[0].text if reply else ""


@pytest.mark.asyncio
async def test_get_xrefs_requires_address():
    reply = await analysis.dispatch("get_xrefs", {"path": "/bin/ls"})
    assert "address" in _text(reply).lower()


@pytest.mark.asyncio
async def test_get_xrefs_needs_a_target(monkeypatch):
    # No path and no loaded model → clear error, not a crash.
    monkeypatch.setattr(mcpstate, "require_model", lambda: False)
    reply = await analysis.dispatch("get_xrefs", {"address": "0x401000"})
    assert "path" in _text(reply).lower()


@pytest.mark.asyncio
async def test_get_xrefs_forwards_mode_and_direction(monkeypatch, tmp_path):
    binpath = tmp_path / "dummy.bin"
    binpath.write_bytes(b"\x7fELF" + b"\x00" * 60)

    fake = MagicMock()
    fake.is_available.return_value = True
    fake.analyze = AsyncMock(return_value={
        "ok": True, "address": "0x401000", "direction": "from", "count": 1,
        "xrefs": [{"from": "0x401000", "to": "0x401020", "type": "CALL", "opcode": "call 0x401020"}],
    })
    monkeypatch.setattr("chimera.adapters.radare2.Radare2Adapter", lambda *a, **k: fake)

    reply = await analysis.dispatch("get_xrefs", {
        "path": str(binpath), "address": "0x401000", "direction": "from"})

    assert '"count": 1' in _text(reply)
    # the handler must forward mode=xrefs and the chosen direction
    opts = fake.analyze.call_args.args[1]
    assert opts["mode"] == "xrefs"
    assert opts["direction"] == "from"
    assert opts["address"] == "0x401000"


@pytest.mark.asyncio
async def test_get_xrefs_surfaces_adapter_error(monkeypatch, tmp_path):
    binpath = tmp_path / "dummy.bin"
    binpath.write_bytes(b"\x7fELF" + b"\x00" * 60)
    fake = MagicMock()
    fake.is_available.return_value = True
    fake.analyze = AsyncMock(return_value={"ok": False, "error": "address required"})
    monkeypatch.setattr("chimera.adapters.radare2.Radare2Adapter", lambda *a, **k: fake)
    reply = await analysis.dispatch("get_xrefs", {"path": str(binpath), "address": "0x0"})
    assert "address required" in _text(reply)


@pytest.mark.skipif(not (shutil.which("radare2") and shutil.which("gcc")),
                    reason="needs radare2 + gcc for a real xref")
@pytest.mark.asyncio
async def test_get_xrefs_end_to_end(tmp_path):
    src = tmp_path / "x.c"
    src.write_text(textwrap.dedent("""
        int helper(int x) { return x + 1; }
        int main(void) { return helper(41); }
    """))
    binpath = tmp_path / "x"
    subprocess.run(["gcc", "-no-pie", "-O0", "-o", str(binpath), str(src)], check=True)

    # Who calls helper? main's call site must show up as an xref TO sym.helper.
    reply = await analysis.dispatch("get_xrefs", {
        "path": str(binpath), "address": "sym.helper", "direction": "to"})
    import json
    data = json.loads(_text(reply))
    assert data["ok"] is True
    assert data["direction"] == "to"
    assert data["count"] >= 1
    assert any(x["type"].upper().startswith("CALL") for x in data["xrefs"])
