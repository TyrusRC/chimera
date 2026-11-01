"""Aggregated MCP tool schemas, split by domain (see the submodules).

The public entry point stays ``from chimera.mcp_schemas import all_tools``.
"""
from __future__ import annotations

import os

from mcp.types import Tool

from . import (
    session,
    query,
    detection,
    vm,
    skills,
    annotate,
    devices,
    frida,
    dynamic,
    unpacking,
    solving,
    external,
    exploit,
)

#: submodules whose tools() are concatenated, in advertised order
_MODULES = (
    session,
    query,
    detection,
    vm,
    skills,
    annotate,
    devices,
    frida,
    dynamic,
    unpacking,
    solving,
    external,
    exploit,
)


#: always advertised: without them an agent can't load a target or a workflow
_CORE = {"session", "skills"}


def all_tools() -> list[Tool]:
    """Every tool, or only the families named in CHIMERA_MCP_FAMILIES (csv of
    submodule names, e.g. "query,solving") — trims the schema payload for MCP
    clients that don't defer tool loading. Hidden tools still dispatch."""
    wanted = {f.strip() for f in os.environ.get("CHIMERA_MCP_FAMILIES", "").split(",") if f.strip()}
    tools: list[Tool] = []
    for mod in _MODULES:
        if wanted and mod.__name__.rsplit(".", 1)[1] not in wanted | _CORE:
            continue
        tools.extend(mod.tools())
    return tools
