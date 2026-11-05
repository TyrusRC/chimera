"""Static-analysis and model-query tools.

Everything that reads the currently loaded binary or drives a path-based
analysis primitive. The handlers are split across three concern modules —

* :mod:`analysis_bridges` — optional external-tool bridges (mantis, centurion,
  Oxidizer, Mergen);
* :mod:`analysis_model`   — tools that read the loaded binary model / cache;
* :mod:`analysis_solve`   — path-based solving primitives that need no model.

`dispatch` tries each in turn and returns the first non-None reply, so this
module keeps the single public entry point the server (and the tests) call,
while no single file carries the whole tool surface. Returns None when the
tool is not one of this group's, so the server can try the next handler group.
"""
from __future__ import annotations

from mcp.types import TextContent

from . import analysis_bridges, analysis_model, analysis_solve

#: Tried in order; first sub-handler that owns `name` answers. Tool names are
#: disjoint across the three, so order is about grouping, not precedence.
_SUBHANDLERS = (analysis_bridges, analysis_model, analysis_solve)


async def dispatch(name: str, arguments: dict) -> list[TextContent] | None:
    for handler in _SUBHANDLERS:
        result = await handler.dispatch(name, arguments)
        if result is not None:
            return result
    return None
