"""Session state and reply helpers shared by the MCP tool handlers.

An MCP stdio server is a single long-lived conversation. Multiple binaries
can be loaded by successive `analyze` calls; query tools read the *active*
model (``current_model``), switchable via ``switch_binary``.

Handlers mutate it through this module's attributes
(``session.current_model = model``) rather than importing the names
directly — a ``from ... import current_model`` would bind a copy of the
reference and later writes would not be seen by anyone else.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os

from mcp.types import TextContent

from chimera.core.config import ChimeraConfig
from chimera.core.engine import ChimeraEngine

logger = logging.getLogger(__name__)

#: Lazily constructed on first use — building an engine costs adapter
#: registration, which a client that only ever calls `status` should not pay.
engine: ChimeraEngine | None = None

#: The binary currently loaded by `analyze`, or None.
current_model = None

#: All loaded models keyed by full sha256 (multi-binary support).
_models: dict = {}

#: What the active binary's analysis ran: backends used, paths, options.
analysis_config: dict = {}

#: analysis_config per loaded model, keyed by full sha256, so switch_model can
#: restore the right one (path-preferring tools read analysis_config["path"]).
_configs: dict = {}


def get_engine() -> ChimeraEngine:
    global engine
    if engine is None:
        engine = ChimeraEngine(ChimeraConfig())
    return engine


def add_model(model, config: dict | None = None) -> None:
    """Register a model (and its analysis config) and make it the active target."""
    global current_model, analysis_config
    sha = model.binary.sha256
    _models[sha] = model
    _configs[sha] = config or {}
    current_model = model
    analysis_config = _configs[sha]
    logger.info("model added: %s (%s), %d total",
                model.binary.path.name, sha[:12], len(_models))


def switch_model(sha_prefix: str):
    """Switch the active target by sha256 prefix (>=8 chars). Returns the model or raises ValueError."""
    global current_model, analysis_config
    if len(sha_prefix) < 8:
        raise ValueError("sha256 prefix must be at least 8 characters")
    matches = [(sha, m) for sha, m in _models.items() if sha.startswith(sha_prefix)]
    if not matches:
        raise ValueError(f"no loaded binary matches prefix {sha_prefix!r}")
    if len(matches) > 1:
        raise ValueError(f"ambiguous prefix {sha_prefix!r} — matches {len(matches)} binaries")
    sha, current_model = matches[0]
    analysis_config = _configs.get(sha, {})
    return current_model


def list_models() -> list[dict]:
    """Return summary info for every loaded model."""
    active_sha = current_model.binary.sha256 if current_model else None
    result = []
    for sha, m in _models.items():
        b = m.binary
        result.append({
            "sha256": sha[:16],
            "sha256_full": sha,
            "path": str(b.path),
            "name": b.path.name,
            "platform": b.platform.value,
            "format": b.format.value,
            "framework": b.framework.value,
            "functions": len(m.functions),
            "strings": len(m.get_strings()),
            "active": sha == active_sha,
        })
    return result


#: Replies larger than this are spilled to a file instead of flooding the agent's
#: context (MCP clients otherwise truncate blindly mid-JSON).
MAX_REPLY_BYTES = int(os.environ.get("CHIMERA_MCP_MAX_REPLY_BYTES", "100000"))
_PREVIEW_CHARS = 4000


def json_reply(data) -> list[TextContent]:
    text = json.dumps(data, indent=2)
    if len(text) > MAX_REPLY_BYTES:
        spill_dir = get_engine().config.project_dir / "replies"
        spill_dir.mkdir(parents=True, exist_ok=True)
        spill = spill_dir / f"{hashlib.sha256(text.encode()).hexdigest()[:16]}.json"
        spill.write_text(text)
        text = json.dumps({
            "truncated": True,
            "bytes": len(text),
            "full_reply": str(spill),
            "hint": "Reply too large for context: read/grep full_reply, or page with offset/limit or a filter.",
            "preview": text[:_PREVIEW_CHARS],
        }, indent=2)
    return [TextContent(type="text", text=text)]


def error(msg: str) -> list[TextContent]:
    return json_reply({"error": msg})


def require_model() -> bool:
    return current_model is not None


async def raw_disasm_at(address: str, count: int = 64) -> dict | None:
    """Disassemble at a raw address via radare2, bypassing the function map.

    The discovered-function map only holds addresses r2 turned into named
    functions, so an `.init_array` constructor or any symbol-less code in a
    stripped binary is unreachable through `get_function`. This gives the
    handlers a fallback: point r2 at the binary and disassemble the address
    directly. Returns the adapter payload, or None if r2 is unavailable / no
    model is loaded.
    """
    if current_model is None:
        return None
    eng = get_engine()
    r2 = eng.registry.get("radare2")
    if r2 and r2.is_available():
        try:
            res = await r2.analyze(str(current_model.binary.path),
                                   {"mode": "disasm_at", "address": address,
                                    "count": count})
            if res and res.get("ok") and res.get("instructions"):
                return res
        except Exception as exc:  # r2pipe/backend failure — degrade gracefully
            logger.warning("raw_disasm_at(%s) failed: %s", address, exc)
    # Fallback: r2 unavailable, or its call-graph walk was defeated (an
    # ILT-heavy /INCREMENTAL PE64 returns nothing here). Disassemble the bytes
    # directly with capstone and resolve ILT thunk call targets.
    return _capstone_disasm_at(address, count)


def _capstone_disasm_at(address: str, count: int) -> dict | None:
    if current_model is None:
        return None
    if not current_model.binary.format.value.startswith("pe"):
        return None
    try:
        va = int(address, 16)
    except (TypeError, ValueError):
        return None
    from chimera.parsers.pe_disasm import disassemble_at
    insns = disassemble_at(current_model.binary.path, va, count)
    if not insns:
        return None

    def fmt(i: dict) -> str:
        s = f"0x{i['address']:x}: {i['mnemonic']} {i['op_str']}".rstrip()
        if "resolved_target" in i:
            s += f"  ; -> 0x{i['resolved_target']:x}"
        return s

    return {"ok": True, "address": address, "name": None, "backend": "capstone",
            "instruction_count": len(insns),
            "instructions": [fmt(i) for i in insns]}


async def raw_disasm_reply(address: str, extra: dict | None = None):
    """`raw_disasm_at` shaped into a handler reply, or None on no result.

    Lets get_function and get_disassembly share one raw-fallback shape: both
    call this on a function-map miss and fall through to their own error when
    it returns None. `extra` adds handler-specific fields (e.g. `layer`).
    """
    raw = await raw_disasm_at(address)
    if not (raw and raw.get("ok") and raw.get("instructions")):
        return None
    payload = {
        "address": raw["address"], "name": raw.get("name"), "raw": True,
        "instruction_count": raw["instruction_count"],
        "instructions": raw["instructions"],
    }
    if extra:
        payload.update(extra)
    return json_reply(payload)


# ---------------------------------------------------------------------------
# Cache access control
# ---------------------------------------------------------------------------
# `read_cache` takes a category name from the caller and uses it to reach into
# the on-disk cache, so it is a trust boundary: an LLM-supplied string must
# never be able to walk out of the cache directory.

_ALLOWED_CACHE_CATEGORIES = frozenset({
    "triage",
    "jadx",
    "manifest_xml",
    "info_plist",
    "class_dump",
})
_ALLOWED_CACHE_PREFIXES = ("r2_", "ghidra_")


def is_allowed_category(category: str) -> bool:
    """Whitelist-check a cache category. Rejects path traversal and unknown keys."""
    if not isinstance(category, str) or not category:
        return False
    # Rejection rule: any path-like characters
    if any(c in category for c in ("/", "\\", "..")):
        return False
    if category in _ALLOWED_CACHE_CATEGORIES:
        return True
    return any(category.startswith(prefix) for prefix in _ALLOWED_CACHE_PREFIXES)
