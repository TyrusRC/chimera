"""Tests for the MBA simplifier (chimera.mba) and the simplify_mba tool.

Each identity is checked both for the expected simplified form AND that the
primitive PROVED it (proved=True) — the whole point is it never returns an
unverified reduction.
"""
from __future__ import annotations

import json

import pytest

z3 = pytest.importorskip("z3")

from chimera.mba import MbaError, simplify_mba  # noqa: E402


def _simplify(expr, **kw):
    return simplify_mba(expr, **kw)


def test_add_mba_proven():
    r = _simplify("(x^y) + 2*(x&y)", bits=32)
    assert r["proved"] is True
    assert r["simplified"] == "x + y"


def test_or_and_identity():
    r = _simplify("(x|y) + (x&y)", bits=32)
    assert r["proved"] is True
    assert r["simplified"] == "x + y"


def test_subtraction_two_complement_identity():
    # two's complement: x + ~y + 1 == x - y
    r = _simplify("x + ~y + 1", bits=32)
    assert r["proved"] is True
    assert r["simplified"] == "x - y"
    # independently confirm with a fresh z3 check
    x, y = z3.BitVecs("x y", 32)
    s = z3.Solver()
    s.add((x - y) != (x + ~y + 1))
    assert s.check() == z3.unsat


def test_constant_folding():
    r = _simplify("(x ^ x) + 5", bits=16)
    assert r["proved"] is True
    assert r["simplified"] == "5"


def test_nonlinear_is_not_falsely_proven():
    r = _simplify("x * y", bits=16)
    assert r["proved"] is False          # x*y is not arithmetic-linear in x,y
    assert "note" in r


def test_explicit_identity_is_proven_equivalent():
    # Independently confirm the tool's claim with a fresh z3 check.
    r = _simplify("(x^y) + 2*(x&y)", bits=64)
    x, y = z3.BitVecs("x y", 64)
    s = z3.Solver()
    s.add((x + y) != ((x ^ y) + 2 * (x & y)))
    assert s.check() == z3.unsat and r["simplified"] == "x + y"


def test_parser_rejects_calls():
    with pytest.raises(MbaError):
        _simplify("__import__('os').system('x')")


def test_parser_rejects_non_integer_constant():
    with pytest.raises(MbaError):
        _simplify("x + 1.5")


@pytest.mark.asyncio
async def test_simplify_mba_tool():
    from chimera.mcp_handlers import analysis
    reply = await analysis.dispatch("simplify_mba", {"expr": "(x^y) + 2*(x&y)", "bits": 32})
    data = json.loads(reply[0].text)
    assert data["proved"] is True and data["simplified"] == "x + y"


@pytest.mark.asyncio
async def test_simplify_mba_tool_needs_expr():
    from chimera.mcp_handlers import analysis
    reply = await analysis.dispatch("simplify_mba", {})
    assert "expr" in reply[0].text.lower()
