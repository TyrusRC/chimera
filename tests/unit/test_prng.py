"""Tests for the LCG recovery primitive (crack_lcg) and the crack_prng tool."""
from __future__ import annotations

import json

import pytest

from chimera.prng import PrngError, crack_lcg


def _gen(a, c, m, seed, n):
    x, out = seed, []
    for _ in range(n):
        x = (a * x + c) % m
        out.append(x)
    return out


def test_known_modulus_recovers_and_predicts():
    a, c, m = 1103515245, 12345, 2 ** 31  # glibc TYPE_0 shape
    seq = _gen(a, c, m, 42, 8)
    r = crack_lcg(seq, modulus=m)
    assert (r["multiplier"], r["increment"], r["modulus"]) == (a, c, m)
    assert r["next"] == (a * seq[-1] + c) % m
    assert r["verified"] is True


def test_unknown_prime_modulus_recovers_cleanly():
    a, c, m = 16807, 7, 2 ** 31 - 1   # prime modulus → gcd recovery is exact
    seq = _gen(a, c, m, 123456, 10)
    r = crack_lcg(seq)
    assert (r["multiplier"], r["increment"], r["modulus"]) == (a, c, m)
    assert r["next"] == (a * seq[-1] + c) % m


def test_supplying_modulus_fixes_power_of_two_recovery():
    # Documented caveat: a power-of-two modulus can overshoot from outputs alone.
    # Supplying it must give the correct multiplier/increment and prediction.
    a, c, m = 214013, 2531011, 2 ** 32   # MSVC rand
    seq = _gen(a, c, m, 1, 8)
    r = crack_lcg(seq, modulus=m)
    assert (r["multiplier"], r["increment"]) == (a, c)
    assert r["next"] == (a * seq[-1] + c) % m


def test_too_few_outputs_raises():
    with pytest.raises(PrngError):
        crack_lcg([1, 2, 3])


def test_unknown_modulus_needs_six():
    with pytest.raises(PrngError):
        crack_lcg([1, 2, 3, 4])  # 4 is enough only when modulus is given


def test_non_lcg_sequence_is_rejected_not_guessed():
    with pytest.raises(PrngError):
        crack_lcg([3, 1, 4, 1, 5, 9, 2, 6], modulus=10_000)


@pytest.mark.asyncio
async def test_crack_prng_tool_end_to_end():
    from chimera.mcp_handlers import analysis
    a, c, m = 16807, 7, 2 ** 31 - 1
    seq = _gen(a, c, m, 999, 10)
    reply = await analysis.dispatch("crack_prng", {"outputs": seq})
    data = json.loads(reply[0].text)
    assert data["multiplier"] == a and data["modulus"] == m
    assert data["next"] == (a * seq[-1] + c) % m


@pytest.mark.asyncio
async def test_crack_prng_tool_needs_four():
    from chimera.mcp_handlers import analysis
    reply = await analysis.dispatch("crack_prng", {"outputs": [1, 2, 3]})
    assert "outputs" in reply[0].text.lower()
