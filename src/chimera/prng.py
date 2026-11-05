"""Recover a linear-congruential generator (LCG) from its output and predict it.

An LCG is ``x_{n+1} = (a·x_n + c) mod m``. When a target leaks consecutive full
outputs (a nonce sequence, a "random" token, a shuffle seed), the parameters
a, c and m are recoverable in closed form with no search — and then every future
(and past) value is determined. chimera previously had to hand-roll this (a
truncated-LCG lattice crack was done by hand for a pcap challenge); this is the
reusable primitive for the common full-output case.

Method (modulus unknown): from differences t_i = s_{i+1}−s_i, each
``t_{i+2}·t_i − t_{i+1}²`` is a multiple of m, so m = gcd of several of them;
then a = (s2−s1)·(s1−s0)⁻¹ mod m and c = s1 − a·s0 mod m. The result is verified
against every supplied output, so parameters that don't reproduce the sequence
are rejected rather than returned.

Caveat on recovering the modulus from outputs: for a **power-of-two modulus**
(glibc/MSVC-style 2^31/2^32/2^64) the difference-products can share a spurious
extra factor of two, so gcd may overshoot m by a small power of two when given
few outputs — ``verified`` then still holds for the supplied sequence but the
predicted ``next`` can be wrong. Supply ``modulus`` (it is usually known) or pass
more outputs for a reliable result; a non-power-of-two modulus recovers cleanly.
Truncated/high-bits-only LCGs (needing LLL) are out of scope here.

Pure-Python (only ``math.gcd`` + 3-arg ``pow``); no network, no search.
"""
from __future__ import annotations

from math import gcd


class PrngError(ValueError):
    """Not enough outputs, a degenerate sequence, or parameters that don't verify."""


def crack_lcg(outputs: list[int], *, modulus: int | None = None,
              multiplier: int | None = None, increment: int | None = None) -> dict:
    """Recover (a, c, m) of an LCG from consecutive FULL outputs and predict next.

    Needs >= 4 outputs when the modulus is known, >= 6 to also recover it. Any of
    modulus/multiplier/increment may be supplied to pin a known value. Raises
    PrngError if the recovered parameters do not reproduce the whole sequence.
    """
    s = [int(x) for x in outputs]
    if len(s) < 4:
        raise PrngError("need >= 4 consecutive LCG outputs (>= 6 to also recover the modulus)")

    m = modulus
    if m is None:
        if len(s) < 6:
            raise PrngError("recovering the modulus needs >= 6 consecutive outputs")
        diffs = [s[i + 1] - s[i] for i in range(len(s) - 1)]
        candidates = [abs(diffs[i + 2] * diffs[i] - diffs[i + 1] ** 2)
                      for i in range(len(diffs) - 2)]
        m = 0
        for z in candidates:
            m = gcd(m, z)
        if m <= 1:
            raise PrngError("could not recover modulus (constant or degenerate sequence)")

    a = multiplier
    if a is None:
        denom = (s[1] - s[0]) % m
        try:
            a = ((s[2] - s[1]) * pow(denom, -1, m)) % m
        except ValueError as exc:
            raise PrngError(f"cannot recover multiplier: (s1-s0) not invertible mod m: {exc}") from exc

    c = increment if increment is not None else (s[1] - a * s[0]) % m

    for i in range(len(s) - 1):
        if (a * s[i] + c) % m != s[i + 1] % m:
            raise PrngError("recovered parameters do not reproduce the given sequence "
                            "(sequence may not be a plain LCG, or outputs are truncated)")

    return {
        "modulus": m, "multiplier": a, "increment": c,
        "next": (a * s[-1] + c) % m,
        "verified": True, "count": len(s),
    }
