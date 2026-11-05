"""Known-vector tests for the RSA single-shot attacks added to rsatool:
Wiener (small d), common modulus (two coprime exponents), and Håstad broadcast
(same small-e message to several recipients). Instances are built in-test with
a deterministic Miller-Rabin so there is no crypto-library dependency.
"""
from __future__ import annotations

from math import gcd

import pytest

from chimera.rsatool import (
    RsaError, common_modulus, exact_iroot, hastad_broadcast, rsa_recover,
    wiener_attack,
)

_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in _MR_BASES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in _MR_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _next_prime(n: int) -> int:
    n = n + 1 if n % 2 == 0 else n + 2
    while not _is_prime(n):
        n += 2
    return n


def test_exact_iroot():
    assert exact_iroot(27, 3) == 3
    assert exact_iroot(1 << 30, 3) == 1 << 10
    assert exact_iroot(26, 3) is None
    assert exact_iroot(0, 5) == 0


def test_wiener_recovers_small_d():
    p = _next_prime(2 ** 40 + 12345)
    q = _next_prime(2 ** 41 + 6789)
    n, phi = p * q, (p - 1) * (q - 1)
    d = _next_prime(12347)
    while gcd(d, phi) != 1:
        d = _next_prime(d)
    e = pow(d, -1, phi)              # large e ↔ small d: the Wiener tell
    assert wiener_attack(n, e) == d

    m = 0xC0FFEE
    c = pow(m, e, n)
    r = rsa_recover(n=n, c=c, e=e)   # auto-triggers Wiener on the large e
    assert r.operation == "wiener"
    assert r.m == m
    assert r.d == d


def test_wiener_forced_failure_raises():
    # A normal (non-vulnerable) key: forcing Wiener must error, not lie.
    p = _next_prime(2 ** 40 + 999)
    q = _next_prime(2 ** 40 + 5555)
    n = p * q
    with pytest.raises(RsaError):
        rsa_recover(n=n, c=12345, e=65537, wiener=True)


def test_common_modulus():
    p = _next_prime(2 ** 60 + 1)
    q = _next_prime(2 ** 61 + 1)
    n = p * q
    m = 1234567890123
    e1, e2 = 3, 65537           # coprime
    c1, c2 = pow(m, e1, n), pow(m, e2, n)

    assert common_modulus(n, e1, c1, e2, c2) == m
    r = rsa_recover(n=n, c=c1, e=e1, e2=e2, c2=c2)
    assert r.operation == "common_modulus"
    assert r.m == m


def test_common_modulus_requires_coprime_exponents():
    with pytest.raises(RsaError):
        common_modulus(3233, 6, 1, 9, 1)   # gcd(6,9)=3


def test_hastad_broadcast_cube():
    e = 3
    primes = [_next_prime(2 ** 64 + k * 7919 + 1) for k in range(6)]
    ns = [primes[0] * primes[1], primes[2] * primes[3], primes[4] * primes[5]]
    m = 99999999                 # m^3 << product(ns)
    cs = [pow(m, e, n) for n in ns]

    assert hastad_broadcast(list(zip(ns, cs)), e) == m
    r = rsa_recover(n=ns[0], c=cs[0], e=e, moduli=ns, ciphertexts=cs)
    assert r.operation == "hastad_broadcast"
    assert r.m == m


def test_hastad_needs_enough_pairs():
    with pytest.raises(RsaError):
        hastad_broadcast([(35, 1), (33, 1)], 3)   # only 2 pairs for e=3
