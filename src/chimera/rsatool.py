"""Recover an RSA plaintext from the material an encryptor leaves behind.

RSA is the staple of CTF crypto, and the recovery is almost always one of a few
modular exponentiations over values the target already exposes (a modulus N, a
public exponent e, a ciphertext c, and sometimes p/q or d):

* **d given** — decrypt directly: m = c^d mod N.
* **p, q given** — derive d = e^-1 mod (p-1)(q-1), then decrypt.
* **e, c only** — m = c^e mod N. This is signature verification, and it is also
  the recovery when an encryptor **used the private exponent to "encrypt"** (a
  classic bug: computing the modinv in place overwrites the public exponent with
  the private one, so the stored value is m^d and raising it to e returns m —
  no private key needed).
* **factor N** (opt-in) — Fermat factorization when the primes are close
  (a common weak-key generation), giving p/q → d → decrypt.

chimera had no RSA helper at all, so this last step meant hand-rolled Python.
On top of the material-driven recovery above, three classic single-shot
attacks are covered when their shape is present:

* **Wiener** (`wiener=True`, or auto when e is large) — recovers a small private
  exponent d from N and e alone via continued-fraction convergents.
* **common modulus** (`e2`, `c2`) — same N and message encrypted under two
  coprime exponents e1,e2 → m without factoring (Bézout on the two exponents).
* **Håstad broadcast** (`moduli`, `ciphertexts`) — the same small-e message sent
  to k ≥ e recipients → CRT the ciphertexts, then take an exact e-th root.

Still out of scope (reach for RsaCtfTool): Boneh–Durfee, partial-key/Coppersmith,
and factordb lookup (needs the network). Pure-Python (only `math.isqrt` + 3-arg
`pow`); never touches the network.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from math import isqrt

DEFAULT_E = 0x10001


class RsaError(ValueError):
    """Missing/contradictory parameters, or a factorization that did not converge."""


@dataclass
class RsaResult:
    operation: str                         # which path recovered m
    n: int
    e: int
    m: int                                 # recovered plaintext integer
    d: int | None = None                   # private exponent, when known/derived
    p: int | None = None
    q: int | None = None
    signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        length = (self.n.bit_length() + 7) // 8
        big = self.m.to_bytes(length, "big")
        little = self.m.to_bytes(length, "little")
        out = {
            "operation": self.operation,
            "n_hex": hex(self.n), "e": self.e,
            "m_int": str(self.m), "m_hex": hex(self.m),
            "bytes_big_hex": big.hex(), "bytes_little_hex": little.hex(),
            "printable_big": _printable(big.lstrip(b"\x00")),
            "printable_little": _printable(little.rstrip(b"\x00")),
            "signals": self.signals,
        }
        if self.d is not None:
            out["d_hex"] = hex(self.d)
        if self.p is not None:
            out["p_hex"], out["q_hex"] = hex(self.p), hex(self.q)
        for label, blob in (("text_big", big.lstrip(b"\x00")),
                            ("text_little", little.rstrip(b"\x00"))):
            try:
                out[label] = blob.decode("utf-8")
            except UnicodeDecodeError:
                pass
        return out


def _printable(b: bytes) -> str:
    return "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in b)


def parse_int(v: int | str | None, *, base: str = "hex") -> int | None:
    """Parse a value that may be an int, a 0x-hex string, decimal, or base64.

    `base` sets how a bare string (no 0x prefix) is read: "hex" (default — the
    encoding RSA blobs and this challenge's hex lines use), "dec", or "b64".
    """
    if v is None or v == "":
        return None
    if isinstance(v, int):
        return v
    s = v.strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    if base == "dec":
        return int(s, 10)
    if base == "b64":
        return int.from_bytes(base64.b64decode(s, validate=False), "big")
    try:
        return int(s, 16)
    except ValueError as exc:
        raise RsaError(f"could not parse {s!r} as {base}: {exc}") from exc


def fermat_factor(n: int, max_iter: int = 1 << 20) -> tuple[int, int] | None:
    """Factor n = p*q when the primes are close (|p-q| small). None if it does
    not converge within `max_iter` steps."""
    if n <= 0 or n % 2 == 0:
        return (2, n // 2) if n % 2 == 0 and n > 0 else None
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n:
                return p, q
        a += 1
    return None


def exact_iroot(x: int, k: int) -> int | None:
    """The integer k-th root of x if x is a perfect k-th power, else None."""
    if x < 0 or k < 1:
        return None
    if x in (0, 1):
        return x
    hi = 1
    while hi ** k <= x:
        hi <<= 1
    lo = hi >> 1
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < x:
            lo = mid + 1
        else:
            hi = mid
    return lo if lo ** k == x else None


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quot = old_r // r
        old_r, r = r, old_r - quot * r
        old_s, s = s, old_s - quot * s
        old_t, t = t, old_t - quot * t
    return old_r, old_s, old_t  # gcd, x, y with a*x + b*y = gcd


def wiener_attack(n: int, e: int) -> int | None:
    """Recover a small private exponent d from (N, e) via continued-fraction
    convergents of e/N (Wiener's attack). None if no convergent works."""
    # Continued-fraction expansion of e/n.
    cf: list[int] = []
    a, b = e, n
    while b:
        cf.append(a // b)
        a, b = b, a - (a // b) * b
    num0, num1 = 0, 1   # convergent numerators (k)
    den0, den1 = 1, 0   # convergent denominators (d)
    for quot in cf:
        num0, num1 = num1, quot * num1 + num0
        den0, den1 = den1, quot * den1 + den0
        k, d = num1, den1
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1                 # s = p + q
        disc = s * s - 4 * n            # (p - q)^2
        if disc < 0:
            continue
        t = isqrt(disc)
        if t * t == disc and (s + t) % 2 == 0:
            return d
    return None


def common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> int:
    """Recover m when the SAME message is encrypted under the same modulus N
    with two coprime exponents: m = c1^a · c2^b mod N with a·e1 + b·e2 = 1."""
    g, a, b = _egcd(e1, e2)
    if g != 1:
        raise RsaError("common-modulus attack needs gcd(e1, e2) == 1")
    if a < 0:
        c1 = pow(c1, -1, n)
        a = -a
    if b < 0:
        c2 = pow(c2, -1, n)
        b = -b
    return (pow(c1, a, n) * pow(c2, b, n)) % n


def hastad_broadcast(pairs: list[tuple[int, int]], e: int) -> int | None:
    """Håstad broadcast: the same message m (with m^e < ∏N_i) sent to ≥ e
    recipients under exponent e. CRT the ciphertexts, then take the exact
    e-th root. Needs pairwise-coprime moduli; None if the root isn't exact."""
    if len(pairs) < e:
        raise RsaError(f"Håstad broadcast needs at least e={e} (n, c) pairs, got {len(pairs)}")
    big_n = 1
    for n, _ in pairs:
        big_n *= n
    x = 0
    try:
        for n, c in pairs:
            n_i = big_n // n
            x = (x + c * n_i * pow(n_i, -1, n)) % big_n
    except ValueError as exc:
        raise RsaError(f"Håstad moduli must be pairwise coprime: {exc}") from exc
    return exact_iroot(x, e)


def rsa_recover(*, n: int, c: int, e: int = DEFAULT_E,
                d: int | None = None, p: int | None = None, q: int | None = None,
                factor: bool = False, wiener: bool = False,
                e2: int | None = None, c2: int | None = None,
                moduli: list[int] | None = None,
                ciphertexts: list[int] | None = None) -> RsaResult:
    """Recover the plaintext integer via the path the given material supports.

    Priority: Håstad (moduli+ciphertexts) → common modulus (e2,c2) → explicit d
    → p,q → (opt-in) factor N → Wiener (opt-in, or auto when e is large) →
    modpow with e. The last covers signature verification AND the "encrypted
    with the private exponent" bug where m = c^e mod N with no private key.
    """
    if n <= 0 or c < 0:
        raise RsaError("n must be positive and c non-negative")

    # Håstad broadcast: same small-e message to several moduli.
    if moduli and ciphertexts:
        if len(moduli) != len(ciphertexts):
            raise RsaError("moduli and ciphertexts must have equal length")
        m = hastad_broadcast(list(zip(moduli, ciphertexts)), e)
        if m is None:
            raise RsaError("Håstad: CRT value is not a perfect e-th root "
                           "(need >= e coprime moduli and m^e < product(N))")
        return RsaResult("hastad_broadcast", moduli[0], e, m,
                         signals=[f"CRT of {len(moduli)} ciphertexts, exact {e}-th root"])

    # Common modulus: same N, same m, two coprime exponents.
    if e2 is not None and c2 is not None:
        m = common_modulus(n, e, c, e2, c2)
        return RsaResult("common_modulus", n, e, m,
                         signals=["m = c1^a · c2^b mod N with a·e1 + b·e2 = 1"])

    # p,q may be supplied to derive d; or we factor N when asked.
    if d is None and p is None and factor:
        pq = fermat_factor(n)
        if pq is None:
            raise RsaError("Fermat factorization did not converge (primes not close)")
        p, q = pq

    if d is not None:
        return RsaResult("decrypt_d", n, e, pow(c, d, n), d=d,
                         signals=["m = c^d mod N (private exponent supplied)"])

    if p is not None and q is not None:
        if p * q != n:
            raise RsaError("p*q != n")
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)
        except ValueError as exc:
            raise RsaError(f"e is not invertible mod phi(N): {exc}") from exc
        return RsaResult("decrypt_pq", n, e, pow(c, d, n), d=d, p=p, q=q,
                         signals=["derived d = e^-1 mod (p-1)(q-1); m = c^d mod N"])

    # Wiener: small-d recovery from a large e. Try when asked, or automatically
    # when e is suspiciously large (the tell-tale of a small d). Self-verifying
    # (the convergent only succeeds on a valid p+q), so auto is safe: on failure
    # we fall through to the modpow path rather than returning garbage.
    if wiener or e.bit_length() >= n.bit_length() - 1:
        dd = wiener_attack(n, e)
        if dd is not None:
            return RsaResult("wiener", n, e, pow(c, dd, n), d=dd,
                             signals=["recovered small d via continued-fraction convergents"])
        if wiener:
            raise RsaError("Wiener attack failed (d not small enough, or e/N not vulnerable)")

    # Only N, e, c: raise c to e. Recovers m when the encryptor used the private
    # exponent (or verifies a signature).
    return RsaResult("modpow_e", n, e, pow(c, e, n),
                     signals=["m = c^e mod N — plaintext when the encryptor "
                              "'encrypted' with the private exponent, else a "
                              "signature check"])
