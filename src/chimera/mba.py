"""Simplify a (linear) mixed-boolean-arithmetic expression, proven with z3.

Obfuscators rewrite plain arithmetic as MBA — e.g. ``(x^y) + 2*(x&y)`` for
``x+y`` — mixing bitwise and arithmetic ops so the decompilation is unreadable.
chimera's decompiler post-processing only had a regex stub for this. This
recovers the underlying *linear* form (c0 + c1·x + c2·y + …) and, crucially,
**proves** the result equivalent over all N-bit inputs with z3 before returning
it — so it never emits a wrong simplification. When the expression is not a
linear MBA (e.g. it multiplies two variables) it says so and falls back to z3's
own normalized form rather than guessing.

Method: an arithmetic-linear function is determined by its value at the origin
(→ c0) and at each unit point (one variable = 1 → that variable's coefficient).
Evaluate the expression there to GUESS the coefficients, build the candidate
linear form, then ask z3 whether ``expr != candidate`` is unsatisfiable. The
input is parsed with Python's ``ast`` under a strict operator whitelist — no
``eval``. Needs z3 (``pip install z3-solver``); degrades with a clear message.
"""
from __future__ import annotations

import ast


class MbaError(ValueError):
    """Malformed expression, unsupported syntax, or z3 unavailable."""


_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.BitXor, ast.BitAnd, ast.BitOr,
           ast.LShift, ast.RShift)


def _collect_names(tree: ast.AST) -> list[str]:
    return sorted({n.id for n in ast.walk(tree) if isinstance(n, ast.Name)})


def _to_z3(node, env):
    import z3
    if isinstance(node, ast.Expression):
        return _to_z3(node.body, env)
    if isinstance(node, ast.BinOp):
        if not isinstance(node.op, _BINOPS):
            raise MbaError(f"unsupported operator: {type(node.op).__name__}")
        left, right = _to_z3(node.left, env), _to_z3(node.right, env)
        op = type(node.op)
        if op is ast.Add:
            return left + right
        if op is ast.Sub:
            return left - right
        if op is ast.Mult:
            return left * right
        if op is ast.BitXor:
            return left ^ right
        if op is ast.BitAnd:
            return left & right
        if op is ast.BitOr:
            return left | right
        if op is ast.LShift:
            return left << right
        return z3.LShR(left, right)        # RShift: logical (unsigned MBA)
    if isinstance(node, ast.UnaryOp):
        operand = _to_z3(node.operand, env)
        if isinstance(node.op, ast.Invert):
            return ~operand
        if isinstance(node.op, ast.USub):
            return -operand
        if isinstance(node.op, ast.UAdd):
            return operand
        raise MbaError(f"unsupported unary operator: {type(node.op).__name__}")
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, int):
            raise MbaError("only integer constants are allowed")
        return z3.BitVecVal(node.value, env["__bits__"])
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise MbaError(f"unknown variable: {node.id}")
        return env[node.id]
    raise MbaError(f"unsupported syntax: {type(node).__name__}")


def _parse(expr: str, bits: int, variables: list[str] | None):
    import z3
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise MbaError(f"could not parse expression: {exc}") from exc
    names = sorted(variables) if variables else _collect_names(tree)
    env = {n: z3.BitVec(n, bits) for n in names}
    env["__bits__"] = bits
    return _to_z3(tree, env), names, env


def _signed(v: int, bits: int) -> int:
    v %= 1 << bits
    return v - (1 << bits) if v >> (bits - 1) else v


def _fmt_linear(c0: int, coeffs: dict[str, int], names: list[str], bits: int) -> str:
    terms: list[str] = []
    for n in names:
        c = _signed(coeffs[n], bits)
        if c == 0:
            continue
        if c == 1:
            terms.append(n)
        elif c == -1:
            terms.append(f"-{n}")
        else:
            terms.append(f"{c}*{n}")
    c0s = _signed(c0, bits)
    expr = " + ".join(terms).replace("+ -", "- ")
    if c0s or not terms:
        expr = (f"{expr} + {c0s}".replace("+ -", "- ") if terms else str(c0s))
    return expr or "0"


def simplify_mba(expr: str, *, bits: int = 64, variables: list[str] | None = None) -> dict:
    """Return the proven linear simplification of `expr`, or a z3-normalized fallback.

    Result keys: original, variables, bits, simplified, proved (bool), method, note?.
    `proved` is True only when z3 confirmed equivalence over all `bits`-bit inputs.
    """
    try:
        import z3
    except ImportError as exc:
        raise MbaError("z3 not installed — pip install z3-solver") from exc

    z, names, env = _parse(expr, bits, variables)

    def _eval_at(assignment: dict[str, int]) -> int:
        subs = [(env[n], z3.BitVecVal(assignment.get(n, 0), bits)) for n in names]
        return z3.simplify(z3.substitute(z, *subs)).as_long()

    c0 = _eval_at({})
    coeffs = {n: (_eval_at({n: 1}) - c0) % (1 << bits) for n in names}

    candidate = z3.BitVecVal(c0, bits)
    for n in names:
        candidate = candidate + z3.BitVecVal(coeffs[n], bits) * env[n]

    solver = z3.Solver()
    solver.add(z != candidate)
    proved = solver.check() == z3.unsat

    if proved:
        return {
            "original": expr, "variables": names, "bits": bits,
            "simplified": _fmt_linear(c0, coeffs, names, bits),
            "proved": True, "method": "linear-MBA (z3-verified)",
        }
    return {
        "original": expr, "variables": names, "bits": bits,
        "simplified": str(z3.simplify(z)),
        "proved": False, "method": "z3 normal form",
        "note": "not an arithmetic-linear MBA (e.g. multiplies variables); "
                "showing z3's normalized form, not a proven reduction",
    }
