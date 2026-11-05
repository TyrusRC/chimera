"""chimera crack-prng — recover an LCG from its outputs and predict the next."""

from __future__ import annotations

import json as _json

import click

from chimera.cli._root import main


@main.command("crack-prng")
@click.argument("outputs", nargs=-1, required=True)
@click.option("-m", "--modulus", default=None, type=int, help="Known modulus m (e.g. 2147483648).")
@click.option("-a", "--multiplier", default=None, type=int, help="Known multiplier a, if any.")
@click.option("-c", "--increment", default=None, type=int, help="Known increment c, if any.")
@click.option("--json", "as_json", is_flag=True, help="Emit the full result as JSON.")
def crack_prng(outputs: tuple[str, ...], modulus: int | None, multiplier: int | None,
               increment: int | None, as_json: bool):
    """Recover a linear-congruential generator from consecutive full OUTPUTS.

    Pass >= 4 consecutive integer outputs (>= 6 to also recover the modulus),
    e.g. `chimera crack-prng 1 1103527591 377401600 662824084 ...`. Fails if the
    recovered a/c/m do not reproduce the whole sequence.
    """
    from chimera.prng import PrngError, crack_lcg

    try:
        vals = [int(x, 0) for x in outputs]
    except ValueError as exc:
        raise click.ClickException(f"outputs must be integers: {exc}")
    try:
        r = crack_lcg(vals, modulus=modulus, multiplier=multiplier, increment=increment)
    except PrngError as exc:
        raise click.ClickException(str(exc))

    if as_json:
        click.echo(_json.dumps(r, indent=2))
        return
    click.echo("[crack-prng] recovered LCG x_{n+1} = (a*x_n + c) mod m")
    click.echo(f"  a (multiplier): {r['multiplier']}")
    click.echo(f"  c (increment):  {r['increment']}")
    click.echo(f"  m (modulus):    {r['modulus']}")
    click.echo(f"  next output:    {r['next']}")
