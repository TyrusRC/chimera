"""Generic PE unpacking via unipacker — beyond the UPX-only `upx -d` path.

chimera could detect packers and shell out to `upx -d`, but a sample squeezed by
any other runtime packer (ASPack, FSG, MEW, MPRESS, PEtite, PECompact, YODA, …)
stayed packed: the real code only materialises in memory after the stub runs, so
static tools see a tiny stub and a blob. unipacker runs the unpacking stub under
unicorn emulation, follows it to the original entry point, and dumps a rebuilt,
statically-analysable PE — the automatic equivalent of the manual "run to OEP in
a debugger and dump" recipe, with no native execution of the sample.

This wraps unipacker's non-interactive engine: detect the packer, emulate to OEP,
write the reconstructed PE, and report the detected packer and the dump path.
Scope ceiling: unipacker targets 32-bit x86 PE; a 64-bit or non-PE input is
rejected up front. Needs the `unipacker` package; without it this says so.
"""
from __future__ import annotations

import contextlib
import io
import threading
from pathlib import Path


def unipacker_available() -> bool:
    try:
        import unipacker  # noqa: F401
        return True
    except Exception:
        return False


def _is_pe32(path: Path) -> tuple[bool, str]:
    """Cheap gate: PE with a 32-bit (0x14c) machine in the COFF header."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return False, str(exc)
    if data[:2] != b"MZ":
        return False, "not a PE (no MZ header)"
    if len(data) < 0x40:
        return False, "truncated PE"
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return False, "not a PE (no PE signature)"
    machine = int.from_bytes(data[pe_off + 4 : pe_off + 6], "little")
    if machine != 0x14C:
        return False, f"not 32-bit x86 PE (machine=0x{machine:04x}); unipacker is 32-bit only"
    return True, "ok"


def auto_unpack(path: str, out_path: str | None = None, *, timeout: int = 120) -> dict:
    """Emulate a packed 32-bit PE to its OEP and dump a rebuilt PE.

    Returns the detected packer name, the output path (if a dump was produced),
    and whether the original entry point was reached within the timeout.
    """
    if unipacker_available() is False:
        return {"ok": False, "error": "unipacker not installed — pip install unipacker"}

    src = Path(path)
    if not src.is_file():
        return {"ok": False, "error": f"file not found: {path}"}

    ok, why = _is_pe32(src)
    if not ok:
        return {"ok": False, "error": why}

    out = Path(out_path) if out_path else src.with_name(src.stem + "_unpacked.exe")

    from unipacker.core import Sample, SimpleClient, UnpackerEngine

    noise = io.StringIO()
    try:
        with contextlib.redirect_stdout(noise), contextlib.redirect_stderr(noise):
            sample = Sample(str(src))
            packer = getattr(getattr(sample, "unpacker", None), "name", "unknown")
            event = threading.Event()
            client = SimpleClient(event)
            engine = UnpackerEngine(sample, str(out))
            engine.register_client(client)

            worker = threading.Thread(target=engine.emu, daemon=True)
            worker.start()
            reached_oep = event.wait(timeout)
            try:
                engine.stop()
            except Exception:
                pass
            worker.join(timeout=5)
    except Exception as exc:
        return {"ok": False, "error": f"unipacker failed: {type(exc).__name__}: {exc}",
                "log_tail": noise.getvalue().splitlines()[-10:]}

    dumped = out.exists() and out.stat().st_size > 0
    return {
        "ok": dumped,
        "packer": packer,
        "reached_oep": bool(reached_oep),
        "out_path": str(out) if dumped else None,
        "out_size": out.stat().st_size if dumped else 0,
        "error": None if dumped else "emulation produced no dump (timed out before OEP, or unsupported stub)",
        "log_tail": noise.getvalue().splitlines()[-10:],
    }
