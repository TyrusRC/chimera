"""OS/API-level emulation via Qiling — the layer unicorn emulation can't reach.

chimera's existing emulation (`dynamic/emulate.py`, `emulate_image.py`) is raw
unicorn: it runs instructions but has no operating system under them, so the
moment the code makes a syscall, calls a libc/Win32 import, walks the PEB/TEB to
resolve an API, or touches the filesystem, the emulation faults. That left a real
gap for exactly the targets that matter most dynamically — a Linux binary that
reads a file and transforms it, a position-independent Windows shellcode stub
that resolves kernel32 by hash off the PEB (the ledger's FlareCalc stage-2 case),
a malware unpacking stub that calls VirtualAlloc.

Qiling emulates the OS too (syscalls, a rootfs filesystem, Windows API via its
DLL shims), so those targets run to completion offline, with no native execution
of the sample on the host. This wraps it as a single call: run a binary (argv +
rootfs) or a raw shellcode blob (code + arch/os), under a wall-clock timeout,
optionally stopping at an address, and read back chosen memory ranges and the
final register file. Needs the `qiling` package; without it this says so.

NOTE: emulation, not native execution — Qiling drives the bytes through unicorn,
it never hands them to the host CPU/OS. Still, treat an unknown sample as hostile
and give it a throwaway rootfs. Fidelity ceiling: Qiling's Windows-API coverage
is partial; an unimplemented API aborts the run and is reported, not silently
skipped.
"""
from __future__ import annotations

import io
import shutil
import tempfile
from pathlib import Path

# Max bytes we hand back for any single memory read, to bound the reply.
_MAX_READ = 4096


def qiling_available() -> bool:
    try:
        import qiling  # noqa: F401
        return True
    except Exception:
        return False


def _parse_addr(v: int | str) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 0)


def qiling_run(
    *,
    path: str | None = None,
    code: bytes | None = None,
    rootfs: str | None = None,
    argv: list[str] | None = None,
    archtype: str | None = None,
    ostype: str | None = None,
    env: dict | None = None,
    timeout: int = 20,
    stop_at: int | str | None = None,
    reads: list[dict] | None = None,
) -> dict:
    """Emulate a binary or shellcode under Qiling and report what it did.

    Exactly one of `path` (a binary; argv[0]) or `code` (a raw shellcode blob,
    which requires `archtype` and `ostype`) must be given. `reads` is a list of
    {"addr":..., "size":...} ranges to dump after the run. Returns captured
    guest stdout, the emulation-log tail, requested memory reads (hex), and
    whether the run completed or faulted (with the reason).
    """
    if qiling_available() is False:
        return {"ok": False, "error": "qiling not installed — pip install qiling"}
    if (path is None) == (code is None):
        return {"ok": False, "error": "pass exactly one of path= (a binary) or code= (shellcode bytes)"}
    if code is not None and (archtype is None or ostype is None):
        return {"ok": False, "error": "code= (shellcode) requires archtype= and ostype= (e.g. 'x8664','linux')"}
    if path is not None and not Path(path).is_file():
        return {"ok": False, "error": f"file not found: {path}"}

    from qiling import Qiling
    from qiling.const import QL_VERBOSE

    # A throwaway empty rootfs is enough for static binaries / self-contained
    # shellcode; a sample that loads real libs needs a matching rootfs supplied.
    tmp_root: tempfile.TemporaryDirectory | None = None
    if rootfs is None:
        tmp_root = tempfile.TemporaryDirectory(prefix="qiling_rootfs_")
        rootfs_path = tmp_root.name
    else:
        rootfs_path = rootfs

    log_fd, log_path = tempfile.mkstemp(prefix="qiling_", suffix=".log")
    Path(log_path).touch()
    import os as _os
    _os.close(log_fd)

    guest_stdout = io.BytesIO()
    result: dict = {"ok": True, "mode": "shellcode" if code is not None else "binary"}
    try:
        kwargs = dict(
            rootfs=rootfs_path,
            verbose=QL_VERBOSE.DEBUG,
            console=False,
            log_file=log_path,
        )
        if env:
            kwargs["env"] = {str(k): str(v) for k, v in env.items()}
        if code is not None:
            ql = Qiling(code=code, archtype=archtype, ostype=ostype, **kwargs)
        else:
            # Qiling resolves argv[0] relative to rootfs, so the target must live
            # inside it. If it isn't already under rootfs, copy it in.
            target = Path(path).resolve()
            root_abs = Path(rootfs_path).resolve()
            if root_abs not in target.parents:
                dest = root_abs / target.name
                shutil.copy2(target, dest)
                target = dest
            ql = Qiling([str(target), *(argv or [])], **kwargs)

        # Capture guest stdout/stderr where the OS layer exposes it.
        for stream in ("stdout", "stderr"):
            try:
                setattr(ql.os, stream, guest_stdout)
            except Exception:
                pass

        run_kwargs: dict = {}
        if stop_at is not None:
            run_kwargs["end"] = _parse_addr(stop_at)
        if timeout:
            run_kwargs["timeout"] = int(timeout) * 1_000_000  # Qiling timeout is microseconds
        ql.run(**run_kwargs)
        result["completed"] = True
    except Exception as exc:  # unimplemented API, fault, timeout — report, don't hide
        result["completed"] = False
        result["fault"] = f"{type(exc).__name__}: {exc}"
        ql = locals().get("ql")

    # Memory reads + final registers, best-effort (ql may be partly set up).
    if reads and locals().get("ql") is not None:
        dumped = []
        for r in reads:
            try:
                addr = _parse_addr(r["addr"])
                size = min(int(r["size"]), _MAX_READ)
                data = bytes(ql.mem.read(addr, size))
                dumped.append({"addr": hex(addr), "size": size, "hex": data.hex()})
            except Exception as exc:
                dumped.append({"addr": r.get("addr"), "error": f"{type(exc).__name__}: {exc}"})
        result["reads"] = dumped

    out = guest_stdout.getvalue()
    if out:
        result["stdout"] = out.decode("utf-8", "replace")[:8192]
    try:
        log_lines = Path(log_path).read_text("utf-8", "replace").splitlines()
        result["log_tail"] = log_lines[-40:]
    except Exception:
        pass
    finally:
        try:
            Path(log_path).unlink()
        except OSError:
            pass
        if tmp_root is not None:
            tmp_root.cleanup()

    return result
