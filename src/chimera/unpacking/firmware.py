"""General firmware extraction via unblob — the non-UEFI counterpart to uefi.py.

chimera's only firmware path was `uefi.py` (UEFI/BIOS volumes). A router / IoT
/ embedded-Linux firmware image — the common case: a vendor blob wrapping a
bootloader + a squashfs/jffs2/ubi/cramfs root filesystem, often with gzip/lzma/
xz/lz4 compression and a proprietary header — had no extraction path at all, so
`analyze` mis-sniffed it and aborted. unblob recognises ~100 container/filesystem/
compression formats and recursively carves them, which is exactly what's needed to
get from "a 16 MB .bin" to "the busybox/httpd/web-root I actually want to read".

This wraps the supported `unblob` CLI (its Python `ExtractionConfig` API is heavy
to assemble and changes between releases; the CLI is the stable surface and also
orchestrates the external extractors — 7z, unar, sasquatch, … — unblob shells out
to). We run `unblob -e <out> <file>`, then walk the extraction tree and summarise
the recovered files by type, so the caller can hand the interesting ones straight
to analyze/decompile. Needs unblob on PATH (installed with chimera); without it
this returns a clear "not available".
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

# unblob's recursive output dirs are suffixed with this.
_EXTRACT_SUFFIX = "_extract"
# Cap how many files we enumerate back — a firmware can extract to thousands.
_MAX_LISTED = 400


def unblob_bin() -> str | None:
    """Locate the unblob executable: PATH first, then this interpreter's venv."""
    found = shutil.which("unblob")
    if found:
        return found
    candidate = Path(sys.executable).with_name("unblob")
    return str(candidate) if candidate.exists() else None


def unblob_available() -> bool:
    return unblob_bin() is not None


def _classify(path: Path) -> str:
    """Best-effort one-word type via `file`, falling back to the extension."""
    try:
        out = subprocess.run(
            ["file", "-b", str(path)], capture_output=True, text=True, timeout=10
        ).stdout.strip()
        return out.split(",")[0][:60] if out else (path.suffix or "data")
    except Exception:
        return path.suffix or "data"


def _deepen_ubi(extract_root: Path, ubi_files: list[dict]) -> bool:
    """Try to extract UBI/UBIFS images that unblob left behind.

    Chain: ubireader_extract_images → binwalk -e on each extracted UBIFS volume.
    Returns True if any new files were recovered.
    """
    import logging
    log = logging.getLogger(__name__)
    before = sum(1 for _ in extract_root.rglob("*") if _.is_file())

    for entry in ubi_files:
        ubi_path = extract_root / entry["path"]
        if not ubi_path.is_file():
            continue

        out_dir = ubi_path.with_suffix(".ubi_extracted")
        out_dir.mkdir(parents=True, exist_ok=True)

        if entry["path"].endswith(".ubi"):
            ubi_images_bin = shutil.which("ubireader_extract_images")
            if ubi_images_bin:
                try:
                    subprocess.run(
                        [ubi_images_bin, "-o", str(out_dir), str(ubi_path)],
                        capture_output=True, text=True, timeout=120,
                    )
                except Exception as exc:
                    log.debug("ubireader_extract_images failed: %s", exc)
                    continue
                for ubifs in out_dir.rglob("*.ubifs"):
                    _extract_ubifs_with_binwalk(ubifs)
            else:
                _extract_ubifs_with_binwalk(ubi_path)
        elif entry["path"].endswith(".ubifs"):
            _extract_ubifs_with_binwalk(ubi_path)

    after = sum(1 for _ in extract_root.rglob("*") if _.is_file())
    if after > before:
        log.info("UBI deepening recovered %d additional files", after - before)
        return True
    return False


def _extract_ubifs_with_binwalk(ubifs_path: Path) -> None:
    """Extract a UBIFS image using binwalk -e (squashfs, cramfs, etc.)."""
    binwalk_bin = shutil.which("binwalk")
    if not binwalk_bin:
        return
    try:
        subprocess.run(
            [binwalk_bin, "-e", "--directory", str(ubifs_path.parent), str(ubifs_path)],
            capture_output=True, text=True, timeout=300,
        )
    except Exception:
        pass


def extract_firmware(
    path: str, out_dir: str | None = None, *, timeout: int = 600
) -> dict:
    """Recursively carve a firmware image with unblob and summarise the result.

    Returns a dict with the extraction root, a count of recovered files, and a
    truncated listing (path relative to the root, size, `file`-type) biased
    toward filesystem roots and executables — the parts worth analysing.
    """
    src = Path(path)
    if not src.is_file():
        return {"ok": False, "error": f"file not found: {path}"}

    binp = unblob_bin()
    if binp is None:
        return {"ok": False, "error": "unblob not installed — pip install unblob"}

    extract_root = Path(out_dir) if out_dir else src.with_name(src.name + _EXTRACT_SUFFIX)
    extract_root.mkdir(parents=True, exist_ok=True)

    try:
        proc = subprocess.run(
            [binp, "--extract-dir", str(extract_root), str(src)],
            capture_output=True,
            text=True,
            timeout=timeout,
            # unblob writes unblob.log into the CWD; run it from the output dir so
            # it never litters the caller's working tree (e.g. the repo root).
            cwd=str(extract_root),
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"unblob timed out after {timeout}s", "extract_root": str(extract_root)}

    files: list[dict] = []
    total = 0
    for f in sorted(extract_root.rglob("*")):
        if not f.is_file():
            continue
        total += 1
        if len(files) < _MAX_LISTED:
            try:
                size = f.stat().st_size
            except OSError:
                size = -1
            files.append(
                {"path": str(f.relative_to(extract_root)), "size": size, "type": _classify(f)}
            )

    # If unblob left UBI/UBIFS images unextracted (ubi_reader wasn't installed
    # at the time), try to deepen: ubi_reader → binwalk as a fallback chain.
    ubi_files = [f for f in files if f["path"].endswith((".ubi", ".ubifs"))]
    squashfs_found = any("squashfs-root" in f["path"] for f in files)
    if ubi_files and not squashfs_found:
        deepened = _deepen_ubi(extract_root, ubi_files)
        if deepened:
            files.clear()
            total = 0
            for f in sorted(extract_root.rglob("*")):
                if not f.is_file():
                    continue
                total += 1
                if len(files) < _MAX_LISTED:
                    try:
                        size = f.stat().st_size
                    except OSError:
                        size = -1
                    files.append(
                        {"path": str(f.relative_to(extract_root)), "size": size,
                         "type": _classify(f)}
                    )

    if total == 0:
        msg = (proc.stderr or proc.stdout or "").strip().splitlines()
        return {
            "ok": False,
            "error": "unblob extracted no files (not a recognised firmware/container?)",
            "extract_root": str(extract_root),
            "unblob_tail": msg[-5:],
        }

    key_bins = _find_key_binaries(extract_root)

    return {
        "ok": True,
        "extract_root": str(extract_root),
        "file_count": total,
        "truncated": total > len(files),
        "key_binaries": key_bins,
        "files": files,
    }


def _find_key_binaries(root: Path) -> list[dict]:
    """Surface the most security-relevant ELF binaries in an extracted firmware.

    Looks for web servers, CGI handlers, network daemons — the primary attack
    surface on a router/IoT device.
    """
    _INTERESTING = {
        "httpd", "lighttpd", "uhttpd", "mini_httpd", "goahead", "boa",
        "net-cgi", "setup.cgi", "rc", "ssk",
        "upnpd", "miniupnpd", "smbd", "nmbd", "ftpd", "telnetd",
        "dnsmasq", "dnrd", "pppd", "openvpn", "dropbear", "sshd",
        "soap_agent", "soap_servd", "cfmd", "consoled",
    }
    results = []
    for f in root.rglob("*"):
        if not f.is_file():
            continue
        name_lower = f.name.lower()
        in_bin_dir = any(p in f.parts for p in ("bin", "sbin", "usr", "cgi-bin"))
        is_interesting = name_lower in _INTERESTING or name_lower.endswith(".cgi")
        try:
            head = f.read_bytes()[:4]
        except OSError:
            continue
        is_elf = head == b"\x7fELF"
        if is_elf and (is_interesting or in_bin_dir):
            try:
                size = f.stat().st_size
            except OSError:
                size = -1
            priority = 0 if is_interesting else 1
            results.append({
                "path": str(f),
                "name": f.name,
                "size": size,
                "priority": priority,
            })
    results.sort(key=lambda x: (x["priority"], -x["size"]))
    for r in results:
        del r["priority"]
    return results[:30]
