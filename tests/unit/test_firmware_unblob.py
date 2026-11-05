"""Tests for general firmware extraction (chimera.unpacking.firmware, unblob).

The pure path checks (missing file, unblob-locator) always run. The real carve
builds a gzip'd-tar "firmware" and asserts unblob recursively recovers the marker
file inside — skipped only where unblob isn't installed.
"""
from __future__ import annotations

import subprocess
import tarfile

import pytest

from chimera.unpacking.firmware import extract_firmware, unblob_available, unblob_bin


def test_missing_file_is_reported(tmp_path):
    r = extract_firmware(str(tmp_path / "nope.bin"), out_dir=str(tmp_path / "o"))
    assert r["ok"] is False and "not found" in r["error"]


def test_unblob_locator_agrees_with_availability():
    # If unblob is importable-as-binary, the locator must find it, and v.v.
    assert (unblob_bin() is not None) == unblob_available()


@pytest.mark.skipif(not unblob_available(), reason="unblob not installed")
def test_carves_gzip_tar_firmware(tmp_path):
    # Build a firmware-like blob: a tar (holding a marker file) then gzip it,
    # exactly the squashfs-under-gzip shape unblob is meant to peel.
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "banner").write_text("CHIMERA_FW_MARKER_v1")
    tar_path = tmp_path / "fw.tar"
    with tarfile.open(tar_path, "w") as t:
        t.add(root, arcname=".")
    fw = tmp_path / "firmware.bin"
    subprocess.run(["gzip", "-c", str(tar_path)], stdout=fw.open("wb"), check=True)

    r = extract_firmware(str(fw), out_dir=str(tmp_path / "out"))
    assert r["ok"] is True, r
    assert r["file_count"] >= 1
    assert any("banner" in f["path"] for f in r["files"]), r["files"]
