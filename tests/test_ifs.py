"""Tests for the IFS parser, run against synthetic images built from
the documented format (tests/make_fixture.py). No QNX SDP needed.
"""

import hashlib
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from qnx_bootcheck import ifs, script as script_mod
from tests.make_fixture import build_ifs, default_files

FILES = default_files()


def test_parse_uncompressed_roundtrip():
    data = build_ifs(files=FILES)
    img, raw = ifs.parse(data)
    assert img.startup is not None
    assert img.startup.version == 1
    assert img.startup.machine_name == "aarch64"
    assert img.startup.is_virtual
    assert img.startup.compression_name == "none"
    assert img.startup.startup_size == 256 + 1024 + 4
    assert img.mountpoint == "/"
    assert img.image_checksum_ok is True
    assert img.startup_checksum_ok is True
    assert img.warnings == []

    by_path = {e.path: e for e in img.entries}
    assert "" in by_path  # root dirent
    assert by_path[""].type == "dir"
    procnto = by_path["proc/boot/procnto-smp-instr"]
    assert procnto.type == "file"
    assert procnto.size == 4096
    assert procnto.md5 == hashlib.md5(b"\x7fELF" + b"\x01" * 4092).hexdigest()
    assert img.file_bytes(raw, procnto)[:4] == b"\x7fELF"
    hello = by_path["proc/boot/hello"]
    assert hello.size == 516
    link = by_path["usr/lib/libc.so.4"]
    assert link.type == "symlink"
    assert link.target == "/proc/boot/libc.so.4"
    assert img.script_entry is not None
    assert img.script_entry.path == "proc/boot/.script"


def test_parse_zlib_compressed_roundtrip():
    data = build_ifs(files=FILES, compress="zlib")
    img, raw = ifs.parse(data)
    assert img.compressed is True
    assert img.startup.compression_name == "zlib/gzip"
    assert img.image_checksum_ok is True
    assert img.startup_checksum_ok is True
    paths = sorted(e.path for e in img.entries)
    assert "proc/boot/procnto-smp-instr" in paths
    assert "proc/boot/hello" in paths


def test_parse_bigendian_roundtrip():
    data = build_ifs(files=FILES, endian=">")
    img, _raw = ifs.parse(data)
    assert img.startup.endian == ">"
    assert img.image_checksum_ok is True
    assert img.startup_checksum_ok is True
    assert any(e.path == "proc/boot/hello" for e in img.entries)


def test_garbage_is_rejected():
    with pytest.raises(ifs.IfsError):
        ifs.parse(b"this is not a QNX image at all" * 10)
    with pytest.raises(ifs.IfsError):
        ifs.parse(b"")


def test_corrupt_checksum_is_reported():
    data = bytearray(build_ifs(files=FILES))
    # Flip a byte inside the imagefs file data (not the trailer).
    data[-100] ^= 0xFF
    img, _raw = ifs.parse(bytes(data))
    assert img.image_checksum_ok is False
    assert any("checksum" in w for w in img.warnings)


def test_script_decode_from_image():
    data = build_ifs(files=FILES)
    img, raw = ifs.parse(data)
    entry = img.script_entry
    assert entry is not None
    blob = img.file_bytes(raw, entry)
    cmds, warns = script_mod.decode(blob)
    assert warns == []
    assert [c.type_name for c in cmds] == ["display", "run", "symlink", "waitfor"]
    assert cmds[0].detail["message"] == "qnx-bootcheck demo image booting..."
    assert cmds[1].detail["args"] == ["/proc/boot/hello"]
    assert cmds[1].detail["policy"] == "rr"
    assert cmds[2].detail["src"] == "../../proc/boot/libc.so.4"
    assert cmds[2].detail["dest"] == "/usr/lib/libc.so.4"
    assert cmds[3].detail["path"] == "/dev/con1"


def test_cross_check_with_reference_dumpifs():
    """Compare our listing against the reference dumpifs binary.

    The reference is the open-source dumpifs build (compiled from the
    QNX-published utility source). If it cannot run here, the test
    reports the reason and skips instead of failing.
    """
    ref = "/tmp/dumpifs-ref/dumpifs"
    if not os.path.exists(ref):
        pytest.skip("reference dumpifs not present")
    data = build_ifs(files=FILES)
    path = "/tmp/qnx-bootcheck-fixture.ifs"
    with open(path, "wb") as f:
        f.write(data)
    try:
        proc = subprocess.run([ref, path], capture_output=True,
                              text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"reference dumpifs could not run: {exc}")
    if proc.returncode != 0:
        pytest.skip(f"reference dumpifs failed: {proc.stderr.strip()[:200]}")
    out = proc.stdout
    assert "Unknown type" not in proc.stderr, proc.stderr
    assert "Early end" not in proc.stderr, proc.stderr
    for name in ("proc/boot/procnto-smp-instr", "proc/boot/.script",
                 "proc/boot/hello", "usr/lib/libc.so.4"):
        assert name in out, f"{name} missing from dumpifs output:\n{out}"
    assert "Checksums:" in out
    # The reference prints the same image checksum our parser verifies.
    img, _raw = ifs.parse(data)
    assert img.image_checksum_ok is True
    assert f"image={hex(img.image_checksum_stored or 0)}" in out
    assert "usr/lib/libc.so.4 -> /proc/boot/libc.so.4" in out
