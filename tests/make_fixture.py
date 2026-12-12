"""Build synthetic QNX IFS images for tests.

This builds images *from* the documented format (startup header +
imagefs), so the parser is exercised end-to-end without needing the
QNX SDP. The builder is deliberately independent of ``qnx_bootcheck``:
it only shares the format constants from the public docs.

The images are also cross-checked against the reference ``dumpifs``
binary (open-source build) when it is available — see
``tests/test_ifs.py::test_cross_check_with_reference_dumpifs``.
"""

from __future__ import annotations

import gzip
import hashlib
import struct

STARTUP_SIGNATURE = 0x00FF7EEB
S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _negated_word_sum(buf: bytes, endian: str) -> int:
    total = 0
    usable = len(buf) - (len(buf) % 4)
    for (word,) in struct.iter_unpack(endian + "I", buf[:usable]):
        total = (total + word) & 0xFFFFFFFF
    return (-total) & 0xFFFFFFFF


def encode_script(commands: list[dict]) -> bytes:
    """Encode a list of script commands into a .script blob.

    Each command dict: {"type": "run"|"waitfor"|"display"|"symlink",
    ...}. Mirrors the script_cmd layout from the QNX docs.
    """
    out = bytearray()
    for cmd in commands:
        if cmd["type"] == "run":
            args = [a.encode() + b"\x00" for a in cmd.get("args", [])]
            env = [e.encode() + b"\x00" for e in cmd.get("env", [])]
            body = bytes([
                cmd.get("cpu", 0),
                cmd.get("flags", 0),
                0, 0,  # extsched
                {"nochange": 0, "fifo": 1, "rr": 2, "other": 3}[cmd.get("policy", "rr")],
                cmd.get("priority", 10),
                len(args), len(env),
            ]) + b"".join(args + env)
            ctype = 0
        elif cmd["type"] in ("waitfor", "reopen"):
            ctype = 1 if cmd["type"] == "waitfor" else 2
            checks = cmd.get("checks", 100)
            body = bytes([checks & 0xFF, (checks >> 8) & 0xFF]) + cmd["path"].encode() + b"\x00"
        elif cmd["type"] == "display":
            ctype = 3
            body = cmd["message"].encode() + b"\x00"
        elif cmd["type"] == "symlink":
            ctype = 4
            body = cmd["src"].encode() + b"\x00" + cmd["dest"].encode() + b"\x00"
        else:  # pragma: no cover - test input guard
            raise ValueError(cmd["type"])
        size = _align4(4 + len(body))
        body = body + b"\x00" * (size - 4 - len(body))
        out += bytes([size & 0xFF, (size >> 8) & 0xFF, ctype, 0]) + body
    return bytes(out)


def build_ifs(*, endian: str = "<", compress: str = "none",
              files: list[dict] | None = None) -> bytes:
    """Build a minimal valid IFS image.

    ``files``: list of dicts with keys path, data (bytes), mode
    (default file), target (symlink target), mtime. The .script file is
    marked by passing ``script=True`` on its entry.
    """
    files = files if files is not None else []
    # ---- imagefs ------------------------------------------------------
    mountpoint = b"/\x00"
    header_len = _align4(88 + len(mountpoint))
    # Assign inodes: 1 = root dirent, then entries in order.
    # Root dirent (empty path, directory) — dumpifs prints "Root-dirent".
    dirents = bytearray()
    dirents += _dirent(endian, ino=1, mode=S_IFDIR | 0o755, path=b"")
    ino = 2
    script_ino = 0
    boot_ino = 0
    dirent_spans: list[tuple[int, int, dict]] = []  # (start, len, file)
    for f in files:
        mode = f.get("mode", S_IFREG | 0o644)
        ftype = mode & 0o170000
        start = len(dirents)
        if ftype == S_IFDIR:
            d = _dirent(endian, ino=ino, mode=mode, path=f["path"].encode())
        elif ftype == S_IFLNK:
            d = _dirent(endian, ino=ino, mode=mode,
                        path=f["path"].encode(), target=f["target"].encode())
        else:
            d = _dirent(endian, ino=ino, mode=mode,
                        path=f["path"].encode(), offset=0, size=len(f["data"]))
        dirents += d
        dirent_spans.append((start, len(d), f))
        if f.get("script"):
            script_ino = ino
        if "procnto" in f["path"]:
            boot_ino = ino
        ino += 1
    dir_size = len(dirents)
    dir_offset = header_len
    # A zero-size dirent terminates the directory (the reference dumpifs
    # walk stops on it); it is not counted in hdr_dir_size. File data
    # goes after the directory + terminator, 4-byte aligned.
    terminator = 4
    data_start = _align4(dir_offset + dir_size + terminator)
    imagefs = bytearray()
    # image_header
    image_size_placeholder = 0
    hdr = bytearray()
    hdr += b"imagefs" + bytes([0])  # signature + flags
    hdr += struct.pack(endian + "III", image_size_placeholder,
                       dir_offset + dir_size, dir_offset)
    hdr += struct.pack(endian + "IIII", boot_ino, 0, 0, 0)
    hdr += struct.pack(endian + "I", script_ino)
    hdr += struct.pack(endian + "I", 0)  # chain_paddr
    hdr += struct.pack(endian + "I" * 10, *([0] * 10))  # spare
    hdr += struct.pack(endian + "I", 0)  # mountflags
    hdr += mountpoint
    hdr += b"\x00" * (header_len - len(hdr))
    imagefs += hdr
    imagefs += dirents
    imagefs += b"\x00" * terminator  # zero-size terminating dirent
    imagefs += b"\x00" * (data_start - len(imagefs))
    # Patch file offsets and append data.
    for (start, _dlen, f) in dirent_spans:
        if (f.get("mode", S_IFREG | 0o644) & 0o170000) != S_IFREG:
            continue
        off = len(imagefs)
        # offset field lives at dirent start + 24 within the imagefs copy
        struct.pack_into(endian + "I", imagefs, dir_offset + start + 24, off)
        imagefs += f["data"]
        imagefs += b"\x00" * (_align4(len(imagefs)) - len(imagefs))
    # Trailer: negated word-sum over everything before it. Patch the
    # image_size header field FIRST: it is inside the checksummed region.
    image_size = len(imagefs) + 4
    struct.pack_into(endian + "I", imagefs, 8, image_size)  # image_size field
    trailer_pos = len(imagefs)
    imagefs += b"\x00\x00\x00\x00"
    cksum = _negated_word_sum(bytes(imagefs[:trailer_pos]), endian)
    struct.pack_into(endian + "I", imagefs, trailer_pos, cksum)
    assert len(imagefs) == image_size

    # ---- startup region ------------------------------------------------
    # Offsets in the 256-byte header: signature@0, version@4, flags1@6,
    # flags2@7, header_size@8, machine@10, startup_vaddr@12, paddr_bias@16,
    # image_paddr@20, ram_paddr@24, ram_size@28, startup_size@32,
    # stored_size@36, imagefs_paddr@40, imagefs_size@44, preboot_size@48,
    # zero0@50, zero[1]@52, info[48]@56..248, addr_off@248.
    startup_code = bytearray(b"\xAA" * 1024)  # fake startup code
    startup_size = 256 + len(startup_code) + 4  # +4 trailer
    stored_size = startup_size + image_size
    startup = bytearray()
    startup += struct.pack(endian + "I H B B H H", STARTUP_SIGNATURE, 1,
                           0x01, 0, 256, 183)  # VIRTUAL, aarch64
    startup += struct.pack(
        endian + "9I",
        0x40200100,                # startup_vaddr
        0,                         # paddr_bias
        0x40200000,                # image_paddr
        0x40200000,                # ram_paddr
        stored_size,               # ram_size
        startup_size,              # startup_size
        stored_size,               # stored_size
        0x40200000 + startup_size,  # imagefs_paddr
        image_size,                # imagefs_size
    )
    startup += struct.pack(endian + "H H I", 0, 0, 0)  # preboot, zero0, zero[1]
    startup += struct.pack(endian + "48I", *([0] * 48))  # info
    startup += struct.pack(endian + "Q", 0)  # addr_off
    assert len(startup) == 256, len(startup)
    startup += startup_code
    startup += b"\x00\x00\x00\x00"  # startup trailer placeholder
    cksum = _negated_word_sum(bytes(startup[:-4]), endian)
    struct.pack_into(endian + "I", startup, len(startup) - 4, cksum)
    assert len(startup) == startup_size

    if compress == "none":
        return bytes(startup) + bytes(imagefs)
    if compress == "zlib":
        comp = gzip.compress(bytes(imagefs))
        out = bytearray(startup)
        # flags1: VIRTUAL | COMPRESS_ZLIB (offset 6)
        out[6] = 0x01 | (1 << 2)
        # stored_size for compressed: startup + compressed + trailer(4)
        struct.pack_into(endian + "I", out, 36,
                         startup_size + len(comp) + 4)
        # Patching the header invalidated the startup trailer: recompute.
        new_cksum = _negated_word_sum(bytes(out[:-4]), endian)
        struct.pack_into(endian + "I", out, len(out) - 4, new_cksum)
        out += comp
        out += struct.pack(endian + "I", cksum)  # file trailer (unchecked)
        return bytes(out)
    raise ValueError(compress)


def _dirent(endian: str, *, ino: int, mode: int, path: bytes,
            offset: int = 0, size: int = 0, target: bytes | None = None) -> bytes:
    ftype = mode & 0o170000
    if ftype == S_IFREG:
        body = struct.pack(endian + "II", offset, size) + path + b"\x00"
    elif ftype == S_IFLNK:
        assert target is not None
        # sym_offset counts from the start of the path field (dirent
        # offset 28), per the reference dumpifs display code.
        path_blob = path + b"\x00"
        sym_off = len(path_blob)
        body = struct.pack(endian + "HH", sym_off, len(target)) + path_blob + target
    elif ftype == S_IFDIR:
        body = path + b"\x00"
    else:  # pragma: no cover
        body = path + b"\x00"
    total = _align4(24 + len(body))
    attr = struct.pack(endian + "HHIIIII", total, 0, ino, mode, 0, 0, 0)
    return attr + body + b"\x00" * (total - 24 - len(body))


def default_files() -> list[dict]:
    script = encode_script([
        {"type": "display", "message": "qnx-bootcheck demo image booting..."},
        {"type": "run", "args": ["/proc/boot/hello"], "policy": "rr", "priority": 10},
        {"type": "symlink", "src": "../../proc/boot/libc.so.4",
         "dest": "/usr/lib/libc.so.4"},
        {"type": "waitfor", "path": "/dev/con1", "checks": 100},
    ])
    return [
        {"path": "proc/boot", "mode": S_IFDIR | 0o755},
        {"path": "proc/boot/procnto-smp-instr",
         "data": b"\x7fELF" + b"\x01" * 4092},
        {"path": "proc/boot/.script", "data": script, "script": True},
        {"path": "proc/boot/hello", "data": b"\x7fELF" + b"\x02" * 512},
        {"path": "usr/lib/libc.so.4", "mode": S_IFLNK | 0o777,
         "target": "/proc/boot/libc.so.4"},
    ]
