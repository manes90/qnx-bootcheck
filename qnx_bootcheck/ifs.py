"""QNX 8.0 IFS (image filesystem) parser.

Implements the binary format as documented in the QNX SDP 8.0 docs:

- Startup header ("The startup header", Building Embedded Systems):
  https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/ipl/ipl_startup_header.html
  256-byte ``startup_header``: signature 0x00FF7EEB, version, flags1
  (VIRTUAL 0x01, BIGENDIAN 0x02, compression bits 0x1C), header_size,
  machine, startup_vaddr, paddr_bias, image_paddr, ram_paddr, ram_size,
  startup_size, stored_size, imagefs_paddr, imagefs_size, preboot_size.
- Image filesystem ("dumpifs", Utilities Reference):
  https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/d/dumpifs.html
  Layout of a bootable image: startup header (256 bytes) + startup code
  (startup_size bytes total for the startup region) + image filesystem.
  The image filesystem starts with an ``image_header`` (7-byte
  "imagefs" signature), then an image directory of ``image_dirent``
  entries, then file data, then a 4-byte trailer holding a checksum.
- Checksums: the trailer holds the negated sum of all 32-bit words from
  the start of the region (image header / startup header) to the start
  of the trailer, so a valid region sums to zero mod 2**32.
- Boot script (.script) command encoding: see :mod:`qnx_bootcheck.script`.

This is an independent Python implementation written from the public
documentation above. It does not contain or copy QNX source code.

Supported in v0.1.0: uncompressed images and gzip/zlib-compressed
images (stdlib ``gzip``). LZO- and UCL-compressed images are detected
and reported, but decompression needs external libraries that are not
bundled; see :class:`UnsupportedCompression`.
"""

from __future__ import annotations

import gzip
import hashlib
import struct
from dataclasses import dataclass, field

STARTUP_SIGNATURE = 0x00FF7EEB
STARTUP_HEADER_SIZE = 256
IMAGE_SIGNATURE = b"imagefs"

# flags1 bits (startup header)
STARTUP_HDR_FLAGS1_VIRTUAL = 0x01
STARTUP_HDR_FLAGS1_BIGENDIAN = 0x02
STARTUP_HDR_FLAGS1_COMPRESS_MASK = 0x1C
STARTUP_HDR_FLAGS1_COMPRESS_SHIFT = 2
COMPRESS_NONE = 0
COMPRESS_ZLIB = 1
COMPRESS_LZO = 2
COMPRESS_UCL = 3
COMPRESS_NAMES = {0: "none", 1: "zlib/gzip", 2: "lzo", 3: "ucl"}

# image_header flags
IMAGE_FLAGS_BIGENDIAN = 0x01
IMAGE_FLAGS_READONLY = 0x02
IMAGE_FLAGS_INO_BITS = 0x04

# image_dirent mode bits (POSIX S_IFMT)
S_IFMT = 0o170000
S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000
S_IFCHR = 0o020000
S_IFBLK = 0o060000
S_IFIFO = 0o010000
S_IFSOCK = 0o140000
TYPE_NAMES = {
    S_IFREG: "file",
    S_IFDIR: "dir",
    S_IFLNK: "symlink",
    S_IFCHR: "chardev",
    S_IFBLK: "blockdev",
    S_IFIFO: "fifo",
    S_IFSOCK: "socket",
}

# ELF machine types (sys/elf.h) seen in startup headers
MACHINE_NAMES = {62: "x86_64", 183: "aarch64", 40: "arm", 3: "x86"}


class IfsError(Exception):
    """The bytes are not a recognisable QNX IFS image."""


class UnsupportedCompression(IfsError):
    """Image uses a compression this tool cannot decompress (LZO/UCL)."""


def _negated_word_sum(buf: bytes, endian: str) -> int:
    """Return (-sum of 32-bit words) mod 2**32, the QNX trailer rule."""
    fmt = endian + "I"
    total = 0
    usable = len(buf) - (len(buf) % 4)
    for (word,) in struct.iter_unpack(fmt, buf[:usable]):
        total = (total + word) & 0xFFFFFFFF
    return (-total) & 0xFFFFFFFF


def _align4(n: int) -> int:
    return (n + 3) & ~3


@dataclass
class StartupHeader:
    offset: int
    endian: str  # "<" little, ">" big
    version: int
    flags1: int
    flags2: int
    header_size: int
    machine: int
    startup_vaddr: int
    paddr_bias: int
    image_paddr: int
    ram_paddr: int
    ram_size: int
    startup_size: int
    stored_size: int
    imagefs_paddr: int
    imagefs_size: int
    preboot_size: int
    addr_off: int

    @property
    def machine_name(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"unknown({self.machine})")

    @property
    def compression(self) -> int:
        return (self.flags1 & STARTUP_HDR_FLAGS1_COMPRESS_MASK) >> STARTUP_HDR_FLAGS1_COMPRESS_SHIFT

    @property
    def compression_name(self) -> str:
        return COMPRESS_NAMES.get(self.compression, f"unknown({self.compression})")

    @property
    def is_virtual(self) -> bool:
        return bool(self.flags1 & STARTUP_HDR_FLAGS1_VIRTUAL)

    @property
    def is_bigendian(self) -> bool:
        return bool(self.flags1 & STARTUP_HDR_FLAGS1_BIGENDIAN)

    def to_dict(self) -> dict:
        return {
            "offset": self.offset,
            "endian": "big" if self.endian == ">" else "little",
            "version": self.version,
            "flags1": self.flags1,
            "flags2": self.flags2,
            "header_size": self.header_size,
            "machine": self.machine_name,
            "startup_vaddr": hex(self.startup_vaddr),
            "paddr_bias": hex(self.paddr_bias),
            "image_paddr": hex(self.image_paddr),
            "ram_paddr": hex(self.ram_paddr),
            "ram_size": self.ram_size,
            "startup_size": self.startup_size,
            "stored_size": self.stored_size,
            "imagefs_paddr": hex(self.imagefs_paddr),
            "imagefs_size": self.imagefs_size,
            "preboot_size": self.preboot_size,
            "compression": self.compression_name,
            "virtual": self.is_virtual,
        }


@dataclass
class Dirent:
    """One entry of the image directory."""

    path: str
    type: str
    mode: int
    ino: int
    uid: int
    gid: int
    mtime: int
    offset: int | None = None  # file data offset from imagefs start
    size: int | None = None
    target: str | None = None  # symlink target
    dev: int | None = None
    rdev: int | None = None
    md5: str | None = None

    def to_dict(self) -> dict:
        d: dict = {
            "path": self.path,
            "type": self.type,
            "mode": oct(self.mode),
            "ino": self.ino,
            "uid": self.uid,
            "gid": self.gid,
            "mtime": self.mtime,
        }
        if self.offset is not None:
            d["offset"] = self.offset
        if self.size is not None:
            d["size"] = self.size
        if self.target is not None:
            d["target"] = self.target
        if self.md5 is not None:
            d["md5"] = self.md5
        return d


@dataclass
class IfsImage:
    startup: StartupHeader | None
    mountpoint: str
    image_size: int
    dir_offset: int
    hdr_dir_size: int
    boot_ino: list[int]
    script_ino: int
    entries: list[Dirent] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    image_checksum_ok: bool | None = None
    image_checksum_stored: int | None = None
    image_checksum_expected: int | None = None
    startup_checksum_ok: bool | None = None
    startup_checksum_stored: int | None = None
    startup_checksum_expected: int | None = None
    compressed: bool = False

    @property
    def script_entry(self) -> Dirent | None:
        for e in self.entries:
            if e.ino == self.script_ino and e.type == "file":
                return e
        return None

    def file_bytes(self, raw_imagefs: bytes, entry: Dirent) -> bytes:
        if entry.offset is None or entry.size is None:
            raise IfsError(f"entry {entry.path!r} has no file data")
        return raw_imagefs[entry.offset:entry.offset + entry.size]

    def to_dict(self) -> dict:
        return {
            "startup": self.startup.to_dict() if self.startup else None,
            "mountpoint": self.mountpoint,
            "image_size": self.image_size,
            "dir_offset": self.dir_offset,
            "hdr_dir_size": self.hdr_dir_size,
            "boot_ino": self.boot_ino,
            "script_ino": self.script_ino,
            "entries": [e.to_dict() for e in self.entries],
            "warnings": self.warnings,
            "image_checksum_ok": self.image_checksum_ok,
            "startup_checksum_ok": self.startup_checksum_ok,
            "compressed": self.compressed,
        }


def _find_signature(data: bytes, sig: bytes) -> int:
    return data.find(sig)


def _parse_startup_header(data: bytes, off: int) -> StartupHeader:
    """Parse the 256-byte startup header at ``off``; detect endianness."""
    if off + STARTUP_HEADER_SIZE > len(data):
        raise IfsError("startup header is truncated")
    le_sig = struct.unpack_from("<I", data, off)[0]
    be_sig = struct.unpack_from(">I", data, off)[0]
    if le_sig == STARTUP_SIGNATURE:
        endian = "<"
    elif be_sig == STARTUP_SIGNATURE:
        endian = ">"
    else:
        raise IfsError(f"no startup signature at offset {off}")
    # Common prefix is identical in the SDP 7.x and 8.0 layouts
    # (56 bytes), then info[48] + addr_off in 8.0.
    fields = struct.unpack_from(endian + "I H B B H H 9I H H I", data, off)
    (_sig, version, flags1, flags2, header_size, machine,
     startup_vaddr, paddr_bias, image_paddr, ram_paddr, ram_size,
     startup_size, stored_size, imagefs_paddr, imagefs_size,
     preboot_size, zero0, _zero1) = fields
    addr_off = struct.unpack_from(endian + "Q", data, off + 248)[0]
    if header_size != STARTUP_HEADER_SIZE:
        raise IfsError(f"unexpected startup header_size {header_size}")
    if zero0 != 0:
        raise IfsError("startup header zero field is not zero")
    return StartupHeader(
        offset=off, endian=endian, version=version, flags1=flags1,
        flags2=flags2, header_size=header_size, machine=machine,
        startup_vaddr=startup_vaddr, paddr_bias=paddr_bias,
        image_paddr=image_paddr, ram_paddr=ram_paddr, ram_size=ram_size,
        startup_size=startup_size, stored_size=stored_size,
        imagefs_paddr=imagefs_paddr, imagefs_size=imagefs_size,
        preboot_size=preboot_size, addr_off=addr_off,
    )


def _decompress_imagefs(data: bytes, shdr: StartupHeader) -> bytes:
    """Return the uncompressed imagefs bytes for a compressed image."""
    comp = shdr.compression
    if comp == COMPRESS_NONE:
        start = shdr.offset + shdr.startup_size
        end = start + shdr.imagefs_size
        return data[start:end]
    if comp == COMPRESS_ZLIB:
        start = shdr.offset + shdr.startup_size
        end = shdr.offset + shdr.stored_size - 4  # last 4 bytes: trailer
        try:
            return gzip.decompress(data[start:end])
        except Exception as exc:  # noqa: BLE001 - report as format error
            raise IfsError(f"zlib-compressed imagefs failed to decompress: {exc}") from exc
    raise UnsupportedCompression(
        f"image uses {COMPRESS_NAMES[comp]} compression; "
        "qnx-bootcheck 0.1.0 cannot decompress LZO/UCL images "
        "(needs the SDP dumpifs tool or the lzo/ucl libraries)"
    )


def _parse_image_header(buf: bytes, endian: str) -> tuple[dict, int]:
    """Parse image_header at buf[0:]; return (fields, dir_offset)."""
    if len(buf) < 88 or buf[:7] != IMAGE_SIGNATURE:
        raise IfsError("imagefs signature 'imagefs' not found")
    flags = buf[7]
    # Struct layout: sig[7] flags[1] image_size@8, hdr_dir_size@12,
    # dir_offset@16, boot_ino[4]@20..36, script_ino@36, chain_paddr@40,
    # spare[10]@44..84, mountflags@84, mountpoint@88.
    (image_size, hdr_dir_size, dir_offset) = struct.unpack_from(endian + "III", buf, 8)
    boot_ino = list(struct.unpack_from(endian + "IIII", buf, 20))
    (script_ino,) = struct.unpack_from(endian + "I", buf, 36)
    (chain_paddr,) = struct.unpack_from(endian + "I", buf, 40)
    (mountflags,) = struct.unpack_from(endian + "I", buf, 84)
    nul = buf.find(b"\x00", 88)
    if nul == -1:
        raise IfsError("image_header mountpoint is not NUL-terminated")
    mountpoint = buf[88:nul].decode("utf-8", "replace")
    return {
        "flags": flags,
        "image_size": image_size,
        "hdr_dir_size": hdr_dir_size,
        "dir_offset": dir_offset,
        "boot_ino": boot_ino,
        "script_ino": script_ino,
        "chain_paddr": chain_paddr,
        "mountflags": mountflags,
        "mountpoint": mountpoint,
    }, dir_offset


def _parse_dirents(buf: bytes, hdr: dict, endian: str) -> list[Dirent]:
    dir_offset = hdr["dir_offset"]
    hdr_dir_size = hdr["hdr_dir_size"]
    entries: list[Dirent] = []
    pos = dir_offset
    end = hdr_dir_size if hdr_dir_size > dir_offset else len(buf)
    while pos + 24 <= min(end, len(buf)):
        size, extattr = struct.unpack_from(endian + "HH", buf, pos)
        if size == 0:
            break
        if size < 24 or pos + size > len(buf):
            break
        ino, mode, gid, uid, mtime = struct.unpack_from(endian + "IIIII", buf, pos + 4)
        if ino == 0:
            pos += size
            continue
        ftype = mode & S_IFMT
        name = TYPE_NAMES.get(ftype, f"unknown({oct(ftype)})")
        e = Dirent(path="", type=name, mode=mode, ino=ino,
                   uid=uid, gid=gid, mtime=mtime)
        if ftype == S_IFREG:
            off, fsize = struct.unpack_from(endian + "II", buf, pos + 24)
            e.offset, e.size = off, fsize
            e.path = _cstring(buf, pos + 32, pos + size)
        elif ftype == S_IFDIR:
            e.path = _cstring(buf, pos + 24, pos + size)
        elif ftype == S_IFLNK:
            sym_off, sym_size = struct.unpack_from(endian + "HH", buf, pos + 24)
            e.path = _cstring(buf, pos + 28, pos + size)
            # sym_offset counts from the start of the path field (dirent
            # offset 28), per the reference dumpifs display code.
            raw = buf[pos + 28 + sym_off:pos + 28 + sym_off + sym_size]
            e.target = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
        elif ftype in (S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK):
            dev, rdev = struct.unpack_from(endian + "II", buf, pos + 24)
            e.dev, e.rdev = dev, rdev
            e.path = _cstring(buf, pos + 32, pos + size)
        else:
            e.path = _cstring(buf, pos + 24, pos + size)
        entries.append(e)
        pos += size
    return entries


def _cstring(buf: bytes, start: int, limit: int) -> str:
    nul = buf.find(b"\x00", start, limit)
    end = nul if nul != -1 else limit
    return buf[start:end].decode("utf-8", "replace")


def parse(data: bytes) -> tuple[IfsImage, bytes]:
    """Parse a QNX IFS image.

    Returns (image, raw_imagefs_bytes). ``raw_imagefs_bytes`` is the
    (decompressed) imagefs region, used to extract file contents.
    Raises :class:`IfsError` / :class:`UnsupportedCompression`.
    """
    warnings: list[str] = []
    # 1. Prefer the startup header: a bootable image has one, and the
    # 'imagefs' signature also appears inside it, so scanning for the
    # imagefs first would skip the header entirely. Fall back to a bare
    # imagefs (e.g. a secondary IFS with no boot header).
    shdr: StartupHeader | None = None
    spos = -1
    for sig in (struct.pack("<I", STARTUP_SIGNATURE),
                struct.pack(">I", STARTUP_SIGNATURE)):
        off = data.find(sig)
        while off != -1:
            try:
                shdr = _parse_startup_header(data, off)
                spos = off
                break
            except IfsError:
                off = data.find(sig, off + 1)
        if shdr is not None:
            break
    if shdr is not None:
        endian = shdr.endian
        if shdr.startup_size < STARTUP_HEADER_SIZE:
            raise IfsError(f"startup_size {shdr.startup_size} is too small")
        if shdr.stored_size > len(data):
            warnings.append(
                f"stored_size {shdr.stored_size} exceeds file size {len(data)}; "
                "image may be truncated"
            )
        ipos = spos + shdr.startup_size
    else:
        ipos = _find_signature(data, IMAGE_SIGNATURE)
        if ipos == -1:
            raise IfsError(
                "neither a startup header (0x00FF7EEB) nor an 'imagefs' "
                "signature was found; not a QNX IFS image"
            )
        endian = "<"

    # 2. Get the imagefs bytes (decompressing if needed).
    if shdr is not None:
        compressed = shdr.compression != COMPRESS_NONE
        raw = _decompress_imagefs(data, shdr)
    else:
        compressed = False
        raw = data[ipos:]
    if len(raw) < 88:
        raise IfsError("imagefs region is too small for an image_header")

    # 3. Parse image_header + directory.
    hdr, _ = _parse_image_header(raw, endian)
    if hdr["flags"] & IMAGE_FLAGS_BIGENDIAN:
        endian = ">"
        hdr, _ = _parse_image_header(raw, endian)
    entries = _parse_dirents(raw, hdr, endian)
    for e in entries:
        if e.type == "file" and e.offset is not None and e.size is not None:
            if e.offset + e.size > len(raw):
                warnings.append(
                    f"file {e.path!r} claims bytes past the end of the imagefs"
                )
            else:
                e.md5 = hashlib.md5(raw[e.offset:e.offset + e.size]).hexdigest()

    img = IfsImage(
        startup=shdr,
        mountpoint=hdr["mountpoint"],
        image_size=hdr["image_size"],
        dir_offset=hdr["dir_offset"],
        hdr_dir_size=hdr["hdr_dir_size"],
        boot_ino=hdr["boot_ino"],
        script_ino=hdr["script_ino"],
        entries=entries,
        warnings=warnings,
        compressed=compressed,
    )

    # 4. Verify checksums (negated-sum rule; region must sum to zero).
    if hdr["image_size"] >= 4 and hdr["image_size"] <= len(raw):
        stored = struct.unpack_from(endian + "I", raw, hdr["image_size"] - 4)[0]
        img.image_checksum_stored = stored
        img.image_checksum_expected = _negated_word_sum(
            raw[:hdr["image_size"] - 4], endian)
        img.image_checksum_ok = stored == img.image_checksum_expected
        if not img.image_checksum_ok:
            warnings.append("imagefs trailer checksum mismatch")
    if shdr is not None and shdr.startup_size >= 4:
        region = data[shdr.offset:shdr.offset + shdr.startup_size]
        if len(region) >= 4:
            stored = struct.unpack_from(endian + "I", region, len(region) - 4)[0]
            img.startup_checksum_stored = stored
            img.startup_checksum_expected = _negated_word_sum(region[:-4], endian)
            img.startup_checksum_ok = stored == img.startup_checksum_expected
            if not img.startup_checksum_ok:
                warnings.append("startup trailer checksum mismatch")
    if not any(e.path == "proc/boot/.script" or e.ino == hdr["script_ino"]
               for e in entries):
        warnings.append("no .script boot script found in the image")
    return img, raw
