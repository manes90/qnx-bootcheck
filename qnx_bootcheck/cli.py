"""Command-line interface for qnx-bootcheck.

Subcommands:
  inspect <image.ifs>   list the contents of a QNX IFS boot image
  lint <file.build>      check a mkifs buildfile for common mistakes
  script <file>          decode a .script boot-script blob
  init <directory>       scaffold a minimal QNX 8.0 QEMU project
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, buildfile, ifs, scaffold, script as script_mod


def _fail(msg: str) -> int:
    print(f"qnx-bootcheck: error: {msg}", file=sys.stderr)
    return 1


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        data = open(args.image, "rb").read()
    except OSError as exc:
        return _fail(f"cannot read {args.image}: {exc}")
    try:
        img, raw = ifs.parse(data)
    except ifs.UnsupportedCompression as exc:
        return _fail(str(exc))
    except ifs.IfsError as exc:
        return _fail(str(exc))
    if args.json:
        print(json.dumps(img.to_dict(), indent=2))
        return 0
    sh = img.startup
    if sh is not None:
        print(f"Startup header at {sh.offset}: version {sh.version}, "
              f"{sh.machine_name}, {'virtual' if sh.is_virtual else 'physical'}, "
              f"compression={sh.compression_name}")
        print(f"  startup_size={sh.startup_size} stored_size={sh.stored_size} "
              f"imagefs_size={sh.imagefs_size} ram_size={sh.ram_size}")
        print(f"  image_paddr={hex(sh.image_paddr)} ram_paddr={hex(sh.ram_paddr)}")
        ok = img.startup_checksum_ok
        print(f"  startup checksum: {'OK' if ok else 'MISMATCH'}")
    print(f"Image filesystem: mountpoint={img.mountpoint} "
          f"image_size={img.image_size} entries={len(img.entries)}"
          f"{' (decompressed from ' + (sh.compression_name if sh else '?') + ')' if img.compressed else ''}")
    print(f"  image checksum: {'OK' if img.image_checksum_ok else 'MISMATCH'}")
    print(f"  {'Offset':>10} {'Size':>10}  Name")
    for e in img.entries:
        off = f"{e.offset:#x}" if e.offset is not None else "-"
        size = f"{e.size}" if e.size is not None else "-"
        extra = f" -> {e.target}" if e.target else ""
        print(f"  {off:>10} {size:>10}  {e.path}{extra}")
    if args.md5:
        for e in img.entries:
            if e.md5:
                print(f"  md5 {e.md5}  {e.path}")
    if args.script:
        entry = img.script_entry or next(
            (e for e in img.entries if e.path.endswith(".script")), None)
        if entry is None:
            print("  no .script entry found")
        else:
            blob = img.file_bytes(raw, entry)
            cmds, warns = script_mod.decode(blob)
            print(f"  boot script ({entry.path}, {len(blob)} bytes):")
            for c in cmds:
                print(f"    - {c.describe()}")
            for w in warns:
                print(f"    ! {w}")
    for w in img.warnings:
        print(f"  warning: {w}")
    return 0 if img.image_checksum_ok is not False else 1


def cmd_lint(args: argparse.Namespace) -> int:
    try:
        text = open(args.buildfile, encoding="utf-8").read()
    except OSError as exc:
        return _fail(f"cannot read {args.buildfile}: {exc}")
    bf = buildfile.parse(text)
    if args.json:
        print(json.dumps(bf.to_dict(), indent=2))
    else:
        print(f"virtual: {bf.virtual_arch or '-'} ({bf.virtual_layout or '-'})  "
              f"image: {bf.image_address or '-'}  "
              f"files: {len(bf.file_entries)}  script: {'yes' if bf.has_script else 'no'}")
        for f in bf.findings:
            print(f"  {f.severity.upper()} {f.code}: {f.message}"
                  + (f" (line {f.line})" if f.line else ""))
        if not bf.findings:
            print("  no problems found")
    return 1 if bf.errors else 0


def cmd_script(args: argparse.Namespace) -> int:
    try:
        data = open(args.file, "rb").read()
    except OSError as exc:
        return _fail(f"cannot read {args.file}: {exc}")
    cmds, warns = script_mod.decode(data)
    for c in cmds:
        print(f"- {c.describe()}")
    for w in warns:
        print(f"! {w}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    written = scaffold.generate(args.directory, args.name)
    for p in written:
        print(f"wrote {p}")
    print("Note: templates follow the public QNX SDP 8.0 docs; compile with "
          "qcc and boot under QEMU once SDP 8.0 is installed (see README).")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="qnx-bootcheck",
        description="Inspect QNX 8.0 IFS boot images and lint mkifs buildfiles.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("inspect", help="list contents of a QNX IFS image")
    pi.add_argument("image")
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--md5", action="store_true", help="show MD5 per file")
    pi.add_argument("--script", action="store_true",
                    help="also decode the .script boot script")
    pi.set_defaults(func=cmd_inspect)

    pl = sub.add_parser("lint", help="check a mkifs buildfile")
    pl.add_argument("buildfile")
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=cmd_lint)

    ps = sub.add_parser("script", help="decode a .script blob")
    ps.add_argument("file")
    ps.set_defaults(func=cmd_script)

    pn = sub.add_parser("init", help="scaffold a minimal QNX 8.0 QEMU project")
    pn.add_argument("directory")
    pn.add_argument("--name", default="qnx-hello-qemu")
    pn.set_defaults(func=cmd_init)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
