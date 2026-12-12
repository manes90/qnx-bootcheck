"""Parser and linter for QNX ``mkifs`` buildfiles (``*.build``).

Buildfile grammar (QNX SDP 8.0, "OS Image Buildfiles" / ``mkifs`` in the
Utilities Reference):

- ``[attributes]`` lines set attributes for the following entry.
- The bootstrap section is an inline file, conventionally ``.boot``,
  introduced by ``[virtual=<arch>,<layout>]`` and listing the startup
  program and ``procnto``.
- ``[+script] .script = { ... }`` is the boot script (binary ``script_cmd``
  records when built, text commands in the buildfile).
- The remaining lines list files to include: ``[attrs] target=host``,
  ``[attrs] path``, or inline ``name = { contents }``.

Checks implemented (codes are stable for CI output):

- E001 no ``[virtual=...]`` bootstrap section
- E002 bootstrap section does not start a ``startup-*`` program
- E003 bootstrap section does not start ``procnto``
- E004 no ``[+script] .script`` section
- E005 no ``procnto*`` file anywhere in the image
- E006 unbalanced braces (inline file never closed)
- E007 a file line has no target path
- W001 ``[image=...]`` address missing (mkifs default applies; fine on
  most boards, but worth stating explicitly for QEMU)
- W002 unknown attribute (not in the mkifs 8.0 attribute list this tool
  knows — usually a typo)
- W003 duplicate target path (later entry wins at runtime)
- W004 ``[virtual=...]`` names an architecture this tool does not
  recognise (expected ``aarch64le`` / ``x86_64`` for SDP 8.0)
- W005 bootstrap lists a startup program but no ``-v``/verbosity flag
  is not an error — not checked; see README.

This is an independent implementation from the public documentation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

KNOWN_ARCHS = {"aarch64le", "aarch64", "x86_64", "armv7le", "armv8le"}

# Attributes documented for mkifs buildfiles (SDP 8.0 Utilities Reference).
KNOWN_ATTRIBUTES = {
    "image", "virtual", "boot", "optional", "perms", "uid", "gid",
    "mtime", "data", "code", "link", "filter", "preboot", "search",
    "as", "raw", "keep", "compress", "script", "dflt", "inherit",
    "nocopy", "offset", "type", "symlink",
}

ATTR_RE = re.compile(r"\[([^\]]*)\]")
INLINE_START_RE = re.compile(r"^(\S+)\s*=\s*\{\s*$")


@dataclass
class Finding:
    code: str
    severity: str  # "error" | "warning" | "info"
    message: str
    line: int | None = None

    def to_dict(self) -> dict:
        return {"code": self.code, "severity": self.severity,
                "message": self.message, "line": self.line}


@dataclass
class Buildfile:
    virtual_arch: str | None = None
    virtual_layout: str | None = None
    image_address: str | None = None
    bootstrap_lines: list[str] = field(default_factory=list)
    has_script: bool = False
    script_lines: list[str] = field(default_factory=list)
    file_entries: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "error"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "warning"]

    def to_dict(self) -> dict:
        return {
            "virtual_arch": self.virtual_arch,
            "virtual_layout": self.virtual_layout,
            "image_address": self.image_address,
            "bootstrap_lines": self.bootstrap_lines,
            "has_script": self.has_script,
            "file_entries": self.file_entries,
            "findings": [f.to_dict() for f in self.findings],
        }


def _strip_comment(line: str) -> str:
    # '#' starts a comment, except inside an inline file (handled by caller).
    if "#" in line:
        return line.split("#", 1)[0].rstrip()
    return line.rstrip()


def parse(text: str) -> Buildfile:
    bf = Buildfile()
    lines = text.splitlines()
    i = 0
    in_inline: str | None = None
    inline_buf: list[str] = []
    inline_start = 0
    pending_attrs: list[str] = []

    def close_inline(end_line: int) -> None:
        nonlocal in_inline
        if in_inline in (".boot", ".bootstrap"):
            bf.bootstrap_lines = [l for l in inline_buf if l.strip()]
        elif in_inline == ".script":
            bf.has_script = True
            bf.script_lines = [l for l in inline_buf if l.strip()]
        in_inline = None
        inline_buf.clear()

    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        if in_inline is not None:
            if raw.strip() == "}":
                close_inline(lineno)
            else:
                inline_buf.append(raw)
            continue
        line = _strip_comment(raw).strip()
        if not line:
            continue
        # Attribute block(s) at the start of the line.
        attrs: list[str] = []
        while line.startswith("["):
            m = ATTR_RE.match(line)
            if not m:
                bf.findings.append(Finding(
                    "E007", "error", "malformed attribute block", lineno))
                break
            attrs.append(m.group(1).strip())
            line = line[m.end():].strip()
        for attr in attrs:
            name = attr.split("=", 1)[0].lstrip("+").strip()
            if name and name not in KNOWN_ATTRIBUTES:
                bf.findings.append(Finding(
                    "W002", "warning",
                    f"unknown attribute '{attr}' (not in the mkifs 8.0 "
                    "attribute list this tool knows — check the spelling)",
                    lineno))
            if attr.startswith("image="):
                bf.image_address = attr.split("=", 1)[1].strip()
            if attr.startswith("virtual="):
                spec = attr.split("=", 1)[1].strip()
                parts = [p.strip() for p in spec.split(",")]
                bf.virtual_arch = parts[0] if parts else None
                bf.virtual_layout = parts[1] if len(parts) > 1 else None
                if bf.virtual_arch and bf.virtual_arch not in KNOWN_ARCHS:
                    bf.findings.append(Finding(
                        "W004", "warning",
                        f"unrecognised virtual architecture "
                        f"'{bf.virtual_arch}' (expected aarch64le or x86_64 "
                        "for SDP 8.0)", lineno))
        if not line:
            pending_attrs = attrs
            continue
        m = INLINE_START_RE.match(line)
        if m:
            in_inline = m.group(1)
            inline_start = lineno
            inline_buf = []
            continue
        # A plain file entry: [attrs] target[=host] [args...]
        target = line.split("=", 1)[0].split()[0] if line.split() else ""
        if not target:
            bf.findings.append(Finding(
                "E007", "error", "file entry has no target path", lineno))
            continue
        bf.file_entries.append({
            "target": target, "line": lineno,
            "attrs": attrs, "raw": line,
        })

    if in_inline is not None:
        bf.findings.append(Finding(
            "E006", "error",
            f"inline file '{in_inline}' opened at line {inline_start} "
            "is never closed with '}'", inline_start))
        close_inline(len(lines))

    _check(bf)
    return bf


def _check(bf: Buildfile) -> None:
    if bf.virtual_arch is None:
        bf.findings.append(Finding(
            "E001", "error",
            "no [virtual=<arch>,<layout>] bootstrap section found; "
            "mkifs needs one to know the target CPU and image layout"))
    else:
        boot = " ".join(bf.bootstrap_lines)
        if not re.search(r"\bstartup-\S+", boot):
            bf.findings.append(Finding(
                "E002", "error",
                "bootstrap section does not start a 'startup-*' program "
                "(the first line should be e.g. 'startup-qemu-virt')"))
        if "procnto" not in boot:
            bf.findings.append(Finding(
                "E003", "error",
                "bootstrap section does not start 'procnto' (the QNX kernel "
                "and process manager)"))
    if not bf.has_script:
        bf.findings.append(Finding(
            "E004", "error",
            "no [+script] .script section found; the image will boot with "
            "no startup script (no drivers, no shell)"))
    else:
        script = "\n".join(bf.script_lines)
        if "procnto" not in script and not any(
                "procnto" in e["target"] for e in bf.file_entries):
            pass  # procnto is started from .boot, not .script
    if not any("procnto" in e["target"] for e in bf.file_entries):
        bf.findings.append(Finding(
            "E005", "error",
            "no 'procnto*' file in the image file list; the kernel binary "
            "itself must be included (e.g. procnto-smp-instr)"))
    if bf.image_address is None:
        bf.findings.append(Finding(
            "W001", "warning",
            "no [image=0x...] address set; mkifs uses its default, which "
            "is fine for most boards but should be explicit for QEMU virt "
            "(0x40200000 is the community-verified value)"))
    seen: dict[str, int] = {}
    for e in bf.file_entries:
        if e["target"] in seen:
            bf.findings.append(Finding(
                "W003", "warning",
                f"duplicate target path '{e['target']}' (first seen at line "
                f"{seen[e['target']]}); later entry wins at runtime",
                e["line"]))
        else:
            seen[e["target"]] = e["line"]
