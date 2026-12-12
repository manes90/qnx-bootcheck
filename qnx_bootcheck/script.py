"""Decoder for the QNX boot script (``proc/boot/.script``).

The .script file is a sequence of binary ``script_cmd`` records, as
documented by the QNX ``image.h`` / "Building an OS image" docs: each
record starts with a 4-byte header (size_lo, size_hi, type, spare),
followed by type-specific fields. Types: 0 external (run a program),
1 waitfor, 2 reopen, 3 display_msg, 4 procmgr_symlink, 5 extsched_aps.

This is an independent Python implementation written from the public
documentation. It does not contain or copy QNX source code.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCRIPT_TYPE_EXTERNAL = 0
SCRIPT_TYPE_WAITFOR = 1
SCRIPT_TYPE_REOPEN = 2
SCRIPT_TYPE_DISPLAY_MSG = 3
SCRIPT_TYPE_PROCMGR_SYMLINK = 4
SCRIPT_TYPE_EXTSCHED_APS = 5

TYPE_NAMES = {
    0: "run",
    1: "waitfor",
    2: "reopen",
    3: "display",
    4: "symlink",
    5: "aps",
}

# script external flags
FLAG_EXTSCHED = 0x01
FLAG_SESSION = 0x02
FLAG_SCHED_SET = 0x04
FLAG_CPU_SET = 0x08
FLAG_BACKGROUND = 0x20
FLAG_KDEBUG = 0x40

POLICY_NAMES = {0: "nochange", 1: "fifo", 2: "rr", 3: "other"}


@dataclass
class ScriptCmd:
    type: int
    type_name: str
    raw_size: int
    detail: dict = field(default_factory=dict)

    def describe(self) -> str:
        d = self.detail
        if self.type == SCRIPT_TYPE_EXTERNAL:
            args = " ".join(d.get("args", []))
            env = d.get("env", [])
            s = f"run {args}"
            if env:
                s += "  [env: " + " ".join(env) + "]"
            bits = []
            if d.get("flags", 0) & FLAG_SESSION:
                bits.append("session")
            if d.get("flags", 0) & FLAG_BACKGROUND:
                bits.append("background")
            if d.get("flags", 0) & FLAG_KDEBUG:
                bits.append("kdebug")
            s += f"  (policy={d.get('policy')}, prio={d.get('priority')}"
            if d.get("cpu") is not None:
                s += f", cpu={d.get('cpu')}"
            if bits:
                s += ", " + ",".join(bits)
            s += ")"
            return s
        if self.type in (SCRIPT_TYPE_WAITFOR, SCRIPT_TYPE_REOPEN):
            return f"{self.type_name} {d.get('path')} (checks={d.get('checks')})"
        if self.type == SCRIPT_TYPE_DISPLAY_MSG:
            return f"display {d.get('message')!r}"
        if self.type == SCRIPT_TYPE_PROCMGR_SYMLINK:
            return f"symlink {d.get('src')} -> {d.get('dest')}"
        if self.type == SCRIPT_TYPE_EXTSCHED_APS:
            return (f"aps partition {d.get('name')!r} id={d.get('id')} "
                    f"budget={d.get('budget')}%")
        return f"unknown type {self.type}"


def _split_nul(blob: bytes) -> list[str]:
    parts = blob.split(b"\x00")
    return [p.decode("utf-8", "replace") for p in parts if p]


def decode(data: bytes) -> tuple[list[ScriptCmd], list[str]]:
    """Decode a .script blob. Returns (commands, warnings)."""
    cmds: list[ScriptCmd] = []
    warnings: list[str] = []
    pos = 0
    while pos + 4 <= len(data):
        size = data[pos] | (data[pos + 1] << 8)
        ctype = data[pos + 2]
        if size < 4:
            warnings.append(f"script record at {pos}: size {size} < 4, stopping")
            break
        if pos + size > len(data):
            warnings.append(
                f"script record at {pos}: size {size} runs past end of .script, stopping")
            break
        body = data[pos + 4:pos + size]
        detail: dict = {}
        if ctype == SCRIPT_TYPE_EXTERNAL:
            if len(body) < 8:
                warnings.append(f"run record at {pos} is truncated")
                break
            detail["cpu"] = body[0] if body[1] & FLAG_CPU_SET else None
            detail["flags"] = body[1]
            detail["policy"] = POLICY_NAMES.get(body[4], f"unknown({body[4]})")
            detail["priority"] = body[5]
            argc, envc = body[6], body[7]
            strings = _split_nul(body[8:])
            detail["args"] = strings[:argc]
            detail["env"] = strings[argc:argc + envc]
        elif ctype in (SCRIPT_TYPE_WAITFOR, SCRIPT_TYPE_REOPEN):
            if len(body) < 2:
                warnings.append(f"waitfor/reopen record at {pos} is truncated")
                break
            detail["checks"] = body[0] | (body[1] << 8)
            detail["path"] = _split_nul(body[2:])[0] if body[2:] else ""
        elif ctype == SCRIPT_TYPE_DISPLAY_MSG:
            detail["message"] = _split_nul(body)[0] if body else ""
        elif ctype == SCRIPT_TYPE_PROCMGR_SYMLINK:
            parts = _split_nul(body)
            detail["src"] = parts[0] if parts else ""
            detail["dest"] = parts[1] if len(parts) > 1 else ""
        elif ctype == SCRIPT_TYPE_EXTSCHED_APS:
            if len(body) < 6:
                warnings.append(f"aps record at {pos} is truncated")
                break
            detail["parent"] = body[0]
            detail["budget"] = body[1]
            detail["critical"] = body[2] | (body[3] << 8)
            detail["id"] = body[4]
            detail["name"] = _split_nul(body[5:])[0] if len(body) > 5 else ""
        else:
            warnings.append(f"unknown script record type {ctype} at {pos}")
        cmds.append(ScriptCmd(type=ctype,
                              type_name=TYPE_NAMES.get(ctype, f"unknown({ctype})"),
                              raw_size=size, detail=detail))
        pos += size
    if pos < len(data):
        warnings.append(f"{len(data) - pos} trailing byte(s) after last script record")
    return cmds, warnings
