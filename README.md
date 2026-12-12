# qnx-bootcheck

Host-side inspector and linter for **QNX 8.0** boot images (IFS) and
`mkifs` buildfiles — entry for the **QNX Global Hackathon 2026**,
category **Developer Tooling & Host Tools**.

QNX developers debug boot images with `dumpifs`, which only ships
inside the QNX SDP. `qnx-bootcheck` does the same inspection from any
Linux/macOS/Windows host with plain Python 3.9+, no SDP install needed:
list an image's files, verify its checksums, decode its boot script,
lint its buildfile — scriptable, with JSON output for CI.

## What it does

- `qnx-bootcheck inspect image.ifs` — parse the 256-byte startup
  header (version, machine, compression, addresses), walk the image
  filesystem directory, list files/symlinks/dirs with offsets, sizes
  and MD5s, verify the imagefs + startup trailer checksums.
  `--json` for CI, `--md5` for per-file hashes, `--script` to decode
  the `.script` boot script into readable commands.
- `qnx-bootcheck lint file.build` — check a `mkifs` buildfile for the
  mistakes that waste a boot cycle: missing `[virtual=...]` bootstrap,
  no `startup-*` or `procnto`, missing `[+script]`, missing kernel in
  the file list, unknown attributes, duplicate target paths,
  unclosed inline files. Exit code 1 on errors.
- `qnx-bootcheck script file` — decode a raw `.script` blob.
- `qnx-bootcheck init dir` — scaffold a minimal QNX 8.0 QEMU `virt`
  project (`qemu-virt.build` + POSIX `hello.c`).

## Install

```sh
python3 -m venv .venv && .venv/bin/pip install -e .
qnx-bootcheck --version
```

No third-party dependencies. Python 3.9+.

## Examples

```sh
qnx-bootcheck inspect qemu-virt.ifs --md5 --script
qnx-bootcheck inspect qemu-virt.ifs --json | jq .entries
qnx-bootcheck lint qemu-virt.build
```

## Verification status (honest)

Proven on this host, 19 Nov 2026 — see `NOTES.md` for the evidence:

- **13 passed + 1 skipped.** The parser round-trips synthetic IFS images
  built from the documented format: uncompressed, gzip-compressed,
  little- and big-endian; both trailer checksums verify; the boot
  script decodes; the linter catches all seven seeded buildfile bugs.
- **Independent cross-check:** the reference `dumpifs` binary (built
  from the QNX-published utility source) lists the same files from our
  synthetic image, prints the same image checksum, and runs clean.
- **QEMU 8.2.2 installed** in this VM (`qemu-system-aarch64`) — the
  same version a fellow entrant verified a QNX 8.0 QEMU boot with.
  No KVM here, so QEMU runs under TCG (software emulation); that is
  proven workable for a 256 MB QNX guest.

**Proven against the real SDP (2026-12-12, logs in `bukti-sdp/`):**

- `qcc` from QNX SDP 8.0 (QNX Everywhere non-commercial licence)
  compiles the scaffolded `hello.c` for both `gcc_ntoaarch64le` and
  `gcc_ntox86_64`.
- `mkifs` builds a real x86_64 IFS (startup-x86 + procnto-smp-instr +
  libc + ksh + hello); `qnx-bootcheck inspect --md5 --script` parses
  it with both checksums OK, and the SDP's own `dumpifs` lists the
  same entries at the same sizes. Inspect also passes on the
  106-entry `ifs.bin` produced by `mkqnximage`.

**Not yet proven:**

- Booting to a shell under QEMU in this VM (TCG, no KVM): the QNX
  boot loader starts loading the IFS and stalls; UEFI/OVMF and GRUB
  multiboot routes were tried and documented in `bukti-sdp/`.
- aarch64 boot: the base SDP does not ship `startup-qemu-virt`
  (separate BSP package), so the aarch64 compile is proven but the
  aarch64 image/boot is not.
- LZO/UCL-compressed images are detected and reported, not
  decompressed (those need external libraries; `dumpifs` covers them).

## Format sources

- Startup header: QNX SDP 8.0 docs, "The startup header"
  (qnx.com/developers/docs/8.0/.../ipl_startup_header.html)
- Image filesystem + `dumpifs`: QNX SDP 8.0 Utilities Reference
  (qnx.com/developers/docs/8.0/.../d/dumpifs.html)
- Buildfile grammar: QNX SDP 8.0 docs, "OS Image Buildfiles" + `mkifs`

This is an independent Python implementation from the public
documentation. It contains no QNX source code.

## Licence

MIT.
