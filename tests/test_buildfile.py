"""Tests for the mkifs buildfile linter."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from qnx_bootcheck import buildfile
from qnx_bootcheck.scaffold import QEMU_VIRT_BUILD

GOOD = QEMU_VIRT_BUILD


def codes(bf):
    return {f.code for f in bf.findings}


def test_scaffold_template_is_clean():
    bf = buildfile.parse(GOOD)
    assert bf.errors == [], [f.message for f in bf.errors]
    assert bf.virtual_arch == "aarch64le"
    assert bf.virtual_layout == "elf"
    assert bf.image_address == "0x40200000"
    assert bf.has_script is True
    assert any("procnto" in e["target"] for e in bf.file_entries)


def test_missing_virtual_section():
    bf = buildfile.parse("[+script] .script = {\n /proc/boot/ksh\n}\nprocnto-smp-instr\n")
    assert "E001" in codes(bf)


def test_missing_startup_and_procnto_in_boot():
    text = ("[virtual=aarch64le,elf] .boot = {\n"
            "    some-other-program\n"
            "}\n"
            "[+script] .script = {\n /proc/boot/ksh\n}\n"
            "procnto-smp-instr\n")
    bf = buildfile.parse(text)
    assert "E002" in codes(bf)
    assert "E003" in codes(bf)


def test_missing_script_and_procnto_file():
    text = ("[virtual=aarch64le,elf] .boot = {\n"
            "    startup-qemu-virt\n"
            "    procnto-smp-instr\n"
            "}\n")
    bf = buildfile.parse(text)
    assert "E004" in codes(bf)  # no .script
    assert "E005" in codes(bf)  # no procnto in file list


def test_unknown_attribute_and_duplicate_path():
    text = ("[image=0x40200000]\n"
            "[virtual=aarch64le,elf] .boot = {\n"
            "    startup-qemu-virt\n"
            "    procnto-smp-instr\n"
            "}\n"
            "[+script] .script = {\n /proc/boot/ksh\n}\n"
            "[+bogusattr] procnto-smp-instr\n"
            "procnto-smp-instr\n")
    bf = buildfile.parse(text)
    assert "W002" in codes(bf)
    assert "W003" in codes(bf)


def test_unclosed_inline_file():
    text = ("[virtual=aarch64le,elf] .boot = {\n"
            "    startup-qemu-virt\n")
    bf = buildfile.parse(text)
    assert "E006" in codes(bf)


def test_unknown_arch_warns():
    text = ("[virtual=mips32,elf] .boot = {\n"
            "    startup-foo\n"
            "    procnto\n"
            "}\n"
            "[+script] .script = {\n /proc/boot/ksh\n}\n"
            "procnto\n")
    bf = buildfile.parse(text)
    assert "W004" in codes(bf)
