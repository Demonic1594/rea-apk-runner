#!/usr/bin/env python3
"""Disassemble N instructions of the engine's native code at an engine-relative address.

Needs the runtime dumps of the engine in the kawaii-nokey work directory (dump-b4/), which are not in
the repository: KAWAII_WORK names that directory (default: ../work/kawaii-nokey next to this one).

Usage: engdis.py ADDRESS [COUNT [SKIP_INSTRUCTIONS]]      (capstone)
"""
import os
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

work = os.environ.get("KAWAII_WORK", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "work", "kawaii-nokey"))
img = open(os.path.join(work, "dump-b4", "zstd.0001000.r-x.220f000.bin"), "rb").read()
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
pc = int(sys.argv[1], 16)
n = int(sys.argv[2]) if len(sys.argv) > 2 else 40
skip = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
pc += 4 * skip
code = img[pc - 0x1000: pc - 0x1000 + 4 * n]
for ins in md.disasm(code, pc):
    print("E+0x%-9x %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
