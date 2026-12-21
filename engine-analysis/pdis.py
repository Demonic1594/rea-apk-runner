#!/usr/bin/env python3
"""dis.py LO HI [ENGINE-DIR] : plain AArch64 code of the engine's first segment at E+LO..E+HI, from the capture's dump"""
import sys, os
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
lo, hi = int(sys.argv[1], 16), int(sys.argv[2], 16)
d = sys.argv[3] if len(sys.argv) > 3 else "/sdcard/KawaiiDebug/capture-out/engine-4513"
f = os.path.join(d, "zstd.0001000.r-x.249c000.bin")
base = 0x1000
with open(f, "rb", buffering=0) as fh:
    left = lo - base
    while left > 0:
        c = fh.read(min(left, 1 << 20)); left -= len(c)
    code = fh.read(hi - lo)
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for ins in md.disasm(code, lo):
    print("E+%07x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
