#!/usr/bin/env python3
"""edis2.py OFF N [ENGINEDIR]   N instructions from E+OFF of a captured engine: its executable pieces
zstd.OFFSET.perms.SIZE.bin in ENGINEDIR (default cap192/4513/engine), disassembled where they lie (no running)."""
import sys, re, os, glob, struct
import capstone
E = None
pieces = []
for p in sorted(glob.glob(os.path.join(sys.argv[3] if len(sys.argv) > 3 else "cap192/4513/engine", "zstd.*.bin"))):
    m = re.match(r"zstd\.([0-9a-f]+)\.([rwx-]+)\.([0-9a-f]+)\.bin", os.path.basename(p))
    if m and "x" in m.group(2):
        pieces.append((int(m.group(1), 16), int(m.group(1), 16) + int(m.group(3), 16), p))
def read(off, n):
    for a, b, p in pieces:
        if a <= off < b:
            with open(p, "rb") as f:
                f.seek(off - a); return f.read(min(n, b - off))
    return b""
off = int(sys.argv[1], 16); n = int(sys.argv[2]) if len(sys.argv) > 2 else 40
code = read(off, 4 * n)
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
for ins in md.disasm(code, off):
    print("E+0x%-8x %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
