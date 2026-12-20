#!/usr/bin/env python3
"""Disassemble the native (non-virtualised) code of Kawaii's engine, or dump its bytes, at engine-relative addresses.

   edis.py OFF [COUNT]        COUNT instructions (default 40) from E+OFF (hex)
   edis.py -d OFF [COUNT]     COUNT bytes (default 64) as hex + text, from E+OFF
   edis.py -s OFF [LEN]       the C string at E+OFF (LEN bytes at most, default 200)
   Any argument that is a path names the directory of the pieces instead of ENGINE.
The image: the directory of the engine's pieces (files zstd.OFFSET.perm.SIZE.bin, as the hook writes them into
capture-out/engine-<pid>), given after the arguments or in ENGINE; the current directory by default."""
import glob
import os
import re
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

_dirs = [a for a in sys.argv[1:] if a.startswith("/")]
ENG = os.environ.get("ENGINE") or (_dirs[0] if _dirs else ".")      # the directory of pieces: in ENGINE, or an argument of its own
pieces = []
for f in glob.glob(os.path.join(ENG, "zstd.*.*.bin")):
    m = re.match(r"zstd\.([0-9a-f]+)\.[rwx-]{3}\.([0-9a-f]+)\.bin", os.path.basename(f))
    if m:
        pieces.append((int(m.group(1), 16), int(m.group(2), 16), f))
pieces.sort()


def read(off, n):
    out = b""
    while len(out) < n:
        for start, size, f in pieces:
            if start <= off + len(out) < start + size:
                with open(f, "rb") as h:
                    h.seek(off + len(out) - start)
                    out += h.read(min(n - len(out), start + size - off - len(out)))
                break
        else:
            out += b"\0" * 4
    return out[:n]


a = sys.argv[1:]
if a and a[0] == "-d":
    off = int(a[1], 16); n = int(a[2], 0) if len(a) > 2 else 64
    b = read(off, n)
    for i in range(0, len(b), 16):
        c = b[i:i + 16]
        print("E+0x%-9x %-48s %s" % (off + i, c.hex(), "".join(chr(x) if 32 <= x < 127 else "." for x in c)))
elif a and a[0] == "-s":
    off = int(a[1], 16); n = int(a[2], 0) if len(a) > 2 else 200
    b = read(off, n).split(b"\0")[0]
    print("E+0x%-9x %r" % (off, b.decode("utf-8", "replace")))
else:
    off = int(a[0], 16); n = int(a[1], 0) if len(a) > 1 else 40
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    for ins in md.disasm(read(off, 4 * n), off):
        print("E+0x%-9x %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
