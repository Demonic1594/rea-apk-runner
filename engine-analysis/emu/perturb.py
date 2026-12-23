#!/usr/bin/env python3
"""perturb.py DUMP OUT BASE RANGE...   (everything hex; a RANGE is LO..HI inside the engine's data segment, engine-relative)

An experiment on what a native needs of the engine's data segment: the image of the segment as another context had it at
the native's entry (DUMP, E+0x2550000..), with every 8-byte word OUTSIDE the RANGES changed (xored with 5555...), the
RANGES kept as they are, and pointers into the engine kept (a real process has its own, valid ones). Written over the
segment before the native runs (--poke-abs-file), the native sees: the RANGES transplanted, the rest of the segment's
plain data destroyed. x0 = 1 then: the native needs nothing of the segment but the RANGES (and the pointers).
"""
import struct
import sys

src, out, base = sys.argv[1], sys.argv[2], int(sys.argv[3], 0)
ranges = [(int(a, 16), int(b, 16)) for a, b in (r.split("..") for r in sys.argv[4:])]
d = bytearray(open(src, "rb").read())
kept = changed = ptrs = 0
for k in range(0, len(d) - 7, 8):
    off = 0x2550000 + 8 * k
    if any(a <= off < b for a, b in ranges):
        kept += 1
        continue
    v = struct.unpack_from("<Q", d, 8 * k)[0]
    if base <= v < base + 0x8000000:
        ptrs += 1
        continue
    struct.pack_into("<Q", d, 8 * k, v ^ 0x5555555555555555)
    changed += 1
open(out, "wb").write(bytes(d))
print("perturb.py: %d word(s) kept (the ranges), %d pointer(s) into the engine kept, %d word(s) changed; %s" % (kept, ptrs, changed, out))
