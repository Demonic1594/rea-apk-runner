#!/usr/bin/env python3
"""nz.py PID NAME [LO HI] : the words of the engine's writable data that are not zero at the entry of a capture, as ranges
(a pointer is shown as P, a small number as itself: what the load and the earlier natives left)"""
import glob, json, sys, re
pid, name = int(sys.argv[1]), sys.argv[2]
lo = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0
hi = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x10000000
c = json.load(open("cap192/%d/cap-%d-1-%s.ctx.json" % (pid, pid, name))); E = int(c["base"], 16)
P = []
for idx in sorted(glob.glob("cap192/%d/cap-%d-1-%s-data*.idx" % (pid, pid, name))):
    d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
    P.append((int(d["address"], 16) - E, open(idx[:-4] + ".bin", "rb").read()))
def fmt(v):
    if v >= (1 << 48): return "P"
    if v >= (1 << 32): return "%#x" % v
    return "%d" % v if v < 1000 else "%#x" % v
rngs = []
for a, b in P:
    if not (lo <= a < hi): continue
    for o in range(0, len(b) - 7, 8):
        v = int.from_bytes(b[o:o + 8], "little")
        if v:
            off = a + o
            if rngs and rngs[-1][1] == off: rngs[-1][1] = off + 8; rngs[-1][2].append(v)
            else: rngs.append([off, off + 8, [v]])
print("pid %d, %s entry: %d data window(s), %d range(s) with a nonzero word:" % (pid, name, len(P), len(rngs)))
for s, e, vs in rngs:
    print("   E+%#x..%#x (%5d byte(s), %3d word(s)): %s%s" % (s, e, e - s, len(vs), " ".join(fmt(v) for v in vs[:10]), " ..." if len(vs) > 10 else ""))
