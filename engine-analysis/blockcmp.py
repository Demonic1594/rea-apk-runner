#!/usr/bin/env python3
"""Two files of ctx.py --blockhash (one 16-byte record per block: a hash of the registers and flags, the block's address,
the number of the fetch): the blocks at which the two runs differ, as intervals.
   blockcmp.py A B [--brief]      A is taken as the reference (the genuine run)"""
import sys, struct
import numpy as np
def load(p):
    a = np.fromfile(p, dtype=np.dtype([("h", "<u8"), ("pc", "<u4"), ("f", "<u4")]))
    return a
a, b = load(sys.argv[1]), load(sys.argv[2])
n = min(len(a), len(b))
same_pc = a["pc"][:n] == b["pc"][:n]
d = a["h"][:n] != b["h"][:n]
print("A: %d blocks, B: %d blocks; the registers differ in %d of the %d common blocks; the block's address differs in %d" % (len(a), len(b), int(d.sum()), n, int((~same_pc).sum())))
if n == 0:
    sys.exit()
dd = np.concatenate(([False], d, [False]))
starts = np.flatnonzero(~dd[:-1] & dd[1:]); ends = np.flatnonzero(dd[:-1] & ~dd[1:])
if len(starts):
    print("intervals of differing blocks: %d (from block %d, fetch %d, E+0x%x  to block %d, fetch %d, E+0x%x)" % (
        len(starts), starts[0], a["f"][starts[0]], a["pc"][starts[0]], ends[-1] - 1, a["f"][ends[-1] - 1], a["pc"][ends[-1] - 1]))
    show = list(zip(starts, ends))
    if len(show) > 40 and "--brief" in sys.argv:
        show = show[:12] + [(None, None)] + show[-12:]
    for s, e in show:
        if s is None:
            print("   ..."); continue
        print("   blocks %9d..%-9d (%7d)  fetches %7d..%-7d  E+0x%x .. E+0x%x%s" % (
            s, e - 1, e - s, a["f"][s], a["f"][e - 1], a["pc"][s], a["pc"][e - 1], "" if same_pc[s:e].all() else "   (the address differs at %d of them)" % int((~same_pc[s:e]).sum())))
    firstpc = np.flatnonzero(~same_pc)
    if len(firstpc):
        i = firstpc[0]
        print("the first block at another address: %d (fetch %d): A E+0x%x, B E+0x%x" % (i, a["f"][i], a["pc"][i], b["pc"][i]))
if len(a) != len(b):
    s_ = a if len(a) < len(b) else b
    print("the shorter run stopped after block %d (fetch %d) at E+0x%x" % (len(s_) - 1, s_["f"][-1], s_["pc"][-1]))
