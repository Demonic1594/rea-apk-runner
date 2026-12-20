#!/usr/bin/env python3
"""Every out/NAME.bh against out/genuine.bh, one line each: the length, where the difference starts and ends."""
import sys, glob, os
import numpy as np
def load(p):
    return np.fromfile(p, dtype=np.dtype([("h", "<u8"), ("pc", "<u4"), ("f", "<u4")]))
g = load("out/%s.bh" % __import__("os").environ.get("REF", "genuine"))
names = sys.argv[1:] or sorted(os.path.basename(p)[:-3] for p in glob.glob("out/*.bh"))
for nm in names:
    p = "out/%s.bh" % nm
    if nm == "genuine" or not os.path.exists(p): continue
    b = load(p)
    n = min(len(g), len(b))
    d = g["h"][:n] != b["h"][:n]
    pc = g["pc"][:n] != b["pc"][:n]
    w = np.flatnonzero(d)
    f = np.flatnonzero(pc)
    tail = "" if len(g) == len(b) else "  [B ends after block %d, fetch %d, E+0x%x]" % (len(b) - 1, b["f"][-1], b["pc"][-1])
    if len(w):
        first = "first diff block %d (fetch %d, E+0x%x)" % (w[0], g["f"][w[0]], g["pc"][w[0]])
        last = "last diff block %d (fetch %d, E+0x%x)" % (w[-1], g["f"][w[-1]], g["pc"][w[-1]])
    else:
        first = last = "no register difference"
    pf = ("; first block at another address: %d (fetch %d: A E+0x%x, B E+0x%x)" % (f[0], g["f"][f[0]], g["pc"][f[0]], b["pc"][f[0]])) if len(f) else ""
    print("%-10s blocks %8d vs %8d; differing %7d; %s; %s%s%s" % (nm, len(g), len(b), int(d.sum()), first, last, pf, tail))
