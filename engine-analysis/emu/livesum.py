#!/usr/bin/env python3
"""livesum.py LIVE: what a --live recording contains: instructions, stream fetches, the code regions, the memory touched"""
import re, sys, collections
pcs = collections.Counter(); memr = collections.Counter(); memw = collections.Counter(); fetch = 0; n = 0
for l in open(sys.argv[1], errors="replace"):
    t = l.rstrip("\n").split("\t")
    if len(t) < 7 or not t[0].isdigit(): continue
    n += 1
    pcs[int(t[1], 16) >> 16] += 1
    for m in re.finditer(r"([RFW])([0-9a-f]+)\.(\d+)\.", t[5]):
        kind, a = m.group(1), int(m.group(2), 16)
        if kind == "F": fetch += 1
        elif kind == "R": memr[a >> 16] += 1
        else: memw[a >> 16] += 1
print("instructions: %d; stream fetches: %d" % (n, fetch))
print("code regions (pc >> 16), the top 8: " + " ".join("%x:%d" % (k << 16, v) for k, v in pcs.most_common(8)))
print("memory read (64K page), top 8: " + " ".join("%x:%d" % (k << 16, v) for k, v in memr.most_common(8)))
print("memory written (64K page), top 8: " + " ".join("%x:%d" % (k << 16, v) for k, v in memw.most_common(8)))
