#!/usr/bin/env python3
"""buckets.py LIVE... : the memory the trace reads/writes (R/W tokens), by 64 KiB bucket of the engine image (E-relative), outside the thread's stack"""
import sys, json, re, collections
c = json.load(open("cap192/4513/cap-4513-1-authorize.ctx.json")); E = int(c["base"], 16)
T = re.compile(r"([RW])([0-9a-f]{9,12})\.(\d+)\.([0-9a-f]+)")
for fn in sys.argv[1:]:
    H = collections.defaultdict(lambda: [0, 0, None, None]); n = 0; sps = set()
    for raw in open(fn, encoding="utf-8", errors="replace"):
        f = raw.rstrip("\n").split("\t")
        if len(f) < 7 or not f[0].isdigit(): continue
        n += 1
        sp = int(f[6], 16); sps.add(sp >> 20)
        for m in T.finditer(f[5]):
            a = int(m.group(2), 16)
            if sp - 0x80000 <= a < sp + 0x80000: continue
            o = a - E
            b = o >> 16
            h = H[b]; h[0 if m.group(1) == "R" else 1] += 1
            if h[2] is None: h[2] = (f[0], f[1], f[2][:24], m.group(0)[:44])
    print("== %s: %d instruction lines; stack megabyte(s) 0x%x; %d bucket(s) outside the stack" % (fn, n, sorted(sps)[0], len(H)))
    for b in sorted(H):
        h = H[b]
        print("   E+0x%06x0000  R %-7d W %-7d  e.g. line %s pc E+%s  %s  %s" % (b, h[0], h[1], h[2][0], h[2][1], h[2][2], h[2][3]))
