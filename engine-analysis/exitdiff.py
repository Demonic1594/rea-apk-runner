#!/usr/bin/env python3
"""exitdiff.py PID EXITPREFIX OTHER : what the emulator's native left in the engine's data (ctx.py --dump-data EXITPREFIX on the
capture of PID's bootstrap) against what the phone has in the same words at the entry of the capture OTHER (a later native):
the words that differ, as ranges, without the random block and the clock"""
import glob, sys, re, json
pid, prefix, other = int(sys.argv[1]), sys.argv[2], sys.argv[3]
c = json.load(open("cap192/%d/cap-%d-1-bootstrap.ctx.json" % (pid, pid))); E = int(c["base"], 16)
def load(pattern, binname):
    P = []
    for idx in sorted(glob.glob(pattern)):
        d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
        a = int(d["address"], 16) - E; n = int(d["size"], 16)
        try: b = open(binname(idx), "rb").read()
        except Exception: continue
        P.append((a, n, b))
    return P
ex = load("cap192/%d/cap-%d-1-bootstrap-data*.idx" % (pid, pid), lambda i: "%s-data%s.bin" % (prefix, re.search(r"data(\d+)", i).group(1)))
ph = load("cap192/%d/cap-%d-1-%s-data*.idx" % (pid, pid, other), lambda i: i[:-4] + ".bin")
def rd(P, off, n):
    for a, ln, b in P:
        if a <= off and off + n <= a + len(b): return b[off - a: off - a + n]
skip = [(0x26e7c98, 0x160), (0x26e7188, 8), (0x26e4140, 8)]
rng = []
for a, ln, b in ph:
    for off in range(a, a + ln, 8):
        if any(s <= off < s + n for s, n in skip): continue
        x, y = rd(ex, off, 8), b[off - a: off - a + 8]
        if x is None or x != y:
            if rng and rng[-1][1] == off: rng[-1][1] = off + 8
            else: rng.append([off, off + 8])
cov = sum(ln for a, ln, b in ph if rd(ex, a, min(ln, 8)) is not None)
print("the phone's %s entry: %d data window(s); words compared where the exit dump covers them; %d range(s) differ:" % (other, len(ph), len(rng)))
for s, e in rng:
    xs = " ".join("%x" % int.from_bytes(rd(ex, o, 8), "little") for o in range(s, min(e, s + 32), 8))
    ys = " ".join("%x" % int.from_bytes(rd(ph, o, 8), "little") for o in range(s, min(e, s + 32), 8))
    print("   E+%#x..%#x (%d byte(s))\n      emulator's exit: %s\n      phone, later:     %s" % (s, e, e - s, xs, ys))
