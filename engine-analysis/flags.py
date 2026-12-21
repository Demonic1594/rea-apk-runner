#!/usr/bin/env python3
"""flags.py LO HI : words of the engine's data at E+LO..E+HI in every capture at hand (the first call of each native of pids 4513
and 13295) and in the emulator's bootstrap exit (out/c13295-bootexit): only the words that are not zero somewhere"""
import glob, json, re, sys
lo, hi = int(sys.argv[1], 16), int(sys.argv[2], 16)
cols = []
def pieces(pid, name):
    p = "cap192/%d/cap-%d-1-%s.ctx.json" % (pid, pid, name)
    try: E = int(json.load(open(p))["base"], 16)
    except Exception: return None
    P = []
    for idx in sorted(glob.glob("cap192/%d/cap-%d-1-%s-data*.idx" % (pid, pid, name))):
        d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
        try: P.append((int(d["address"], 16) - E, open(idx[:-4] + ".bin", "rb").read()))
        except Exception: pass
    def rd(off, n):
        for a, b in P:
            if a <= off and off + n <= a + len(b): return b[off - a: off - a + n]
    return rd
E1 = int(json.load(open("cap192/13295/cap-13295-1-bootstrap.ctx.json"))["base"], 16)
EX = []
for idx in sorted(glob.glob("cap192/13295/cap-13295-1-bootstrap-data*.idx")):
    d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
    f = "out/" + re.sub(r"^.*cap-13295-1-bootstrap-data", "c13295-bootexit-data", idx) + ".bin"
    try: EX.append((int(d["address"], 16) - E1, open(f, "rb").read()))
    except Exception: pass
def rdex(off, n):
    for a, b in EX:
        if a <= off and off + n <= a + len(b): return b[off - a: off - a + n]
cols.append(("emu-boot-exit", rdex))
for pid in (13295, 4513):
    for n in ("bootstrap", "beginauthorization", "authorize", "authorizationvalid"):
        r = pieces(pid, n)
        if r: cols.append(("%d-%s" % (pid, n[:6]), r))
def fmt(v): return "n/a" if v is None else ("%#x" % int.from_bytes(v, "little"))
for off in range(lo, hi, 8):
    vals = [rd(off, 8) for _, rd in cols]
    if all(v is None or v == bytes(8) for v in vals): continue
    print("E+%#x: " % off + "  ".join("%s=%s" % (c[0], fmt(v)) for c, v in zip(cols, vals)))
