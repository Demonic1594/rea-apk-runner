#!/usr/bin/env python3
"""jumps.py LIVE FETCHMAP LO HI : every change of piece (a jump of the stream pointer) between fetch LO and HI: where the next
stream address comes from (the load that reads it from a cell) and what the neighbouring cell holds (a second stream
address = a conditional jump of the machine)."""
import sys, re, bisect, json
live, fmfile, lo, hi = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
E = int(json.load(open("cap192/4513/cap-4513-1-authorize.ctx.json"))["base"], 16)
fm = {}
for l in open(fmfile):
    f = l.rstrip("\n").split("\t")
    if len(f) == 4 and f[0].isdigit(): fm[int(f[0])] = (int(f[3]), f[1], f[2])
ks = sorted(k for k in fm if lo <= k <= hi)
lines = open(live, encoding="utf-8", errors="replace").read().split("\n")
def isstream(v): return E + 0x254c000 <= v < E + 0x7c61000
R = re.compile(r"R([0-9a-f]+)\.8\.([0-9a-f]+)\.([0-9+]+)")
W = re.compile(r"W([0-9a-f]+)\.(\d+)\.([0-9a-f]+)")
for a, b in zip(ks, ks[1:]):
    sa, sb = int(fm[a][2][4:], 16), int(fm[b][2][4:], 16)
    if abs(sb - sa) <= 64: continue
    la, lb = fm[a][0], fm[b][0]
    tgt = E + sb
    src = None
    for n in range(lb, max(la, lb - 4000), -1):          # the load that produced the new stream pointer
        f = lines[n - 1].split("\t")
        if len(f) < 7: continue
        for m in R.finditer(f[5]):
            if int(m.group(2), 16) == tgt:
                src = (n, f[1], f[2][:44], int(m.group(1), 16), m.group(3)); break
        if src: break
    if not src:
        print("fetch %6d -> %6d  stream E+%x -> E+%x : the new pointer is not loaded (computed?)" % (a, b, sa, sb)); continue
    addr, writer = src[3], src[4]
    base = addr & ~7
    other = base + 8 - (addr - base) * 0  # the neighbouring cell (below or above)
    cands = [base - 8, base + 8]
    note = []
    for c in cands:
        w = None
        for n in range(src[0] - 1, max(0, src[0] - 60000), -1):
            if ("W%x." % c) in lines[n - 1]:
                mm = re.search(r"W%x\.\d+\.([0-9a-f]+)" % c, lines[n - 1])
                if mm: w = (n, int(mm.group(1), 16)); break
        note.append((c, w))
    print("fetch %6d -> %6d  stream E+%x -> E+%x  loaded at line %d (%s) from sp+%#x (written at line %s)" % (a, b, sa, sb, src[0], src[2], addr - int(lines[src[0] - 1].split("\t")[6], 16), src[4]))
    for c, w in note:
        if w and isstream(w[1]):
            print("        the other cell sp+%#x holds a stream address too: E+%x (line %d)  => a CONDITIONAL jump" % (c - int(lines[src[0] - 1].split("\t")[6], 16), w[1] - E, w[0]))
