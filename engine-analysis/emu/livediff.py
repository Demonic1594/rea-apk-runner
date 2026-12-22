#!/usr/bin/env python3
"""livediff.py A.live STARTA B.live STARTB [N]   two --live recordings (ctx.py --trace-from) whose first instructions are the
instructions STARTA and STARTB of their runs (as ctx.py said: "recording from instruction ..."): where the two runs part -- the
first instruction at the same number whose address differs, or whose written registers differ -- with N lines (default 8) of
each before and after it. With the recordings of a clean run and of one with a bit turned, the parting is the comparison."""
import sys
def load(p):
    L = []
    for raw in open(p, errors="replace"):
        f = raw.rstrip("\n").split("\t")
        if len(f) < 7 or not f[0].isdigit():
            continue
        L.append((int(f[0]), f[1], f[2], f[3], f[4], f[5]))
    return L
A, sa, B, sb = load(sys.argv[1]), int(sys.argv[2], 0), load(sys.argv[3]), int(sys.argv[4], 0)
N = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] != "a" else 8
ADDR = len(sys.argv) > 5 and sys.argv[5] == "a"      # "a": only the address counts (where the two runs' PATHS part: with the registers, the first difference is the load
# of the changed word itself, long before the comparison that decides)
print("A: %d instructions from %d; B: %d instructions from %d" % (len(A), sa, len(B), sb))
lo = max(sa, sb)
ia = lo - sa
ib = lo - sb
first = None
while ia < len(A) and ib < len(B):
    a, b = A[ia], B[ib]
    if a[1] != b[1] or (not ADDR and a[4] != b[4]):
        first = (ia, ib)
        break
    ia += 1
    ib += 1
if first is None:
    print("no difference over the %d common instruction(s)" % (min(len(A) - (lo - sa), len(B) - (lo - sb))))
    sys.exit()
ia, ib = first
n = A[ia][0] + sa
print("they part at instruction %d (A's line %d, B's line %d): the first instruction whose address or written registers differ" % (n, A[ia][0], B[ib][0]))
for name, L, i, s in (("A", A, ia, sa), ("B", B, ib, sb)):
    print("--- %s: %d before, the line itself (>>), %d after" % (name, N, N))
    for k in range(max(0, i - N), min(len(L), i + N + 1)):
        r = L[k]
        print("%s %8d  %8d  %-10s %-38s reads %-46s -> %-40s %s" % ("  " if k != i else ">>", r[0] + s, r[0], r[1], r[2][:38], r[3][:46], r[4][:40], r[5][:90]))
