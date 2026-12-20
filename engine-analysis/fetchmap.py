#!/usr/bin/env python3
"""Where the fetches of the VM's stream are in a --live window: fetchmap.py LIVE FETCHFILE FIRSTFETCH OUT
writes one line per fetch: the fetch number, the handler, the stream address and the trace line of the field's load
(a line whose pc is the handler and which reads the stream address). FIRSTFETCH: the N of --live-at N:L."""
import sys, re
live, ff, first, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
F = []
for l in open(ff):
    p = l.split("\t")
    if len(p) >= 7 and p[0].isdigit():
        F.append((int(p[0]), int(p[1][4:], 16), int(p[7][4:], 16)))
k = first - 1                              # F[k] is the next fetch to place
R = re.compile(r"[RF]([0-9a-f]+)\.(\d+)\.")
n = 0
BASE = 0
with open(out, "w") as o:
    o.write("# fetch\thandler\tstream\tline\n")
    for raw in open(live, encoding="utf-8", errors="replace"):
        f = raw.rstrip("\n").split("\t")
        if f and f[0].startswith("# base"):
            BASE = int(f[0].split()[2], 16)
            continue
        if len(f) < 6 or not f[0].isdigit():
            continue
        if k >= len(F):
            break
        pc = int(f[1], 16)
        if pc == F[k][1]:
            for m in R.finditer(f[5]):
                if int(m.group(1), 16) - BASE == F[k][2]:
                    o.write("%d\tE+0x%x\tE+0x%x\t%s\n" % (F[k][0], F[k][1], F[k][2], f[0]))
                    k += 1
                    n += 1
                    break
print("placed %d of %d fetches (up to fetch %d)" % (n, len(F) - first + 1, F[k - 1][0] if k else 0))
