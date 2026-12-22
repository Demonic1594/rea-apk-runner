#!/usr/bin/env python3
"""vmflow.py LIVE [FROM] [COUNT]   the machine's programme as the recording's stream fetches show it: for the instructions from
FROM on (index in the first column; default 0), the VM steps (the instructions that fetch from the programme's stream): the
index, the sp, and the stream addresses fetched with their bytes -- the programme's path; then the loops seen."""
import sys, re, collections
path = sys.argv[1]
fr = int(sys.argv[2]) if len(sys.argv) > 2 else 0
cnt = int(sys.argv[3]) if len(sys.argv) > 3 else 80
steps = []
n = 0
for raw in open(path, errors="replace"):
    f = raw.rstrip("\n").split("\t")
    if len(f) < 7 or not f[0].isdigit():
        continue
    n += 1
    if int(f[0]) < fr:
        continue
    m = re.findall(r"F([0-9a-f]+)\.(\d+)\.([0-9a-f]+);", f[5])
    if m:
        steps.append((int(f[0]), f[6], [(int(a, 16), int(s), int(v, 16)) for a, s, v in m]))
print("%d VM steps (instructions that fetch from the stream) from index %d of %d" % (len(steps), fr, n))
for idx, sp, m in steps[:cnt]:
    print("  %8d  sp %s  %s" % (idx, sp, " ".join("%x:%0*x" % (a & 0xfffff, s * 2, v) for a, s, v in m)))
c = collections.Counter(m[0][0] for _, _, m in steps if m)
print("the most fetched stream addresses (count): " + ", ".join("%x:%d" % (a & 0xfffff, k) for a, k in c.most_common(12)))
if c:
    a0 = c.most_common(1)[0][0]
    idxs = [s[0] for s in steps if s[2] and s[2][0][0] == a0]
    gi = collections.Counter(b - a for a, b in zip(idxs, idxs[1:]))
    print("the gaps (in machine instructions) between fetches of %x: %s" % (a0 & 0xfffff, ", ".join("%d x%d" % (g, k) for g, k in gi.most_common(8))))
    # the sequence of distinct stream addresses between two recurrences of a0: a loop body
    if len(idxs) > 2:
        i0, i1 = idxs[1], idxs[2]
        body = [m[0][0] & 0xfffff for _, _, m in steps if i0 <= _ < i1 and m]
        print("one turn (from %x to its next fetch): %d VM steps; the first 40 addresses: %s" % (a0 & 0xfffff, len(body), " ".join("%x" % b for b in body[:40])))
