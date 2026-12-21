#!/usr/bin/env python3
"""windiff.py A.live B.live [N] : two --live windows of the same run with one changed input, from the same fetch: the first line
whose values differ, the line where the paths part, and N lines of A before it"""
import sys
A = open(sys.argv[1], encoding="utf-8", errors="replace").read().split("\n")
B = open(sys.argv[2], encoding="utf-8", errors="replace").read().split("\n")
N = int(sys.argv[3]) if len(sys.argv) > 3 else 60
def cols(l):
    f = l.split("\t")
    return f if len(f) >= 7 else None
n = min(len(A), len(B)); first = d1 = None
for i in range(n):
    a, b = cols(A[i]), cols(B[i])
    if a is None or b is None: continue
    if a[1] != b[1]: first = i; break
    if d1 is None and (a[3] != b[3] or a[4] != b[4] or a[5] != b[5]): d1 = i
print("lines compared: %d; the first differing values at line %s; the paths part at line %s" % (n, (d1 + 1) if d1 is not None else None, (first + 1) if first is not None else None))
if d1 is not None:
    for l in A[d1 - 4:d1 + 6]: print("  A " + l[:175])
    print("  ...")
    for l in B[d1 - 1:d1 + 6]: print("  B " + l[:175])
if first is not None:
    print("--- A: the %d lines before the parting, and B there" % N)
    for l in A[first - N:first + 2]: print("  A " + l[:175])
    print("  B:")
    for l in B[first - 2:first + 8]: print("  B " + l[:175])
