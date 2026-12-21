#!/usr/bin/env python3
"""windiff2.py A.live B.live LO HI : two windows (same start): the first line where the pc differs (and the last), and N lines of
each around the parting; then for each the instructions that follow which touch memory or are calls/syscalls"""
import sys
A = open(sys.argv[1], encoding="utf-8", errors="replace").read().split("\n")
B = open(sys.argv[2], encoding="utf-8", errors="replace").read().split("\n")
N = int(sys.argv[3]) if len(sys.argv) > 3 else 60
def rows(L): return [l.split("\t") for l in L[1:] if l and l[0].isdigit()]
RA, RB = rows(A), rows(B)
print("A: %d instructions, B: %d" % (len(RA), len(RB)))
first = last = None
for i, (a, b) in enumerate(zip(RA, RB)):
    if a[1] != b[1]:
        if first is None: first = i
        last = i
print("the pc differs from line %s to line %s" % (first, last))
if first is not None:
    for name, R in (("A", RA), ("B", RB)):
        print("--- %s: the %d lines before the parting and %d after" % (name, N // 2, N))
        for r in R[max(0, first - N // 2): first + N]:
            print("  %s\t%s\t%s\t%s\t%s" % (r[0], r[1], r[2][:28].ljust(28), r[3][:46].ljust(46), r[5][:50]))
