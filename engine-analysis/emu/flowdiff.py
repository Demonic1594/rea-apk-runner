#!/usr/bin/env python3
"""flowdiff.py A.flow B.flow [N]   two --flowhash files (one line a slice: the slice, the instructions so far, the hash of the
blocks executed in it): the first slice in which the two hashes differ -- the two runs part inside it or in the one before --
with N lines of each around it (default 3)."""
import sys
def load(p):
    rows = []
    for l in open(p):
        if l.startswith("#") or not l.strip(): continue
        a, b, c = l.split()
        rows.append((int(a), int(b), c))
    return rows
A, B = load(sys.argv[1]), load(sys.argv[2])
N = int(sys.argv[3]) if len(sys.argv) > 3 else 3
print("A: %d slices, %d instructions; B: %d slices, %d instructions" % (len(A), A[-1][1] if A else 0, len(B), B[-1][1] if B else 0))
first = None
for i, (a, b) in enumerate(zip(A, B)):
    if a[2] != b[2]:
        first = i
        break
if first is None:
    print("the flows are the same over the %d common slice(s)%s" % (min(len(A), len(B)), " (one run goes on: its extra slices are its own)" if len(A) != len(len(B) * [0]) else ""))
else:
    lo = A[first][0]
    print("the hashes differ from slice %d on: A ends that slice at instruction %d, B at %d (--trace-from %d puts the recording on inside it)" % (lo, A[first][1], B[first][1], A[first - 1][1] if first else 0))
    for name, R in (("A", A), ("B", B)):
        print("--- %s:" % name)
        for s, ins, h in R[max(0, first - N): first + N + 1]:
            print("   slice %d  to instruction %d  hash %s" % (s, ins, h))
    # where they run different lengths
    if len(A) != len(B):
        print("A has %d slice(s), B %d: the shorter run %s" % (len(A), len(B), "returned earlier (a short refusal)" if min(len(A), len(B)) == first + 1 + N else "differs in length"))
