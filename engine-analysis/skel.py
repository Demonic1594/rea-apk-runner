#!/usr/bin/env python3
"""skel.py A.live B.live [SKIP_PC,SKIP_PC...] : two windows' skeletons (the CRC loop collapsed), aligned, with the first
difference and its surroundings; or with one file: the skeleton alone"""
import sys
LOOP = {"2777700", "2777704", "2777708", "277770c", "2777710", "2777714", "2777718", "277771c"}
def rows(p):
    L = open(p, encoding="utf-8", errors="replace").read().split("\n")
    R = []
    for l in L[1:]:
        f = l.split("\t")
        if l and f[0].isdigit():
            R.append(f + [""] * (8 - len(f)))
    return R
def c(r, i): return r[i] if i < len(r) else ""
def skeleton(R, loop):
    out = []; i = 0
    while i < len(R):
        r = R[i]
        if r[1] in loop:
            j = i
            while j < len(R) and R[j][1] in loop: j += 1
            out.append(("LOOP", i, j - i, "LOOP %8d instr, x28 %s -> %s, x5 %s" % (j - i, c(R[i], 3).split(",")[0], c(R[j - 1], 3).split(",")[0], c(R[j - 1], 3).split("=")[-1])))
            i = j
        else:
            out.append((r[1], i, 1, "%s %s | %s" % (r[1], c(r, 2)[:38], c(r, 5)[:66])))
            i += 1
    return out
if __name__ == "__main__":
    loop = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else LOOP
    SA = skeleton(rows(sys.argv[1]), loop)
    if len(sys.argv) > 2 and sys.argv[2] != "-":
        SB = skeleton(rows(sys.argv[2]), loop)
        print("skeleton: A %d entries, B %d" % (len(SA), len(SB)))
        k0 = None
        for k in range(min(len(SA), len(SB))):
            a, b = SA[k], SB[k]
            if a[0] != b[0] or (a[0] != "LOOP" and a[1] != b[1]):
                k0 = k; break
        if k0 is None:
            print("the same skeleton (the loops may differ in length only)")
            for k in range(min(len(SA), len(SB))):
                if SA[k][0] == "LOOP" and SA[k][2] != SB[k][2]: print("  k=%d %s  ||  %s" % (k, SA[k][3], SB[k][3]))
        else:
            print("first skeleton difference at k=%d" % k0)
            for kk in range(max(0, k0 - 14), min(k0 + 45, len(SA))): print("   A %4d %s" % (kk, SA[kk][3]))
            print("   ---")
            for kk in range(max(0, k0 - 14), min(k0 + 45, len(SB))): print("   B %4d %s" % (kk, SB[kk][3]))
    else:
        for k, e in enumerate(SA): print("  %4d %s" % (k, e[3]))
