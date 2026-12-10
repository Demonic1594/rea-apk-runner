#!/usr/bin/env python3
"""A field log of the engine's machine (emu/fetchlog.py) as a listing: one line per field with what the
fields form - runs of consecutive addresses are grouped into "instructions" (as many fields as share a
handler sequence without a jump), and every jump of the address (backwards: a loop) is marked.

Usage: fetchview.py FETCH [N]
"""
import collections
import re
import sys


def main():
    rows = []
    for l in open(sys.argv[1]):
        if l.startswith("#"):
            continue
        f = l.rstrip("\n").split("\t")
        if len(f) < 8:
            continue
        rows.append((int(f[0]), int(f[1][4:], 16), int(f[2]), f[3], int(f[4], 16) if re.match(r"^[0-9a-f]+$", f[4]) else None,
                     int(f[5], 16) if re.match(r"^[0-9a-f]+$", f[5]) else None, f[6], int(f[7][4:], 16)))
    print("# %d fields; addresses E+0x%x .. E+0x%x" % (len(rows), min(r[7] for r in rows), max(r[7] for r in rows)))
    jumps = 0
    instr = []
    cur = []
    for k, r in enumerate(rows):
        if cur and r[7] != cur[-1][7] + cur[-1][2]:
            instr.append(cur)
            cur = []
            if r[7] < rows[k - 1][7]:
                jumps += 1
        cur.append(r)
    if cur:
        instr.append(cur)
    print("# %d group(s) of consecutive fields; %d backward jump(s)" % (len(instr), jumps))
    n = 0
    for g in instr:
        n += 1
        if len(sys.argv) > 2 and n > int(sys.argv[2]):
            break
        parts = []
        for r in g:
            parts.append("%d:%s" % (r[2], ("%x" % r[5]) if r[5] is not None else "?"))
        print("%6d  E+%07x  %s%s  keys %s" % (n, g[0][7], "  ".join(parts), "  <== backward" if n > 1 and g[0][7] < instr[n - 2][0][7] else "", ",".join(sorted({r[3] for r in g}))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
