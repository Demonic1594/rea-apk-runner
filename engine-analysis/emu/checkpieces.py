#!/usr/bin/env python3
"""Check the pieces the field log lifts (ctx.py --fetchlog --firstsight) against the per-instruction trace of the
same run (ctx.py --live): every instruction of a piece must have, in the trace, the same registers read with the
same values and the same registers written with the same values.  What a piece lifted beyond the fetch that ends
it never ran and is skipped.

Usage: checkpieces.py PIECES LIVE [--limit N]
"""
import sys


def regs(t):
    return {int(x.split("=")[0]): int(x.split("=")[1], 16) for x in t.split(",") if x} if t else {}


def pieces(path):
    """(heading fields, [(pc, text, reads, writes, mem)]) per piece"""
    p, head = [], None
    for line in open(path):
        if line.startswith("# piece\tfetch"):
            continue
        if line.startswith("# piece"):
            head, p = line.rstrip("\n").split("\t"), []
        elif line.startswith("# end"):
            if head is not None:
                yield head, p
            head = None
        elif line.startswith("#"):
            continue
        elif head is not None:
            f = line.rstrip("\n").split("\t")
            p.append((int(f[1], 16), f[2], regs(f[3]), regs(f[4]), f[5]))
    return


def main():
    T, fetch_at, nf = [], {}, 0             # the trace, and for every line that is a fetch: its number
    for line in open(sys.argv[2]):
        if line.startswith("#"):
            continue
        f = line.rstrip("\n").split("\t")
        T.append((int(f[1], 16), f[2], regs(f[3]), regs(f[4])))
        if ";F" in ";" + f[5] or f[5].startswith("F"):
            nf += 1
            fetch_at.setdefault(nf, len(T) - 1)
    same = diff = lost = 0
    shown = 0
    for head, p in pieces(sys.argv[1]):
        stop = int(head[10], 16)           # what the piece lifted from this address on never ran
        i = fetch_at.get(int(head[1]))     # the fetch the piece starts with, in the trace
        if i is None:
            lost += len(p)
            continue
        for pc, text, reads, writes, mem in p:
            if pc >= stop:
                continue
            k = i                          # find this instruction in the trace: the next one at this address
            while k < len(T) and k < i + 200000 and T[k][0] != pc:
                k += 1
            if k >= len(T) or k >= i + 200000:
                lost += 1
                continue
            i = k
            e = T[i]
            if e[2] != reads or e[3] != writes:
                diff += 1
                if shown < (int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else 25):
                    shown += 1
                    bad = [r for r in set(e[2]) | set(reads) if e[2].get(r) != reads.get(r)] + [r for r in set(e[3]) | set(writes) if e[3].get(r) != writes.get(r)]
                    print("E+%#x %-40s trace reads %s writes %s | piece reads %s writes %s | %s" % (
                        pc, text,
                        ",".join("%d=%x" % (r, e[2][r]) for r in sorted(e[2])), ",".join("%d=%x" % (r, e[3][r]) for r in sorted(e[3])),
                        ",".join("%d=%x" % (r, reads[r]) for r in sorted(reads)), ",".join("%d=%x" % (r, writes[r]) for r in sorted(writes)),
                        ",".join(("read " if r in reads else "write ") + lively_name(r) for r in bad)))
            else:
                same += 1
            i += 1
    print("instructions compared: %d the same, %d different, %d not found in the trace" % (same, diff, lost))
    return 0 if diff == 0 else 1


def lively_name(r):
    return "nzcv" if r == 32 else "sp" if r == 31 else "x%d" % r


if __name__ == "__main__":
    sys.exit(main())
