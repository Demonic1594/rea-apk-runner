#!/usr/bin/env python3
"""Compare the light field log (emu/fetchlog.py: STEM.fetch.txt) with the keys file the per-instruction
tracker writes for the same run (emu/taint.py: STEM.keys), fetch by fetch, and summarise where they differ.

Usage: fetchcmp.py KEYS FETCH
"""
import collections
import re
import sys


def hx(t):
    return int(re.search(r"([0-9a-f]+)$", t).group(1), 16)


def load_keys(path):
    rows = collections.OrderedDict()
    dups = 0
    for l in open(path):
        f = l.rstrip("\n").split("\t")
        if len(f) < 8 or f[0] == "fetch":
            continue
        n = int(f[0])
        if n in rows:
            dups += 1
            continue
        rows[n] = (hx(f[1]), int(f[2]), int(f[3][1:]), hx(f[4]), hx(f[5]))
    return rows, dups


def load_fetch(path):
    rows = collections.OrderedDict()
    for l in open(path):
        if l.startswith("#"):
            continue
        f = l.rstrip("\n").split("\t")
        if len(f) < 8:
            continue
        rows[int(f[0])] = f
    return rows


def main():
    keys, dups = load_keys(sys.argv[1])
    mine = load_fetch(sys.argv[2])
    same = diff = unk = other = miss = 0
    ex = collections.deque(maxlen=10)
    for n, r in keys.items():
        m = mine.get(n)
        if m is None:
            miss += 1
            continue
        if m[1] != "E+0x%x" % r[0] or int(m[2]) != r[1]:
            other += 1
            continue
        if m[6] == "?":
            unk += 1
            continue
        if int(m[4], 16) == r[3] and int(m[5], 16) == r[4]:
            same += 1
        else:
            diff += 1
            ex.append((n, m[1:7], "reference: key x%d %x -> %x" % (r[2], r[3], r[4])))
    print("keys rows %d (%d duplicate(s) dropped); fetch rows %d" % (len(keys), dups, len(mine)))
    print("same %d | different %d | unknown %d | another handler %d | missing %d" % (same, diff, unk, other, miss))
    if len(keys) + dups:
        print("agreement on the rows with the same handler: %.3f%%" % (100.0 * same / max(1, same + diff + unk)))
    for e in ex:
        print("  ", e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
