#!/usr/bin/env python3
"""What each stream field is used for.

Reads the slice listings written by ctx.py --slice (one block per fetched field: the instructions of
the handler that touch field-derived data or decide control flow) and classifies every field by the
first use of its decoded register D:

  slot+load    add xA, sp, D   then a load  through xA            D is the offset of a frame slot
  slot+store   add xA, sp, D   then a store through xA            (sp + D + index register)
  displacement add xT, xT, D   (sign-extended)                     D is the distance to the next piece
  immediate    the decoded value itself is stored (2, 4 or 8 bytes)
  pointer-deref  a load with D as address register
  other        none of the above inside the slice

Usage: fieldroles.py SLICE [SLICE ...]      (prints one table per file and one for all files)
"""
import collections
import re
import sys

FETCH = re.compile(r"^fetch (\d+)\s+handler (E\+0x[0-9a-f]+)\s+field (E\+0x[0-9a-f]+)\s+(\d+) byte\(s\)")
INS = re.compile(r"^\s+(E\+0x[0-9a-f]+)\s+(\S+)\s*(.*)$")


def num(r):
    r = r.strip()
    return int(r[1:]) if re.match(r"^[wx]\d+$", r) else -1


def regs(ops):
    out = set()
    for x in ops:
        for t in x.replace("[", " ").replace("]", " ").replace(",", " ").split():
            if re.match(r"^[wx]\d+$", t):
                out.add(int(t[1:]))
    return out


def load(path):
    rows, cur = [], None
    with open(path) as f:
        for line in f:
            mo = FETCH.match(line)
            if mo:
                cur = [int(mo.group(4)), None, []]
                rows.append(cur)
                continue
            mi = INS.match(line)
            if not (mi and cur is not None):
                continue
            ops = [x.strip() for x in mi.group(3).split(",")]
            cur[2].append((mi.group(2), ops))
            if cur[1] is None and mi.group(2) == "eor" and len(ops) == 3 and ops[1] == ops[0]:
                cur[1] = num(ops[0])
    return rows


def role(size, d, full):
    cut = len(full)
    for i, (m, o) in enumerate(full):
        if m.startswith("br"):
            cut = i + 1
            break
    L = full[:cut]
    bases = {num(o[0]) for m, o in L if m == "add" and len(o) == 3 and o[1] == "sp" and num(o[2]) == d}
    disp = any(m == "add" and len(o) >= 3 and o[1] == o[0] and num(o[2]) == d for m, o in L)
    ld = [(m, o) for m, o in L if m.startswith("ld") and regs(o[1:]) & bases]
    st = [(m, o) for m, o in L if m.startswith("st") and regs(o[1:]) & bases]
    if bases:
        k = "slot+load" if ld else ("slot+store" if st else "slot-only")
    elif disp:
        k = "displacement" + ("+stored" if any(m.startswith("st") and num(o[0]) == d for m, o in L) else "")
    elif any(m.startswith("st") and num(o[0]) == d for m, o in L):
        k = "immediate"
    elif any(m.startswith("ld") and num(o[0]) == d for m, o in L):
        k = "pointer-deref"
    else:
        k = "other"
    return k, [(m, o) for m, o in (ld or st)]


def table(stat, title):
    print(title)
    for size in sorted(stat):
        tot = sum(stat[size].values())
        print("  %dB  %5d  " % (size, tot) + ", ".join(
            "%s %d (%.1f%%)" % (k, v, 100.0 * v / tot) for k, v in stat[size].most_common(6)))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    every = collections.defaultdict(collections.Counter)
    ins = collections.Counter()
    for path in argv[1:]:
        rows = load(path)
        stat = collections.defaultdict(collections.Counter)
        for size, d, full in rows:
            k, mem = role(size, d, full)
            stat[size][k] += 1
            every[size][k] += 1
            for m, _ in mem:
                ins[m] += 1
        table(stat, "%s  (%d fields)" % (path, len(rows)))
    if len(argv) > 2:
        table(every, "all files  (%d fields)" % sum(sum(c.values()) for c in every.values()))
    print("access instructions seen through slot addresses: " +
          ", ".join("%s %d" % kv for kv in ins.most_common(8)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
