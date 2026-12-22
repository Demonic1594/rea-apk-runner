#!/usr/bin/env python3
"""datasum.py DATA.txt [DATA.txt ...]   what a replay read and wrote in the engine's own data (ctx.py --io-data): grouped by 32-byte block,
per file: the reads (count, the pcs, the first values), then the writes."""
import re, sys, collections
def load(path):
    reads = collections.OrderedDict(); writes = []
    for l in open(path, errors="replace"):
        m = re.match(r"E\+0x([0-9a-f]+)\s+(.*?)\s+\[E\+0x([0-9a-f]+)\] (\d+) = 0x([0-9a-f]+)\s+fetch", l)
        if m:
            reads.setdefault((int(m.group(3), 16), int(m.group(4), 16)), []).append((int(m.group(1), 16), int(m.group(5), 16)))
            continue
        m = re.match(r"E\+0x([0-9a-f]+)\s+(.*?)\s+\[E\+0x([0-9a-f]+)\] (\d+) <= 0x([0-9a-f]+) \(write\)", l)
        if m:
            writes.append((int(m.group(1), 16), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)))
    return reads, writes
for path in sys.argv[1:]:
    reads, writes = load(path)
    print("=== %s: %d reads (%d distinct address/size), %d writes" % (path, sum(len(v) for v in reads.values()), len(reads), len(writes)))
    blocks = collections.OrderedDict()
    for (addr, size), occ in sorted(reads.items()):
        blocks.setdefault(addr >> 5 << 5, []).append((addr, size, occ))
    for b, items in blocks.items():
        n = sum(len(o[2]) for o in items)
        pcs = sorted(set(p for _, _, o in items for p, _ in o))
        vals = " ".join("+%x=%s" % (a - b, ",".join("%x" % v for _, v in o[:2])) for a, s, o in items[:5])
        print("  E+0x%07x %3d read(s) %d addr  pcs %s  %s" % (b, n, len(items), " ".join("E+%x" % p for p in pcs[:2]), vals[:150]))
    print("  writes (%d): %s" % (len(writes), " ".join("E+%x:[E+%x]%d<=%x" % (pc, a, s, v & 0xffffffffffffffff) for pc, a, s, v in writes[:30])))
