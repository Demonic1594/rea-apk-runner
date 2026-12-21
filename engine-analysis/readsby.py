#!/usr/bin/env python3
"""readsby.py READS.txt STEM.ctx.json : the reads of a run that ctx.py logs outside the thread's stack, by region
(the engine's natives, its read-only data, its data, the VM's code and streams, and everything else: other libraries,
the Java heap, the engine's hidden blocks), then the foreign ones by 64 KiB block with the first fetch, the count and
the reading instructions"""
import sys, re, json, collections
E = int(json.load(open(sys.argv[2]))["base"], 16)
LINE = re.compile(r"^E\+0x([0-9a-f]+)\s+(.*?)\s+\[0x([0-9a-f]+)(?: \(E\+0x[0-9a-f]+\))?\] (\d+) = 0x([0-9a-f]+)")
def region(a):
    o = a - E
    if 0 <= o < 0x249d000: return "natives' code (literals, tables)"
    if 0x24a0000 <= o < 0x2550000: return "read-only data (vtables, sub-programs)"
    if 0x2550000 <= o < 0x26fc000: return "data (the licence state)"
    if 0x26fc000 <= o < 0x7c61000: return "the VM's code and streams"
    if o >= 0x7c61000: return "data after the image (0x7c6..)"
    return "foreign"
C = collections.Counter(); first = {}
foreign = collections.OrderedDict()
n = 0
for i, l in enumerate(open(sys.argv[1], encoding="utf-8", errors="replace"), 1):
    m = LINE.match(l)
    if not m: continue
    n += 1
    a = int(m.group(3), 16); r = region(a)
    C[r] += 1; first.setdefault(r, i)
    if r == "foreign":
        k = (a >> 16) << 16
        e = foreign.setdefault(k, {"n": 0, "first": i, "pcs": collections.Counter(), "sizes": collections.Counter(), "last": i})
        e["n"] += 1; e["last"] = i; e["pcs"][int(m.group(1), 16)] += 1; e["sizes"][int(m.group(4))] += 1
print("%d reads logged (the thread's stack is not logged by ctx.py)" % n)
for r, c in C.most_common(): print("   %-44s %8d   first at line %d" % (r, c, first[r]))
print("--- the foreign reads, by 64 KiB block (address, count, first..last line, sizes, the first reading instructions):")
for k, e in list(foreign.items())[:60]:
    pcs = ", ".join("E+%x" % p for p in list(e["pcs"])[:4])
    print("   0x%x  x%-7d lines %d..%d  sizes %s  from %s%s" % (k, e["n"], e["first"], e["last"], dict(e["sizes"]), pcs, " ..." if len(e["pcs"]) > 4 else ""))
print("   (%d block(s) in all)" % len(foreign))
