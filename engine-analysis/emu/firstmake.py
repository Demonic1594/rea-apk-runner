#!/usr/bin/env python3
"""firstmake.py LIVE VALUE [VALUE ...]   in a --live recording, for each VALUE (hex, as a 64-bit word): the first line where it
is written -- into a register (the column of written registers) or into memory (W addr.size.value) -- with the line: the
instruction that MADE it, if the recording goes back far enough (otherwise the first copy of it that the recording sees)."""
import sys, re
vals = [int(v, 0) for v in sys.argv[2:]]
seen = {}
for raw in open(sys.argv[1], errors="replace"):
    f = raw.rstrip("\n").split("\t")
    if len(f) < 7 or not f[0].isdigit():
        continue
    for v in vals:
        if v in seen:
            continue
        h = "%x" % v
        reg = any(x.split("=", 1)[1] == h for x in f[4].split(",") if "=" in x)
        mem = re.search(r"W[0-9a-f]+\.\d+\.%s;" % h, f[5])
        if reg or mem:
            seen[v] = 1
            print("value %x: first written at line %s (%s): %-10s %-40s reads %-50s -> %-34s %s" % (
                v, f[0], "a register" if reg else "memory " + mem.group(0), f[1], f[2][:40], f[3][:50], f[4][:34], f[5][:70]))
for v in vals:
    if v not in seen:
        print("value %x: never written in this recording" % v)
