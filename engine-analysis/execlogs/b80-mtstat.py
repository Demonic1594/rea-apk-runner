#!/usr/bin/env python3
"""mtstat.py : build 80's test (25 Dec 2026 05:07:08-05:07:57 UTC): for every accepted queue, how many clock calls the engine's main
thread (27622) made in the 15 ms before the marks were put back, by what became of the press (mt.py's reading, counted)."""
import os
import re
pat = re.compile(rb"minihook: \[(\d\d):(\d\d):(\d\d)\.(\d\d\d) UTC\] (.*)")
npat = re.compile(rb"notif: call: thread (\d+), (\w+), from \+(0x[0-9a-f]+), pc at the call\+(\d+), args \S+ \S+, at (\d\d):(\d\d):(\d\d)\.(\d+) UTC")
ev = []
for l in open(os.environ.get("KLOGS", "/sdcard/KawaiiDebug").rstrip("/") + "/minihook.log", "rb"):
    m = pat.match(l)
    if not m:
        continue
    t = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) + int(m.group(4)) / 1000
    if t < 5 * 3600 + 7 * 60 + 8 or t > 5 * 3600 + 7 * 60 + 58:
        continue
    txt = m.group(5)
    n = npat.search(txt)
    if n and int(n.group(1)) == 27622:
        ev.append((int(n.group(5)) * 3600 + int(n.group(6)) * 60 + int(n.group(7)) + int(n.group(8)) / 1e6, "clk" if n.group(2) == b"clock_gettime" else n.group(2).decode()))
        continue
    if b"marks of the queue put back" in txt:
        ev.append((t, "PUT"))
    elif b"onNativeResult(0" in txt:
        ev.append((t, "FAIL"))
    elif b"onNativeResult(1" in txt:
        ev.append((t, "OK"))
ev.sort()
stats = {k: [0, 0, 0, 0] for k in ("OK", "FAIL", "none")}
for i, (t, k) in enumerate(ev):
    if k != "PUT":
        continue
    out = "none"                      # what became of it: the engine's report within 400 ms, before the next put-back
    for t2, k2 in ev[i + 1:]:
        if t2 - t > 0.4 or k2 == "PUT":
            break
        if k2 in ("OK", "FAIL"):
            out = k2
            break
    before = sum(1 for t2, k2 in ev if k2 == "clk" and t - 0.015 <= t2 < t)
    stats[out][min(before, 3)] += 1
for o in ("OK", "FAIL", "none"):
    print("%-5s (ran / refused / nothing)  main-thread clock calls in the 15 ms before the put-back:  none %d, one %d, two %d, three or more %d   (presses: %d)"
          % (o, *stats[o], sum(stats[o])))
