#!/usr/bin/env python3
"""mt.py LO HI : 25 Dec 2026, minihook.log from LO to HI (MM:SS or HH:MM:SS): the engine's main thread's syscalls (their own times), the editor's execute
requests, the queue's start and its return (the marks put back), the results. Who moved first after a queue."""
import re, sys
D = "/tmp/opencode/cap201/b80x/logs/"
def tod(s):
    p = [int(x) for x in s.split(":")]
    return p[0] * 60 + p[1] if len(p) == 2 else p[0] * 3600 + p[1] * 60 + p[2]
lo, hi = tod(sys.argv[1]), tod(sys.argv[2])
ev = []
pat = re.compile(rb"minihook: \[(\d\d):(\d\d):(\d\d)\.(\d\d\d) UTC\] (.*)")
npat = re.compile(rb"notif: call: thread (\d+), (\w+), from \+(0x[0-9a-f]+), pc at the call\+(\d+), args \S+ \S+, at (\d\d):(\d\d):(\d\d)\.(\d+) UTC, (.*)")
for l in open(D + "minihook.log", "rb"):
    m = pat.match(l)
    if not m:
        continue
    t = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) + int(m.group(4)) / 1000
    if t < lo or t > hi:
        continue
    txt = m.group(5).decode("utf-8", "replace")
    n = npat.search(m.group(5))
    if n:
        if int(n.group(1)) != 27622:
            continue
        ts = int(n.group(5)) * 3600 + int(n.group(6)) * 60 + int(n.group(7)) + int(n.group(8)) / 1e6
        ev.append((ts, "      main: %s from +%s %s" % (n.group(2).decode(), n.group(3).decode(), n.group(9).decode()[:30])))
        continue
    if "marks of the queue put back" in txt:
        ev.append((t, "PUTBACK (the queue returned)"))
    elif "onNativeResult" in txt:
        mm = re.search(r"onNativeResult\((\d+), string\((\d+)\)\)", txt)
        ev.append((t, "RESULT code=%s len=%s" % (mm.group(1), mm.group(2))))
    elif "onNativeOutput" in txt:
        ev.append((t, "OUTPUT"))
    elif "onNativeRequest" in txt and "string(64)" in txt:
        mm = re.search(r"onNativeRequest\((\d+),", txt)
        ev.append((t, "REQUEST #%s" % mm.group(1)))
    elif "the plan armed" in txt:
        ev.append((t, "   armed (nativeQueue begins)"))
ev.sort()
prev = None
for t, s in ev:
    g = "" if prev is None else "+%6d" % round((t - prev) * 1000)
    prev = t
    print("%02d:%02d:%06.3f %8s  %s" % (int(t // 3600), int(t % 3600 // 60), t % 60, g, s))
