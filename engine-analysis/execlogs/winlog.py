#!/usr/bin/env python3
"""winlog.py LOG SINCE UNTIL [SKIPREGEX] [MAX]   the lines of a Kawaii log (nokey.log / minihook.log: "<epoch ms> [<thread>] <text>") from SINCE to UNTIL
(HH:MM:SS of 2026-12-25 UTC, or epoch seconds), secrets masked (nklog.py's mask). SKIPREGEX drops the lines that match; MAX caps the output."""
import calendar, re, sys, time

DAY = (2026, 12, 25)


def epoch(s):
    """HH:MM:SS[.mmm] or MM:SS[.mmm] of DAY (2026-12-25 UTC), or epoch seconds"""
    if ":" in s:
        p = [float(x) for x in s.split(":")]
        if len(p) == 2:
            p = [DAY[3]] + p
        return calendar.timegm(DAY + (int(p[0]), int(p[1]), int(p[2]), 0, 0, 0)) + p[2] % 1
    return float(s)


def mask(s):
    s = re.sub(r"id#\w+", "id#<m>", s)
    s = re.sub(r"[A-Za-z0-9+/=_-]{28,}", "<long>", s)
    s = re.sub(r"\b[0-9a-fA-F]{20,}\b", "<hex>", s)
    return s


a = sys.argv[1:]
path, since, until = a[0], epoch(a[1]), epoch(a[2])
skip = re.compile(a[3]) if len(a) > 3 and a[3] else None
mx = int(a[4]) if len(a) > 4 else 400
width = int(a[5]) if len(a) > 5 else 300
out = []
with open(path, "rb") as f:
    for l in f:
        m = re.match(rb"\s*(?:\[[^\]]*\]\s*)*(\d{13})\s+(.*)", l)
        if not m:
            continue
        t = int(m.group(1)) / 1000.0
        if t < since or t >= until:
            continue
        txt = mask(re.sub(rb"^\[[^\]]*\]\s*", b"", m.group(2)).decode("utf-8", "replace").strip())
        if skip and skip.search(txt):
            continue
        out.append("%s %s" % (time.strftime("%H:%M:%S", time.gmtime(t)) + ("%.3f" % (t % 1))[1:], txt))
if len(out) > mx:
    out = out[:mx] + ["... (%d more)" % (len(out) - mx)]
for x in out:
    print(x[:width])
print("(%d line(s))" % len(out))
