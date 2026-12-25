#!/usr/bin/env python3
"""tl.py SINCE UNTIL : nokey.log and minihook.log of 2026-12-25 merged by time (ms), the lines of the queue: the editor's requests, the
exec: lines, the engine's callbacks into Java (uitrace), the UI events of type 8 (a result handed to the UI). Secrets masked."""
import os, re, sys, time
sys.path.insert(0, "/tmp/opencode/cap201/b80x")
D = os.environ.get("KLOGS", "/sdcard/KawaiiDebug").rstrip("/") + "/"   # the phone's logs as this box sees them, or copies


def mask(s):
    s = re.sub(r"id#\w+", "id#<m>", s)
    s = re.sub(r"[A-Za-z0-9+/=_-]{28,}", "<long>", s)
    return re.sub(r"\b[0-9a-fA-F]{20,}\b", "<hex>", s)


def tod(s):
    h, mi, se = s.split(":")
    return int(h) * 3600 + int(mi) * 60 + float(se)


since, until = tod(sys.argv[1]), tod(sys.argv[2])
short = len(sys.argv) > 3 and sys.argv[3] == "short"
rows = []
with open(D + "nokey.log", "rb") as f:
    for l in f:
        m = re.match(rb"\s*(?:\[[^\]]*\]\s*)*(\d{13})\s+(.*)", l)
        if not m:
            continue
        t = int(m.group(1)) / 1000.0
        if t < 1798156800 + since or t >= 1798156800 + until:
            continue
        txt = mask(re.sub(rb"^\[[^\]]*\]\s*", b"", m.group(2)).decode("utf-8", "replace").strip())
        if not re.search(r"ui event: type (8|12)|exec: |offline authorisation|the lease", txt):
            continue
        txt = re.sub(r"\s*\[this type's call \d+\]", "", txt)
        txt = re.sub(r"the plan: malloc\(237\) x1, memchr x6, memset\(640\) x3, the copy freed; its line 4 made the script's fingerprint; back to the pair's; ", "plan ok: ", txt)
        txt = re.sub(r"challenge\[64\]= <long>", "challenge[64]= <64hex>", txt)
        rows.append((t, "J", txt))
with open(D + "minihook.log", "rb") as f:
    for l in f:
        m = re.match(rb"minihook: \[(\d\d):(\d\d):(\d\d)\.(\d\d\d) UTC\] (.*)", l)
        if not m:
            continue
        t = 1798156800 + int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) + int(m.group(4)) / 1000.0
        if t < 1798156800 + since or t >= 1798156800 + until:
            continue
        txt = m.group(5).decode("utf-8", "replace")
        if "uitrace: ask " in txt or "the engine asked for" in txt:
            continue
        if not re.search(r"uitrace: su\.paramore|exec: ", txt):
            continue
        txt = mask(txt)
        txt = txt.replace("uitrace: su.paramore.kawaiilua.ui.", "N: ")
        txt = re.sub(r"\s*\[(\d+); thread (\d+)\]", lambda mm: " <%s,t%s>" % (mm.group(1), mm.group(2)), txt)
        txt = txt.replace("KawaiiNativeUi.onNativeRequest(", "request(").replace("KawaiiLuaRuntimeBridge.onNativeResult(", "RESULT(").replace("KawaiiLuaRuntimeBridge.onNativeOutput(", "OUTPUT(")
        txt = txt.replace("exec: the engine's pending challenge replaced by a captured pair's (bit(s) 1)", "pair put")
        txt = txt.replace("exec: the marks of the queue put back as before it (", "marks back (")
        rows.append((t, "H", txt))
rows.sort(key=lambda r: r[0])
prev = None
for t, k, txt in rows:
    gap = "" if prev is None else "+%d" % round((t - prev) * 1000)
    prev = t
    if short and not re.search(r"request\(|RESULT|OUTPUT|exec: begin|ACCEPTED|REJECT|type 8", txt):
        continue
    print("%s %5s %s %s" % (time.strftime("%H:%M:%S", time.gmtime(t)) + ("%.3f" % (t % 1))[1:], gap, k, txt[:210]))
