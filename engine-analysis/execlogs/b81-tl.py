#!/usr/bin/env python3
"""tl.py NAME [--pad-lo S] [--pad-hi S]   (25 Dec 2026, build 81): what each press of taps-NAME.txt became, in one list by the ms --
the taps, the editor's requests, NoKey's exec: lines, the hook's lines, the engine's callbacks into Java (the JNI trace)."""
import calendar, re, sys, time
name = sys.argv[1]
a = sys.argv[2:]
pad_lo = float(a[a.index("--pad-lo") + 1]) if "--pad-lo" in a else 1.0
pad_hi = float(a[a.index("--pad-hi") + 1]) if "--pad-hi" in a else 14.0
taps = [float(l.split()[0]) for l in open("/tmp/opencode/cap201/b81x/taps-%s.txt" % name) if l[0].isdigit() and l.split()[1] != "end"]
lo, hi = taps[0] - pad_lo, taps[-1] + pad_hi
rows = []
for l in open("/sdcard/KawaiiDebug/nokey.log", "rb"):
    m = re.match(rb"\s*(?:\[[^\]]*\]\s*)*(\d{13})\s+(.*)", l)
    if not m:
        continue
    t = int(m.group(1)) / 1000.0
    if t < lo or t >= hi:
        continue
    txt = re.sub(rb"^\[[^\]]*\]\s*", b"", m.group(2)).decode("utf-8", "replace").strip()
    txt = re.sub(r"[A-Za-z0-9+/=_-]{28,}", "<long>", txt)
    if "exec: begin" in txt: k = "J BEGIN " + txt.split("file=")[1]
    elif "source length" in txt: k = "J source " + txt.split("=")[1].strip() + " chars"
    elif "nativeQueue ACCEPTED" in txt: k = "J queue ok"
    elif "nativeQueue REJECTED" in txt: k = "J REFUSED " + txt[-90:]
    elif "runtime state" in txt: k = "J state " + txt.split("went to ")[1].split(" (")[0] + " (" + txt.split("after the last queue")[0].split(", ")[-1] + ")"
    elif "marks of the queue before" in txt: k = "J put back" + txt.split("->")[1].split("(")[0].strip() + " (" + txt.split("waited ")[1].split(";")[0] + "; " + txt.split("the engine ")[1].rstrip(")") + ")"
    elif "exec: native call threw" in txt: k = "J THREW " + txt[:140]
    elif "ui event: type 12" in txt and "execute" in txt: k = "J editor asks execute"
    else: continue
    rows.append((t, k))
for l in open("/sdcard/KawaiiDebug/minihook.log", "rb"):
    m = re.match(rb"minihook: \[(\d\d):(\d\d):(\d\d)\.(\d\d\d) UTC\] (.*)", l)
    if not m:
        continue
    t = calendar.timegm(time.gmtime()[:3] + (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0, 0, 0)) + int(m.group(4)) / 1000.0
    if t < lo or t >= hi:
        continue
    txt = m.group(5).decode("utf-8", "replace")
    if "onNativeResult(0" in txt: k = "H ENGINE REFUSED string(" + re.search(r"string\((\d+)\)\)", txt).group(1) + ")"
    elif "onNativeResult(1" in txt: k = "H engine: the run is over (true)"
    elif "onNativeOutput" in txt: k = "H print string(" + re.search(r"onNativeOutput\(string\(\d+\), string\((\d+)\)\)", txt).group(1) + ")"
    elif "onNativeRequest" in txt and "string(64)" in txt: k = "H request (execute)"
    else: continue
    rows.append((t, k))
rows += [(t, "TAP") for t in taps]
rows.sort()
prev = None
for t, k in rows:
    g = "" if prev is None else "+%5d" % round((t - prev) * 1000)
    prev = t
    print("%s %6s  %s" % (time.strftime("%H:%M:%S", time.gmtime(t)) + ("%.3f" % (t % 1))[1:], g, k))
