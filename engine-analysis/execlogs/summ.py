#!/usr/bin/env python3
"""summ.py NAME [--from HH:MM:SS --to HH:MM:SS]   (25 Dec 2026, build 81)

What became of the presses drive.py made (taps-NAME.txt): nokey.log and minihook.log of the window read together, by the ms.
Without --from/--to the window is the first tap - 4 s to the last tap + 6 s. One block per press: what Java and the hook logged
between this tap and the next; then the count. Masks ids and long tokens (nklog.py's mask).

  "queue ok"        exec: nativeQueue ACCEPTED
  "REFUSED"         exec: nativeQueue REJECTED
  "state IDLE/ERROR"  exec: the runtime state of the console went to .. (the type 8: the engine's report of the run)
  "put back .."     exec: the marks of the queue before put back -> .. (waited .. ms of ..; the engine .. that run)
  "print"           the engine's onNativeOutput(..) of this press (the JNI trace)
  "engine: refused (53)"  the engine's onNativeResult(false, string(53)) (the JNI trace)"""
import calendar, os, re, sys, time

D = "/tmp/opencode/cap201/b81x/"
a = sys.argv[1:]
name = a[0]


def tod(s):
    p = [float(x) for x in s.split(":")]
    if len(p) == 2:
        p = [time.gmtime().tm_hour] + p
    return calendar.timegm(time.gmtime()[:3] + (int(p[0]), int(p[1]), int(p[2]), 0, 0, 0)) + p[2] % 1


def mask(s):
    s = re.sub(r"id#\w+", "id#<m>", s)
    return re.sub(r"[A-Za-z0-9+/=_-]{28,}", "<long>", s)


def requests(lo_, hi_):
    """the times of the editor's execute requests in a window (minihook.log's JNI trace): the presses, as the phone saw them"""
    out = []
    for l in open("/sdcard/KawaiiDebug/minihook.log", "rb"):
        m = re.match(rb"minihook: \[(\d\d):(\d\d):(\d\d)\.(\d\d\d) UTC\] (.*)", l)
        if m and b"onNativeRequest" in m.group(5) and b"string(64)" in m.group(5):
            t = calendar.timegm(time.gmtime()[:3] + (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0, 0, 0)) + int(m.group(4)) / 1000.0
            if lo_ <= t < hi_:
                out.append(t)
    return out


if name.startswith("req:"):      # no taps file: the presses are the requests of the --from/--to window
    lo, hi = tod(a[a.index("--from") + 1]), tod(a[a.index("--to") + 1])
    taps = requests(lo, hi)
else:
    taps = [float(l.split()[0]) for l in open(D + "taps-%s.txt" % name) if l[0].isdigit() and l.split()[1] != "end"]
lo = tod(a[a.index("--from") + 1]) if "--from" in a else taps[0] - 4
hi = tod(a[a.index("--to") + 1]) if "--to" in a else taps[-1] + 6
rows = []
for l in open("/sdcard/KawaiiDebug/nokey.log", "rb"):
    m = re.match(rb"\s*(?:\[[^\]]*\]\s*)*(\d{13})\s+(.*)", l)
    if not m:
        continue
    t = int(m.group(1)) / 1000.0
    if t < lo or t >= hi:
        continue
    txt = mask(re.sub(rb"^\[[^\]]*\]\s*", b"", m.group(2)).decode("utf-8", "replace").strip())
    if "exec: begin" in txt: tag = "exec: begin"
    elif "nativeQueue ACCEPTED" in txt:
        tag = "queue ok" + (" [left for the script thread]" if "left for the engine" in txt else " [80: put back at once]")
    elif "nativeQueue REJECTED" in txt: tag = "REFUSED " + txt.split("):", 1)[-1].strip()[:70]
    elif "runtime state of the console went to" in txt: tag = "state " + txt.split("went to ")[1].split(" (")[0] + "  " + txt.split("code")[1].strip(") ")[:4]
    elif "marks of the queue before put back" in txt: tag = "put back " + txt.split("-> ")[1]
    elif "marks of the queue put back ->" in txt: tag = "put back (at once) -> " + txt.split("-> ")[1]
    elif "exec: " in txt and "challenge" not in txt and "source length" not in txt and "the pair goes to nativeQueue" not in txt: tag = "J: " + txt[:110]
    else: continue
    rows.append((t, tag))
for l in open("/sdcard/KawaiiDebug/minihook.log", "rb"):
    m = re.match(rb"minihook: \[(\d\d):(\d\d):(\d\d)\.(\d\d\d) UTC\] (.*)", l)
    if not m:
        continue
    t = calendar.timegm(time.gmtime()[:3] + (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0, 0, 0)) + int(m.group(4)) / 1000.0
    if t < lo or t >= hi:
        continue
    txt = m.group(5).decode("utf-8", "replace")
    if "onNativeResult(0, string(53))" in txt: tag = "engine: refused (string(53))"
    elif "onNativeResult(" in txt:
        mm = re.search(r"onNativeResult\((\d+), string\((\d+)\)\)", txt)
        tag = "engine: onNativeResult(%s, string(%s))" % (mm.group(1), mm.group(2)) if mm else "engine: onNativeResult"
    elif "onNativeOutput(" in txt: tag = "print (onNativeOutput)"
    elif "onNativeRequest(" in txt and "string(64)" in txt: tag = "request (execute)"
    elif "marks of the queue put back" in txt: tag = "H: marks put back"
    else: continue
    rows.append((t, tag))
rows.sort()
blocks = [[] for _ in taps]
for t, tag in rows:
    k = 0
    for i, tt in enumerate(taps):
        if t >= tt - 0.004:
            k = i + 1
    if k:
        blocks[k - 1].append((t, tag))
cnt = {}
for i, b in enumerate(blocks):
    line = "  ".join("%+d %s" % (round((t - taps[i]) * 1000), tag) for t, tag in b)
    print("#%-2d %s  %s" % (i + 1, time.strftime("%H:%M:%S", time.gmtime(taps[i])) + ("%.2f" % (taps[i] % 1))[1:], line))
    for t, tag in b:
        key = tag.split(" [")[0] if tag.startswith("queue ok") else tag
        cnt[key] = cnt.get(key, 0) + 1
print("presses: %d" % len(taps))
for k in sorted(cnt):
    print("  %-44s %d" % (k, cnt[k]))
ran = sum(v for k, v in cnt.items() if k.startswith("print"))
ok = sum(v for k, v in cnt.items() if k.startswith("queue ok"))
print("queues ok %d | prints (scripts that ran, as far as the JNI trace shows) %d" % (ok, ran))
