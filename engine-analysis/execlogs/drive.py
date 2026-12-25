#!/usr/bin/env python3
"""drive.py [--skip-launch] [--fast N] [--fast-gap S] [--slow N] [--slow-gap S] [--spam N] [--name NAME]

25 Dec 2026, build 81: Kawaii from a cold start into a game on the agent's display, and the editor's Execute tapped as asked -- the taps
at known times, so that nokey.log and minihook.log can be read for exactly them (summ.py). Through adb: `input -d <display>` and
`screencap -d <SurfaceFlinger id>` into a file of /sdcard (read from there: `exec-out screencap` answered something that is not a PNG
on this display). The way is fastexec.py's: launch, the "Continue" card of the baseplate, Play, the game's top bar, the dock, the
Execute button by its colour. Every step says its time; the taps are written to taps-NAME.txt (host epoch seconds).

  --fast N --fast-gap S     N taps, S seconds apart (default 12, 0.12)
  --slow N --slow-gap S     N taps, S seconds apart (default 8, 1.5)
  --spam N                  N taps as fast as adb takes them (about 60-90 ms apart)
The first Execute (the one that opens nothing: the button itself) is a press too.
"""
import io, os, subprocess, sys, time
import numpy as np
from PIL import Image

ADB = ["/usr/bin/adb", "-s", open("/tmp/opencode/adbport.txt").read().strip()]
SF = os.environ.get("SFID", open("/tmp/opencode/cap201/b81x/display.txt").read().split("SFID=")[1].split()[0])
DID = os.environ.get("DID", open("/tmp/opencode/cap201/b81x/display.txt").read().split("DID=")[1].split()[0])
OUT = "/tmp/opencode/cap201/b81x"
T0 = time.time()


def say(what):
    print("%6.1f s  %s" % (time.time() - T0, what), flush=True)


def sh(*a):
    return subprocess.run(ADB + list(a), capture_output=True, text=True)


def tap(x, y):
    sh("shell", "input", "-d", DID, "tap", str(int(x)), str(int(y)))


def swipe(x1, y1, x2, y2, ms):
    sh("shell", "input", "-d", DID, "swipe", str(int(x1)), str(int(y1)), str(int(x2)), str(int(y2)), str(ms))


def shot():
    sh("shell", "screencap", "-d", SF, "-p", "/sdcard/kawaii-shot.png")
    for _ in range(6):
        try:
            return np.array(Image.open("/sdcard/kawaii-shot.png").convert("RGB"))
        except Exception:
            time.sleep(0.4)
    raise SystemExit("no screenshot of display " + DID)


def band(a):
    rows = np.nonzero(a.max(axis=(1, 2)) > 24)[0]
    return (int(rows.min()), int(rows.max())) if len(rows) else (0, -1)


def centroid(mask, y0, y1, xmin=0, xmax=1440):
    m = mask[y0:y1, xmin:xmax]
    ys, xs = np.nonzero(m)
    if len(xs) < 400:
        return None
    return (xmin + int(np.median(xs)), y0 + int(np.median(ys)))


def blue(a):       # the Play button (about 52, 110, 245)
    r, g, b = a[..., 0].astype(int), a[..., 1].astype(int), a[..., 2].astype(int)
    return (b > 200) & (r < 120) & (g > 70) & (g < 160) & (b - r > 110)


def lilac(a):      # the Execute button (a light purple, about 215, 170, 240)
    r, g, b = a[..., 0].astype(int), a[..., 1].astype(int), a[..., 2].astype(int)
    return (r > 175) & (g > 120) & (g < 215) & (b > 200) & (b - g > 25) & (r - g > 20)


def arg(name, default, kind=float):
    return kind(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default


skip = "--skip-launch" in sys.argv
name = arg("--name", "run", str)
fast_n, fast_gap = arg("--fast", 12, int), arg("--fast-gap", 0.12)
slow_n, slow_gap = arg("--slow", 8, int), arg("--slow-gap", 1.5)
spam_n = arg("--spam", 10, int)
taps = []

if not skip:
    sh("shell", "am", "force-stop", "com.roblox.client")
    time.sleep(1.5)
    sh("shell", "am", "start", "--display", DID, "--user", "0", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
       "-n", "com.roblox.client/.startup.LauncherAliasMain")
    say("launched on display " + DID)
    time.sleep(19)
    a = shot(); y0, y1 = band(a)
    say("the app's band: y %d..%d" % (y0, y1))
    if y1 - y0 < 900:
        swipe(700, y1 - 30, 700, y0 + 110, 400)
        time.sleep(1.6)
        a = shot(); y0, y1 = band(a)
        tap(370, y1 - 125)
        say("band layout: the Continue card tapped at y %d" % (y1 - 125))
    else:
        tap(212, 1836)
        say("full layout: the Continue card tapped")
    time.sleep(2.6)
    a = shot(); y0, y1 = band(a)
    c = centroid(blue(a), y0, y1)
    if c:
        tap(*c)
    else:
        tap(811 if y1 - y0 < 900 else 694, 1764 if y1 - y0 < 900 else 429)
    say("Play tapped at %s" % (c,))

    def game_ready():   # the game's top bar: the dark menu button at the left, the bright sky around it
        for _ in range(18):
            time.sleep(1.0)
            a = shot()
            if a[1285:1300, 60:80].mean() < 45 and a[1245:1265, 60:80].mean() > 150:
                return True
        return False
    ready = game_ready()
    say("the game's top bar %s" % ("seen" if ready else "NOT seen: going on all the same"))
    time.sleep(3.0)
    c = None
    for tries in range(3):
        tap(1412, 1537)
        time.sleep(2.6)
        a = shot(); y0, y1 = band(a)
        c = centroid(lilac(a), y0, y1, 880, 1440)
        if c:
            break
        if tries == 0:
            tap(995, 1363)      # the leaderboard may have taken the tap: closed
            time.sleep(1.0)
    exe = c if c else (1187, 1317)
    say("Execute is at %s (found by colour: %s, %d try(ies))" % (exe, bool(c), tries + 1))
else:
    exe = (arg("--exe-x", 1187, int), arg("--exe-y", 1317, int))
    say("no launch: Execute taken as %s" % (exe,))

open(os.path.join(OUT, "exe.txt"), "w").write("%d %d\n" % (exe[0], exe[1]))     # for taps.py and summ.py: where Execute is
if "--no-press" in sys.argv:
    say("--no-press: Execute is at %s, written to exe.txt; nothing pressed" % (exe,))
    raise SystemExit(0)
time.sleep(1.0)
log = open(os.path.join(OUT, "taps-%s.txt" % name), "w")
log.write("%.3f start exe=%d,%d\n" % (time.time(), exe[0], exe[1]))


def press(kind):
    t = time.time()
    tap(*exe)
    taps.append((t, kind))
    log.write("%.3f %s\n" % (t, kind))
    log.flush()


def series(label, n, gap):
    if n <= 0:
        return
    say("%s: %d tap(s)" % (label, n))
    for i in range(n):
        press(label)
        if gap > 0:
            time.sleep(gap)
    time.sleep(2.5)       # the last one's run, and the engine's report of it


series("single", 1, 0)
time.sleep(2.0)
series("slow", slow_n, slow_gap)
series("fast", fast_n, fast_gap)
series("spam", spam_n, 0)
time.sleep(3.0)
log.write("%.3f end\n" % time.time())
log.close()
say("%d tap(s) in all; taps-%s.txt" % (len(taps), name))
