#!/usr/bin/env python3
"""replay.py TAG STEM CALL [ctx.py's arguments...]   -- one replay of a captured native, laid out as layout.py lays a
capture out (cap192/<pid>/cap-<pid>-<call>-<name>-*, engine, maps.txt, dumps/dump-b4), on the runner or on the box.

Calls ctx.py exactly as /tmp/opencode/cap201/replay.sh does, so that the results compare with the replays made on the box:
the native is CALLED from the saved state of the thread that was about to let it run (x0 = the emulator's JNIEnv, x2 .. the
arguments as the phone's handles: --call CALL --keep-args --real-env --real-lr --java-calls), the clock of the capture
(--boot-epoch from the ctx.json's time and boottime), the certificate "kawaii", the APK, the application's uid and the
device's own android id.

  TAG    out/TAG.out gets everything ctx.py prints; its RESULT lines are repeated here
  STEM   the capture without its suffixes (cap192/6814/cap-6814-1-authorize)
  CALL   the native's address from the engine's load address: 0x1386adc authorize, 0x13842a0 beginauthorization,
         0x1388b9c authorizationvalid, 0x13896b4 bootstrap, 0x1380eec install, 0x138225c begin, 0x1382a24 queue
  the rest goes to ctx.py as it is (--quiet --no-io --max-instructions N --fetchlog out/TAG.fetch --fetch-light ...)

Where the rest comes from (nothing secret is printed or put on a command line of a log):
  the APK       EMU_APK, else work/dl/base_201.apk (the runner), else /sdcard/KawaiiDebug/base-original.apk (the box)
  the uid       EMU_UID, else <the pid's directory>/uid.txt, else <STEM's directory>/../uid.txt, else read from the
                ApplicationInfo objects of the capture (engine-analysis/capobj.py: the int in 10000..19999)
  android id    EMU_ANDROID_ID_FILE, else cap192/android-id.txt beside the pid's directory, else ../android-id.txt;
                the file holds the device's own id (never the parked android_id.txt of a spoofing session)
  the emulator  ctx.py and emu.py beside this file
The working directory stays where it is (paths of STEM and out/ are relative to it).
"""
import json
import os
import re
import struct
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
repo = os.path.dirname(os.path.dirname(here))


SPANS = {"2.0.2": 0x82f5000, "2.0.1": 0x7ec4000}         # how far the engine's mappings reach, per vendor build (emu.py: PROFILE[name]["size"])


def profile_of(piddir):
    """the engine version of a capture (cap192/<pid>): EMU_PROFILE, else read from its maps.txt -- the span of the mappings of the
    engine's library (libzstd-jni-1.5.7-6.so) against SPANS"""
    asked = os.environ.get("EMU_PROFILE")
    if asked:
        return asked
    lo = hi = None
    try:
        for l in open(os.path.join(piddir, "maps.txt")):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) \S+ .*libzstd-jni-1\.5\.7-6\.so", l)
            if m:
                a, b = int(m.group(1), 16), int(m.group(2), 16)
                lo = a if lo is None else min(lo, a)
                hi = b if hi is None else max(hi, b)
    except OSError:
        pass
    if lo is not None:
        for name, span in SPANS.items():
            if hi - lo == span:
                return name
    sys.exit("replay.py: the engine version of %s is not known (its mappings span 0x%x; EMU_PROFILE names it: %s)" % (piddir, (hi - lo) if lo is not None else 0, ", ".join(SPANS)))


def main():
    a = sys.argv[1:]
    if len(a) < 3:
        sys.exit(__doc__)
    tag, stem, call, rest = a[0], a[1], a[2], a[3:]
    ctx = json.load(open(stem + ".ctx.json"))
    piddir = os.path.dirname(stem)
    out = os.environ.get("EMU_OUT", "out")
    os.makedirs(out, exist_ok=True)

    # relative to the working directory first (the runner's jobs run in work/), then from the repository's root
    apk = os.environ.get("EMU_APK") or next((p for p in ("dl/base_201.apk", "work/dl/base_201.apk", "/storage/emulated/0/apks/base_201.apk",
                                                         "/sdcard/KawaiiDebug/base-original.apk") if os.path.exists(p)), "work/dl/base_201.apk")
    if not os.path.exists(apk):
        sys.exit("replay.py: the APK is not there (%s): every open of the engine's APK would fail (21 Dec 2026, the challenge: null)" % apk)
    epoch = ctx["time"] - int(ctx.get("boottime_ns") or 0) / 1e9 if ctx.get("boottime_ns") else None

    uid = os.environ.get("EMU_UID")
    for p in (os.path.join(piddir, "uid.txt"), os.path.join(piddir, "..", "uid.txt")):
        if not uid and os.path.exists(p):
            uid = open(p).read().strip()
    if not uid:
        try:
            r = subprocess.run([sys.executable, os.path.join(repo, "engine-analysis", "capobj.py"), stem, "uid", "com.roblox.client"],
                               capture_output=True, text=True)
            # capobj.py prints "uid-candidate N count" lines: the int beside a reference to the package's name String
            votes = sorted(((int(c), int(n)) for n, c in re.findall(r"uid-candidate (1[0-9]{4}) (\d+)", r.stdout)), reverse=True)
            votes = [v for v in votes if v[1] & (v[1] - 1)]          # not a power of two: those are flag words that sit beside packageName too
            uid = str(votes[0][1]) if votes else None
            if not uid:
                sys.stderr.write("replay.py: capobj.py said: %s %s\n" % (r.stdout.strip()[:300], r.stderr.strip()[-300:]))
        except Exception as ex:
            sys.stderr.write("replay.py: capobj.py could not run: %s\n" % ex)
            uid = None
    if not uid:
        sys.exit("replay.py: the application's uid is not known (EMU_UID, uid.txt, or the ApplicationInfo objects of the capture)")

    aid_file = os.environ.get("EMU_ANDROID_ID_FILE")
    if not aid_file:
        for p in (os.path.join(piddir, "android-id.txt"), os.path.join(piddir, "..", "android-id.txt"), os.path.join(piddir, "..", "..", "android-id.txt")):
            if os.path.exists(p):
                aid_file = p
                break
    aid = open(aid_file).read().strip() if aid_file else ""
    if len(aid) != 16:
        sys.exit("replay.py: the device's android id is not known (16 hex characters in EMU_ANDROID_ID_FILE or cap192/android-id.txt)")

    cmd = [sys.executable, os.path.join(here, "ctx.py"), stem, "--profile", profile_of(piddir), "--dumps", os.path.join(piddir, "dumps"), "--maps", os.path.join(piddir, "maps.txt"),
           "--real-lr", "--real-env", "--java-calls", "--call", call, "--brief", "--time-shift", "0", "--cert", "kawaii",
           ] + ([] if os.environ.get("EMU_NO_KEEP_ARGS") else ["--keep-args"]) + [   # EMU_NO_KEEP_ARGS=1 with EMU_JAVA="x2=string:FILE ...": the arguments are this emulator's own
           "--max-instructions", "40000000", "--no-block-count", "--uid", uid, "--android-id", aid, "--apk", apk]
    if epoch is not None:
        cmd += ["--boot-epoch", repr(epoch)]
    if os.environ.get("EMU_FRAME"):                         # EMU_FRAME=1: the frame a call from Java has: lr inside libart.so's code, x29 a frame record on the stack
        art = None
        for l in open(os.path.join(piddir, "maps.txt")):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) .*libart\.so", l)
            if m and "x" in m.group(3):
                art = (int(m.group(1), 16), int(m.group(2), 16))
                break
        if art:
            lr_ = art[0] + 0x1000
            fp_ = (int(ctx["sp"], 16) + 0x2000) & ~0xF
            cmd += ["--set", "x30=%x" % lr_, "--set", "x29=%x" % fp_, "--poke-abs", "%x=%s%s" % (fp_, "0" * 16, struct.pack("<Q", lr_).hex())]
    cmd += rest + (os.environ.get("EMU_JAVA", "").split() if os.environ.get("EMU_JAVA") else [])
    shown = " ".join(("<android id>" if x == aid else x) for x in cmd[2:])
    with open(os.path.join(out, tag + ".out"), "w") as f:
        f.write("replay %s: %s at %s (%s)  %s  [uid %s, apk %s]\n" % (tag, stem, call, " ".join(rest), __import__("time").strftime("%H:%M:%S"), uid, apk))
        f.flush()
        rc = subprocess.call(cmd, stdout=f, stderr=subprocess.STDOUT)
        f.write("exit %d  %s\n" % (rc, __import__("time").strftime("%H:%M:%S")))
    lines = [l.rstrip("\n") for l in open(os.path.join(out, tag + ".out")) if l.startswith(("RESULT", "exit"))]
    print("\n".join(lines) if lines else "replay %s: no RESULT line (exit %d; see %s)" % (tag, rc, os.path.join(out, tag + ".out")))
    return 0 if lines and any(l.startswith("RESULT") for l in lines) else 1


if __name__ == "__main__":
    sys.exit(main())
