#!/usr/bin/env python3
"""Bring a capture of the capture build from the phone into the work directory, laid out for the emulator.

  pullcap.py [NAME]        copies /storage/emulated/0/KawaiiDebug/capture-out to ../cap192/NAME (default: the
                           process id of the newest capture), links cap192/NAME/dumps/dump-b4 to its engine image,
                           and prints what minihook.log says about it and what was captured

Then, for a state:  emu/ctx.py ../cap192/<name>/cap-<pid>-1-authorize --profile 1.9.2 --dumps ../cap192/<name>/dumps
                            --maps ../cap192/<name>/maps.txt --call 0x12329dc --keep-args ...
"""
import json
import os
import re
import shutil
import sys

SRC = "/storage/emulated/0/KawaiiDebug/capture-out"
LOG = "/storage/emulated/0/KawaiiDebug/minihook.log"
HERE = os.path.dirname(os.path.abspath(__file__))
DEST_ROOT = os.path.join(os.path.dirname(HERE), "cap192")


def main():
    if not os.path.isdir(SRC):
        sys.exit("no %s on the phone: the capture build did not write anything" % SRC)
    pids = []
    for f in sorted(os.listdir(SRC)):
        m = re.match(r"cap-(\d+)-(\d+)-([a-z]+)\.ctx\.json$", f)
        if m:
            pids.append((int(m.group(1)), m.group(3), int(m.group(2)), f))
    if not pids:
        sys.exit("%s holds no capture" % SRC)
    newest = max(p for p in pids)[0]
    name = sys.argv[1] if len(sys.argv) > 1 else str(newest)
    dest = os.path.join(DEST_ROOT, name)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    total = 0
    for f in sorted(os.listdir(SRC)):
        src = os.path.join(SRC, f)
        if f == "engine":
            shutil.copytree(src, os.path.join(dest, "engine"))
            for g in os.listdir(os.path.join(dest, "engine")):
                total += os.path.getsize(os.path.join(dest, "engine", g))
            continue
        m = re.match(r"cap-(\d+)-", f)
        if m and m.group(1) != name:
            continue
        shutil.copy2(src, os.path.join(dest, f))
        total += os.path.getsize(src)
    os.makedirs(os.path.join(dest, "dumps"))
    os.symlink(os.path.join(dest, "engine"), os.path.join(dest, "dumps", "dump-b4"))
    print("copied %.1f MiB to %s" % (total / 1048576.0, dest))
    if os.path.exists(LOG):
        lines = [l.rstrip() for l in open(LOG, errors="replace") if "capture:" in l]
        print("minihook.log, the last capture lines:")
        for l in lines[-14:]:
            print("  " + l[:230])
    for f in sorted(os.listdir(dest)):
        if not f.endswith(".ctx.json"):
            continue
        c = json.load(open(os.path.join(dest, f)))
        stem = os.path.join(dest, f[:-9])
        kinds = {}
        for g in sorted(os.listdir(dest)):
            if g.startswith(f[:-9] + "-") and g.endswith(".idx"):
                tag = re.search(r"-(stack|data|heap)", g).group(1)
                kinds[tag] = kinds.get(tag, 0) + 1
        heap = sum(os.path.getsize(os.path.join(dest, g)) for g in os.listdir(dest) if g.startswith(f[:-9] + "-heap") and g.endswith(".bin"))
        print("  %-44s %-22s call %d  time %s  sp %s  %s%s" % (
            f, c.get("native", "").replace("Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_native", ""), c.get("call", 0),
            c.get("time", "?"), c.get("sp", "?"), " ".join("%s x%d" % (k, kinds[k]) for k in sorted(kinds)),
            ("  Java memory %.1f MiB" % (heap / 1048576.0)) if heap else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
