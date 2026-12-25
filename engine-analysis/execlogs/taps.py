#!/usr/bin/env python3
"""taps.py NAME X Y OFFSET [OFFSET...]   : taps at (X, Y) of the agent's display at the offsets given (seconds from the start; sorted),
written to taps-NAME.txt as drive.py writes them (summ.py reads them)."""
import subprocess, sys, time
name, x, y, offs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sorted(float(o) for o in sys.argv[4:])
adb = ["/usr/bin/adb", "-s", open("/tmp/opencode/adbport.txt").read().strip()]
t0 = time.time()
with open("/tmp/opencode/cap201/b81x/taps-%s.txt" % name, "w") as f:
    f.write("%.3f start exe=%d,%d\n" % (t0, x, y))
    for o in offs:
        while time.time() < t0 + o:
            time.sleep(0.002)
        subprocess.run(adb + ["shell", "input", "-d", "6", "tap", str(x), str(y)], capture_output=True)
        f.write("%.3f %s\n" % (time.time(), "tap")); f.flush()
    time.sleep(1.0)
    f.write("%.3f end\n" % time.time())
print("%d tap(s), %.1f s" % (len(offs), time.time() - t0))
