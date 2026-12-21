#!/usr/bin/env python3
"""loopsched.py LIVE START_INSTRUCTIONS [PID] : the CRC loops of thread 0 in a --then-live window (which starts at instruction
START_INSTRUCTIONS of the thread): each loop's place in the window, the range it reads (engine-relative), its end, the CRC"""
import importlib.util, re, json, sys
spec = importlib.util.spec_from_file_location("skel", "/tmp/opencode/cap201/skel.py"); skel = importlib.util.module_from_spec(spec); spec.loader.exec_module(skel)
pid = int(sys.argv[3]) if len(sys.argv) > 3 else 13295
E = int(json.load(open("/tmp/opencode/cap201/cap192/%d/cap-%d-1-bootstrap.ctx.json" % (pid, pid)))["base"], 16)
L = skel.LOOP
def field(line, name):
    m = re.search(r"(?<![0-9a-fw])%s=([0-9a-f]+)" % name, line)
    return int(m.group(1), 16) if m else None
R = skel.rows(sys.argv[1]); start = int(sys.argv[2])
i = 0
while i < len(R):
    if R[i][1] in L:
        j = i
        while j < len(R) and R[j][1] in L: j += 1
        def first(k, name, col):
            for kk in range(k, min(k + 8, len(R))):
                v = field(R[kk][col], name)
                if v is not None: return v
        s = first(i, "28", 3); e_ = first(j - 1, "28", 3); x5 = first(j - 1, "5", 4); c = first(j - 1, "8", 3); c0 = first(i, "8", 3)
        print("loop at thread instr %9d..%-9d (%d instr)  reads E+%#x -> E+%#x  x5 at the end %s  => the range ends at E+%#x  crc %08x -> %08x" % (
            start + i, start + j, j - i, s - E if s else 0, e_ - E if e_ else 0, x5, (e_ + x5 - E) if (e_ and x5 is not None) else 0, c0 or 0, c or 0))
        i = j
    else:
        i += 1
