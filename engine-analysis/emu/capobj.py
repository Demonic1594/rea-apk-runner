#!/usr/bin/env python3
"""Read memory of a capture without running anything: the pieces the hook saved (STEM-*.idx/.bin) are mapped by their
addresses.   capobj.py STEM ADDR LEN          hex dump of LEN bytes at ADDR
             capobj.py STEM jobj JOBJADDR    the object a jobject slot of the phone refers to: its class name
The class name is read by the layout seen on this phone (Android 37): object +0 = 32-bit class pointer,
class +0x1c = pointer to the name String; String: word at +8 = length << 1 | wide, the characters from +16."""
import glob
import os
import re
import struct
import sys

stem = sys.argv[1]
pieces = []
for idx in sorted(glob.glob(stem + "-*.idx")):
    d = {}
    for t in open(idx).read().split():
        if "=" in t:
            k, v = t.split("=", 1)
            d[k] = v
    if "address" in d and "size" in d:
        pieces.append((int(d["address"], 16), int(d["size"], 16), idx[:-4] + ".bin"))
pieces.sort()
cache = {}


def rd(a, n):
    out = b""
    while len(out) < n:
        for lo, size, f in pieces:
            if lo <= a + len(out) < lo + size:
                if f not in cache:
                    cache[f] = open(f, "rb").read() if os.path.exists(f) else None
                b = cache[f]
                if b is None:
                    raise SystemExit("piece missing: %s" % os.path.basename(f))
                off = a + len(out) - lo
                out += b[off:off + min(n - len(out), size - off)]
                break
        else:
            raise SystemExit("0x%x is in no saved piece" % (a + len(out)))
    return out[:n]


def u32(a):
    return struct.unpack("<I", rd(a, 4))[0]


def string(o):
    w, n = u32(o + 8) & 1, u32(o + 8) >> 1
    return rd(o + 16, n * (2 if w else 1)).decode("utf-16-le" if w else "latin-1", "replace")


if sys.argv[2] == "jobj":
    slot = int(sys.argv[3], 16)
    v = struct.unpack("<Q", rd(slot, 8))[0]
    oop = v & 0xFFFFFFFF            # the slot holds the object's address in its low 32 bits, with a tag above
    k = u32(oop)
    print("slot 0x%x -> object 0x%x -> class 0x%x: %s" % (slot, oop, k, string(u32(k + 0x1c))))
else:
    a, n = int(sys.argv[2], 16), int(sys.argv[3], 0)
    b = rd(a, n)
    for i in range(0, len(b), 16):
        c = b[i:i + 16]
        print("0x%-12x %-48s %s" % (a + i, c.hex(), "".join(chr(x) if 32 <= x < 127 else "." for x in c)))
