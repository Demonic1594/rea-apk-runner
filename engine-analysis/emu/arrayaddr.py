#!/usr/bin/env python3
"""arrayaddr.py STEM REG OFF [--value | --flip]     the absolute address of byte OFF of the Java array that the capture's
register REG (x2, x3 ..) refers to; with --value also the byte's value (two hex characters) on the second line; with --flip
one line, "address=hex", the argument ctx.py's --poke-abs takes to turn the byte's lowest bit (a changed answer or lease).

A jobject of the phone is a slot's address (on the thread's stack, where the capture's pieces hold it): the slot holds the
object's address in its low 32 bits (engine-analysis/capobj.py). A byte[] keeps its length at +8 and its bytes from +12
(class pointer 4, lock word 4, length 4) -- the length read here is printed on the first line with the address, so that a
wrong offset is seen at once. Reads the pieces only; nothing runs.
"""
import glob
import struct
import sys

stem, reg, off = sys.argv[1], sys.argv[2], int(sys.argv[3], 0)
want_value = "--value" in sys.argv[4:]
pieces = []
for idx in sorted(glob.glob(stem + "-*.idx")):
    d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
    if "address" in d and "size" in d:
        pieces.append((int(d["address"], 16), int(d["size"], 16), idx[:-4] + ".bin"))
pieces.sort()


def rd(a, n):
    out = b""
    while len(out) < n:
        for lo, size, f in pieces:
            if lo <= a + len(out) < lo + size:
                with open(f, "rb") as fh:
                    fh.seek(a + len(out) - lo)
                    b = fh.read(min(n - len(out), size - (a + len(out) - lo)))
                out += b
                break
        else:
            raise SystemExit("arrayaddr: 0x%x is in no saved piece" % (a + len(out)))
    return out[:n]


import json
ctx = json.load(open(stem + ".ctx.json"))
handle = int(ctx["regs"][reg], 16)
slot = struct.unpack("<Q", rd(handle, 8))[0]
obj = slot & 0xFFFFFFFF
cls, lock, length = struct.unpack("<III", rd(obj, 12))
if length > (1 << 24):
    raise SystemExit("arrayaddr: the object at 0x%x does not look like an array (its word at +8 is 0x%x)" % (obj, length))
v = rd(obj + 12 + off, 1)[0]
if "--flip" in sys.argv[4:]:
    print("0x%x=%02x" % (obj + 12 + off, v ^ 1))
else:
    print("0x%x %d" % (obj + 12 + off, length))
    if want_value:
        print("%02x" % v)
