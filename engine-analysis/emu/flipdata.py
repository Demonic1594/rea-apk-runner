#!/usr/bin/env python3
"""flipdata.py STEM OFF [BIT]     the argument ctx.py's --poke takes to turn one bit of a byte of the engine's data in a capture:
"offset=hex", the bytes of the 8-byte word at E+OFF with bit BIT (0: the lowest bit of the first byte) turned, as the capture's
data pieces hold the word. Reads the pieces only; nothing runs.
   flipdata.py cap192/6814/cap-6814-1-authorize 0x26e7c98 3
"""
import glob
import json
import struct
import sys

stem, off = sys.argv[1], int(sys.argv[2], 0)
bit = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
base = int(json.load(open(stem + ".ctx.json"))["base"], 16)
want = base + off
word = None
for idx in sorted(glob.glob(stem + "-data*.idx") + glob.glob(stem + "-stack*.idx")):
    d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
    a, n = int(d["address"], 16), int(d["size"], 16)
    if a <= want and want + 8 <= a + n:
        with open(idx[:-4] + ".bin", "rb") as f:
            f.seek(want - a)
            word = bytearray(f.read(8))
        break
if word is None:
    raise SystemExit("flipdata: E+0x%x is in no data piece of %s" % (off, stem))
word[bit // 8] ^= 1 << (bit % 8)
print("0x%x=%s" % (off, word.hex()))
