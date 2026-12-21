#!/usr/bin/env python3
"""flipcode.py STEM OFF [BIT]     the argument ctx.py's --patch takes to turn one bit of a byte of the engine's IMAGE in a
capture: "offset:hex" (the 4 bytes at E+OFF with bit BIT turned, 0: the lowest bit of the first byte). The image is the
directory the capture's maps.txt/dumps hold: zstd.<offset>.<perms>.<size>.bin, one file per mapping (layout.py's dumps/dump-b4).
Reads the files only; nothing runs.
   flipcode.py cap192/6814/cap-6814-1-authorize 0x254c100   ->   0x254c100:d4...   (ctx.py --patch takes OFF:HEXBYTES)
"""
import glob
import os
import sys

stem, off = sys.argv[1], int(sys.argv[2], 0)
bit = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
piddir = os.path.dirname(stem)
img = os.path.join(piddir, "engine")
if not os.path.isdir(img):
    img = os.path.join(piddir, "dumps", "dump-b4")
for f in sorted(glob.glob(os.path.join(img, "zstd.*.bin"))):
    parts = os.path.basename(f).split(".")
    o, size = int(parts[1], 16), int(parts[3], 16)
    if o <= off and off + 4 <= o + size:
        with open(f, "rb") as fh:
            fh.seek(off - o)
            w = bytearray(fh.read(4))
        w[bit // 8] ^= 1 << (bit % 8)
        print("0x%x:%s" % (off, w.hex()))
        break
else:
    raise SystemExit("flipcode: E+0x%x is in no mapping of %s" % (off, img))
