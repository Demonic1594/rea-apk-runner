#!/usr/bin/env python3
"""Rebuild the engine image of one capture from the image of another process of the same build.

The hook used to write the engine's memory to one fixed directory (capture-out/engine), so every new capture wrote
over the image of the one before it. The decrypted code is the same from process to process, but it holds absolute
addresses of its own (the machine's dispatch tables): a replay of the older capture with the newer image goes wrong
at once. This takes the newer image and moves every word that is an address inside the newer process's engine to the
corresponding address of the older one.

   relocate_engine.py SRC_DIR DST_DIR E_NEW E_OLD
The result is right when a replay that was recorded with the true image repeats its figures (blocks, fetches)."""
import glob
import os
import re
import struct
import sys

src, dst, e_new, e_old = sys.argv[1], sys.argv[2], int(sys.argv[3], 16), int(sys.argv[4], 16)
span = 0x7c8a0000                                   # the engine's mappings run from its load address to about +0x7c8a0000
delta = e_old - e_new
os.makedirs(dst, exist_ok=True)
lo, hi = e_new, e_new + span
for f in sorted(glob.glob(os.path.join(src, "zstd.*.*.bin"))):
    b = bytearray(open(f, "rb").read())
    n = len(b) // 8
    words = struct.unpack_from("<%dQ" % n, b)
    moved = 0
    out = []
    for w in words:
        if lo <= w < hi:
            w += delta
            moved += 1
        out.append(w)
    struct.pack_into("<%dQ" % n, b, 0, *out)
    open(os.path.join(dst, os.path.basename(f)), "wb").write(b)
    print("%-44s %9d bytes, %8d word(s) moved" % (os.path.basename(f), len(b), moved))
