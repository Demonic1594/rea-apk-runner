#!/usr/bin/env python3
"""mksession.py OUT DUMP MAPS LEASE ANSWER CTX.json [--pid N] [--size 0xSIZE]

The session's file of a captured genuine sign-in (mini/session.c reads it; HANDOFF 19o): the engine's writable data segment
as it was at the entry of the nativeAuthorize the engine accepted (DUMP: --dump-abs-at 0:0x2550000:0x1ab000:FILE of that
call), with a bit per 8-byte word that says "a pointer in the capture's process" (MAPS: the capture's maps.txt: the word lies
in a mapped range, its top byte aside) -- those words are NOT transplanted: the process keeps its own -- ; the lease and the
answer the native was given; and the world of the call (CTX.json: pid, tid, time, boottime_ns). The file holds private
material (a licence): it is written with the process's umask and never printed.
"""
import json
import bisect
import re
import struct
import sys

args = sys.argv[1:]
out, dump, maps, lease, answer, ctxp = args[:6]
base = None
size = 0x7eca0000
if "--base" in args:
    i = args.index("--base"); base = int(args[i + 1], 0); del args[i:i + 2]
if "--size" in args:
    i = args.index("--size"); size = int(args[i + 1], 0); del args[i:i + 2]
ctx = json.load(open(ctxp))
if base is None:
    base = int(ctx["base"], 16)
img = open(dump, "rb").read()
lease_b, answer_b = open(lease, "rb").read(), open(answer, "rb").read()
assert len(img) % 8 == 0 and 0 < len(img) <= 0x1ab000, len(img)
ranges = []
for l in open(maps):
    m = re.match(r"([0-9a-f]+)-([0-9a-f]+) ", l)
    if m:
        ranges.append((int(m.group(1), 16), int(m.group(2), 16)))
ranges.sort()
starts = [r[0] for r in ranges]
def mapped(v):
    i = bisect.bisect_right(starts, v) - 1
    return i >= 0 and ranges[i][0] <= v < ranges[i][1]
nwords = len(img) // 8
mask = bytearray((nwords + 7) // 8)
nptr = 0
for k in range(nwords):
    v = struct.unpack_from("<Q", img, 8 * k)[0]
    p_ = v & 0x0000ffffffffffff
    if p_ < 0x1000:
        continue
    # a tagged pointer (its top byte set: the engine's own objects are 0xb4...) is a pointer too: until 23 Dec 2026 the words above
    # 2^48 were skipped here, and build 26 wrote the capture's 667 tagged pointers over the process's own (another thread of the
    # engine then read through one of them and the process died: SIGSEGV at *(E+0x255b290) + 0x1438)
    if mapped(v) or mapped(p_):
        mask[k >> 3] |= 1 << (k & 7)
        nptr += 1
wall = ctx["time"]
wall_sec = int(wall)
wall_nsec = int(round((wall - wall_sec) * 1e9))
if wall_nsec >= 1000000000:
    wall_sec += 1; wall_nsec -= 1000000000
flags = 3                                   # bit 0: the engine's getrandom stays real ; bit 1: gettid answers the real tid (the tid matters to no native: run 139; one tid for every thread could confuse a per-thread table)
hdr = b"KWSN1" + b"\0\0\0" + struct.pack("<IIII", len(img), len(mask), len(lease_b), len(answer_b)) + struct.pack("<IIII", int(ctx["pid"]) & 0xffffffff, int(ctx.get("tid", 0)) & 0xffffffff,
                                                                                                              wall_nsec, flags) + struct.pack("<QQQIIII", wall_sec, int(ctx.get("boottime_ns") or 0), base, size, 0, 0x50, 0)
assert len(hdr) == 0x50
data = hdr + img + bytes(mask) + lease_b + answer_b
import os
old = os.umask(0o077)
with open(out, "wb") as f:
    f.write(data)
os.umask(old)
print("mksession.py: %s: %d byte(s): the image of the data segment (%d word(s), %d of them pointers in the capture: kept the process's own), a lease of %d byte(s), an answer of %d byte(s), the world of pid %d (sha256 %s..)" % (
    out, len(data), nwords, nptr, len(lease_b), len(answer_b), int(ctx["pid"]), __import__("hashlib").sha256(data).hexdigest()[:16]))
