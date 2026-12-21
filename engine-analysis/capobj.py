#!/usr/bin/env python3
"""Read memory of a capture without running anything: the pieces the hook saved (STEM-*.idx/.bin) are mapped by their
addresses.
   capobj.py STEM ADDR LEN          hex dump of LEN bytes at ADDR
   capobj.py STEM jobj JOBJADDR    the object a jobject slot of the phone refers to: its class name
   capobj.py STEM findclass NAME    the instances of the class NAME in the saved memory: their addresses, and for each
                                    the small integers in its first 0x80 bytes (the fields; an application's uid is one
                                    of them in an ApplicationInfo: 10000..19999)
   capobj.py STEM find HEXBYTES    where these bytes occur (4-byte aligned addresses)
   capobj.py STEM uid PACKAGENAME  the application's uid: ints in 10000..19999 beside references to the package's name String ("uid-candidate N count" lines)
The layout seen on this phone (Android 37): object +0 = 32-bit class pointer; a jobject slot holds the object's address
in its low 32 bits; class +0x1c = pointer to the name String; String: word at +8 = length << 1 | wide, characters from
+16."""
import glob
import os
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


def data(f):
    if f not in cache:
        cache[f] = open(f, "rb").read() if os.path.exists(f) else None
    return cache[f]


def rd(a, n):
    out = b""
    while len(out) < n:
        for lo, size, f in pieces:
            if lo <= a + len(out) < lo + size:
                b = data(f)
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


def find(pat, aligned=1):
    """the addresses where the bytes pat occur in the saved memory"""
    for lo, size, f in pieces:
        b = data(f)
        if b is None:
            continue
        i = b.find(pat)
        while i >= 0:
            if (lo + i) % aligned == 0:
                yield lo + i
            i = b.find(pat, i + 1)


cmd = sys.argv[2]
if cmd == "jobj":
    slot = int(sys.argv[3], 16)
    v = struct.unpack("<Q", rd(slot, 8))[0]
    oop = v & 0xFFFFFFFF            # the slot holds the object's address in its low 32 bits, with a tag above
    k = u32(oop)
    print("slot 0x%x -> object 0x%x -> class 0x%x: %s" % (slot, oop, k, string(u32(k + 0x1c))))
elif cmd == "findclass":
    name = sys.argv[3].encode()
    strings = [a - 16 for a in find(name) if (u32(a - 8) >> 1) == len(name)]
    classes = []
    for s in strings:
        classes += [a - 0x1c for a in find(struct.pack("<I", s), 4) if string(u32(a - 0x1c + 0x1c)) == name.decode()]
    print("%d String object(s) named %r, %d class object(s): %s" % (len(strings), name.decode(), len(classes), ", ".join("0x%x" % c for c in classes[:4])))
    for c in classes[:2]:
        inst = list(find(struct.pack("<I", c), 4))
        print("class 0x%x: %d instance(s); its super class's name: %s" % (c, len(inst), string(u32(u32(c + 8) + 0x1c)) if u32(c + 8) else "?"))
        for o in inst[:6]:
            ints = struct.unpack("<32I", rd(o, 128))
            small = [(4 * i, v) for i, v in enumerate(ints) if 10000 <= v < 20000 or v in (0x8000000,)]
            strs = []
            for i in range(2, 12):
                try:
                    t = string(ints[i]) if ints[i] > 0x10000 else ""
                    if t and len(t) < 80 and all(32 <= ord(ch) < 127 for ch in t):
                        strs.append("+%d:%r" % (4 * i, t))
                except Exception:
                    pass
            print("   instance 0x%x: %s | strings %s" % (o, " ".join("+%d=%d" % s for s in small), " ".join(strs)[:200]))
elif cmd == "uid":
    # the application's uid: the int in 10000..19999 beside a reference to the String that names its package (an ApplicationInfo
    # holds packageName and, a few words before it, uid). Printed as votes, one line each: "uid-candidate N count"
    name = sys.argv[3].encode()
    strings = [a - 16 for a in find(name) if (u32(a - 8) >> 1) == len(name)]
    print("%d String object(s) named %r" % (len(strings), name.decode()))
    votes = {}
    for s_ in strings[:16]:
        for h in find(struct.pack("<I", s_ & 0xFFFFFFFF), 4):
            try:
                blk = rd(h - 0x60, 0x80)
            except SystemExit:
                continue
            for i, v in enumerate(struct.unpack("<32I", blk)):
                if 10000 <= v < 20000 and i != 0x18:
                    votes[v] = votes.get(v, 0) + 1
    for v, c in sorted(votes.items(), key=lambda kv: -kv[1]):
        print("uid-candidate %d %d" % (v, c))
elif cmd == "find":
    pat = bytes.fromhex(sys.argv[3])
    hits = list(find(pat, 4))
    print("%d place(s): %s" % (len(hits), ", ".join("0x%x" % h for h in hits[:12])))
else:
    a, n = int(sys.argv[2], 16), int(sys.argv[3], 0)
    b = rd(a, n)
    for i in range(0, len(b), 16):
        c = b[i:i + 16]
        print("0x%-12x %-48s %s" % (a + i, c.hex(), "".join(chr(x) if 32 <= x < 127 else "." for x in c)))
