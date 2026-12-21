#!/usr/bin/env python3
"""heaprd.py PID NAME : an object of the Java heap in a capture: its words, its class and the class's name (strings are
printed only when they look like class names)"""
import glob, json, sys, re, struct
pid, name = int(sys.argv[1]), sys.argv[2]
c = json.load(open("cap192/%d/cap-%d-1-%s.ctx.json" % (pid, pid, name))); E = int(c["base"], 16)
P = []
for kind in ("heap", "data", "stack"):
    for idx in sorted(glob.glob("cap192/%d/cap-%d-1-%s-%s*.idx" % (pid, pid, name, kind))):
        try:
            d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
            P.append((int(d["address"], 16), int(d["size"], 16), open(idx[:-4] + ".bin", "rb").read(), idx.split("-", 4)[-1]))
        except Exception as ex:
            pass
def untag(a): return a & 0x00ffffffffffffff
def rd(a, n):
    a = untag(a)
    for lo, sz, b, nm in P:
        if lo <= a and a + n <= lo + len(b):
            return b[a - lo: a - lo + n]
    return None
def w(a):
    b = rd(a, 8)
    return None if b is None else int.from_bytes(b, "little")
def jstring(a):
    """a java.lang.String: count at +0x8 (or hash at 0x8 and count at 0xc since Android 11?), value[] at +0x10"""
    b = rd(a, 0x18)
    if b is None: return None
    cnt = int.from_bytes(b[0xc:0x10], "little")
    val = int.from_bytes(b[0x10:0x18], "little")
    if not (0 < cnt < 200): return None
    vb = rd(val + 0x10, 2 * cnt) if rd(val, 8) is not None and (rd(val + 8, 4)[0] & 0x7) == 0 else rd(val + 0x8, 2 * cnt)
    if vb is None: return None
    try:
        return vb.decode("utf-16-le")
    except Exception:
        return None
def classname(obj):
    cls = w(obj)
    if cls is None: return None
    # a mirror class: try the offsets of name on Android 12..14 (0x30, 0x38, 0x40); keep what decodes to a dotted name
    for off in (0x30, 0x28, 0x38, 0x40, 0x48):
        s = jstring(cls + off)
        if s and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.]{2,120}", s) and ("." in s):
            return s
    return None
obj = w(E + 0x26e4138)
print("the pointer at E+0x26e4138: 0x%x; mapped: %s" % (obj, rd(obj, 0x160) is not None))
if rd(obj, 0x160) is not None:
    print("   class: %s" % (classname(obj),))
    for off in range(0, 0x160, 8):
        v = w(obj + off)
        tag = ""
        if v is not None and (v >> 56) in (0x70, 0xb4) and rd(v, 0x18) is not None:
            cn = classname(v); js = jstring(v)
            if cn: tag = "-> %s" % cn
            elif js and re.fullmatch(r"[A-Za-z0-9_./:$ -]{1,60}", js) and not re.search(r"[0-9a-f]{20,}", js): tag = "-> String %r" % js[:60]
            elif js: tag = "-> String (%d chars, not shown)" % len(js)
        print("   +%#05x: 0x%016x %s" % (off, v, tag))
