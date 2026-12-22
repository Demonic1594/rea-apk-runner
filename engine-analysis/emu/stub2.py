#!/usr/bin/env python3
"""stub2.py BASE [--neutral] [--only N] [--engine DIR]   the two stubs of 2.0.1's nativeAuthorize as --patch-at arguments (bytes put in at
the third call of the native: the window of the real build opens at its first call through the table of imports; the
emulator has one thread, so nothing else is needed), for engine-analysis/emu/replay.py:

  python3 replay.py TAG cap192/6814/cap-6814-1-authorize 0x1386adc --bare --real-got ... $(python3 stub2.py 0x7631efa000)

Each stub turns one refused value into the genuine one where the engine uses it (22 Dec 2026, HANDOFF 19e-19f):
  1. the early check of the answer's byte 79: the machine's dispatch E+0x3904210 `add x14, x14, w23, sxtw` ... `br x14`
     (E+0x3904224): the decoded opcode in x23 is ffe90fe0 genuine and ffa9b488 turned. Two words displaced.
  2. the verdict on the signature: `ldr x27, [sp], #0x50 ; ret` (E+0x1554bd0 / E+0x1554bd4), the epilogue of a subroutine
     of plain code: the continuation in x30 is base+0x2554c9c genuine and base+0x2554ed4 turned. One word displaced.
The stubs sit in the zeroed tail of the natives' segment (E+0x249c800: past the checksummed E+0x249c7e1). x16 and x17 are
the scratch (the IP registers: dead across any call); the flags are kept. --neutral: refused values that never come
(the stubs then change nothing: a run with them must be the clean run). BASE: the engine's load address.
"""
import os
import re
import struct
import sys


def words(engine_dir, *eoffs):
    """the words of the engine's image as they are (the capture's pieces: zstd.<offset>.<perms>.<size>.bin)"""
    pieces = []
    for f in sorted(os.listdir(engine_dir)):
        m = re.match(r"zstd\.([0-9a-f]+)\.\S+\.[0-9a-f]+\.bin", f)
        if m:
            pieces.append((int(m.group(1), 16), os.path.join(engine_dir, f)))
    out = []
    for e in eoffs:
        got = None
        for off, path in pieces:
            if off <= e:
                d = open(path, "rb").read()
                if e + 4 <= off + len(d):
                    got = struct.unpack_from("<I", d, e - off)[0]
        if got is None:
            sys.exit("stub2.py: the engine's image under %s has no word at E+0x%x" % (engine_dir, e))
        out.append(got)
    return out


def movz(r, imm, shift=0):
    return (0xd2800000 if shift == 0 else 0xf2a00000 if shift == 16 else 0xf2c00000) | ((imm & 0xffff) << 5) | r


def cmp_rr(a, b):                                     # subs a, a, b
    return 0xeb00001f | (b << 16) | (a << 5)


def b_ne(n):                                          # skip n words
    return 0x54000000 | (n << 5) | 1


def b_to(frm, to):
    return 0x14000000 | (((to - frm) >> 2) & 0x3ffffff)


def w32(v):
    return v & 0xffffffff


def stub1(base, site, cave, w0, w1, refused, genuine):
    out = [0xd53b4210,                       # mrs x16, nzcv
           0xf90007f0,                       # str x16, [sp, #8]
           movz(16, refused & 0xffff), movz(16, refused >> 16, 16),
           cmp_rr(23, 16),                   # cmp x23, x16
           b_ne(2),
           movz(23, genuine & 0xffff), movz(23, genuine >> 16, 16),
           0xf94007f0,                       # ldr x16, [sp, #8]
           0xd51b4210,                       # msr nzcv, x16
           w32(w0), w32(w1),                 # the two displaced words
           0xf84107f0,                       # ldr x16, [sp], #16
           b_to(cave + 0x34, site + 8)]
    place = [0xf81f0ff0,                     # str x16, [sp, #-16]!
             b_to(site + 4, cave)]
    return out, place


def stub2(base, site, cave, refused, genuine):
    out = [0xf81f0ff0,                       # str x16, [sp, #-16]!
           0xd53b4220,                       # mrs x17, nzcv
           0xf91007f1,                       # str x17, [sp, #8]
           movz(16, refused & 0xffff), movz(16, (refused >> 16) & 0xffff, 16), movz(16, (refused >> 32) & 0xffff, 32),
           cmp_rr(30, 16),                   # cmp x30, x16
           b_ne(3),
           movz(30, genuine & 0xffff), movz(30, (genuine >> 16) & 0xffff, 16), movz(30, (genuine >> 32) & 0xffff, 32),
           0xf94007f1,                       # ldr x17, [sp, #8]
           0xd51b4220,                       # msr nzcv, x17
           0xf84107f0,                       # ldr x16, [sp], #16
           0xd65f03c0]                       # ret
    place = [b_to(site, cave)]
    return out, place


def pack(words):
    return b"".join(w.to_bytes(4, "little") for w in words).hex()


def main():
    args = sys.argv[1:]
    neutral = "--neutral" in args
    only = None
    if "--only" in args:
        only = int(args[args.index("--only") + 1])
    base = int(args[0], 0)
    engine_dir = args[args.index("--engine") + 1] if "--engine" in args else next(
        (p for p in ("cap192/6814/engine", "/tmp/opencode/cap201/cap192/6814/engine") if os.path.isdir(p)), None)
    if engine_dir is None:
        sys.exit("stub2.py: the engine's image is not found (cap192/<pid>/engine): --engine DIR")
    site1, site2 = 0x3904210, 0x1554bd4
    w0, w1 = words(engine_dir, site1, site1 + 4)   # add x14, x14, w23, sxtw ; add x1, x15, x2
    if (w0, w1) != (0x8b37c1ce, 0x8b0201e1) or tuple(words(engine_dir, site2, site2 - 4)) != (0xd65f03c0, 0xf84507fb):
        sys.exit("stub2.py: the words at the sites are not those of 22 Dec 2026 (pid 6814's engine): another build")
    cave1, cave2 = 0x249c800, 0x249c880
    r1, g1 = (0x7fffffff, 0x7ffffffe) if neutral else (0xffa9b488, 0xffe90fe0)
    r2, g2 = (base + 0x249c7ff, base + 0x249c7fe) if neutral else (base + 0x2554ed4, base + 0x2554c9c)
    out = []
    if only in (None, 1):
        body, place = stub1(base, site1, cave1, w0, w1, r1, g1)
        out += ["--patch-at", "3:0x%x:%s" % (cave1, pack(body)), "--patch-at", "3:0x%x:%s" % (site1, pack(place))]
    if only in (None, 2):
        body, place = stub2(base, site2, cave2, r2, g2)
        out += ["--patch-at", "3:0x%x:%s" % (cave2, pack(body)), "--patch-at", "3:0x%x:%s" % (site2, pack(place))]
    print(" ".join(out))


if __name__ == "__main__":
    main()
