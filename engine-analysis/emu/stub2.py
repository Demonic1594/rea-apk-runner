#!/usr/bin/env python3
"""stub2.py BASE [--engine DIR] [--only N] [--stub1 ORD] [--stub2 ORD] [--at N]

The stubs of 2.0.1's nativeAuthorize for the emulator, as --patch-at arguments (bytes put in at the N-th call of the native
(--at, default 3: the first call through the table of imports, where the real build opens its window); the emulator has
one thread, so nothing else is needed):

  python3 replay.py TAG cap192/6814/cap-6814-1-authorize 0x1386adc --bare --real-got ... $(python3 stub2.py 0x7631efa000)

A stub turns one refused value into the genuine one where the engine uses it, on the N-th execution of its site since the
window opened (the sites are shared by every instruction of the machine's programme: the refused values come legitimately
more than a hundred times in a genuine run, so the value alone is no key, and at the sites every register but the value is
a constant of the handler: 22 Dec 2026, HANDOFF 19g-19i). The count is kept in a cell of the cave (zero at the window's
start: the cave is zero in the image, and the build zeroes it when the window opens).

  1. the early check of the answer's byte 79: the machine's dispatch E+0x3904210 `add x14, x14, w23, sxtw` ... `br x14`
     (E+0x3904224): the decoded opcode in x23 is ffe90fe0 genuine and ffa9b488 turned, on the 143rd execution (the first
     that differs between a genuine answer and a zero one; the default of --stub1, 140 since the window). Two words displaced.
  2. the verdict on the signature: `ldr x27, [sp], #0x50 ; ret` (E+0x1554bd0 / E+0x1554bd4), the epilogue of a subroutine
     of plain code: the continuation in x30 is base+0x2554c9c genuine and base+0x2554ed4 turned (17th arrival in a run with
     byte 0 of the answer turned: the default of --stub2; 0 = no stub 2). One word displaced.
An ordinal of 0 makes a stub that never fires (neutral: a run with it must be the clean run).
The stubs sit in the zeroed tail of the natives' segment (E+0x249c800 and E+0x249c8c0: past the checksummed E+0x249c7e1);
their cells at E+0x249c880 (in the build: a variable of the hook). x16 and x17 are the scratch (the IP registers: dead across any call); the flags are kept.
The ordinals count from the window's opening (the 3rd call): the native's 143rd dispatch is the stub's 140th.

The engine CRCs its code inside the native (22 Dec 2026, HANDOFF 19j): the dispatch's site is read 103.7 M instructions
after the stub acted, the ret's site at 431 M (before its 17th arrival at 1331 M). So a stub is taken out of the code as
soon as it has acted (the build's watching thread; the emulator's --unpatch-when on the acted cell), and stub 2 is put in
only after the checksum of the natives' segment (--patch-at a call past 559 M).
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


def mov3(r, v):
    return [movz(r, v & 0xffff), movz(r, (v >> 16) & 0xffff, 16), movz(r, (v >> 32) & 0xffff, 32)]


def cmp_rr(a, b):                                     # subs a, a, b
    return 0xeb00001f | (b << 16) | (a << 5)


def b_ne(n):                                          # skip n words: the offset counts from the branch itself
    return 0x54000000 | ((n + 1) << 5) | 1


def b_to(frm, to):
    return 0x14000000 | (((to - frm) >> 2) & 0x3ffffff)


MRS16, MSR16 = 0xd53b4210, 0xd51b4210            # mrs x16, nzcv ; msr nzcv, x16
STR_NZCV, LDR_NZCV = 0xf9000bf0, 0xf9400bf0      # str x16, [sp, #16] ; ldr x16, [sp, #16]
LDR_W17_X16, ADD_W17, STR_W17 = 0xb9400211, 0x11000631, 0xb9000211   # ldr w17, [x16] ; add w17, w17, #1 ; str w17, [x16]
STP_16_17, LDP_16_17 = 0xa9be47f0, 0xa8c247f0     # stp x16, x17, [sp, #-32]! ; ldp x16, x17, [sp], #32


CELLS_OFF = 0x249c9c0                          # the stubs' cells: in the tail of the natives' segment, past both caves (stub 1 may be 40 words
                                                # = 0xa0 bytes): stub 1's count at +0, the count again once it has acted at +4; stub 2's at +8 and +12. The engine never reads or writes
                                                # the tail (run 79: --reads-at and --writelog on E+0x249c800..0x249d000, clean: nothing); the build keeps
                                                # its cells in a variable of the hook (window.c): the stubs' words differ only in the address


def count_then(value_reg, refused, genuine_reg, genuine, ordinal, prefix, suffix, count, acted, extra=()):
    """the stub's body: prefix (the frame made, the flags saved), the count kept, `if <value_reg> == refused and the
    count == ordinal: the count into the acted cell, <genuine_reg> = genuine`, the flags and the registers back, suffix.
    The acted cell is what the build's watching thread waits for: the stub is taken out of the engine's code at once
    (the engine CRCs its code inside the native: E+0x3904210 is read 103.7 M instructions after the 143rd dispatch)"""
    body = list(prefix) + mov3(16, count) + [LDR_W17_X16, ADD_W17, STR_W17]
    body += mov3(16, refused)
    # the first b.ne skips the 12 words and the extras up to the suffix; the second the 7 words and the extras it has not
    # skipped: the acted store too
    tail = mov3(16, acted) + [STR_W17] + mov3(genuine_reg, genuine) + [w for r_, v_ in extra for w in mov3(r_, v_)]
    body += [cmp_rr(value_reg, 16), b_ne(12 + 3 * len(extra))] + mov3(16, ordinal) + [cmp_rr(17, 16), b_ne(7 + 3 * len(extra))] + tail
    return body + list(suffix)


def stub1(site, cave, w0, w1, refused, genuine, ordinal, base, cells, extra=()):
    """--set1 REG=VALUE,...: on the match these registers are set too (the genuine continuation of the branch: at the 143rd
    dispatch x22, the place the machine goes on reading at, and x24, the state of its decoding, differ with the opcode)"""
    body = count_then(23, refused, 23, genuine, ordinal, [MRS16, STR_NZCV], [LDR_NZCV, MSR16, w0 & 0xffffffff, w1 & 0xffffffff, LDP_16_17], cells, cells + 4, extra)
    body.append(0)
    body[-1] = b_to(cave + 4 * (len(body) - 1), site + 8)
    place = [STP_16_17, b_to(site + 4, cave)]
    return body, place


def stub2(site, cave, refused, genuine, ordinal, base, cells):
    body = count_then(30, refused, 30, genuine, ordinal, [STP_16_17, MRS16, STR_NZCV], [LDR_NZCV, MSR16, LDP_16_17, 0xd65f03c0], cells + 8, cells + 12)
    place = [b_to(site, cave)]
    return body, place


def pack(words_):
    return b"".join((w & 0xffffffff).to_bytes(4, "little") for w in words_).hex()


def variant1(cave, site, w0, w1, kind, base):
    """the stub 1 reduced, to find what in it the engine sees: pure (a detour: the displaced word runs in the cave, nothing
    else), push (x16, x17 saved and restored below sp), flags (push, and nzcv saved and restored), count (flags, and the
    count kept in the cave's cell: no comparison)"""
    body = [w0]
    place = [b_to(site, cave)]
    back = b_to(cave + 4, site + 4)
    if kind == "pure":
        return [w0, back], place
    pre = [0xa9be47f0]                                   # stp x16, x17, [sp, #-32]!
    post = [0xa8c247f0]                                  # ldp x16, x17, [sp], #32
    if kind in ("flags", "count"):
        pre += [0xd53b4210, 0xf9000bf0]                  # mrs x16, nzcv ; str x16, [sp, #16]
        post = [0xf9400bf0, 0xd51b4210] + post           # ldr x16, [sp, #16] ; msr nzcv, x16
    if kind == "count":
        pre += mov3(16, base + cave + 0x70) + [0xb9400211, 0x11000631, 0xb9000211]
    body = pre + [w0] + post
    body.append(b_to(cave + 4 * len(body), site + 4))
    return body, place


def variant2(cave, site, kind, base):
    """the stub 2 reduced: pure (a detour: the cave does the ret), full (push, flags, count kept: no comparison)"""
    if kind == "pure":
        return [0xd65f03c0], [b_to(site, cave)]
    body = [0xa9be47f0, 0xd53b4210, 0xf9000bf0] + mov3(16, base + cave + 0x70) + [0xb9400211, 0x11000631, 0xb9000211, 0xf9400bf0, 0xd51b4210, 0xa8c247f0, 0xd65f03c0]
    return body, [b_to(site, cave)]


def main():
    args = sys.argv[1:]
    if "--v1" in args:                                    # the reduced forms (to find what the engine sees)
        base = int(args[0], 0)
        at = int(args[args.index("--at") + 1], 0) if "--at" in args else 3
        cave1, cave2, site1, site2 = 0x249c800, 0x249c8c0, 0x3904210, 0x1554bd4
        engine_dir = next((p for p in ("cap192/6814/engine", "/tmp/opencode/cap201/cap192/6814/engine") if os.path.isdir(p)), None)
        w0, w1 = words(engine_dir, site1, site1 + 4)
        out = []
        k1 = args[args.index("--v1") + 1]
        if k1 != "none":
            body, place = variant1(cave1, site1, w0, w1, k1, base)
            out += ["--patch-at", "%d:0x%x:%s" % (at, cave1, pack(body)), "--patch-at", "%d:0x%x:%s" % (at, site1, pack(place))]
        if "--v2" in args:
            body, place = variant2(cave2, site2, args[args.index("--v2") + 1], base)
            out += ["--patch-at", "%d:0x%x:%s" % (at, cave2, pack(body)), "--patch-at", "%d:0x%x:%s" % (at, site2, pack(place))]
        print(" ".join(out))
        return
    base = int(args[0], 0)
    engine_dir = args[args.index("--engine") + 1] if "--engine" in args else next(
        (p for p in ("cap192/6814/engine", "/tmp/opencode/cap201/cap192/6814/engine") if os.path.isdir(p)), None)
    if engine_dir is None:
        sys.exit("stub2.py: the engine's image is not found (cap192/<pid>/engine): --engine DIR")
    only = int(args[args.index("--only") + 1]) if "--only" in args else None
    ord1 = int(args[args.index("--stub1") + 1], 0) if "--stub1" in args else 140     # the native's 143rd dispatch: three come before the 3rd call
    ord2 = int(args[args.index("--stub2") + 1], 0) if "--stub2" in args else 17
    at = int(args[args.index("--at") + 1], 0) if "--at" in args else 3
    at2 = int(args[args.index("--at2") + 1], 0) if "--at2" in args else 38      # --at2 N: the call at which stub 2 goes in (the native's 2nd memset after
                                                                                # the window: past the pass over the natives' segment, before the ret's first arrival)
    cells = int(args[args.index("--cells") + 1], 0) if "--cells" in args else base + CELLS_OFF   # --cells ADDR: where the stubs' cells are (absolute)
    site1, site2 = 0x3904210, 0x1554bd4
    extra = []
    set1 = args[args.index("--set1") + 1] if "--set1" in args else "x22=+0x3114a00,x24=0xfc94bd6f"   # REG=VALUE (hex; +OFF: load address plus OFF); none
    if set1 != "none":                                    # the branch's genuine continuation at the 143rd dispatch (run 82: constants of the programme)
        for part_ in set1.split(","):
            r_, v_ = part_.split("=")
            extra.append((int(r_[1:], 0), base + int(v_[1:], 0) if v_.startswith("+") else int(v_, 0)))
    w0, w1 = words(engine_dir, site1, site1 + 4)   # add x14, x14, w23, sxtw ; add x1, x15, x2
    if (w0, w1) != (0x8b37c1ce, 0x8b0201e1) or tuple(words(engine_dir, site2, site2 - 4)) != (0xd65f03c0, 0xf84507fb):
        sys.exit("stub2.py: the words at the sites are not those of 22 Dec 2026 (pid 6814's engine): another build")
    cave1, cave2 = 0x249c800, 0x249c8c0
    out = []
    if only in (None, 1):
        body, place = stub1(site1, cave1, w0, w1, 0xffa9b488, 0xffe90fe0, ord1, base, cells, extra)
        out += ["--patch-at", "%d:0x%x:%s" % (at, cave1, pack(body)), "--patch-at", "%d:0x%x:%s" % (at, site1, pack(place))]
    if only in (None, 2):
        body, place = stub2(site2, cave2, base + 0x2554ed4, base + 0x2554c9c, ord2, base, cells)
        out += ["--patch-at", "%d:0x%x:%s" % (at2, cave2, pack(body)), "--patch-at", "%d:0x%x:%s" % (at2, site2, pack(place))]
    print(" ".join(out))


if __name__ == "__main__":
    main()
