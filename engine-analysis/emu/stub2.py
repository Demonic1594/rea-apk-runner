#!/usr/bin/env python3
"""stub2.py BASE [--engine DIR] [--only N] [--stub1 ORD] [--stub2 ORD] [--at N] [--at2 N] [--cells ADDR]

The two stubs of 2.0.1's nativeAuthorize for the emulator, as --patch-at arguments (bytes put in at a call of the native:
--at, default 3, the first call through the table of imports, where the real build opens its window; --at2, default 38,
the native's 2nd memset after that: past the engine's checksums of the dispatch's page). Both sit at the machine's
dispatch E+0x3904210 (`add x14, x14, w23, sxtw ; add x1, x15, x2 ... br x14`), two words displaced, and turn one refused
branch into its genuine continuation: a branch of this machine differs in THREE registers, the opcode in x23, the place
it reads on (x22) and the state it decodes with (x24); all three are constants of the programme (the state is a function
of the place alone: 22 Dec 2026, HANDOFF 19j).

  python3 replay.py TAG cap192/6814/cap-6814-1-authorize 0x1386adc --bare --real-got ... $(python3 stub2.py 0x7631efa000)

  1. the early check of the answer (the byte-79 branch): on the 143rd execution of the dispatch in the native -- the
     140th since the 3rd call -- when the opcode is ffa9b488: x23 := ffe90fe0, x22 := base+0x3114a00, x24 := fc94bd6f.
  2. the verdict on the signature (instruction 1,378 M): the verifier's result is a two-word VM value (0, 0 when the
     signature is valid; a difference and all ones otherwise) that the machine's copy loop (E+0x3680aa8 `str x15, [x2]`)
     stores at sp+0x648 and sp+0x640 for the VM instruction at the stream place base+0x382c51c; the next conditional
     (base+0x382c570) jumps to the refused place base+0x3dd16ab or goes on to base+0x372664d. When x22 is
     base+0x382c51c the stub stores 0 for both words (two words displaced; no ordinal: the stream place is unique).
     In at the 38th call, out when its acted cell is written.
The stubs must leave the engine's code again at once: the engine CRCs its code inside the native (the dispatch's site
is read 103.7 M instructions after the stub acted: HANDOFF 19j) -- in the emulator --unpatch-when on the count cells
(CELLS_OFF: stub 1's count at +0, its acted cell at +4; stub 2's at +8 and +12); in the build a watching thread.
The caves: the zeroed tail of the natives' segment (E+0x249c800, E+0x249c8c0). x16 and x17 are the stubs' scratch.

NOT enough by themselves (HANDOFF 19k): the answer's last 16 bytes (the seal) are a key the engine needs -- per
session, from the vendor's server -- and with any other value the machine dereferences garbage at 1,188,383,692.
"""
import os
import re
import struct
import sys


CELLS_OFF = 0x249c9c0                          # the stubs' cells: in the tail of the natives' segment, past both caves: stub 1's count at +0,
                                                # the count again once it has acted at +4; stub 2's at +8 and +12
SITE1, SITE2, CAVE1, CAVE2 = 0x3904210, 0x1554bd4, 0x249c800, 0x249c8c0
REFUSED = 0xffa9b488                             # the opcode the machine dispatches on a refused branch
GEN1 = 0xffe90fe0
CONT1_PLACE, CONT1_STATE = 0x3114a00, 0xfc94bd6f   # the byte-79 branch's genuine continuation: the place (engine-relative) and the state
VERDICT_REFUSED_PLACE = 0x3dd16ab                # the signature's verdict (1,378 M): a dispatch whose refused continuation is this place
VERDICT_PLACE, VERDICT_STATE = 0x372664d, 0xfcf792a4     # ... and its genuine continuation: the place (engine-relative), the opcode, the state
# ... but that dispatch is too late to force (the refused exit has already popped the verifier's frame: run 104). The
# verdict is READ one instruction earlier: the handler of the machine instruction at the stream place base+0x382c570
# (its opcode 136980) loads the verifier's result with `ldr x11, [x30]` (E+0x3b36c08, x30 = sp+0x348): 0 when the
# signature is valid, a difference otherwise. Stub 2 is at that load: when x22 (the stream pointer, the same for both
# runs) is base+0x382c570, x11 is made 0.
# ... but that load is only the first of the result's two words (the second, sp+0x640, is all ones when invalid:
# run 117 forced the first and the run was refused all the same). The result is WRITTEN by the machine's own
# two-word copy (E+0x3680aa8 `str x15, [x2]`, two passes down from sp+0x648) for the VM instruction at the stream
# place base+0x382c51c; stub 2 is at that store: when x22 is base+0x382c51c, both words are stored as 0.
SITE2, SITE2_W0, SITE2_W1 = 0x3680aa8, 0xf900004f, 0xf100077b   # str x15, [x2] ; subs x27, x27, #1
VERDICT_STREAM = 0x382c51c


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


def str_imm(rt, rn, off, width=64):                   # str xt/wt, [xn, #off] (unsigned offset)
    return (0xf9000000 if width == 64 else 0xb9000000) | ((off // (8 if width == 64 else 4)) << 10) | (rn << 5) | rt


MRS16, MSR16 = 0xd53b4210, 0xd51b4210            # mrs x16, nzcv ; msr nzcv, x16
STR_NZCV, LDR_NZCV = 0xf9000bf0, 0xf9400bf0      # str x16, [sp, #16] ; ldr x16, [sp, #16]
LDR_W17_X16, ADD_W17, STR_W17 = 0xb9400211, 0x11000631, 0xb9000211   # ldr w17, [x16] ; add w17, w17, #1 ; str w17, [x16]
STP_16_17, LDP_16_17 = 0xa9be47f0, 0xa8c247f0     # stp x16, x17, [sp, #-32]! ; ldp x16, x17, [sp], #32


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


def pack(words_):
    return b"".join((w & 0xffffffff).to_bytes(4, "little") for w in words_).hex()


def dispatch_stub(cave, w0, w1, key, key2, sets, ordinal, count, acted, pre=()):
    """a stub at the machine's dispatch E+0x3904210 (two words displaced): the count kept; `if <key_reg> == <key_val>
    [and <key2_reg> == <key2_val>] and the count == ordinal: the count into `acted`, then every register of `sets` set`;
    the flags and x16, x17 back; the displaced words; the way back to E+0x3904218.
    The first b.ne skips everything up to the suffix, the second (when there is a key) the ordinal's compare and the
    rest, the third the acted store and the rest. `pre`: words run after the acted store, before the registers are set
    (stub 2: the frame pointer taken back down)."""
    tail = mov3(16, acted) + [STR_W17] + list(pre) + [w for r_, v_ in sets for w in mov3(r_, v_)]
    body = [MRS16, STR_NZCV] + mov3(16, count) + [LDR_W17_X16, ADD_W17, STR_W17]
    body += mov3(16, key[1]) + [cmp_rr(key[0], 16), b_ne((5 if key2 else 0) + 5 + len(tail))]
    if key2:
        body += mov3(16, key2[1]) + [cmp_rr(key2[0], 16), b_ne(5 + len(tail))]
    body += mov3(16, max(ordinal, 0)) + [cmp_rr(17, 16) if ordinal > 0 else 0x6b11023f, b_ne(len(tail))] + tail   # ordinal 0: no count (cmp w17, w17)
    body += [LDR_NZCV, MSR16, w0 & 0xffffffff, w1 & 0xffffffff, LDP_16_17]
    body.append(b_to(cave + 4 * len(body), SITE1 + 8))
    place = [STP_16_17, b_to(SITE1 + 4, cave)]
    return body, place


def load_stub(cave, site, w0, w1, stream, cells):
    """stub 2: at the store of the machine's two-word copy (two words displaced: the store, the loop's count): when the
    machine's stream pointer x22 is `stream`, the stored value is made 0 (the verifier's "valid": both words); the
    acted cell gets 1 -- at the SECOND pass only (x27, the loop's count, is 1 then): the stub must still be in
    place for the second word"""
    body = [MRS16, STR_NZCV, movz(16, stream & 0xffff), movz(16, (stream >> 16) & 0xffff, 16), movz(16, (stream >> 32) & 0xffff, 32),
            cmp_rr(22, 16), b_ne(11), movz(15, 0, 0), movz(16, 1, 0), cmp_rr(27, 16), b_ne(5)] + mov3(16, cells + 12) + [movz(17, 1, 0), STR_W17,
            LDR_NZCV, MSR16, w0, w1, LDP_16_17]
    body.append(b_to(cave + 4 * len(body), site + 8))
    return body, [STP_16_17, b_to(site + 4, cave)]


# ---- stub 3: the seal read out of a probe -------------------------------------------------------------------
# The expected seal is the machine's own value: with a zero answer it lies complete in the frame from 47,721,650 on
# (the 128-bit value at sp+0x628: low limb = the seal's last 8 bytes, high limb = its first 8). The machine's own
# load `ldr x0, [x30, #8]` (E+0x39dfa34, after `ldr x28, [x30]`) at the stream place base+0x2d1e891 reads both limbs
# (x28 = low, x0 = high) into registers: stub 3 sits there and, when x22 is base+0x2d1e891, copies them out:
# x0 to cell+8 (the seal's first 8 bytes), x28 to cell+0 (its last 8), and writes 1 to cell+16.
# The build forks a probe for this: the child runs nativeAuthorize with a zero answer and this stub, puts the 16
# bytes in a page it shares with the parent, and exits; the parent never runs that refused call.
CAVE3 = 0x249c940
SITE3, SITE3_W0, SITE3_W1 = 0x39dfa34, 0xf94007c0, 0x910023de   # ldr x0, [x30, #8] ; add x30, x30, #8
SEAL_STREAM = 0x2d1e891


def seal_stub(cave, site, w0, w1, stream, cell):
    """stub 3: at the machine's two-word load (two words displaced): when x22 is `stream`, the two registers are
    copied to `cell` (x0 first, then x28) and 1 is written to cell+16"""
    body = [MRS16, STR_NZCV, w0, movz(16, stream & 0xffff), movz(16, (stream >> 16) & 0xffff, 16), movz(16, (stream >> 32) & 0xffff, 32),
            cmp_rr(22, 16), b_ne(7)] + mov3(16, cell) + [str_imm(0, 16, 0),        # str x0, [x16]          (the seal's first 8 bytes)
                                                       str_imm(28, 16, 8),       # str x28, [x16, #8]     (its last 8)
                                                       movz(17, 1, 0), str_imm(17, 16, 16, 32),   # mov w17, #1 ; str w17, [x16, #16]  (written)
                                                       LDR_NZCV, MSR16, w1, LDP_16_17]
    body.append(b_to(cave + 4 * len(body), site + 8))
    return body, [STP_16_17, b_to(site + 4, cave)]


def main():
    args = sys.argv[1:]
    base = int(args[0], 0)
    engine_dir = args[args.index("--engine") + 1] if "--engine" in args else next(
        (p for p in ("cap192/6814/engine", "/tmp/opencode/cap201/cap192/6814/engine") if os.path.isdir(p)), None)
    if engine_dir is None:
        sys.exit("stub2.py: the engine's image is not found (cap192/<pid>/engine): --engine DIR")
    only = int(args[args.index("--only") + 1]) if "--only" in args else None
    at3 = int(args[args.index("--at3") + 1], 0) if "--at3" in args else 3        # --at3 N: stub 3 (the seal read out) goes in at the N-th call
    ord1 = int(args[args.index("--stub1") + 1], 0) if "--stub1" in args else 140     # the native's 143rd dispatch: three come before the 3rd call
    ord2 = int(args[args.index("--stub2") + 1], 0) if "--stub2" in args else 0       # 0: the key (a place a genuine run never visits) is enough
    at = int(args[args.index("--at") + 1], 0) if "--at" in args else 3
    at2 = int(args[args.index("--at2") + 1], 0) if "--at2" in args else 38      # --at2 N: the call at which stub 2 goes in (the native's 2nd memset after
                                                                                # the window: past the engine's checksums of the dispatch's page)
    cells = int(args[args.index("--cells") + 1], 0) if "--cells" in args else base + CELLS_OFF   # --cells ADDR: where the stubs' cells are (absolute)
    w0, w1 = words(engine_dir, SITE1, SITE1 + 4)   # add x14, x14, w23, sxtw ; add x1, x15, x2
    if (w0, w1) != (0x8b37c1ce, 0x8b0201e1):
        sys.exit("stub2.py: the words at the dispatch are not those of 22 Dec 2026 (pid 6814's engine): another build")
    v0, v1 = words(engine_dir, SITE2, SITE2 + 4)
    if (v0, v1) != (SITE2_W0, SITE2_W1):
        sys.exit("stub2.py: the words at the verdict's store are not those of 22 Dec 2026 (pid 6814's engine): another build")
    u0, u1 = words(engine_dir, SITE3, SITE3 + 4)
    if (u0, u1) != (SITE3_W0, SITE3_W1):
        sys.exit("stub2.py: the words at the seal's load are not those of 22 Dec 2026 (pid 6814's engine): another build")
    out = []
    if only in (None, 1):
        body, place = dispatch_stub(CAVE1, w0, w1, (23, REFUSED), None, [(23, GEN1), (22, base + CONT1_PLACE), (24, CONT1_STATE)], ord1, cells, cells + 4)
        out += ["--patch-at", "%d:0x%x:%s" % (at, CAVE1, pack(body)), "--patch-at", "%d:0x%x:%s" % (at, SITE1, pack(place))]
    if only in (None, 2):
        body, place = load_stub(CAVE2, SITE2, SITE2_W0, SITE2_W1, base + VERDICT_STREAM, cells)
        out += ["--patch-at", "%d:0x%x:%s" % (at2, CAVE2, pack(body)), "--patch-at", "%d:0x%x:%s" % (at2, SITE2, pack(place))]
    if only == 3:
        body, place = seal_stub(CAVE3, SITE3, SITE3_W0, SITE3_W1, base + SEAL_STREAM, cells + 16)
        out += ["--patch-at", "%d:0x%x:%s" % (at3, CAVE3, pack(body)), "--patch-at", "%d:0x%x:%s" % (at3, SITE3, pack(place))]
    print(" ".join(out))


if __name__ == "__main__":
    main()
