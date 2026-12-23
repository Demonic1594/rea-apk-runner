#!/usr/bin/env python3
"""stub2.py BASE [--engine DIR] [--only N] [--no-check] [--stub1 ORD] [--at N] [--at2 N] [--at3 N] [--cells ADDR]

The stubs of 2.0.1's nativeAuthorize for the emulator, as --patch-at arguments (bytes put in at a call of the native):
  --at   (3)    the first call through the table of imports: where the real build opens its window (stubs 1, 3a, 3b)
  --at2  (38)   the native's 2nd memset after that: past the engine's checksums (stub 2)
  --at3  (3)    the probe's stubs (3a, 3b)

  python3 replay.py TAG cap192/6814/cap-6814-1-authorize 0x1386adc --bare --real-got ... $(python3 stub2.py 0x7631efa000)

  1. the early check of the answer's byte 79 (the seal's compare; off in the build unless an ordinal is given, for with the
     seal right the branch is genuine by itself): at the machine's dispatch E+0x3904210 (`add x14, x14, w23, sxtw ; add
     x1, x15, x2 ... br x14`), two words displaced. A branch of this machine differs in THREE registers -- the opcode in x23,
     the place it reads on (x22) and the state it decodes with (x24) -- and all three are constants of the programme (the state
     is a function of the place alone: HANDOFF 19j). On the 140th execution of the dispatch since the stub went in (the
     native's 143rd) with the opcode ffa9b488: x23 := ffe90fe0, x22 := base+0x3114a00, x24 := fc94bd6f.
  2. the signature's verification (instructions 1,30-1,38 G; HANDOFF 19n): the machine compares word by word; each compare
     keeps an accumulator in the frame (sp+0x340 and a copy at sp+0x348) that is all ones while all compared is equal, and
     ends in ONE instruction: `str x7, [x2, x14, lsl #3]` at E+0x3f889d0 with x2 = the frame's sp+0x338 and x14 = 2 (the handler's own sp is 16 lower; x7 goes to
     the frame's sp+0x348; a copy instruction, `stur x0, [x2, #-8]` at E+0x3b489ac, puts it at sp+0x340 too); the next instruction
     (`ldr x13, [x2]` at E+0x41a4b08, x2 = sp+0x340) makes the verdict of it: ~(acc | acc) and a mask. Genuine: every
     accumulator ffffffffffffffff; with a zero signature four compares' are not (E+0x2cb764e, E+0x32559df, E+0x3255f7f,
     E+0x3256581: run 124 lists every store of the native at this frame). The register rôles turn from instruction to
     instruction (the stream pointer is x19 here, x22 at the dispatches), and the same store puts ordinary data at other
     places (94 executions in a genuine run): so the stub is keyed on the frame AND the place: when x2 is the handler's
     sp+0x328, x14 is 2 and x19 is one of those four places, x7 is made all ones BEFORE the store (the machine's own store
     writes it, its copy instruction copies it, the compare reads genuine). Forcing the verdict's later copies instead was
     refused: it is carried two ways (runs 117, 118). In to the end of the native (its page is checksummed once, at 206 M).
  3a, 3b. the seal read out of a probe (a refused call with a zero answer; HANDOFF 19m): two loops of the machine make the
     differences between the given and the expected seal, each ending in one store into the frame; with a zero answer the
     store at sp+0x348 writes the expected 8 bytes themselves. 3a at `str x27, [x30]` (E+0x3f0da38, the XOR loop's end) when
     the stream pointer x22 is base+0x31147ed and x30 is sp+0x348: x27 (the first 8 bytes) -> cell+0; 3b at `str x26,
     [x30]` (E+0x3a41418, the NAND loop's end) when x22 is base+0x3114881 and x30 is sp+0x348: x26 (the last 8) -> cell+8.
The stubs must leave the engine's code again at once: the engine CRCs its code inside the native (the dispatch's site is
read 103.7 M instructions after stub 1 acted: HANDOFF 19j) -- in the emulator --unpatch-when on the cells (CELLS_OFF: stub
1's count at +0, its acted cell at +4; 3a's and 3b's at +16 and +20); in the build a watching thread. The caves: the zeroed
tail of the natives' segment (E+0x249c800, E+0x249c8b0, E+0x249c980, E+0x249ca00; the cells at E+0x249ca80, the 16 bytes of
the seal at +32). x16 and x17 are the stubs' scratch; the flags are kept.
"""
import os
import re
import struct
import sys


CELLS_OFF = 0x249ca80                          # the stubs' cells (in the emulator: in the tail; in the build: a variable of the hook): stub 1's count at +0,
                                                # it again once it has acted at +4; stub 2's acted cell at +12; 3a's and 3b's at +16 and +20; the seal at +32..+47
CAVE1, CAVE2, CAVE3A, CAVE3B = 0x249c800, 0x249c8b0, 0x249c980, 0x249ca00     # a cave each: 148, 180, 108, 108 bytes
# 1. the byte-79 branch, at the machine's dispatch
SITE1, SITE1_W0, SITE1_W1 = 0x3904210, 0x8b37c1ce, 0x8b0201e1     # add x14, x14, w23, sxtw ; add x1, x15, x2
REFUSED = 0xffa9b488                             # the opcode the machine dispatches on a refused branch
GEN1 = 0xffe90fe0
CONT1_PLACE, CONT1_STATE = 0x3114a00, 0xfc94bd6f   # the byte-79 branch's genuine continuation: the place (engine-relative) and the state

# 2. the signature's compares: the accumulator's store
SITE2, SITE2_W0, SITE2_W1 = 0x3f889d0, 0xf82e7847, 0x1a9f67f6     # str x7, [x2, x14, lsl #3] ; cset w22, vc
ACC_PLACES = [0x2cb764e, 0x32559df, 0x3255f7f, 0x3256581]   # the compares a zero signature fails (run 124: at the other places this store puts ordinary data there)
VERDICT_REFUSED_PLACE = 0x3dd16ab             # --s2redirect: the verdict's dispatch: the refused continuation IS this place (a genuine run never visits it)
# --s2sum: the verification's last sum: `adc x19, x19, x2` at E+0x37eabb4 (x12, the stream pointer there, = base+0x3808232) adds the two
# last partial verdicts with their carry; the sum is 0 for a genuine signature and 1670c7b for a zero one (one addend is
# 3670c7b where the genuine run has 2000000, the other fffffffe000000 in both); it is copied through a dozen cells to x17,
# which the conditional at the end reads (HANDOFF 19n). The stub makes x19 0 after the machine's own adc (its flags kept).
SITE2S, SITE2S_W0, SITE2S_W1 = 0x37eabb4, 0x9a020273, 0x9ad52721     # adc x19, x19, x2 ; lsr x1, x25, x21
SUM_PLACE = 0x3808232
VERDICT_GEN_PLACE, VERDICT_GEN_STATE = 0x372664d, 0xfcf792a4   # ... and its genuine continuation: the place and the state
ACC_REG = 7                                      # made all ones before the store


def acc_keys(base):
    """stub 2's keys: x2 = the handler's sp+0x328 (the frame's sp+0x338: the handler runs 16 below the machine's frame), x14 = 2,
    and x19 (the stream pointer in these instructions) one of the compares' places"""
    return [(2, 0x328, True), (14, 2), (19, [base + p_ for p_ in ACC_PLACES])]

# 3a, 3b: the seal read out of a probe
SITE3A, SITE3A_W0, SITE3A_W1 = 0x3f0da38, 0xf90003db, 0xf1000508   # str x27, [x30] ; subs x8, x8, #1
SITE3B, SITE3B_W0, SITE3B_W1 = 0x3a41418, 0xf90003da, 0xf1000400   # str x26, [x30] ; subs x0, x0, #1
CAVEV, SITEV, SITEV_W0, SITEV_W1 = 0x249ca80, 0x328a804, 0x9a18010a, 0xab0200a2     # the verdict (23 Dec 2026): after `ldr x29, [x15, w28, uxtw]`: adc x10, x8, x24 ; adds x2, x5, x2
CONT_REFUSED, CONT_GENUINE = 0x2ce2526, 0x2ce2479                         # the stream's next address on the refused side of the seal's comparison, and on the accepted side
SEAL3A_STREAM, SEAL3B_STREAM = 0x31147ed, 0x3114881
SEAL_FRAME_OFF = 0x348                          # the store's x30, from the machine's sp (the stub's own sp is 32 lower)

MRS16, MSR16 = 0xd53b4210, 0xd51b4210            # mrs x16, nzcv ; msr nzcv, x16
STR_NZCV, LDR_NZCV = 0xf9000bf0, 0xf9400bf0      # str x16, [sp, #16] ; ldr x16, [sp, #16]
LDR_W17_X16, ADD_W17, STR_W17 = 0xb9400211, 0x11000631, 0xb9000211   # ldr w17, [x16] ; add w17, w17, #1 ; str w17, [x16]
STP_16_17, LDP_16_17 = 0xa9be47f0, 0xa8c247f0     # stp x16, x17, [sp, #-32]! ; ldp x16, x17, [sp], #32


def movz(r, imm, shift=0):
    return (0xd2800000 if shift == 0 else 0xf2a00000 if shift == 16 else 0xf2c00000 if shift == 32 else 0xf2e00000) | ((imm & 0xffff) << 5) | r


def mov3(r, v):
    """the low 48 bits of v (the dispatch's registers: an opcode or a state of 32 bits in x23/x24, an address of 39 in x22)"""
    return [movz(r, v & 0xffff), movz(r, (v >> 16) & 0xffff, 16), movz(r, (v >> 32) & 0xffff, 32)]


def mov4(r, v):
    """all 64 bits of v"""
    return mov3(r, v) + [movz(r, (v >> 48) & 0xffff, 48)]


def cmp_rr(a, b):                                     # subs a, a, b
    return 0xeb00001f | (b << 16) | (a << 5)


def b_ne(n):                                          # skip n words: the offset counts from the branch itself
    return 0x54000000 | ((n + 1) << 5) | 1


def b_to(frm, to):
    return 0x14000000 | (((to - frm) >> 2) & 0x3ffffff)


def str_imm(rt, rn, off, width=64):                   # str xt/wt, [xn, #off] (unsigned offset)
    return (0xf9000000 if width == 64 else 0xb9000000) | ((off // (8 if width == 64 else 4)) << 10) | (rn << 5) | rt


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


def dispatch_stub(cave, w0, w1, key, key2, sets, ordinal, count, acted, pre=(), post=0):
    """a stub at the machine's dispatch E+0x3904210 (two words displaced): the count kept; `if <key_reg> == <key_val>
    [and <key2_reg> == <key2_val>] and the count == ordinal: the count into `acted`, then every register of `sets` set`;
    the flags and x16, x17 back; the displaced words; the way back to E+0x3904218.
    The first b.ne skips everything up to the suffix, the second (when there is a key) the ordinal's compare and the
    rest, the third the acted store and the rest. `pre`: words run after the acted store, before the registers are set."""
    tail = mov3(16, acted) + [STR_W17] + list(pre) + [w for r_, v_ in sets for w in mov3(r_, v_)]
    body = [MRS16, STR_NZCV] + mov3(16, count) + [LDR_W17_X16, ADD_W17, STR_W17]
    body += mov3(16, key[1]) + [cmp_rr(key[0], 16), b_ne((5 if key2 else 0) + 5 + len(tail))]
    if key2:
        body += mov3(16, key2[1]) + [cmp_rr(key2[0], 16), b_ne(5 + len(tail))]
    body += mov3(16, max(ordinal, 0)) + [cmp_rr(17, 16) if ordinal > 0 else 0x6b11023f, b_ne(len(tail))] + tail   # ordinal 0: no count (cmp w17, w17)
    body += [LDR_NZCV, MSR16, w0 & 0xffffffff, w1 & 0xffffffff, LDP_16_17]
    if post:
        body.append(post)                    # a word after the pop (the stack pointer taken back, for a continuation that expects a frame)
    body.append(b_to(cave + 4 * len(body), SITE1 + 8))
    place = [STP_16_17, b_to(SITE1 + 4, cave)]
    return body, place


def site_stub(cave, site, w0, w1, keys, copies, sets, cell, acted, before=False, w0flags=False):
    """a stub at a site where ONE instruction of the machine is intercepted (two words displaced: w0, w1): when every key
    holds -- (reg, value): the register is that value; (reg, [values]): the register is one of them; (reg, off, True): the
    register is sp+off (the stub's own sp is 32 lower: it has pushed 32 bytes) -- every (reg, value) of `sets` is put in its
    register and every (reg, slot) of `copies` is copied to cell+8*slot; then 1 is written to `acted`. The displaced w0
    runs BEFORE all that (after: the store happens as the machine meant it, and a copy sees its register) -- or, with
    `before`, after the sets and under the flags the machine had (the instruction does its work on the forced values).
    x16 and x17 are the stub's scratch."""
    sets_w = [w for r_, v_ in sets for w in mov4(r_, v_)]
    copies_w = (mov3(16, cell) + [str_imm(r_, 16, 8 * slot_) for r_, slot_ in copies]) if copies else []
    tail = sets_w + copies_w + mov3(16, acted) + [movz(17, 1, 0), STR_W17]       # a set is four words: all 64 bits
    def kwords(key):                                          # a key's words: a register's value, or a register minus sp, or a register in a list of values
        if len(key) == 2 and isinstance(key[1], (list, tuple)):
            return 5 * len(key[1])
        return 5
    keyw = []                                                  # the keys' words, each ending in a branch to the way out
    for k_, key in enumerate(keys):
        rest = sum(kwords(q_) for q_ in keys[k_ + 1:]) + len(tail)   # what the way out skips: the keys after this, the tail
        if len(key) == 2 and isinstance(key[1], (list, tuple)):  # any of the values: b.eq over the values after, b.ne out after the last
            for i_, v_ in enumerate(key[1][:-1]):
                keyw += mov3(16, v_) + [cmp_rr(key[0], 16), 0x54000000 | ((5 * (len(key[1]) - 1 - i_) + 1) << 5)]   # b.eq: over the values after it
            keyw += mov3(16, key[1][-1]) + [cmp_rr(key[0], 16), b_ne(rest)]
        elif len(key) == 2:
            keyw += mov3(16, key[1]) + [cmp_rr(key[0], 16), b_ne(rest)]
        else:
            keyw += [0x910003f1, 0xcb000000 | (17 << 16) | (key[0] << 5) | 17, movz(16, key[1] + 32, 0), cmp_rr(17, 16), b_ne(rest)]   # mov x17, sp ; sub x17, x<reg>, x17 ; mov x16, #off ; cmp
    if before:
        body = [MRS16, STR_NZCV] + keyw + tail + [LDR_NZCV, MSR16, w0, w1, LDP_16_17]   # the sets, the copies, the acted cell; then the flags of the machine and the two words
    elif w0flags:                                               # w0 first, and ITS flags are what the machine keeps (the keys' compares come after the saving of them)
        body = [MRS16, STR_NZCV, w0, MRS16, STR_NZCV] + keyw + tail + [LDR_NZCV, MSR16, w1, LDP_16_17]
    else:
        body = [MRS16, STR_NZCV, w0] + keyw + tail + [LDR_NZCV, MSR16, w1, LDP_16_17]                    # the suffix: the flags, the second word, the pop
    body.append(b_to(cave + 4 * len(body), site + 8))
    return body, [STP_16_17, b_to(site + 4, cave)]


def main():
    args = sys.argv[1:]
    base = int(args[0], 0)
    engine_dir = args[args.index("--engine") + 1] if "--engine" in args else next(
        (p for p in ("cap192/6814/engine", "/tmp/opencode/cap201/cap192/6814/engine") if os.path.isdir(p)), None)
    if engine_dir is None and "--no-check" not in args:
        sys.exit("stub2.py: the engine's image is not found (cap192/<pid>/engine): --engine DIR")
    only = int(args[args.index("--only") + 1]) if "--only" in args else None
    redirect = "--s2redirect" in args              # stub 2 as a redirect of the verdict's dispatch instead (the branch forced, its frame pointer taken back)
    thesum = "--s2sum" in args                    # ... or at the verification's last sum (23 Dec, HANDOFF 19n): the verdict itself made 0
    cave2 = int(args[args.index("--cave2") + 1], 0) if "--cave2" in args else CAVE2   # --cave2 ADDR: another cave, when two variants of stub 2 go in together
    ord1 = int(args[args.index("--stub1") + 1], 0) if "--stub1" in args else 140     # the native's 143rd dispatch: three come before the 3rd call
    at = int(args[args.index("--at") + 1], 0) if "--at" in args else 3
    at2 = int(args[args.index("--at2") + 1], 0) if "--at2" in args else 38          # the call at which stub 2 goes in
    at3 = int(args[args.index("--at3") + 1], 0) if "--at3" in args else 3           # --at3 N: stubs 3a/3b go in at the N-th call
    cells = int(args[args.index("--cells") + 1], 0) if "--cells" in args else base + CELLS_OFF
    for site_, w0_, w1_ in (() if "--no-check" in args else ((SITE1, SITE1_W0, SITE1_W1), (SITE2, SITE2_W0, SITE2_W1), (SITE3A, SITE3A_W0, SITE3A_W1), (SITE3B, SITE3B_W0, SITE3B_W1), (SITEV, SITEV_W0, SITEV_W1))):
        if words(engine_dir, site_, site_ + 4) != [w0_, w1_]:
            sys.exit("stub2.py: the words at E+0x%x are not those of 22 Dec 2026 (pid 6814's engine): another build" % site_)
    out = []
    if only in (None, 1):
        body, place = dispatch_stub(CAVE1, SITE1_W0, SITE1_W1, (23, REFUSED), None, [(23, GEN1), (22, base + CONT1_PLACE), (24, CONT1_STATE)], ord1, cells, cells + 4)
        out += ["--patch-at", "%d:0x%x:%s" % (at, CAVE1, pack(body)), "--patch-at", "%d:0x%x:%s" % (at, SITE1, pack(place))]
    if only in (None, 2) and thesum:
        body, place = site_stub(cave2, SITE2S, SITE2S_W0, SITE2S_W1, [(12, base + SUM_PLACE)], [], [(19, 0)], 0, cells + 12, before=False, w0flags=True)
        out += ["--patch-at", "%d:0x%x:%s" % (at2, cave2, pack(body)), "--patch-at", "%d:0x%x:%s" % (at2, SITE2S, pack(place))]
    elif only in (None, 2) and redirect:
        # the verdict's dispatch (HANDOFF 19k, run 104): when x22 is the refused place with the refused opcode, the three
        # registers of the genuine continuation, and x30 (the machine's frame pointer: 0x18 higher on the refused path, 23 Dec)
        body, place = dispatch_stub(CAVE2, SITE1_W0, SITE1_W1, (22, base + VERDICT_REFUSED_PLACE), (23, REFUSED),
                                    [(22, base + VERDICT_GEN_PLACE), (23, GEN1), (24, VERDICT_GEN_STATE)], 0, 0, cells + 12,
                                    pre=(0xd1000000 | (0x18 << 10) | (30 << 5) | 30,))      # sub x30, x30, #0x18
    elif only in (None, 2):
        body, place = site_stub(cave2, SITE2, SITE2_W0, SITE2_W1, acc_keys(base), [], [(ACC_REG, 0xffffffffffffffff)], 0, cells + 12, before=True)
        out += ["--patch-at", "%d:0x%x:%s" % (at2, cave2, pack(body)), "--patch-at", "%d:0x%x:%s" % (at2, SITE2, pack(place))]
    if only in (None, 3):
        body, place = site_stub(CAVE3A, SITE3A, SITE3A_W0, SITE3A_W1, [(22, base + SEAL3A_STREAM), (30, SEAL_FRAME_OFF, True)], [(27, 0)], [], cells + 32, cells + 16)
        out += ["--patch-at", "%d:0x%x:%s" % (at3, CAVE3A, pack(body)), "--patch-at", "%d:0x%x:%s" % (at3, SITE3A, pack(place))]
        body, place = site_stub(CAVE3B, SITE3B, SITE3B_W0, SITE3B_W1, [(22, base + SEAL3B_STREAM), (30, SEAL_FRAME_OFF, True)], [(26, 1)], [], cells + 32, cells + 20)
        out += ["--patch-at", "%d:0x%x:%s" % (at3, CAVE3B, pack(body)), "--patch-at", "%d:0x%x:%s" % (at3, SITE3B, pack(place))]
    if only == 5:                                           # --only 5: the verdict's stub of a session's window (mini/window.c: in at the native's first malloc, the watchdog held before; out when it acted)
        body, place = site_stub(base + CAVEV, base + SITEV, SITEV_W0, SITEV_W1, [(29, base + CONT_REFUSED)], [], [(29, base + CONT_GENUINE)], 0, cells + 24, before=False)
        out += ["--patch-at", "1:0x%x:%s" % (CAVEV, pack(body)), "--patch-at", "1:0x%x:%s" % (SITEV, pack(place))]
    print(" ".join(out))


if __name__ == "__main__":
    main()
