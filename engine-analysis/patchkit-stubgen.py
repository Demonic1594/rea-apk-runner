"""The stubs that make the licence of 1.9.3 pass whatever the vendor's server says (engine-analysis/REPORT-vm-
of-the-engine.md, section 9). Each is placed at the instruction of the machine where the stream address a conditional
jump chose is copied: there, if that address is this branch's refused address, it is replaced by its accepted one.

    site    reg   refused     accepted    what
    33ca940 x2    2ee5a79 ->  2ee5b42    nativeAuthorize: the signature of the lease (gate 1)
    31204fc x10   31bd644 ->  31bd57d    nativeAuthorize: gate 2 (fetch 2,879,868)
    360fec0 x4    2802c33 ->  2802b6c    nativeAuthorize: gate 3 (fetch 2,880,408)
    2ed742c x23   28900bf ->  288fff6    nativeQueue: the server's permit (gate 1)
    2619858 x5    2c28fe7 ->  2c28f29    nativeQueue: the permit's gate 2 (fetch 2,802,069)
    2f787b4 x24   2a84058 ->  2a83f8e    nativeQueue: the permit's late gate 2 (fetch 2,802,069)
    324b064 x29   2ebbee7 ->  2ebbe1d    nativeQueue: the permit's line 2, the session line (fetch 108,222)
    332565c x24   2a50869 ->  2b9e8cc    nativeQueue: the permit's line 4, the challenge's echo (fetch 230,757)
    34891a8 x0    29ce1e5 ->  29ce2a8    nativeQueue: the permit's line 3 (fetch 185,017)
    3104d04 x21   272edd1 ->  272ee8e    nativeQueue: the permit's expiry (fetch 314,486)
    34349c4 x30   2e1cae8 ->  2e1cba4    nativeQueue: the echo of the challenge, again (fetch 293,426)
    304bf28 x10   32aa046 ->  32aa116    nativeQueue: the expiry, again (fetch 314,920)
    316c838 x21   32c604e -> 32c5f83    the expiry of the capability: nativeAuthorizationValid, and the
                                                  first test of it in nativeQueue (fetch 5,985)
    2ba02b8 x28   2974a26 -> 2974beb    nativeBeginExecution: the first test of the time (fetch 42,571)
    32ae808 x10   2d280b1 -> 297ef3c    nativeBeginExecution: the second test of the time (fetch 100,083)
    2e13168 x10   29d503b -> 29d4f83    nativeQueue: the second test of the time (fetch 24,191)
                  28ebe65 -> 28ebda4    nativeBeginExecution: the third test of the time (fetch 106,254)
    29c253c x14/x8   2cffb38 -> 2cffa6f  nativeQueue: the third test of the time (fetch 2,803,627)
    2d43510 x12/x14  2fee262 -> 2bac8fe  nativeQueue: the fourth test of the time (fetch 2,804,149)
    2c6978c x11/x12  2c5b199 -> 2c5b0cc  nativeQueue: the fifth test of the time (fetch 2,809,127)
    In the last seven the register is the offset of the chosen address (the key the fields are decoded
    with) and the pointer of the stream itself is made anew in a second register (see STUBS).

The site's two words are replaced by a save of x16 below the stack pointer and a branch to a stub in the zeroed cave at the start
of the protected segment; the stub keeps the flags (under the stack pointer, next to x16) and the two words.
Prints the --patch argument of the emulator. minihook.c builds the same words with the real addresses.
The thirteenth (E+0x316c838) replaces the one-word patch of section 9 (`ldr x10, [x9, x8]` -> `mov x10, xzr` at
E+0x316c7e4): that op makes every conditional jump of its kind, and with the word the engine's bootstrap refused."""
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
STUBS = [ # site, reg, refused, accepted, the two displaced words, cave
         (0x33CA940, 2, 0x2EE5A79, 0x2EE5B42, 0xAA4D8055, 0xD3407C1C, 0x2459100),
         (0x31204FC, 10, 0x31BD644, 0x31BD57D, 0x8B0A0021, 0xAB1301BF, 0x2459140),
         (0x2ED742C, 23, 0x28900BF, 0x288FFF6, 0xAA0F02F4, 0x9A8DD5B9, 0x2459180),
         (0x2619858, 5, 0x2C28FE7, 0x2C28F29, 0xF800A365, 0x8B54677B, 0x24591C0),
         (0x360FEC0, 4, 0x2802C33, 0x2802B6C, 0xF800E364, 0x1A1403B8, 0x2459200),
         (0x2F787B4, 24, 0x2A84058, 0x2A83F8E, 0xAA158306, 0x1A809402, 0x2459240),
         (0x324B064, 29, 0x2EBBEE7, 0x2EBBE1D, 0x1AD924B9, 0x5AC00A67, 0x2459280),
         (0x332565C, 24, 0x2A50869, 0x2B9E8CC, 0x9A130375, 0xF90004D8, 0x24592C0),
         (0x34891A8, 0, 0x29CE1E5, 0x29CE2A8, 0x1A9BB177, 0xEA2C0182, 0x2459300),
         (0x3104D04, 21, 0x272EDD1, 0x272EE8E, 0xF8387AF5, 0xAA1D03E4, 0x2459340),
         (0x34349C4, 30, 0x2E1CAE8, 0x2E1CBA4, 0x1AC22553, 0x112A655A, 0x2459380),
         (0x304BF28, 10, 0x32AA046, 0x32AA116, 0x2A1E03ED, 0xEA2600B8, 0x24593C0),
         (0x316C838, 21, 0x32C604E, 0x32C5F83, 0x1A8D25A1, 0x8A16000D, 0x2459400),
         # with an eighth field, the register that is the pointer of the stream (see below); and then the branches
         # may be several: one site serves every jump of its shape, so each branch gets its own comparison
         (0x2BA02B8, 28, 0x2974A26, 0x2974BEB, 0xD28E2347, 0xF2ABF7A7, 0x2459440, 12),
         (0x32AE808, 10, 0x2D280B1, 0x297EF3C, 0x528376E1, 0x72A26621, 0x2459480, 21),
         (0x2E13168, 10, [(0x29D503B, 0x29D4F83), (0x28EBE65, 0x28EBDA4)], 0xD28D55FD, 0xF2A8419D, 0x2459500, 6),
         (0x29C253C, 14, 0x2CFFB38, 0x2CFFA6F, 0xD29FB387, 0xF2A5C227, 0x2459580, 8),
         # the cell holds the address four bytes past the target: the go-to takes four off (here as always)
         (0x2D43510, 12, 0x2FEE262, 0x2BAC8FE, 0xD283577C, 0xF2ABC77C, 0x24595C0, 14),
         (0x2C6978C, 11, 0x2C5B199, 0x2C5B0CC, 0x52882057, 0x72A7F617, 0x2459600, 12)]
w = lambda x: x.to_bytes(4, "little")
movz = lambda r, v: 0xD2800000 | ((v & 0xFFFF) << 5) | r
movk = lambda r, v: 0xF2A00000 | ((v >> 16) << 5) | r
spec = []
for st in STUBS:
    if isinstance(st[2], list):                  # several branches of one site: the pairs are a list
        site, reg, pairs, d0, d1, cave, reg2 = st
    else:
        site, reg, refused, accepted, d0, d1, cave = st[:7]
        reg2 = st[7] if len(st) > 7 else None
        pairs = [(refused, accepted)]
    place = [0xF81F0FF0, 0x14000000 | ((cave - (site + 4)) >> 2 & 0x3FFFFFF)]     # str x16, [sp, #-16]! ; b to the stub
    if reg2 is None:
        # In most copies of the jump the chosen address is an offset in the register at the site: compared and replaced.
        stub = [0xD53B4210, 0xF90007F0, movz(16, pairs[0][0]), movk(16, pairs[0][0]),
                0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (3 << 5),
                movz(reg, pairs[0][1]), movk(reg, pairs[0][1]),
                0xF94007F0, 0xD51B4210, d0, d1, 0xF84107F0,
                0x14000000 | (((site + 8) - (cave + 13 * 4)) >> 2 & 0x3FFFFFF)]
    else:
        # In the other copies the chosen address stays absolute in the register that is the pointer of the stream,
        # and the register the site compares only holds its offset (the key the fields are decoded with). There the
        # offset register is compared and replaced, and the pointer is made anew: the base (the pointer minus the
        # refused offset, in x17) plus the accepted offset. x17 is a second scratch register: the site saves both.
        # The site is one instruction after the one that made the offset when that one is followed by an adrp: the
        # two displaced words run in the cave, so they must not be PC-relative.
        n = len(pairs)
        place[0] = 0xA9BE47F0                                                  # stp x16, x17, [sp, #-32]!
        if n == 1:
            f, t = pairs[0]
            stub = [0xD53B4210, 0xF9000BF0, movz(16, f), movk(16, f), 0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (5 << 5),
                    movz(reg, t), movk(reg, t), 0xCB000000 | (16 << 16) | (reg2 << 5) | 17, 0x8B000000 | (reg << 16) | (17 << 5) | reg2,
                    0xF9400BF0, 0xD51B4210, d0, d1, 0xA8C247F0,
                    0x14000000 | (((site + 8) - (cave + 15 * 4)) >> 2 & 0x3FFFFFF)]
        else:
            # several branches of one site: a comparison per branch, each jumping to its own replacement
            lk = 2 + 4 * n + 1            # the replacements: the accepted offset and a branch, three words each
            lcommon = lk + 3 * n          # the pointer, made anew (x16 still holds the matched refused offset)
            lskip = lcommon + 2           # the flags back, the two displaced words, x16/x17 back, the branch back
            stub = [0] * (lskip + 6)
            stub[0], stub[1] = 0xD53B4210, 0xF9000BF0                       # mrs x16, nzcv ; str x16, [sp, #16]
            for k, (f, t) in enumerate(pairs):
                i = 2 + 4 * k
                stub[i], stub[i + 1] = movz(16, f), movk(16, f)
                stub[i + 2] = 0xEB00001F | (16 << 16) | (reg << 5)           # cmp x<reg>, x16
                stub[i + 3] = 0x54000000 | (((lk + 3 * k) - (i + 3)) << 5)   # b.eq to the replacement
            i = 2 + 4 * n
            stub[i] = 0x14000000 | (lskip - i)                               # b over the replacements
            for k, (f, t) in enumerate(pairs):
                i = lk + 3 * k
                stub[i], stub[i + 1] = movz(reg, t), movk(reg, t)
                stub[i + 2] = 0x14000000 | (lcommon - (i + 2))               # b to the pointer
            stub[lcommon] = 0xCB000000 | (16 << 16) | (reg2 << 5) | 17       # sub x17, x<reg2>, x16   (the engine's base)
            stub[lcommon + 1] = 0x8B000000 | (reg << 16) | (17 << 5) | reg2  # add x<reg2>, x17, x<reg>
            stub[lskip], stub[lskip + 1] = 0xF9400BF0, 0xD51B4210            # ldr x16, [sp, #16] ; msr nzcv, x16
            stub[lskip + 2], stub[lskip + 3] = d0, d1
            stub[lskip + 4] = 0xA8C247F0                                     # ldp x16, x17, [sp], #32
            stub[lskip + 5] = 0x14000000 | (((site + 8) - (cave + (lskip + 5) * 4)) >> 2 & 0x3FFFFFF)   # b back
    if "-v" in sys.argv:
        for ws, at in ((stub, cave), (place, site)):
            for i, ins in enumerate(md.disasm(b"".join(w(x) for x in ws), at)):
                print("E+0x%-7x %08x  %s %s" % (ins.address, ws[i], ins.mnemonic, ins.op_str))
    spec.append("0x%x:%s" % (cave, b"".join(w(x) for x in stub).hex()))
    spec.append("0x%x:%s" % (site, b"".join(w(x) for x in place).hex()))
arg = ",".join(spec)
open("/tmp/opencode/patchkit/stubs.spec", "w").write(arg)
print("--patch (%d characters)" % len(arg))
