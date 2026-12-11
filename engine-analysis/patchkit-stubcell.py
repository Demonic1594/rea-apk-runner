"""A stub at the compare op's load: when the op reads the cell that holds the result of a verification (sp + OFF),
what it reads is made 0 ("equal"): every later check of that result passes at once, however many there are.
    site     z    a    idx  OFF    what
    3053050  x27  x12  -    0x278  nativeAuthorize: the accumulator of the lease's signature
    2f87e48  x25  x13  x21  0x58   nativeQueue: the accumulator of the permit
Prints the --patch argument(s): argv[1] = a | q | both."""
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
A = (0x3053050, 27, 12, None, 0x278, 0xF940019B, 0x39400036, 0x2459240)
Q = (0x2F87E48, 25, 13, 21, 0x58, 0xF87569B9, 0x2A030065, 0x2459280)
w = lambda x: x.to_bytes(4, "little")
def build(site, z, a, idx, off, d0, d1, cave):
    stub = [0xD53B4210, 0xF90007F0, 0x91000000 | ((16 + off) << 10) | (31 << 5) | 16]   # mrs ; str ; add x16, sp, #(16+off)
    if idx is not None: stub.append(0x8B000000 | (idx << 16) | (16 << 5) | 16)           # add x16, x16, x<idx>
    stub += [0xEB00001F | (16 << 16) | (a << 5),                                        # cmp x<a>, x16
             d0,                                                                       # the displaced load
             0x9A800000 | (z << 16) | (31 << 5) | z,                                    # csel x<z>, xzr, x<z>, eq
             0xF94007F0, 0xD51B4210, d1, 0xF84107F0,                                    # flags back ; displaced ; x16 back
             0x14000000 | (((site + 8) - (cave + 4 * (len(stub) + 6))) >> 2 & 0x3FFFFFF)]
    place = [0xF81F0FF0, 0x14000000 | ((cave - (site + 4)) >> 2 & 0x3FFFFFF)]
    return stub, place
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
out = []
for tag, p in (("a", A), ("q", Q)):
    if tag not in sys.argv[1]: continue
    stub, place = build(*p)
    for ws, at in ((stub, p[7]), (place, p[0])):
        for i, ins in enumerate(md.disasm(b"".join(w(x) for x in ws), at)):
            print("E+0x%-7x %08x  %s %s" % (ins.address, ws[i], ins.mnemonic, ins.op_str))
    out += ["0x%x:%s" % (p[7], b"".join(w(x) for x in stub).hex()), "0x%x:%s" % (p[0], b"".join(w(x) for x in place).hex())]
arg = ",".join(out)
open("/tmp/opencode/patchkit/cell-%s.spec" % sys.argv[1], "w").write(arg)
print("--patch %s (%d characters)" % (sys.argv[1], len(arg)))
