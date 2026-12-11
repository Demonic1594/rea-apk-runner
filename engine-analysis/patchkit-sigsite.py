"""The stub that makes the signature decision of nativeAuthorize (1.9.3) take its true path whatever the signature.
In the select op of the machine, `orr x21, x2, x13, lsr #32` at E+0x33ca940 copies the chosen stream address (x2);
for this one branch the fall-through is 0x2ee5a79 and the jump target 0x2ee5b42. The stub, in a zeroed cave of the
engine's protected segment, replaces the fall-through by the jump target and goes on with the six instructions it
displaced. Prints the --patch argument of the emulator (BASE = the engine's load address)."""
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
BASE = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x7AA8CA6000
SITE, CAVE = 0x33CA940, 0x2459100
TRUE, FALSE = 0x2EE5B42, 0x2EE5A79
w = lambda x: x.to_bytes(4, "little")
stub = [0xD2800000 | ((FALSE & 0xFFFF) << 5) | 16,            # movz x16, #lo
        0xF2A00000 | ((FALSE >> 16) << 5) | 16,               # movk x16, #hi, lsl #16
        0xEB00001F | (16 << 16) | (2 << 5),                    # cmp x2, x16
        0x54000001 | (3 << 5),                                 # b.ne +3
        0xD2800000 | ((TRUE & 0xFFFF) << 5) | 2,               # movz x2, #lo
        0xF2A00000 | ((TRUE >> 16) << 5) | 2,                  # movk x2, #hi, lsl #16
        0xAA4D8055, 0xD3407C1C, 0x53003CCD, 0x386D6824,        # the six displaced instructions: the four under the branch and its
        0xDA9F83E3, 0xEB0302DB,                            # literal, and the two the literal runs over
        0xF84107F0,                                            # ldr x16, [sp], #16
        0x14000000 | (((SITE + 24) - (CAVE + 0x34)) >> 2 & 0x3FFFFFF)]   # b back
site = [0xF81F0FF0, 0x58000050, 0xD61F0200]                    # str x16,[sp,#-16]! ; ldr x16,+8 ; br x16
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for ws, at, tag in ((stub, CAVE, "stub"), (site, SITE, "site")):
    for i, ins in enumerate(md.disasm(b"".join(w(x) for x in ws), at)):
        print("%-5s E+0x%x: %08x  %s %s" % (tag, ins.address, ws[i], ins.mnemonic, ins.op_str))
spec = "0x%x:%s,0x%x:%s%s" % (CAVE, b"".join(w(x) for x in stub).hex(), SITE, b"".join(w(x) for x in site).hex(), (BASE + CAVE).to_bytes(8, "little").hex())
print("--patch " + spec)
open("/tmp/opencode/patchkit/sigsite.spec", "w").write(spec)
