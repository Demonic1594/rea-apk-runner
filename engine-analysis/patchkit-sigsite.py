"""The stub that makes the signature decision of nativeAuthorize (1.9.3) take its accepted path whatever the signature.
In the select op of the machine, `orr x21, x2, x13, lsr #32` at E+0x33ca940 copies the stream address it chose (x2);
for this one branch the fall-through is 0x2ee5a79 (refused) and the jump target 0x2ee5b42 (accepted). The stub, in a
zeroed cave of the engine's protected segment, turns the fall-through into the jump target and runs the six words it
displaced (the four under the branch and its literal, and the two the literal runs over), with the flags as they were.
Prints the --patch argument of the emulator (BASE = the engine's load address). The same words are in
engine-analysis/capture/minihook.c."""
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
BASE = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x7AA8CA6000
SITE, CAVE = 0x33CA940, 0x2459100
FALSE, TRUE = 0x2EE5A79, 0x2EE5B42
DISPLACED = [0xAA4D8055, 0xD3407C1C, 0x53003CCD, 0x386D6824, 0xDA9F83E3, 0xEB0302DB]
w = lambda x: x.to_bytes(4, "little")
stub = [0xD53B4210,                                            # mrs x16, nzcv
        0xF90007F0,                                            # str x16, [sp, #8]
        0xD2800000 | ((FALSE & 0xFFFF) << 5) | 16,             # movz x16, #lo
        0xF2A00000 | ((FALSE >> 16) << 5) | 16,                # movk x16, #hi, lsl #16
        0xEB00001F | (16 << 16) | (2 << 5),                     # cmp x2, x16
        0x54000001 | (3 << 5),                                  # b.ne +3
        0xD2800000 | ((TRUE & 0xFFFF) << 5) | 2,                # movz x2, #lo
        0xF2A00000 | ((TRUE >> 16) << 5) | 2] + DISPLACED[:4] + [0xF94007F0,   # ldr x16, [sp, #8]
        0xD51B4210] + DISPLACED[4:] + [0xF84107F0,              # msr nzcv, x16 ; csetm ; subs ; ldr x16, [sp], #16
        0x14000000 | (((SITE + 24) - (CAVE + 4 * 17)) >> 2 & 0x3FFFFFF)]        # b back
site = [0xF81F0FF0, 0x58000050, 0xD61F0200] + list((BASE + CAVE).to_bytes(8, "little"))
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for ws, at, tag in ((stub, CAVE, "stub"), (site[:3], SITE, "site")):
    for i, ins in enumerate(md.disasm(b"".join(w(x) for x in ws), at)):
        print("%-5s E+0x%x: %08x  %s %s" % (tag, ins.address, ws[i], ins.mnemonic, ins.op_str))
spec = "0x%x:%s,0x%x:%s" % (CAVE, b"".join(w(x) for x in stub).hex(), SITE, b"".join(w(x) for x in site[:3]).hex() + (BASE + CAVE).to_bytes(8, "little").hex())
open("/tmp/opencode/patchkit/sigsite.spec", "w").write(spec)
print("--patch " + spec[:60] + "...")
