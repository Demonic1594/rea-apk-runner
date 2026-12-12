"""minihook.c's patchStub, ported to Python, against pipeline.py's words (which the emulator runs): every row of
STUB_PATCHES must give the same words. A row of the third kind is added by hand (none is in the table yet)."""
import re, sys
sys.path.insert(0, "/workspace/rea-apk-runner/engine-analysis")
import pipeline as P
src = open("/workspace/rea-apk-runner/engine-analysis/capture/minihook.c", encoding="utf-8").read()
h = lambda x: int(x, 0)
rows = [(h(a), h(b), int(c), [h(x) for x in d.split(",")], [h(x) for x in e.split(",")], h(f), h(g), h(i)) for a, b, c, d, e, n, f, g, i in
        re.findall(r'\{(0x[0-9a-f]+), (0x[0-9a-f]+), (\d+), \{([^}]*)\}, \{([^}]*)\}, (\d+), \{(0x[0-9a-f]+), (0x[0-9a-f]+)\}, "[^"]*", ([0-9a-fx]+)u?\},', src)]
rows.append((0x2ba02b8, 0x2459700, 28, [0x2974a26], [0x2974beb], 0xd28e2347, 0xf2abf7a7, 0xfe))       # the third kind, by hand
rows.append((0x2459800, 0x2459800, 10, [0x29d503b], [0x29d4f83], 0xd28d55fd, 0xf2a8419d, 6))             # the second kind, one branch
rows.append((0x2459840, 0x2459840, 10, [0x29d503b, 0x28ebe65], [0x29d4f83, 0x28ebda4], 0xd28d55fd, 0xf2a8419d, 6))   # the second kind, two
rows.append((0x2459900, 0x2459900, 5, [0x2c28fe7, 0x27fca45], [0x2c28f29, 0x27fcb08], 0xf800a365, 0x8b54677b, 0xff))  # the first kind, two
rows.append((0x2459a00, 0x2459a00, 24, [0x31bd644, 0x2a50869], [0x31bd57d, 0x2b9e8cc], 0x9a130375, 0xf90004d8, 0xfe))  # the third kind, two
rows.append((0x2459b00, 0x2459b00, 24, [0x31bd644, 0x2a50869, 0x111111], [0x31bd57d, 0x2b9e8cc, 0x222222], 0x9a130375, 0xf90004d8, 0xfe))  # the third kind, three
def port(base, site, cave, reg, refuse, accept, w0, w1, reg2):
    """patchStub of minihook.c, line for line"""
    n = len(refuse); two = reg2 < 31 and reg2 != 0xfe; absolute = reg2 == 0xfe
    st = [0] * 40
    st[0] = 0xd53b4210
    st[2] = 0xd2800000 | ((refuse[0] & 0xffff) << 5) | 16; st[3] = 0xf2a00000 | ((refuse[0] >> 16) << 5) | 16
    st[4] = 0xeb00001f | (16 << 16) | (reg << 5)
    p1 = 0x14000000 | (((cave - (site + 4)) >> 2) & 0x3ffffff)
    if absolute and n == 1:
        fr, ac = base + refuse[0], base + accept[0]
        st[1] = 0xf90007f0
        st[2] = 0xd2800000 | ((fr & 0xffff) << 5) | 16; st[3] = 0xf2a00000 | (((fr >> 16) & 0xffff) << 5) | 16; st[4] = 0xf2c00000 | (((fr >> 32) & 0xffff) << 5) | 16
        st[5] = 0xeb00001f | (16 << 16) | (reg << 5); st[6] = 0x54000081
        st[7] = 0xd2800000 | ((ac & 0xffff) << 5) | reg; st[8] = 0xf2a00000 | (((ac >> 16) & 0xffff) << 5) | reg; st[9] = 0xf2c00000 | (((ac >> 32) & 0xffff) << 5) | reg
        st[10] = 0xf94007f0; st[11] = 0xd51b4210; st[12] = w0; st[13] = w1
        st[14] = 0xf84107f0; st[15] = 0x14000000 | ((((site + 8) - (cave + 15 * 4)) >> 2) & 0x3ffffff); nw = 16; p0 = 0xf81f0ff0
    elif not two and n == 1:
        st[1] = 0xf90007f0; st[5] = 0x54000061
        st[6] = 0xd2800000 | ((accept[0] & 0xffff) << 5) | reg; st[7] = 0xf2a00000 | ((accept[0] >> 16) << 5) | reg
        st[8] = 0xf94007f0; st[9] = 0xd51b4210; st[10] = w0; st[11] = w1; st[12] = 0xf84107f0
        st[13] = 0x14000000 | ((((site + 8) - (cave + 13 * 4)) >> 2) & 0x3ffffff); nw = 14; p0 = 0xf81f0ff0
    else:
        cw = 3 if absolute else 2; rw = 3 if two else (4 if absolute else 3)
        st[1] = 0xf9000bf0 if two else 0xf90007f0
        if n == 1:
            st[5] = 0x540000a1
            st[6] = 0xd2800000 | ((accept[0] & 0xffff) << 5) | reg; st[7] = 0xf2a00000 | ((accept[0] >> 16) << 5) | reg
            st[8] = 0xcb000000 | (16 << 16) | (reg2 << 5) | 17; st[9] = 0x8b000000 | (reg << 16) | (17 << 5) | reg2
            st[10] = 0xf9400bf0; st[11] = 0xd51b4210; st[12] = w0; st[13] = w1; nw = 16
        else:
            lk = 2 + (cw + 2) * n; lcommon = lk + rw * n; lskip = lcommon + (2 if two else 0)
            for k in range(n):
                fr, ac = base + refuse[k], base + accept[k]
                i = 2 + (cw + 2) * k
                if absolute:
                    st[i] = 0xd2800000 | ((fr & 0xffff) << 5) | 16; st[i + 1] = 0xf2a00000 | (((fr >> 16) & 0xffff) << 5) | 16; st[i + 2] = 0xf2c00000 | (((fr >> 32) & 0xffff) << 5) | 16
                else:
                    st[i] = 0xd2800000 | ((refuse[k] & 0xffff) << 5) | 16; st[i + 1] = 0xf2a00000 | ((refuse[k] >> 16) << 5) | 16
                st[i + cw] = 0xeb00001f | (16 << 16) | (reg << 5); st[i + cw + 1] = 0x54000000 | (((lk + rw * k) - (i + cw + 1)) << 5)
                i = lk + rw * k
                if absolute:
                    st[i] = 0xd2800000 | ((ac & 0xffff) << 5) | reg; st[i + 1] = 0xf2a00000 | (((ac >> 16) & 0xffff) << 5) | reg; st[i + 2] = 0xf2c00000 | (((ac >> 32) & 0xffff) << 5) | reg
                else:
                    st[i] = 0xd2800000 | ((accept[k] & 0xffff) << 5) | reg; st[i + 1] = 0xf2a00000 | ((accept[k] >> 16) << 5) | reg
                st[i + rw - 1] = 0x14000000 | (lcommon - (i + rw - 1))
            i = 2 + (cw + 2) * n
            st[i] = 0x14000000 | (lskip - i)
            if two:
                st[lcommon] = 0xcb000000 | (16 << 16) | (reg2 << 5) | 17; st[lcommon + 1] = 0x8b000000 | (reg << 16) | (17 << 5) | reg2
            st[lskip] = 0xf9400bf0 if two else 0xf94007f0; st[lskip + 1] = 0xd51b4210; st[lskip + 2] = w0; st[lskip + 3] = w1
            nw = lskip + 6
        st[nw - 2] = 0xa8c247f0 if two else 0xf84107f0
        st[nw - 1] = 0x14000000 | ((((site + 8) - (cave + (nw - 1) * 4)) >> 2) & 0x3ffffff)
        p0 = 0xa9be47f0 if two else 0xf81f0ff0
    return b"".join(x.to_bytes(4, "little") for x in st[:nw]), p0.to_bytes(4, "little") + p1.to_bytes(4, "little")
ok = 0
for site, cave, reg, refuse, accept, w0, w1, reg2 in rows:
    a, b = port(P.BASE, site, cave, reg, refuse, accept, w0, w1, reg2)
    st = {"site": site, "cave": cave, "reg": reg, "pairs": list(zip(refuse, accept)), "words": [w0, w1], "reg2": reg2 if reg2 < 31 else None, "absolute": reg2 == 0xfe}
    stub, place = P.words_of(st)
    c = b"".join(x.to_bytes(4, "little") for x in stub); d = b"".join(x.to_bytes(4, "little") for x in place)
    m = a == c and b == d; ok += m
    if not m: print("MISMATCH at E+%x" % site)
# and the branch over the replacement must land on the instruction that brings the flags back
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for site, cave, reg, refuse, accept, w0, w1, reg2 in rows:
    a, b = port(P.BASE, site, cave, reg, refuse, accept, w0, w1, reg2)
    ins = list(md.disasm(a, cave))
    for k, x in enumerate(ins):
        if x.mnemonic == "b.ne":
            target = int(x.op_str.split("#")[1], 16)
            landing = next(i for i in ins if i.address == target)
            if landing.mnemonic != "ldr" or not re.match(r"x16, \[sp, #(0x8|8|0x10|16)\]", landing.op_str):
                print("the branch at E+%x lands on %s %s" % (x.address, landing.mnemonic, landing.op_str)); ok = -100
    if ins[-1].mnemonic != "b":
        print("a stub at E+%x does not end with its branch back" % cave); ok = -100
    back = int(ins[-1].op_str.split("#")[1], 16)
    if back != site + 8:
        print("the branch back of the stub at E+%x goes to E+%x, not E+%x" % (cave, back, site + 8)); ok = -100
kinds = {1: 0, 2: 0, 3: 0}
for site, cave, reg, refuse, accept, w0, w1, reg2 in rows: kinds[3 if reg2 == 0xfe else (2 if reg2 < 31 else 1)] += 1
print("%d of %d rows: minihook's words (a Python port of the C) are pipeline.py's; kinds 1/2/3: %d/%d/%d; branches: %d" % (ok, len(rows), kinds[1], kinds[2], kinds[3], sum(len(r[3]) for r in rows)))
sys.exit(0 if ok == len(rows) else 1)
