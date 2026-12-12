"""patchkit-gotosite.py [ENGINE_DIR] TRACE REFUSED ACCEPTED : where the go-to of a conditional jump is, in a lively window
(--live-at). ENGINE_DIR: the capture's directory of the engine's memory pieces (default: the capture of pid 7885).
The machine fetches the field at the refused address from the register that is the pointer of the stream; the
instruction before, that made the offset of that address (the key the field is decoded with), is where the stub goes:
the site is the instruction after it. Prints the stub's line for patchkit-stubgen.py (and minihook.c)."""
import os, re, struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
d = sys.argv[1] if len(sys.argv) > 4 else "/workspace/rea-apk-runner/work/kawaii-nokey/cap192/7885/engine"
pieces = sorted((int(m.group(1), 16), int(m.group(3), 16), n) for n in os.listdir(d) for m in [re.match(r"zstd\.([0-9a-f]+)\.([rwxps-]{3,4})\.([0-9a-f]+)\.bin", n)] if m)
def words(off, n=2):
    for start, size, name in pieces:
        if start <= off < start + size:
            with open(os.path.join(d, name), "rb") as f:
                f.seek(off - start); b = f.read(4 * n)
            return " ".join("%08x" % x for x in struct.unpack("<%dI" % (len(b) // 4), b[:4 * (len(b) // 4)]))
    return None

base = 0x7aacebf000
trace = sys.argv[2] if len(sys.argv) > 4 else sys.argv[1]
refused, accepted = int(sys.argv[-2], 16), int(sys.argv[-1], 16)
L = open(trace, encoding="utf-8", errors="replace").read().split("\n")[1:]
idx = None
for i, l in enumerate(L):
    p = l.split("\t")
    mf = re.match(r"F([0-9a-f]+)\.", p[5]) if len(p) > 5 else None
    if mf and int(mf.group(1), 16) == base + refused:
        idx = i
        break
if idx is None:
    sys.exit("no fetch at E+%x in the window" % refused)
p = L[idx].split("\t")
print("the fetch, line %d: %s  %s  %s" % (idx, p[1], p[2], p[3]))
m = re.match(r"\w+ w\d+, \[(x\d+)", p[2])
ptr = m.group(1) if m else None
print("the pointer of the stream there: %s" % ptr)
found = False
for j in range(idx - 1, max(-1, idx - 120), -1):
    q = L[j].split("\t")
    if len(q) < 5:
        continue
    mm = re.match(r"(\d+)=([0-9a-f]+)", q[4])          # the register the instruction wrote, and its value
    if mm and q[2].startswith("sub x%s, " % mm.group(1)) and int(mm.group(2), 16) == refused:
        reg, at = "x" + mm.group(1), int(q[1], 16)
        print("the offset was made at line %d: %s  %s  %s" % (j, q[1], q[2], q[4]))
        site = at + 4
        ws = [int(x, 16) for x in words(site, 4).split()]
        rel = []
        for k in range(2):
            for ins in md.disasm(ws[k].to_bytes(4, "little"), site + 4 * k):
                if ins.mnemonic in ("adrp", "b", "bl", "br", "cbz", "cbnz", "tbz", "tbnz", "ldr") and "lit" not in ins.op_str and ins.mnemonic in ("adrp", "b", "bl", "br", "cbz", "cbnz", "tbz", "tbnz"):
                    rel.append(ins.mnemonic)
        print("SITE E+0x%x  reg %s  reg2 %s  words %08x %08x  %s%s" % (site, reg, ptr, ws[0], ws[1], " ".join("%s %s" % (i.mnemonic, i.op_str) for i in md.disasm(b"".join(w.to_bytes(4, "little") for w in ws[:2]), site)), "   <-- PC-relATIVE: move the site" if rel else ""))
        print("line for STUBS: (0x%X, %d, 0x%X, 0x%X, 0x%08X, 0x%08X, <cave>, %s)" % (site, int(reg[1:]), refused, accepted, ws[0], ws[1], ptr[1:]))
        found = True
        break
if not found:
    sys.exit("the instruction that made the offset was not found in the 120 lines before the fetch: look by hand")
