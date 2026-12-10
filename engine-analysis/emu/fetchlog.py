"""The fields the engine's virtual machine fetches, with their decoded values, logged without following every
instruction (so that a run of hundreds of millions of instructions can be logged).

A handler of the machine loads a field of its instruction (1, 2, 4 or 8 bytes), XORs it with the key register
and folds the result into the key register; the decoded field is the key's value before that XOR after it
(that is what taint.py writes into a keys file, by following every instruction).  Here only the instructions
after a fetch are looked at, block by block: a fetch is a load in the machine's code that reads the machine's
region; after it, the first `eor` that reads and writes the loaded register names the key register (its other
operand), and the first write of the key register after that is the fold.  The key is read when the fetch is
made (before) and at the entry of the block after the one that holds the fold (after); nothing may write the
key register in between except the fold.  Every block costs one call that returns at once unless a fetch is
being followed.

Usage (through ctx.py):  --fetchlog OUT [--fetch-first N --fetch-last N]
Output: "fetch  handler(E+..)  size  key_register  key_before  key_after  decoded  address(E+..)";
a line with "?" is a fetch whose key could not be followed.
"""
import os
import re

import capstone
from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_READ

import emu
import lively

LO, HI = 0x1000, 0x37D8000              # the machine's code and its stream are in the engine's first 56 MiB
REG = re.compile(r"^[xw](\d+|zr)$")
MAX_BLOCKS = 16                          # a handler runs 10 to 15 instructions: in blocks, fewer than this
ENDS = ("b", "br", "blr", "bl", "ret", "cbz", "cbnz", "tbz", "tbnz")


def is_end(m):
    base = m.split(".")[0]
    return base in ENDS or m.startswith("b.")


class FetchLog:
    def __init__(self, e, out, first=0, last=(1 << 62)):
        self.e = e
        self.out = out
        self.first, self.last = first, last
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        lively.bind(__import__("unicorn.arm64_const", fromlist=["x"]))
        self.dec = lively.Live(md, emu.BASE, open(os.devnull, "w"), emu.BASE + LO, emu.BASE + HI).dec
        self.n = 0                          # fetches seen
        self.written = 0                   # fetches decoded and written
        self.other = 0                     # loads in the region that are not part of the machine's stream
        self.bad = 0                       # fetches whose key could not be followed
        self.bh = None                     # the block hook: present only while fetches are followed
        self.f = None                      # the fetch being followed: [number, pc, loaded register, size, address, raw]
        self.kreg = None                   # the key register
        self.kbefore = None
        self.entry = None                  # the registers at the entry of what is being walked
        self.touched = set()               # the registers written since the fetch
        self.blocks = 0
        self.after = None                  # (fetch, key register, before): the key is to be read at the next block's entry
        self.out.write("# fetch\thandler\tsize\tkey\tbefore\tafter\tdecoded\taddress\n")

    def install(self):
        self.e.uc.hook_add(UC_HOOK_MEM_READ, self.on_read, begin=emu.BASE + LO, end=emu.BASE + HI - 1)

    def regs(self, uc):
        return [uc.reg_read(r) for r in emu.REGS]

    def line(self, f, kreg, before, after):
        self.written += 1
        if after is None or before is None:
            self.out.write("%d\tE+0x%x\t%d\tx%s\t%r\t?\t?\tE+0x%x\n" % (f[0], f[1], f[3], kreg, before, f[4]))
            return
        self.out.write("%d\tE+0x%x\t%d\tx%d\t%x\t%x\t%x\tE+0x%x\n" % (f[0], f[1], f[3], kreg, before, after, before ^ after, f[4]))

    def give_up(self, uc):
        self.bad += 1
        self.line(self.f, self.kreg if self.kreg is not None else "?", self.kbefore, None)
        self.f = None

    def key_of(self, m, ops, reads, writes):
        """the instruction gives the loaded field its key: `eor D, D, K`"""
        f = self.f
        if not (m.startswith("eor") and f[2] in reads and f[2] in writes):
            return
        parts = [q.strip() for q in ops.split(",")]
        other = parts[2] if len(parts) > 2 else ""
        if REG.match(other) and other[1:] != "zr":
            k = int(other[1:])
            if k != f[2] and k not in self.touched:
                self.kreg = k
                self.kbefore = self.entry[k]

    def scan(self, uc, a, end):
        """the instructions from a to the end of their block: True once the fold is behind"""
        f = self.f
        for _ in range(64):
            if end is not None and a >= end:
                return False
            m, ops, reads, writes = self.dec(a, uc)
            if m == "?":
                return False
            if self.kreg is None:
                self.key_of(m, ops, reads, writes)
            elif self.kreg in writes:            # the fold
                if end is None:
                    end = a + 4
                    while end < a + 256:        # where this block ends
                        m2, _, _, _ = self.dec(end, uc)
                        end += 4
                        if m2 == "?" or is_end(m2):
                            break
                b = a + 4
                clean = True
                while b < end:
                    m2, _, _, w2 = self.dec(b, uc)
                    if m2 == "?" or self.kreg in w2:
                        clean = False
                        break
                    b += 4
                if clean:
                    self.after = (f, self.kreg, self.kbefore)
                else:
                    self.give_up(uc)
                return True
            self.touched |= set(writes)
            a += 4
            if is_end(m):
                return False
        return False

    def on_read(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(emu.PC)
        if not (emu.BASE + LO <= pc < emu.BASE + HI):
            return
        m, ops, reads, writes = self.dec(pc, uc)
        if not m.startswith("ld") or not writes:
            self.other += 1
            return
        self.n += 1
        if self.f is not None:                     # the previous fetch was not closed
            if self.after is not None:
                fo, kreg, before = self.after
                self.line(fo, kreg, before, uc.reg_read(emu.REGS[kreg]))
            else:
                self.give_up(uc)
            self.after = None
        if not (self.first <= self.n <= self.last):
            self.f = None
            if self.bh is not None and self.n > self.last:
                uc.hook_del(self.bh)
                self.bh = None
            return
        self.f = [self.n, pc - emu.BASE, writes[0], size, address - emu.BASE, value & ((1 << (8 * size)) - 1)]
        self.kreg = self.kbefore = None
        self.blocks = 0
        self.touched = set()
        self.entry = self.regs(uc)                 # the registers as the fetch is made
        if self.scan(uc, pc + 4, None):            # the rest of the fetch's own block
            self.f = self.f if self.after is None else self.f
        if self.f is not None and self.after is None and self.bh is None:
            self.bh = uc.hook_add(UC_HOOK_BLOCK, self.on_block)

    def on_block(self, uc, address, size, ud):
        if self.after is not None:                  # the key after the fold: at this block's entry
            fo, kreg, before = self.after
            self.line(fo, kreg, before, uc.reg_read(emu.REGS[kreg]))
            self.after = None
            self.f = None
            return
        if self.f is None:
            return
        self.blocks += 1
        if self.blocks > MAX_BLOCKS:
            self.give_up(uc)
            return
        self.entry = self.regs(uc)
        self.scan(uc, address, address + size)

    def finish(self):
        if self.bh is not None:
            try:
                self.e.uc.hook_del(self.bh)
            except Exception:
                pass
            self.bh = None
        self.out.close()
