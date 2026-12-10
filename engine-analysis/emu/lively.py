"""Record what the engine's own code executes, instruction by instruction.

`ctx.py --live FILE` writes one line per instruction the engine executes:

    index  pc(E-relative)  "mnemonic operands"  reads  writes  memory  sp

reads      the registers the instruction reads, with their values before it:  r=value,r=value
writes     the registers it writes, with their values after it
memory     per access:  F addr.size.value   a fetch of the program stream
                         R addr.size.value.writers   a read; writers = the instructions that wrote its bytes
                         W addr.size.value   a write
sp         the stack pointer at that time

engine-analysis/lively.py reads this and prints the path without what cannot matter.
"""
from taint import reg_index

NZCV, SP = 32, 31
UNARY = ("uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw", "swpb", "swph", "rev", "rev16", "rev32", "rbit", "clz", "cls",
         "neg", "mvn", "abs", "cnt", "cntb", "cntd", "cnth", "cntw", "urecpe", "ursqrte", "sadalp", "uadalp")
_REGS = _SP = _NZCV = None


def bind(arm64_const):
    global _REGS, _SP, _NZCV
    _REGS = [getattr(arm64_const, "UC_ARM64_REG_X%d" % i) for i in range(31)]
    _SP = arm64_const.UC_ARM64_REG_SP
    _NZCV = arm64_const.UC_ARM64_REG_NZCV


def ridx(name):
    """capstone's name of a register -> index (fp and lr are x29 and x30, which capstone does not count as written)"""
    if name == "fp":
        return 29
    if name == "lr":
        return 30
    return reg_index(name)


def value(uc, r):
    if r < 31:
        return uc.reg_read(_REGS[r])
    if r == SP:
        return uc.reg_read(_SP)
    if r == NZCV:
        return uc.reg_read(_NZCV)
    return 0


class Live:
    def __init__(self, md, base, out, code_lo, code_hi):
        self.md, self.base, self.out = md, base, out
        self.code_lo, self.code_hi = code_lo, code_hi
        self.cache = {}
        self.cur = None
        self.n = 0
        self.writer = {}                 # byte address -> index of the instruction that wrote it last
        self.fetches = 0
        out.write("# base %x\n" % base)

    def dec(self, pc, uc):
        """(mnemonic, operands, reads, writes) of the instruction at pc. Reads and writes come from the
        operands, not from capstone's regs_access(): that forgets the destination of some adds/subs,
        lists the destination of unary instructions as read, and gives cmp a register it does not write"""
        d = self.cache.get(pc)
        if d is None:
            try:
                ins = next(self.md.disasm(bytes(uc.mem_read(pc, 4)), pc - self.base), None)
            except Exception:
                ins = None
            if ins is None:
                d = ("?", "?", (), ())
            else:
                m, ops = ins.mnemonic, ins.op_str
                base = m.split(".")[0]
                reads, writes, w2 = set(), set(), set()
                operands = getattr(ins, "operands", [])
                regs = [ridx(ins.reg_name(o.reg)) for o in operands if o.type == 1]
                first = regs[0] if regs and operands and operands[0].type == 1 else None
                store = base.startswith("st") or base in ("cas", "casal", "casl", "casa", "casl", "swp", "swpal")
                jump = base in ("b", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz", "braa", "brab", "draa", "drab", "retaa", "retab", "bl", "blr") or base.startswith("b.")
                cmp_ = base in ("cmp", "cmn", "tst", "ccmp", "ccmn")
                load = base.startswith("ld")
                # written: the destinations (the registers before the memory operand of a load)
                if first is not None and not (store or jump or cmp_):
                    w2.add(first)
                if load:
                    for o in operands:
                        if o.type == 3:
                            break
                        if o.type == 1:
                            w2.add(ridx(ins.reg_name(o.reg)))
                if base in ("adds", "subs", "adcs", "sbcs", "ands", "bics", "cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "fcmpe", "fccmp") or (m == "msr" and "nzcv" in ops):
                    w2.add(NZCV)
                if m in ("bl", "blr", "paciasp", "pacibsp", "autiasp", "autibsp"):
                    w2.add(30)
                # read: every register operand but a destination that is only written
                for k, o in enumerate(operands):
                    if o.type == 3:
                        for r in (o.mem.base, o.mem.index):
                            if r:
                                reads.add(ridx(ins.reg_name(r)))
                    elif o.type == 1:
                        r = ridx(ins.reg_name(o.reg))
                        if k == 0 and r is not None and r in w2 and base not in ("bfi", "bfil", "sbfi", "sbfiz") and not store and base not in ("cas", "casal", "casl", "casa", "casl", "swp", "swpal", "ldar", "ldarb", "ldarh", "ldapr", "ldaprb", "ldaprh", "ldxr", "ldxrb", "ldxrh", "ldxp", "ldaxr", "ldaxrb", "ldaxrh", "ldaxp"):
                            continue
                        if r is not None:
                            reads.add(r)
                if base in ("adc", "adcs", "sbc", "sbcs", "ccmp", "ccmn", "fccmp", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg") or m.startswith("b.") or (m == "mrs" and "nzcv" in ops):
                    reads.add(NZCV)
                if m in ("ret", "retaa", "retab", "braa", "brab", "draa", "drab"):
                    reads.add(30)
                # what capstone adds: the base register of a pre- or post-indexed memory operand
                try:
                    _, w = ins.regs_access()
                    for x in w:
                        r = ridx(ins.reg_name(x))
                        if r in (SP,) or r is None:
                            w2.add(r) if r is not None else None
                except Exception:
                    pass
                writes |= {r for r in w2 if r is not None}
                reads = {r for r in reads if r is not None}
                reads.discard(NZCV) if base in ("cbz", "cbnz", "tbz", "tbnz") else None
                d = (m, ops, tuple(sorted(reads)), tuple(sorted(writes)))
            self.cache[pc] = d
        return d

    def on_code(self, uc, address, size, ud):
        self.flush(uc)
        m, ops, reads, writes = self.dec(address, uc)
        vals = []
        for r in reads:
            try:
                vals.append(value(uc, r) if r is not None else 0)
            except Exception:
                vals.append(0)
        self.cur = [self.n, address - self.base, m, ops, reads, vals, writes, [], uc.reg_read(_SP)]
        self.n += 1

    def on_read(self, uc, access, address, size, value, ud):
        c = self.cur
        if c is None:
            return
        if self.code_lo <= address < self.code_hi and size in (1, 2, 4, 8):
            self.fetches += 1
            c[7].append("F%x.%d.%x;" % (address, size, int.from_bytes(uc.mem_read(address, size), "little")))
            return
        w = {self.writer.get(a) for a in range(address, address + size)}
        try:
            v = int.from_bytes(uc.mem_read(address, size), "little")
        except Exception:
            v = 0
        c[7].append("R%x.%d.%x.%s;" % (address, size, v, "+".join("-" if x is None else str(x) for x in sorted(w, key=lambda x: -1 if x is None else x))))

    def on_write(self, uc, access, address, size, value, ud):
        c = self.cur
        if c is None:
            return
        c[7].append("W%x.%d.%x;" % (address, size, value & ((1 << (8 * size)) - 1)))
        for a in range(address, address + size):
            self.writer[a] = c[0]

    def flush(self, uc):
        c = self.cur
        if c is None:
            return
        self.cur = None
        i, pc, m, ops, reads, vals, writes, mem, sp = c
        wv = []
        for r in writes:
            try:
                wv.append(value(uc, r))
            except Exception:
                wv.append(0)
        self.out.write("%d\t%x\t%s\t%s\t%s\t%s\t%x\n" % (
            i, pc, (m + " " + ops).strip(),
            ",".join("%d=%x" % (r, v & 0xffffffffffffffff) for r, v in zip(reads, vals)),
            ",".join("%d=%x" % (r, v & 0xffffffffffffffff) for r, v in zip(writes, wv)),
            "".join(mem), sp))

    def finish(self, uc):
        self.flush(uc)
        self.out.close()
