"""Taint tracking through the engine's virtual machine, fetch by fetch.

A handler of the machine loads a field of its instruction (the "fetch": 1, 2, 4 or 8 bytes just below a
pointer that runs downward) and then runs 10 to 15 instructions that change 10 to 15 registers, nearly all
of it arithmetic that has nothing to do with the field. One instruction of the machine is decoded by a
chain of two or three handlers (an opcode field first, then operand fields), so "what does this field do"
can only be answered while the memory of the earlier fields of the same instruction is kept.

So the tracker keeps the last K fetched fields as generations 0 (the newest) .. K-1, and follows for every
generation separately:

  data   the registers that still hold something derived from that field when the next fetch comes
  ctrl   the conditional branches (and indirect jumps) whose decision depended on that field

Writes of a tainted register taint the memory they write; a load taints its destination only when the
bytes it reads are tainted. The flags are followed as a pseudo-register. X and W are one register.
Driven by Unicorn hooks: on_code() before every instruction of the engine (decoded once per address with
Capstone), on_read()/on_write() for memory.
"""
K = 4                       # how many fetched fields are followed at once
NZCV, SP = 32, 31
NREG = 140

_REGS = _SP = _PC = None


def arm64(arm64_const):
    """the register ids of Unicorn, bound once"""
    global _REGS, _SP, _PC
    _REGS = [getattr(arm64_const, "UC_ARM64_REG_X%d" % i) for i in range(31)]
    _SP = arm64_const.UC_ARM64_REG_SP
    _PC = arm64_const.UC_ARM64_REG_PC


def reg_index(name):
    """capstone's name of a register -> index (x/w/sp = 0..31, nzcv = 32, vector registers 100+)"""
    if name == "nzcv":
        return NZCV
    if name in ("sp", "wsp"):
        return SP
    if name in ("pc", "xzr", "wzr", "lr"):
        return None
    c = name[0]
    try:
        if c in "xw":
            return int(name[1:])
        if c in "qvdbh":
            return 100 + int(name[1:])
    except ValueError:
        return None
    return None


def name(i):
    if i == NZCV:
        return "nzcv"
    if i == SP:
        return "sp"
    if i >= 100:
        return "v%d" % (i - 100)
    return "x%d" % i


class Decoder:
    """the instructions of the engine, decoded once per address"""

    def __init__(self, md, base):
        self.md, self.base, self.cache = md, base, {}

    def get(self, uc, pc):
        d = self.cache.get(pc)
        if d is None:
            try:
                ins = next(self.md.disasm(bytes(uc.mem_read(pc, 4)), pc - self.base), None)
            except Exception:
                ins = None
            if ins is None:
                d = ("?", (), (), None, "other", "", "?")
            else:
                m = ins.mnemonic
                reads, writes = (), ()
                try:
                    r, w = ins.regs_access()
                    reads = tuple(sorted({reg_index(ins.reg_name(x)) for x in r if reg_index(ins.reg_name(x)) is not None}))
                    writes = tuple(sorted({reg_index(ins.reg_name(x)) for x in w if reg_index(ins.reg_name(x)) is not None}))
                except Exception:
                    pass
                kind, dest = "other", None
                ops = ins.operands
                if m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz"):
                    kind = "branch"
                elif m in ("br", "blr", "braa", "brab", "ret", "draa", "drab"):
                    kind = "indirect"
                elif m.startswith("ld") and not m.startswith(("ldx", "lda", "ldnp", "ldpsw")):      # ldr, ldur, ldp, ldrb, ldrsw, ldrh ...
                    kind = "load"
                    dest = reg_index(ins.reg_name(ops[0].reg)) if ops and ops[0].type == 1 else None
                elif m.startswith("st") or m in ("cas", "casal", "casl", "swp", "swpal"):
                    kind = "store"
                    dest = reg_index(ins.reg_name(ops[0].reg)) if ops and ops[0].type == 1 else None
                elif m == "bl":
                    kind = "call"
                d = (m, reads, writes, dest, kind, [o.strip() for o in ins.op_str.split(",")], ins.op_str)
            self.cache[pc] = d
        return d


class Taint:
    def __init__(self, md, base, out, code_lo, code_hi, keys=None, slice=None, addr_taint=False):
        self.addr_taint = addr_taint               # a value loaded through a field-derived address counts as field-derived
        self.load_addr = set()                     # generations of the address registers of the load being executed
        self.dec = Decoder(md, base)
        self.base = base
        self.out = out
        self.keys = keys                       # per fetch: the field's decoded value (see follow_key)
        self.slice = slice                     # per fetch: the instructions of its handler that matter
        self.slice_cur = []
        self.slice_head = ""
        self.fdest = None                      # the register the fetch loaded into
        self.kreg = None                       # the key register the handler XORs it with
        self.kbefore = None                    # the key register's value right before the fold
        self.kseq = 0
        self.fetchpc = self.fsize = 0
        self.code_lo, self.code_hi = code_lo, code_hi
        self.t = [[False] * NREG for _ in range(K)]    # t[g][reg]: reg holds something of the field fetched g fetches ago
        self.mem = {}                                   # address -> bit set of generations
        self.ctrl = [[] for _ in range(K)]              # pcs of the branches that depended on generation g
        self.stores = [0] * K
        self.before = [t[:] for t in self.t]
        self.load = self.store = None
        self.n = 0
        self.last = None
        self.indirect = {}                              # register -> [count, field-dependent count] of the indirect jumps through it
        self.instructions = 0                           # engine instructions executed since the last fetch

    def follow_key(self, uc, pc, m, reads, writes, ops):
        """the field's decoded value. The handler loads its field into a register, XORs that register with
        the key register, and folds the result into the key register; so: the first read of the loaded
        register names the key (an `eor` whose other operand is a register), and the first write of the key
        register after that is the fold - the key's value before it XOR after it is the decoded field."""
        if self.kreg is not None:
            k = uc.reg_read(_REGS[self.kreg])
            if self.kbefore is not None:
                # the previous instruction was the fold: the key register holds the folded value now
                self.keys.write("%d\tE+0x%x\t%d\tx%d\t%x\t%x\t%x\tE+0x%x\n" % (
                    self.kseq, self.fetchpc, self.fsize, self.kreg, self.kbefore, k, self.kbefore ^ k, pc))
                self.kreg = None
                return
            if self.kreg in writes:
                self.kbefore = k
            return
        if self.fdest is None or self.fdest not in reads:
            return
        if m == "eor" and writes == (self.fdest,) and len(ops) == 3:
            other = ops[1] if ops[2] in ("w%d" % self.fdest, "x%d" % self.fdest) else ops[2]
            if other[:1] in "xw" and other[1:].isdigit():
                self.kreg = int(other[1:])

    def on_code(self, uc, address, size, ud):
        pc = address
        m, reads, writes, dest, kind, ops, text = self.dec.get(uc, pc)
        if self.keys is not None:
            self.follow_key(uc, pc, m, reads, writes, ops)
        if self.slice is not None and (kind in ("branch", "indirect", "call") or any(self.t[g][r] for g in range(K) for r in reads)
                                      or (kind == "store" and dest is not None and any(self.t[g][dest] for g in range(K)))):
            # the instructions that touch what a field influenced, or decide where to go: the handler without its noise
            mark = ""
            if kind == "load" and dest is not None and any(self.t[g][dest] for g in range(K)):
                mark = "   <- holds field-derived data"
            self.slice_cur.append("      E+0x%-8x %s %s%s\n" % (pc - self.base, m, text, mark))
        self.load = self.store = None
        t = self.t
        self.before = [x[:] for x in t]                 # the taint sets as they are before this instruction
        if kind == "load":
            self.load = dest
            self.load_addr = {g for g in range(K) if any(t[g][r] for r in reads)}
            if dest is not None:
                for g in range(K):
                    t[g][dest] = False                 # decided by the memory read hook
            return
        if kind == "store":
            self.store = dest
            return
        self.instructions += 1
        if kind in ("branch", "indirect"):
            dependent = [g for g in range(K) if any(t[g][r] for r in reads)]
            for g in dependent:
                self.ctrl[g].append(pc)
            if kind == "indirect":
                for r in reads:
                    c = self.indirect.setdefault(r, [0, 0])
                    c[0] += 1
                    c[1] += bool(dependent)
            return
        if kind == "call":
            if 30 in writes:
                for g in range(K):
                    t[g][30] = False
            return
        for g in range(K):
            tg = t[g]
            src = any(tg[r] for r in reads)
            for w in writes:
                tg[w] = src

    def on_read(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(_PC)
        m, reads, writes, dest, kind, ops, text = self.dec.get(uc, pc)
        if self.code_lo <= address < self.code_hi and size in (1, 2, 4, 8):
            # a fetch of the program stream
            if self.keys is not None:
                self.fdest, self.kreg, self.kbefore, self.fetchpc, self.fsize = dest, None, None, pc - self.base, size
                self.kseq += 1
            if self.slice is not None:
                if self.slice_cur and self.slice_head:
                    self.slice.write(self.slice_head + "".join(self.slice_cur))
                self.slice_cur = []
                try:
                    val = int.from_bytes(uc.mem_read(address, size), "little")
                except Exception:
                    val = -1
                self.slice_head = "fetch %d  handler E+0x%x  field E+0x%x  %d byte(s)  raw %x  key x%s\n" % (
                    self.n + 1, pc - self.base, address - self.base, size, val, "d" if dest is not None else "?")
            val = int.from_bytes(uc.mem_read(address, size), "little")
            self.emit(pc, address, size, val)
            self.t.pop()                                # the oldest generation is dropped
            self.t.insert(0, [False] * NREG)            # generation 0 = this field
            self.ctrl.pop()
            self.ctrl.insert(0, [])
            self.stores.pop()
            self.stores.insert(0, 0)
            if dest is not None:
                self.t[0][dest] = True
            self.mem = {a: {g - 1 for g in s if g > 0} for a, s in self.mem.items()}
            self.mem = {a: s for a, s in self.mem.items() if s}
            return
        if dest is not None and kind == "load":
            gens = set()
            for a in range(address, address + size):
                gens |= self.mem.get(a, set())
            if self.addr_taint:
                gens |= self.load_addr
            for g in range(K):
                self.t[g][dest] = g in gens

    def on_write(self, uc, access, address, size, value, ud):
        if self.store is None:
            return
        src = self.store
        for a in range(address, address + size):
            s = self.mem.setdefault(a, set())
            for g in range(K):
                if src is not None and self.before[g][src]:
                    s.add(g)
                else:
                    s.discard(g)
            for g in range(K):
                if self.stores[g] < 1000 and src is not None and self.before[g][src]:
                    self.stores[g] += 1

    def trailer(self):
        return "# indirect jumps of the run: " + ", ".join("%s %d (%d decided by fetched fields)" % (name(r), c[0], c[1]) for r, c in sorted(self.indirect.items(), key=lambda kv: -kv[1][0])) + "\n"

    def emit(self, next_pc, address, size, value):
        if self.last is not None:
            h, a, s, v = self.last
            n_ins, self.instructions = self.instructions, 0
            cells = []
            for g in range(1, K):                       # what the earlier fields left: g fetches ago
                data = [name(i) for i, x in enumerate(self.before[g - 1]) if x]
                cells.append("%s/%s" % (",".join(data) or "-", ",".join("E+0x%x" % (c - self.base) for c in self.ctrl[g - 1][:3]) or "-"))
            self.out.write("%d\tE+0x%x\tE+0x%x\t%d\t%x\t%d\t%s\tE+0x%x\n" % (
                self.n, h - self.base, a - self.base, s, v, n_ins, "\t".join(cells), next_pc - self.base))
            self.n += 1
        self.last = (next_pc, address, size, value)


def header():
    return "\t".join(["# step", "fetch_handler", "operand", "size", "value", "instructions"] +
                     ["field_%d_fetches_ago:data_registers/deciding_branches" % g for g in range(1, K)] + ["next_handler"]) + "\n"
