"""Values of registers inside a basic block, without running it: a small evaluator for the data-processing
instructions of arm64, used backwards from an instruction to the entry of its block.

The engine's machine runs blocks of at most a dozen instructions of simple integer arithmetic; to know what
an instruction computes, the registers at the block's entry and the instructions before it in the block are
enough.  Eval.value(a, r) is the value of register r just before the instruction at a; the flags are a
register too (32 = nzcv), 31 is sp.  Loads read the memory as it is when asked (so ask while the block has
just run, or before it runs).  What is not understood raises NotImplementedError (strict) or ends at the
block's entry.
"""
import re

import capstone
from capstone import arm64_const as AC

import lively

NZCV = 32
SP = 31
M64 = (1 << 64) - 1
LOADLIKE = ("cas", "casal", "casl", "casa", "caslh", "casulh", "swp", "swpal", "ldadd", "ldadda", "ldclr", "ldset", "ldeor", "ldsmax",
            "ldsmin", "ldumax", "ldumin", "ldp", "ldnp", "ldxr", "ldaxr", "ldlr")
STXR = ("stxr", "stlxr", "stxp", "stlxp")
CRC = {}
INS = {}                                   # instruction address -> decoded, for the blocks that fold a key (shared: they run again and again)
CLS = {}                                   # instruction address -> (mnemonic, operands, reads, writes)
SIGNED_LOADS = re.compile(r"^ld(r|ur|tr|apr|apu)s[bhw]$|^ldr(srh|srb)$")     # ldrsb, ldursh, ldrsw ...: the loads that sign-extend


def sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def wide(name):
    """is this register 64-bit (x registers, sp, fp, lr)"""
    return name.startswith("x") or name in ("sp", "lr", "fp")


def crc32c(v, data):
    """arm's crc32 instructions: Castagnoli's polynomial, reflected, no final xor"""
    global CRC
    if not CRC:
        for n in range(256):
            c = n
            for _ in range(8):
                c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
            CRC[n] = c
    for b in data:
        v = CRC[(v ^ b) & 0xFF] ^ (v >> 8)
    return v


class Eval:
    def __init__(self, uc, base, entry, start, strict=True, reader=None, shared=False):
        """entry: the registers x0..x30, sp and nzcv (index 32) at the block's entry; start: the block's first address;
        reader(address, size) -> bytes: how loads read memory (default: unicorn)"""
        self.uc, self.base, self.entry, self.start, self.strict, self.reader = uc, base, entry, start, strict, reader
        self.shared = shared                 # decode and classify through the module's caches
        self.tpidr = 0                                  # TPIDR_EL0, for `mrs x, tpidr_el0`
        self.cache = {}
        self.ins = {}
        self.cls = {}                     # per address: (mnemonic, operands, reads, writes) as lively classifies them

    def instruction(self, a):
        i = (INS if self.shared else self.ins).get(a)
        if i is None:
            try:
                i = next(lively.md().disasm(bytes(self.uc.mem_read(a, 4)), a - self.base))
            except StopIteration:
                i = None
            (INS if self.shared else self.ins)[a] = i
        return i

    def classify(self, a):
        d = CLS if self.shared else self.cls
        c = d.get(a)
        if c is None:
            i = self.instruction(a)
            c = ("?", "?", (), ()) if i is None else lively.classify(i)
            d[a] = c
        return c

    def writes(self, a):
        return self.classify(a)[3]

    def value(self, a, r):
        """the value of register r (31: sp; 32: the flags; anything above: zero, as xzr) just before the instruction at a"""
        if r is None or r > 32:
            if r is not None and r >= 100 and self.strict:
                raise NotImplementedError("a vector register")
            return 0
        key = (a, r)
        if key in self.cache:
            return self.cache[key]
        self.cache[key] = self.entry[r]            # against cycles
        b = a - 4
        while b >= self.start:
            i = self.instruction(b)
            if i is None:
                raise ValueError("no instruction at E+%x" % (b - self.base))
            m = i.mnemonic
            base = m.split(".")[0]
            if r == NZCV:
                if i.update_flags or m.startswith("msr") or base in ("ccmp", "ccmn"):
                    try:
                        v = self.compute(i, b)[1]
                    except NotImplementedError:
                        if self.strict:
                            raise
                        v = None
                    if v is not None:
                        self.cache[key] = v
                        return v
                    if self.strict:
                        raise NotImplementedError("%s does not give the flags" % m)
            elif self.writeback(i, b, r) is not None:
                self.cache[key] = self.writeback(i, b, r)
                return self.cache[key]            # the base register of a load or store with writeback
            elif r in self.writes(b) or (base in STXR and i.operands and i.operands[0].type == AC.ARM64_OP_REG and lively.ridx(i.reg_name(i.operands[0].reg)) == r):
                try:
                    if base in STXR:
                        v = 0                                       # the store succeeded
                    elif base.startswith("ld") or base in LOADLIKE:
                        v = self.load(i, b, r)
                    elif m == "bl":
                        v = (b + 4) & M64
                    else:
                        v = self.compute(i, b)[0]
                except NotImplementedError:
                    if self.strict:
                        raise
                    v = None
                if v is not None:
                    self.cache[key] = v
                    return v
                if self.strict:
                    raise NotImplementedError("%s writes x%d" % (m, r))
            b -= 4
        self.cache[key] = self.entry[r]
        return self.entry[r]

    def cond(self, i, a):
        f = self.value(a, NZCV)
        n, z, c, v = (f >> 31) & 1, (f >> 30) & 1, (f >> 29) & 1, (f >> 28) & 1
        cc = i.cc
        if cc == AC.ARM64_CC_EQ: r = z
        elif cc == AC.ARM64_CC_NE: r = not z
        elif cc in (getattr(AC, "ARM64_CC_HS", -1), getattr(AC, "ARM64_CC_CS", -2)): r = c
        elif cc in (getattr(AC, "ARM64_CC_LO", -3), getattr(AC, "ARM64_CC_CC", -4)): r = not c
        elif cc == AC.ARM64_CC_MI: r = n
        elif cc == AC.ARM64_CC_PL: r = not n
        elif cc == AC.ARM64_CC_VS: r = v
        elif cc == AC.ARM64_CC_VC: r = not v
        elif cc == AC.ARM64_CC_HI: r = c and not z
        elif cc == AC.ARM64_CC_LS: r = not c or z
        elif cc == AC.ARM64_CC_GE: r = n == v
        elif cc == AC.ARM64_CC_LT: r = n != v
        elif cc == AC.ARM64_CC_GT: r = not z and n == v
        elif cc == AC.ARM64_CC_LE: r = z or n != v
        else: r = True
        return bool(r)

    def operand(self, i, a, o):
        """the value of an operand before the instruction at a, with its extend or shift applied"""
        if o.type == AC.ARM64_OP_IMM:
            return o.imm & M64
        if o.type == AC.ARM64_OP_REG:
            r = lively.ridx(i.reg_name(o.reg))
            v = self.value(a, r)
            if not wide(i.reg_name(o.reg)):
                v &= 0xFFFFFFFF
            return self.extend(o, v) & M64 if getattr(o, "ext", 0) else self.shifted(i, a, o, v, 64 if wide(i.reg_name(o.reg)) else 32)
        raise NotImplementedError("operand")

    def extend(self, o, v):
        """the extend or shift of an operand applied to the value v of its register (capstone keeps an extend in ext, the amount in shift.value)"""
        x = o.shift.value
        e = getattr(o, "ext", 0)
        if e == AC.ARM64_EXT_UXTB: return (v & 0xFF) << x
        if e == AC.ARM64_EXT_UXTH: return (v & 0xFFFF) << x
        if e == AC.ARM64_EXT_UXTW: return (v & 0xFFFFFFFF) << x
        if e == AC.ARM64_EXT_UXTX: return v << x & M64
        if e == AC.ARM64_EXT_SXTB: return (sx(v, 8) << x) & M64
        if e == AC.ARM64_EXT_SXTH: return (sx(v, 16) << x) & M64
        if e == AC.ARM64_EXT_SXTW: return (sx(v, 32) << x) & M64
        if e == AC.ARM64_EXT_SXTX: return (sx(v, 64) << x) & M64
        return None

    def shifted(self, i, a, o, v, bits):
        """a register operand's shift applied to its value v, at the operand's width"""
        t, x = o.shift.type, o.shift.value
        if x >= 256:                                    # the amount is in a register
            x = self.value(a, x - 256) & (bits - 1)
        mask = (1 << bits) - 1
        if t == AC.ARM64_SFT_LSL:
            return (v << x) & M64
        if t == AC.ARM64_SFT_LSR:
            return (v & mask) >> x
        if t == AC.ARM64_SFT_ASR:
            return (sx(v, bits) >> x) & M64
        if t == AC.ARM64_SFT_ROR:
            x %= bits
            return ((v >> x) | (v << (bits - x))) & mask if x else v & mask
        if t == AC.ARM64_SFT_MSL:
            return (v << x) & M64
        return v & mask

    def logic_carry(self, i, a):
        """the carry flag after ANDS/TST/BICS: what the second operand's shift rotates out (0 when it is not shifted;
        for an immediate, what its encoding's rotation rotates out)"""
        o = i.operands[2] if len(i.operands) > 2 else i.operands[1]
        bits = 64 if wide(i.reg_name(i.operands[0].reg)) else 32
        if o.type == AC.ARM64_OP_IMM:
            w = int.from_bytes(i.bytes, "little")
            n_, immr, imms = w >> 22 & 1, w >> 16 & 63, w >> 10 & 63
            ln = (n_ << 6 | (~imms & 63)).bit_length() - 1
            esize = 1 << ln
            S, R = immr & (esize - 1), immr & (esize - 1)
            S = imms & (esize - 1)
            return 1 if R >= 1 and R <= S + 1 else 0
        if o.type != AC.ARM64_OP_REG:
            return 0
        bits = 64 if wide(i.reg_name(o.reg)) else 32
        v = self.value(a, lively.ridx(i.reg_name(o.reg)))
        if not wide(i.reg_name(o.reg)):
            v &= 0xFFFFFFFF
        t, x = o.shift.type, o.shift.value
        if x >= 256:                                    # shifted by a register
            x = self.value(a, x - 256) & (bits - 1)
        if t == AC.ARM64_SFT_LSL:
            return (v >> (bits - x)) & 1 if x else 0
        if t in (AC.ARM64_SFT_LSR, AC.ARM64_SFT_ASR, AC.ARM64_SFT_ROR):
            return (v >> (x - 1)) & 1 if x else 0
        return 0

    def compute(self, i, a):
        """(value written to the first operand, the flags after) of the instruction at a"""
        m = i.mnemonic
        base = m.split(".")[0]
        ops = i.operands
        dst = ops[0] if ops else None
        wide_ = dst is not None and dst.type == AC.ARM64_OP_REG and wide(i.reg_name(dst.reg))
        bits = 64 if wide_ else 32
        mask = (1 << bits) - 1
        top = bits - 1
        if i.cc != AC.ARM64_CC_INVALID and base in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
            c = self.cond(i, a)
        vals = [self.operand(i, a, o) for o in ops[1:] if o.type in (AC.ARM64_OP_IMM, AC.ARM64_OP_REG)]
        old = lambda: self.operand(i, a, ops[0])          # the value of the destination register before the instruction
        if base in ("paciasp", "pacibsp", "autiasp", "autibsp", "pacia", "pacib", "autia", "autib", "xpaci", "xpacd"):
            return self.value(a, lively.ridx(i.reg_name(dst.reg))) & M64, None     # no pointer authentication: the register as it was
        if base == "mov":
            return vals[0] & mask, None
        if base == "movz":
            return vals[0] & mask, None
        if base == "movk":
            sh = 0
            if ops[1].shift.type == AC.ARM64_SFT_LSL:
                sh = ops[1].shift.value
            old = self.value(a, lively.ridx(i.reg_name(dst.reg)))
            return (old & ~(0xFFFF << sh) | vals[0] << sh) & mask, None
        if base == "movn":
            return (~vals[0]) & mask, None
        if base in ("add", "adds", "sub", "subs", "adc", "adcs", "sbc", "sbcs"):
            f = self.value(a, NZCV)
            cin = (f >> 29) & 1
            a0, a1 = vals[0], vals[1] if len(vals) > 1 else 0
            if base in ("add", "adds", "adc", "adcs"):
                res = a0 + a1
                if base in ("adc", "adcs"): res += cin
                carry = res > mask
                res &= mask
                over = ((~(a0 ^ a1)) & (a0 ^ res)) >> top & 1
            else:
                res = a0 - a1
                if base in ("sbc", "sbcs"): res -= 1 - cin
                res &= mask
                carry = 0 if (((~a0 & a1) | ((~a0 ^ a1) & res)) >> top & 1) else 1
                over = ((a0 ^ a1) & (a0 ^ res)) >> top & 1
            if base in ("adds", "subs", "adcs", "sbcs"):
                return res, (((res >> top) & 1) << 31) | ((res == 0) << 30) | (int(carry) << 29) | (over << 28)
            return res, None
        if base in ("cmp", "cmn"):
            a0 = old()                                   # cmp xA, xB: the first source is the destination register
            a1 = vals[0]
            if base == "cmn":
                res, carry = a0 + a1, a0 + a1 > mask
                over = ((~(a0 ^ a1)) & (a0 ^ res)) >> top & 1
            else:
                res, carry = a0 - a1, 0 if (((~a0 & a1) | ((~a0 ^ a1) & (a0 - a1))) >> top & 1) else 1
                over = ((a0 ^ a1) & (a0 ^ res)) >> top & 1
            res &= mask
            return None, (((res >> top) & 1) << 31) | ((res == 0) << 30) | (int(carry) << 29) | (over << 28)
        if base in ("and", "ands", "bic", "bics", "tst", "orr", "orn", "eor", "eon"):
            if len(vals) < 2:                             # tst xA, xB: the destination is the first source
                a0, a1 = old(), vals[0] if vals else 0
            else:
                a0, a1 = vals[0], vals[1]
            if base in ("bic", "bics", "orn", "eon"): a1 = ~a1
            res = {"and": a0 & a1, "ands": a0 & a1, "bic": a0 & a1, "bics": a0 & a1, "tst": a0 & a1,
                   "orr": a0 | a1, "orn": a0 | a1, "eor": a0 ^ a1, "eon": a0 ^ a1}[base] & mask
            if base in ("ands", "bics", "tst"):
                f = self.value(a, NZCV)
                return None if base == "tst" else res, (f & 0x0FFFFFFF) | (self.logic_carry(i, a) << 29) | (((res >> top) & 1) << 31) | ((res == 0) << 30)
            return res, None
        if base in ("mvn", "neg", "negs"):
            res = (~vals[0]) & mask if base == "mvn" else (-vals[0]) & mask
            if base == "negs":
                f = self.value(a, NZCV)
                return res, (f & 0x3FFFFFFF) | (((res >> top) & 1) << 31) | ((res == 0) << 30)
            return res, None
        if base in ("lsl", "lsr", "asr", "ror"):
            v, n = vals[0], vals[1] & (63 if wide_ else 31)
            if base == "lsl": res = (v << n) & mask
            elif base == "lsr": res = (v & M64) >> n
            elif base == "asr": res = sx(v, bits) >> n
            else:
                n %= bits
                res = ((v >> n) | (v << (bits - n))) & mask if n else v & mask
            return res & mask, None
        if base in ("extr", "rorv"):
            if base == "rorv":
                n = vals[1] & (63 if wide_ else 31)
                v = vals[0]
                res = ((v >> n) | (v << (bits - n))) & mask if n else v & mask
                return res, None
            lo, hi, n = vals[0], vals[1], vals[2] & (bits - 1)
            res = (((hi << bits) | lo) >> n) & mask if n else lo
            return res, None
        if base in ("uxtb", "uxth", "uxtw", "uxtl", "sxtb", "sxth", "sxtw", "sxtl"):
            v = vals[0]
            return {"uxtb": v & 0xFF, "uxth": v & 0xFFFF, "uxtw": v & 0xFFFFFFFF, "uxtl": v & 0xFFFFFFFF,
                    "sxtb": sx(v, 8) & M64, "sxth": sx(v, 16) & M64, "sxtw": sx(v, 32) & M64, "sxtl": sx(v, 32) & M64}[base] & mask, None
        if base in ("rev", "rev16", "rev32", "rbit", "clz", "cls"):
            v = vals[0] & mask
            if base == "rev":
                res = int.from_bytes(v.to_bytes(bits // 8, "little"), "big")
            elif base == "rev16":
                res = int.from_bytes((v & 0xFFFF).to_bytes(2, "little"), "big")
            elif base == "rev32":
                res = int.from_bytes((v & 0xFFFFFFFF).to_bytes(4, "little"), "big")
            elif base == "rbit":
                res = int(format(v, "0%db" % bits)[::-1], 2)
            else:
                b = format(v, "0%db" % bits)
                res = (len(b) - len(b.lstrip("0" if base == "clz" else "1"))) & mask
            return res & mask, None
        if base.startswith("crc32"):
            w = {"b": 1, "h": 2, "w": 4, "x": 8}[base[5:]]
            return crc32c(vals[0], (vals[1] & ((1 << (8 * w)) - 1)).to_bytes(w, "little")) & 0xFFFFFFFF, None
        if base == "adrp":                               # capstone prints the target as the engine-relative address it is decoded at
            return (self.base + ops[1].imm) & M64, None
        if base == "adr":
            return (self.base + ops[1].imm) & M64, None
        if base in ("csel", "csinc", "csinv", "csneg"):
            a0, a1 = vals[0], vals[1]
            res = a0 if c else {"csinc": a1 + 1, "csinv": ~a1, "csneg": -a1, "csel": a1}[base]
            return res & mask, None
        if base in ("cset", "csetm", "cinc", "cinv", "cneg"):      # aliases of the conditional ops with the condition inverted
            if base == "cset": res = 1 if c else 0
            elif base == "csetm": res = mask if c else 0
            else:
                a0 = vals[0]
                res = {"cinc": a0 + 1, "cinv": ~a0, "cneg": -a0}[base] if c else a0
            return res & mask, None
        if base == "bfi":
            lsb, w = ops[2].imm, ops[3].imm
            old = self.value(a, lively.ridx(i.reg_name(dst.reg)))
            return (old & ~(((1 << w) - 1) << lsb) | ((vals[0] & ((1 << w) - 1)) << lsb)) & mask, None
        if base in ("ubfx", "sbfx", "ubfiz", "sbfiz"):
            lsb, w = ops[2].imm, ops[3].imm
            v = vals[0]
            res = ((v >> lsb) & ((1 << w) - 1)) if base.endswith("fx") else (v & ((1 << w) - 1)) << lsb
            if base.startswith("sb"):
                res = sx(res, w + lsb if base.endswith("iz") else w)
            return res & mask, None
        if base == "mrs":
            if "nzcv" in i.op_str:
                return self.value(a, NZCV) & mask, None
            if "tpidr" in i.op_str:
                return self.tpidr, None
            raise NotImplementedError(m)
        if base == "msr":
            return None, vals[0] & 0xFFFFFFFF   # msr nzcv, x
        if base in ("ccmp", "ccmn"):
            f = self.value(a, NZCV)
            if not c:
                return None, vals[1] & 0xFFFFFFFF
            a0 = old()
            a1 = self.operand(i, a, ops[1])
            res = (a0 - a1) if base == "ccmp" else (a0 + a1)
            carry = (a0 >= a1) if base == "ccmp" else res > mask
            res &= mask
            over = (((~(a0 ^ a1)) & (a0 ^ res)) if base == "ccmn" else ((a0 ^ a1) & (a0 ^ res))) >> top & 1
            return None, (((res >> top) & 1) << 31) | ((res == 0) << 30) | (int(carry) << 29) | (over << 28)
        if base in ("umulh", "smulh"):
            a0, a1 = vals[0], vals[1]
            if base == "smulh":
                a0, a1 = sx(a0, 64), sx(a1, 64)
            return ((a0 * a1) >> 64) & M64, None
        if base in ("mul", "mneg", "madd", "msub", "smull", "umull", "smnegl", "umnegl", "smaddl", "umaddl", "smsubl", "umsubl"):
            long_ = base.endswith("l")
            a0, a1 = vals[0], vals[1]
            if base.startswith("s"):
                a0, a1 = sx(a0, 32), sx(a1, 32)
            if base in ("madd", "msub", "smaddl", "umaddl", "smsubl", "umsubl"):
                acc = vals[2]
                res = a0 * a1 + acc if base in ("madd", "smaddl", "umaddl") else acc - a0 * a1
            elif base in ("mneg", "smnegl", "umnegl"):
                res = -a0 * a1
            else:
                res = a0 * a1
            return res & (M64 if long_ else mask), None
        raise NotImplementedError(m)

    def indexreg(self, i, a, o):
        """the index register's contribution to a memory operand's address"""
        if not o.mem.index:
            return 0
        v = self.value(a, lively.ridx(i.reg_name(o.mem.index)))
        if i.reg_name(o.mem.index).startswith("w"):
            v &= 0xFFFFFFFF
        if getattr(o, "ext", 0):
            return self.extend(o, v) & M64
        return (v << o.shift.value) & M64 if o.shift.type == AC.ARM64_SFT_LSL and o.shift.value else v & M64

    def basereg(self, i, a, o):
        if not o.mem.base:
            return 0
        v = self.value(a, lively.ridx(i.reg_name(o.mem.base)))
        if i.reg_name(o.mem.base).startswith("w"):
            v &= 0xFFFFFFFF
        return v & M64

    def address(self, i, a):
        """(the address the load or store at a accesses, the value of its base register after it (None without writeback))"""
        o = [x for x in i.operands if x.type == AC.ARM64_OP_MEM]
        if not o:
            return None, None                             # a literal: ldr x, #imm
        o = o[0]
        addr = self.basereg(i, a, o) + self.indexreg(i, a, o)
        after = None
        if i.writeback and getattr(i, "post_index", False):
            after = (addr + i.operands[-1].imm) & M64     # [base], #imm: the address first, then base += imm
        else:
            addr += o.mem.disp                            # [base, #imm] and [base, #imm]!: the displacement is part of the address
            after = addr & M64 if i.writeback else None
        return addr & M64, after

    def rd(self, ad, size):
        """size bytes at ad"""
        return self.reader(ad, size) if self.reader else self.uc.mem_read(ad & M64, size)

    def writeback(self, i, a, r):
        """the value of register r after the load or store at a when it is the base register the instruction writes back (None otherwise)"""
        if not i.writeback:
            return None
        o = [x for x in i.operands if x.type == AC.ARM64_OP_MEM]
        if not o or not o[0].mem.base or lively.ridx(i.reg_name(o[0].mem.base)) != r:
            return None
        return self.address(i, a)[1]

    def load(self, i, a, r):
        """the value the load at a puts into register number r (one of its destinations)"""
        names = [i.reg_name(x.reg) for x in i.operands if x.type == AC.ARM64_OP_REG]
        addr, after = self.address(i, a)
        if addr is None:                                  # a literal: ldr x, #imm (capstone counts from the instruction)
            size = 8 if wide(names[0]) else 4
            v = int.from_bytes(self.rd((self.base + i.operands[1].imm) & M64, size), "little")
            return sx(v, size * 8) & M64 if "sw" in i.mnemonic else v
        k = [lively.ridx(n) for n in names].index(r)
        m = i.mnemonic.split(".")[0]
        if names[k][0] in "qdvshb" and not names[k].startswith(("sp",)):
            raise NotImplementedError("a vector load")
        size = 8 if wide(names[k]) else 4
        tail = m[3:]
        if "sb" in tail or "b" in tail and "sw" not in tail and "rh" not in tail:
            size = 1
        elif "h" in tail:
            size = 2
        v = int.from_bytes(self.rd(addr + size * k, size), "little")
        return sx(v, size * 8) & M64 if SIGNED_LOADS.search(m) else v
