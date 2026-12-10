#!/usr/bin/env python3
"""The engine's path with the noise removed.

Reads the trace that `ctx.py --live FILE` writes (work directory emu/lively.py: every instruction the
engine executes, with the values of the registers it reads and writes and every memory access) and keeps
only what can matter:

  * a conditional branch matters only if its condition descends from something that was loaded from
    memory (or fetched from the stream) - the others are opaque, and arithmetic that feeds only them
    is noise
  * nothing that matters reads the result    -> dropped (liveness over the trace)
  * every source is a constant of this path  -> dropped, the value is printed where it is used
  * an instruction that leaves its one varying operand unchanged (x - 0, x | 0, x ^ 0 ...) -> dropped

Loads, stores, computed jumps and calls stay. The result is printed per fetched field: what the piece
of code that begins with that field really does.

Usage: lively.py TRACE [--keys KEYSFILE] [-o OUT] [--program FILE] [--from N] [--count N] [--branch-credit]
       --program FILE   the compact view: per field its decode as a formula, then what the piece does
"""
import collections
import re
import sys

NZCV, SP = 32, 31
BRANCH = ("cbz", "cbnz", "tbz", "tbnz")
INDIRECT = ("br", "blr", "ret", "braa", "brab", "draa", "drab")
NOLOAD = ("ldx", "lda", "ldnp", "ldpsw")
BASE = [0]
REG = re.compile(r"(?<![A-Za-z0-9_])([xw])([0-9]+|zr)(?![A-Za-z0-9_])")
ALIAS = (("fp", 29), ("lr", 30))
TARGET = re.compile(r"#0x([0-9a-f]+)\s*$")
CALLER_SAVED = list(range(0, 18)) + [30, NZCV]


class Ins:
    __slots__ = ("i", "pc", "m", "text", "reads", "writes", "mem", "sp", "kind", "r", "w", "f", "target", "inside")

    def __init__(self, line):
        f = line.rstrip("\n").split("\t")
        self.i, self.pc = int(f[0]), int(f[1], 16)
        self.text = f[2]
        self.m = self.text.split()[0]
        self.reads = {int(x.split("=")[0]): int(x.split("=")[1], 16) for x in f[3].split(",") if x}
        self.writes = {int(x.split("=")[0]): int(x.split("=")[1], 16) for x in f[4].split(",") if x}
        self.mem = []
        for ev in f[5].split(";"):
            if not ev:
                continue
            p = ev.split(".")
            kind, addr, size = p[0][0], int(p[0][1:], 16), int(p[1])
            value = int(p[2], 16)
            writers = [-1 if x == "-" else int(x) for x in p[3].split("+")] if len(p) > 3 else []
            self.mem.append((kind, addr, size, value, writers))
        self.sp = int(f[6], 16)
        m = self.m
        if m.startswith("b.") or m in BRANCH:
            self.kind = "branch"
        elif m in INDIRECT:
            self.kind = "indirect"
        elif m == "bl":
            self.kind = "call"
        elif m.startswith("ld") and not m.startswith(NOLOAD):
            self.kind = "load"
        elif m.startswith("st") or m in ("cas", "casal", "casl", "swp", "swpal"):
            self.kind = "store"
        else:
            self.kind = "other"
        self.r = frozenset(self.reads)
        self.w = frozenset(self.writes)
        self.f = self.w - {NZCV}
        mo = TARGET.search(self.text)
        self.target = int(mo.group(1), 16) if mo and self.kind in ("branch", "call") else None
        self.inside = False


def load(path):
    base, out = 0, []
    with open(path) as fh:
        for line in fh:
            if line.startswith("#"):
                if line.startswith("# base "):
                    base = int(line.split()[2], 16)
                continue
            out.append(Ins(line))
    for k, e in enumerate(out):
        if e.kind == "call":
            e.inside = k + 1 < len(out) and out[k + 1].pc == e.target
    return base, out


def keys(path):
    """fetch number -> (decoded value, key register)"""
    out = {}
    if not path:
        return out
    for line in open(path):
        if line.startswith("#"):
            continue
        f = line.rstrip("\n").split("\t")
        if len(f) >= 7:
            try:
                out[int(f[0])] = (int(f[6], 16), f[3])
            except ValueError:
                pass
    return out


def dependence(T):
    """forward: does this instruction work on something that was loaded from memory (or fetched from the
    stream) since the trace began - or only on what the registers held at the start and on immediates"""
    n = len(T)
    data = {}
    ondata = bytearray(n)
    for i, e in enumerate(T):
        d = e.kind == "load" or any(data.get(r) for r in e.reads)
        ondata[i] = 1 if d else 0
        if e.kind == "call" and not e.inside:
            d = True
        for w in e.w:
            data[w] = d
        if e.kind == "call" and not e.inside:
            for r in CALLER_SAVED:
                data[r] = True
    return ondata


def liveness(T, ondata, branch_credit=False):
    """from the end backwards: which instruction writes something that is still needed. Conditional
    branches do not count as readers (in this machine none of them steers: every run of the install
    path fetches the same fields in the same order whatever the capability holds); with branch_credit
    those whose condition descends from something loaded do"""
    n = len(T)
    use = bytearray(n)
    needflags = bytearray(n)
    wanted = set()                       # stores whose bytes are read later
    live = set()
    if n:
        use[n - 1] = 1                   # where the trace stops
    for i in range(n - 1, -1, -1):
        e = T[i]
        k = e.kind
        needflags[i] = 1 if NZCV in live else 0
        if k == "branch":
            if ondata[i]:
                if branch_credit:
                    use[i] = 1
                    live |= e.r
            continue
        if k == "indirect":
            use[i] = 1
            live |= e.r
            continue
        w = e.w
        if k == "store":
            use[i] = 1
            live |= e.r
            continue
        if k == "load":
            if w & live:
                use[i] = 1
                live -= w
                live |= e.r
                for ev in e.mem:
                    if ev[0] in "RF":
                        wanted.update(x for x in ev[4] if x >= 0)
            continue
        if w & live:
            use[i] = 1
            live -= w
            live |= e.r
    return use, needflags, wanted


def sweep(T, use, needflags, wanted, ondata, branch_credit=False):
    """forward again. A value that does not descend from anything loaded from memory carries no data
    of this run: the instruction that makes it is dropped and its concrete value is printed where it
    is used. What stays computes with loaded data, or moves it, or jumps"""
    n = len(T)
    kind = [""] * n
    stats = collections.Counter()
    pure_at = [None] * n                  # per kept instruction: register -> value, for the operands that carry no data
    data = {}
    kept = bytearray(n)
    for i, e in enumerate(T):
        k = e.kind
        if k == "call" and not e.inside:
            for r in CALLER_SAVED:
                data[r] = True
            kept[i] = 1
            stats["kept: call out of the engine"] += 1
            continue
        loaded = [r for r in e.reads if data.get(r)]
        if k == "load":
            fetch = any(ev[0] == "F" for ev in e.mem)
            for r in e.w:
                data[r] = True
            if use[i] or fetch:
                kept[i] = 1
                pure_at[i] = {r: v for r, v in e.reads.items() if not data.get(r)}
                stats["kept: load" + (" (a fetched field)" if fetch else "")] += 1
            else:
                stats["dropped: nothing reads the loaded value"] += 1
            continue
        if k == "store":
            if i in wanted or loaded:
                kept[i] = 1
                pure_at[i] = {r: v for r, v in e.reads.items() if not data.get(r)}
                stats["kept: store"] += 1
            else:
                stats["dropped: store of a value without data that nothing reads back"] += 1
            continue
        if k == "indirect":
            kept[i] = 1
            pure_at[i] = {r: v for r, v in e.reads.items() if not data.get(r)}
            stats["kept: computed jump"] += 1
            continue
        if k == "branch":
            if branch_credit and ondata[i]:
                kept[i] = 1
                pure_at[i] = {r: v for r, v in e.reads.items() if not data.get(r)}
                stats["kept: branch on loaded data"] += 1
            else:
                stats["dropped: conditional branch (%s)" % ("reads loaded data" if ondata[i] else "opaque")] += 1
            continue
        # other, call: the result carries data iff a source does
        d = bool(loaded)
        for r in e.w:
            data[r] = d
        if not d:
            stats["dropped: result not derived from anything loaded"] += 1
            continue
        if not use[i]:
            stats["dropped: result never read"] += 1
            continue
        dw = list(e.f)
        if len(dw) == 1 and len(loaded) == 1 and not needflags[i] and k == "other" and not e.mem:
            dest, src = dw[0], loaded[0]
            parts = e.text.split(None, 1)
            dn = REG.search(parts[1].split(",")[0]) if len(parts) > 1 else None
            if dn is not None and dn.group(2) != "zr" and int(dn.group(2)) == dest:
                mask = 0xffffffff if dn.group(1) == "w" else 0xffffffffffffffff
                if (e.writes[dest] & mask) == (e.reads[src] & mask):
                    kind[i] = "identity"
                    stats["dropped: leaves its data operand unchanged"] += 1
                    continue
        kept[i] = 1
        pure_at[i] = {r: v for r, v in e.reads.items() if r not in loaded}
        stats["kept: %s" % ("comparison of loaded data (its flags are used)" if not e.f else "computes with loaded data")] += 1
    return kept, kind, pure_at, stats


def where(addr, sp, base):
    if abs(addr - sp) < 0x10000:
        return "sp%+#x" % (addr - sp)
    if base <= addr < base + 0x8000000:
        return "E+%#x" % (addr - base)
    return "%#x" % addr


def sub_regs(text, const, skip_dest):
    """constant registers become their value; skip_dest = the register that is written (it keeps its name)"""
    def sub(mo):
        r = int(mo.group(2)) if mo.group(2) != "zr" else -1
        if r < 0 or r == skip_dest:
            return mo.group(0)
        if r in const:
            return "sp" if r == SP else "#%#x" % (const[r] & (0xffffffff if mo.group(1) == "w" else 0xffffffffffffffff))
        return mo.group(0)
    return REG.sub(sub, text)


def render(e, const, base):
    m = e.m
    if e.kind in ("load", "store") and e.mem:
        regs = [x for x in REG.findall(e.text.split(",", 1)[0]) if x[1] != "zr"]
        head = e.text.split(",", 1)[0].strip()
        places, notes = [], []
        for ev in e.mem:
            if ev[0] == "F":
                places.append("[stream]")
                continue
            places.append("[%s]" % where(ev[1], e.sp, base))
            notes.append("%s %#x" % ("=" if e.kind == "load" else ":=", ev[3]))
        tail = ""
        extra = e.text.split("]", 1)[1].strip() if "]" in e.text else ""
        if extra.strip(", "):
            tail = " " + extra.strip(", ")
        return head + ", " + ", ".join(places) + tail, notes
    parts = e.text.split(None, 1)
    if len(parts) < 2:
        return e.text, []
    skip = -1
    first = REG.search(parts[1])
    if first and first.start() == 0:
        num = int(first.group(2)) if first.group(2) != "zr" else -1
        if num in e.f:
            skip = num
    for alias, r in ALIAS:                      # fp and lr are x29 and x30
        if parts[1].startswith(alias) and r in e.f and skip < 0:
            skip = r
    text = parts[0] + " " + sub_regs(parts[1], const, skip)
    return text, []


# ---------------------------------------------------------------- the program view
# One block per fetched field: the decode of the field as one formula, then what the piece of code
# does with it, printed as assignments. Values that carry no data are printed as numbers.

SHIFT = ("lsl", "lsr", "asr", "ror", "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx", "mul", "vlsl", "vlsr")
BIN = {"add": "+", "sub": "-", "mul": "*", "and": "&", "orr": "|", "eor": "^", "bic": "& ~", "orn": "| ~", "eon": "^ ~",
       "lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}
UN = {"uxtb": "& 0xff", "uxth": "& 0xffff", "sxtb": "sext8", "sxth": "sext16", "sxtw": "sext32", "rev": "bswap32",
      "rev16": "bswap16", "rbit": "bitreverse", "clz": "countzeros", "neg": "-", "mvn": "~", "abs": "abs"}
CONST = {"cmp": "compare", "cmn": "compare with -", "tst": "test &"}


def ops_of(text):
    """the operands of an instruction; a shift or extend belongs to the operand before it"""
    parts = text.split(None, 1)
    if len(parts) < 2:
        return []
    out = []
    toks = []
    for x in parts[1].split(","):             # a memory operand "[x7, x29]" is one operand although it has a comma
        x = x.strip()
        if toks and toks[-1].count("[") > toks[-1].count("]"):
            toks[-1] = toks[-1] + ", " + x
        else:
            toks.append(x)
    for t in toks:
        w = t.split()[0] if t else ""
        if out and w in SHIFT:
            out[-1] = out[-1] + ", " + t
        elif w in ("msl", "sli"):
            out[-1] = out[-1] + ", " + t
        else:
            out.append(t)
    return out


def shifted(opnd):
    """'w6, lsr #31' -> '(w6 >> 31)'"""
    if "," not in opnd:
        return opnd
    reg, suf = [x.strip() for x in opnd.split(",", 1)]
    t = suf.split()
    if t[0] in ("uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"):
        bits = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
        core = "(%s & 0x%x)" % (reg, (1 << bits) - 1) if t[0][0] == "u" else "sext%d(%s)" % (bits, reg)
        return core + (" << %s" % t[2] if len(t) > 2 else "")
    if t[0] in ("lsl", "lsr", "asr"):
        return "(%s %s %s)" % (reg, {"lsl": "<<", "lsr": ">>", "asr": ">>s"}[t[0]], t[1])
    if t[0] == "ror":
        return "ror(%s, %s)" % (reg, t[1])
    if t[0] == "mul":
        return "(%s * %s)" % (reg, t[1])
    return opnd


def reg_of(opnd):
    mm = REG.match(opnd)
    return int(mm.group(2)) if mm and mm.group(2) != "zr" else None


def show(opnd, known):
    r = reg_of(opnd)
    if r is not None and r in known:
        mask = 0xffffffff if opnd[:1] == "w" else 0xffffffffffffffff
        v = known[r] & mask
        return "sp" if r == SP else ("#0x%x" % v if v >= 10 else str(v))
    return shifted(opnd)


def load_store(e, base, known):
    places = []
    for ev in e.mem:
        if ev[0] == "F":
            continue
        off = ev[1] - e.sp
        if abs(off) < 0x10000:
            places.append("[sp%+#x]" % off)
        elif base <= ev[1] < base + 0x8000000:
            places.append("[E+%#x]" % (ev[1] - base))
        else:
            places.append("[%#x]" % ev[1])
    o = ops_of(e.text)
    data = ", ".join(show(x, known) for x in o if "[" not in x)
    if e.kind == "load":
        val = "   = %#x" % e.mem[0][3] if e.mem and e.mem[0][0] != "F" else ""
        return "%s = %s%s" % (data, ", ".join(places), val)
    return "%s = %s%s" % (", ".join(places), data, ("   (%#x)" % e.mem[0][3]) if e.mem else "")


def assign(e, known, nextpc):
    """one instruction as an assignment"""
    m = e.m
    o = ops_of(e.text)
    if e.kind in ("load", "store"):
        return load_store(e, BASE[0], known)
    if m == "br":
        return "goto E+%#x" % nextpc
    if m in ("blr", "ret"):
        return e.text
    if m in UN and len(o) == 2:
        sym = UN[m]
        return "%s = %s%s" % (o[0], sym, show(o[1], known)) if len(sym) == 1 else "%s = %s(%s)" % (o[0], sym, show(o[1], known))
    if m in ("cset", "csetm") and len(o) == 2:
        return "%s = (%s) ? %d : 0" % (o[0], o[1], 1 if m == "cset" else -1)
    if m in ("csel", "csinc", "csinv", "csneg") and len(o) == 4:
        what = {"csel": "%s : %s", "csinc": "%s + 1 : %s", "csinv": "~%s : %s", "csneg": "-%s : %s"}[m]
        a, b = show(o[1], known), show(o[2], known)
        return "%s = (%s) ? %s" % (o[0], o[3], what % ((a, b) if m in ("csel", "csinc") else (b, a)) if m in ("csel", "csinc") else what % (a, b))
    if m == "cinc" and len(o) == 3:
        return "%s = %s + (%s)" % (o[0], show(o[1], known), o[2])
    if m == "adc" and len(o) == 3:
        return "%s = %s + %s + carry" % (o[0], show(o[1], known), show(o[2], known))
    if m == "sbc" and len(o) == 3:
        return "%s = %s - %s - (1 - carry)" % (o[0], show(o[1], known), show(o[2], known))
    if m in BIN and len(o) == 3:
        return "%s = %s %s %s" % (o[0], show(o[1], known), BIN[m], show(o[2], known))
    if m in ("adds", "subs", "ands", "bics", "adcs", "sbcs") and len(o) == 3:
        base_m = m.rstrip("s")
        extra = " + carry" if m in ("adcs", "sbcs") else ""
        return "%s = %s %s %s%s   (sets flags)" % (o[0], show(o[1], known), BIN.get(base_m, base_m), show(o[2], known), extra)
    if m in CONST and len(o) == 2:
        return "flags: %s %s %s" % (show(o[0], known), CONST[m], show(o[1], known))
    if m == "bl":
        return "call E+%#x" % e.target if e.inside else "call out of the engine"
    return e.text


def const_with_suffix(e, opnd):
    """a constant operand that is a register without data or an immediate, with its shift: its value"""
    if opnd.startswith("#"):
        v = int(opnd.split()[0].strip("#"), 0)
        return shifted_value(v, opnd.split(",", 1)[1].strip()) if "," in opnd else v
    r = reg_of(opnd)
    if r is None or r not in e.reads:
        return None
    v = e.reads[r]
    return shifted_value(v, opnd.split(",", 1)[1].strip()) if "," in opnd else v


def shifted_value(v, suf):
    v &= 0xffffffffffffffff
    t = suf.split()
    if t[0] in ("uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"):
        bits = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
        v &= (1 << bits) - 1
        if len(t) > 2:
            v <<= int(t[2].strip("#"), 0)
    elif len(t) > 1:
        k = int(t[1].strip("#"), 0) & 63
        if t[0] == "lsl":
            v = (v << k) & 0xffffffffffffffff
        elif t[0] == "lsr":
            v >>= k
        elif t[0] == "asr":
            if v >> 63:
                v |= 0xffffffffffffffff << (64 - k) if k else 0
    return v & 0xffffffffffffffff


FIELD = set()


def decode_formula(steps, keyreg=20):
    """the instructions that turn the fetched word into the field's value, as a short formula"""
    out = []
    k = 0
    while k < len(steps):
        e = steps[k]
        m = e.m
        o = ops_of(e.text)
        nxt = steps[k + 1] if k + 1 < len(steps) else None
        if m == "eor" and len(o) == 3 and k == 0 and reg_of(o[2]) is not None:
            out.append("^ key")
        elif m == "bfi" and len(o) == 4 and o[1] == o[0] and o[2] == o[3]:
            bits = int(o[2].strip("#"), 0)
            if nxt is not None and nxt.m == "ror" and ops_of(nxt.text)[:2] == [o[0], o[0]]:
                amt = const_with_suffix(nxt, ops_of(nxt.text)[2])
                out.append("rol%d(%d)" % (bits, (amt or 0) % bits))
                k += 2
                continue
            out.append("dup%d" % bits)
        elif m in ("uxtb", "uxth", "rev", "neg", "mvn", "sxtb", "sxth", "sxtw") and len(o) == 2:
            out.append(UN[m])
        elif m in ("sub", "add", "eor", "orr", "and", "bic", "orn", "eon", "ror", "lsl", "lsr", "asr", "adc") and len(o) == 3 and o[1] == o[0]:
            c = const_with_suffix(e, o[2])
            if c is None:
                out.append(e.text)
            elif m == "eor" and c == 0xffffffff and o[0][:1] == "w":
                out.append("~")
            else:
                name = BIN.get(m, m)
                if m in ("adc",):
                    carry = (e.writes[reg_of(o[0])] - e.reads[reg_of(o[1])] - c) & 0xffffffff
                    out.append("+ 0x%x + carry %d" % (c & 0xffffffff, carry))
                elif m in ("lsl", "lsr", "asr", "ror"):
                    out.append("%s %d" % (name, c & (63 if o[0][:1] == "x" else 31)))
                else:
                    out.append("%s 0x%x" % (name, c & (0xffffffff if o[0][:1] == "w" else 0xffffffffffffffff)))
        else:
            # the other shapes: the constant is the first source (sub w7, w29, w7 = 0 - w7), a select, ...
            line = assign(e, {r: v for r, v in e.reads.items() if r not in FIELD}, 0)
            rhs = line.split(" = ", 1)[1] if " = " in line else line
            rhs = rhs.replace("0 | ~ ", "~").replace("#0xffffffff ^ ", "~").replace("#0xffffffffffffffff ^ ", "~")
            if rhs.startswith("#0x0 - "):
                rhs = "-" + rhs[len("#0x0 - "):]
            out.append(rhs)
        k += 1
    return ", ".join(out)


def program(T, kept, vals, K, base, out):
    """one block per field: the decode as a formula, the fold into the key, then the rest"""
    BASE[0] = base
    n = len(T)
    marks = [i for i, e in enumerate(T) if any(ev[0] == "F" for ev in e.mem)]
    jumpregs = set()
    for e in T:
        if e.m == "br" and e.inside is False and e.r:
            jumpregs |= {r for r in e.r if r != NZCV}
    blocks = 0
    stat = collections.Counter()
    for b, start in enumerate(marks):
        end = marks[b + 1] if b + 1 < len(marks) else n
        fr = reg_of(ops_of(T[start].text)[0]) if ops_of(T[start].text) else None
        ev = T[start].mem[0]
        decoded, kreg = K.get(b + 1, (None, None))
        keyreg = int(kreg[1:]) if kreg and kreg[1:].isdigit() else 20
        body = [j for j in range(start, end) if kept[j] and j != start]
        dec, rest, fold = [], [], None
        FIELD.clear()
        FIELD.add(fr)
        for j in body:
            e = T[j]
            if fold is None and e.kind == "other" and e.f == frozenset([fr]) and fr in e.reads:
                dec.append(e)
            elif fold is None and e.kind == "other" and not e.mem and fr in e.reads and fr not in e.f and len(e.f) == 1:
                fold = j                      # the fold: the field's value goes into the key register
            else:
                rest.append(j)
        jumpregs_here = {r for j in rest if T[j].m == "br" for r in T[j].r}
        known = {}
        out.write("\n# field %d: %d byte(s) at E+%#x%s  (fetched by E+%#x)\n" % (
            b + 1, ev[2], ev[1] - base, ("  = %#x" % decoded) if decoded is not None else "", T[start].pc))
        if dec:
            out.write("   value = field, then %s\n" % decode_formula(dec, keyreg))
        if fold is not None and decoded is not None:
            out.write("   key ^= %#x\n" % decoded)
            known[fr] = decoded
        elif fold is not None:
            out.write("   key ^= %s   (not decoded)\n" % T[fold].text)
        stat["fields"] += 1
        stat["with a decode formula"] += 1 if dec else 0
        stat["with a fold into the key"] += 1 if fold is not None else 0
        stat["lines after the fold"] += len(rest) - (1 if any(T[j].m in ("br", "ret", "blr") for j in rest) else 0)
        kinds = collections.Counter(T[j].kind for j in rest)
        for kk, vv in kinds.items():
            stat["rest: " + kk] += vv
        for j in rest:
            e = T[j]
            if e.m == "add" and "sxt" in e.text and len(e.f) == 1 and next(iter(e.f)) in jumpregs | jumpregs_here and e.f <= e.r:
                continue                         # the distance to the next piece: the goto line says where it is
            if e.m == "add" and SP in e.r and len(e.f) == 1 and jumpregs.isdisjoint(e.f):
                continue                         # the address of a slot: the load or store that follows prints it
            line = assign(e, {**(vals[j] or {}), **known}, T[j + 1].pc if j + 1 < n else 0)
            out.write("   E+%-8x %s\n" % (e.pc, line))
            if fr in e.w:
                known.pop(fr, None)
        blocks += 1
    out.write("\n# summary: " + ", ".join("%s %d" % kv for kv in sorted(stat.items())) + "\n")
    return blocks


def main(argv):
    args = argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    trace = args[0]
    keysfile = args[args.index("--keys") + 1] if "--keys" in args else None
    out = open(args[args.index("-o") + 1], "w") if "-o" in args else sys.stdout
    start = int(args[args.index("--from") + 1]) if "--from" in args else 1
    count = int(args[args.index("--count") + 1]) if "--count" in args else 10 ** 9
    base, T = load(trace)
    K = keys(keysfile)
    credit = "--branch-credit" in args
    ondata = dependence(T)
    use, needflags, wanted = liveness(T, ondata, credit)
    kept, kind, vals, stats = sweep(T, use, needflags, wanted, ondata, credit)
    nb = sum(1 for e in T if e.kind == "branch")
    out.write("# %d instructions executed, %d conditional branches (%d of them read something loaded; none is allowed to keep code alive%s); %d kept\n" % (
        len(T), nb, sum(ondata[i] for i, e in enumerate(T) if e.kind == "branch"), " in this run" if credit else "", sum(kept)))
    for k, v in sorted(stats.items()):
        out.write("#   %-62s %d\n" % (k, v))
    fetch, fields, stop = 0, 0, False
    for i, e in enumerate(T):
        field = [ev for ev in e.mem if ev[0] == "F"]
        if field:
            fetch += 1
            if fetch >= start:
                fields += 1
                if fields > count:
                    break
                ev = field[0]
                dec, kreg = K.get(fetch, (None, None))
                out.write("\n== field %d  at E+%#x  %d byte(s) from E+%#x  raw %#x  %s\n" % (
                    fetch, e.pc, ev[2], ev[1] - base, ev[3],
                    ("decoded %#x (key %s)" % (dec, kreg)) if dec is not None else "not decoded"))
        if not kept[i] or fetch < start:
            continue
        text, notes = render(e, vals[i] or {}, base)
        if e.kind == "store" and i not in wanted:
            notes.append("never read again in this path")
        if e.kind == "indirect" and i + 1 < len(T):
            notes.append("-> E+%#x" % T[i + 1].pc)
        if e.kind == "call":
            notes.append("-> %s" % ("E+%#x" % e.target if e.inside else "outside the engine"))
        if kind[i] == "databranch":
            notes.append("condition constant in this path: %s" % ("taken" if i + 1 < len(T) and T[i + 1].pc == e.target else "not taken"))
        if kind[i] == "const":
            notes.append("made of constants; kept for its flags")
        out.write("   E+%-9x %-44s%s\n" % (e.pc, text, (" ; " + ", ".join(notes)) if notes else ""))
    if out is not sys.stdout:
        out.close()
    if "--program" in args:
        pout = open(args[args.index("--program") + 1], "w")
        nb = program(T, kept, vals, K, base, pout)
        pout.close()
        if out is not sys.stdout:
            print("program view: %d fields" % nb)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
