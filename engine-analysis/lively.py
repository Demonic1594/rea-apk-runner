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

Usage: lively.py TRACE [--keys KEYSFILE] [-o OUT] [--program FILE] [--lift FILE] [--from N] [--count N] [--branch-credit]
       --program FILE   the compact view: per field its decode as a formula, then what the piece does
       --lift FILE      the path lifted to assignments between the cells of the frame (M64[sp+0x138] ...),
                        every instruction checked against the value the trace recorded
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
        elif m.startswith("ld") and not m.startswith(("ldx", "ldnp", "ldpsw")):      # ldar, ldapr, ldarb ... are loads too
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


def liveness(T, ondata, branch_credit=False, live_at_end=(), live_in=None):
    """from the end backwards: which instruction writes something that is still needed. Conditional
    branches do not count as readers (in this machine none of them steers: every run of the install
    path fetches the same fields in the same order whatever the capability holds); with branch_credit
    those whose condition descends from something loaded do.  live_at_end: registers (and the flags, 32)
    that are still needed after the trace - for a piece of a path; live_in: a set, filled with the
    registers the trace needs at its start"""
    n = len(T)
    use = bytearray(n)
    needflags = bytearray(n)
    wanted = set()                       # stores whose bytes are read later
    live = set(live_at_end)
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
    if live_in is not None:
        live_in.clear()
        live_in.update(live)
    return use, needflags, wanted


def is_data(T):
    """per instruction: does it work on something that was loaded from memory (or fetched) in this trace"""
    data = {}
    out = bytearray(len(T))
    for i, e in enumerate(T):
        d = e.kind == "load" or any(data.get(r) for r in e.reads)
        if e.kind == "call" and not e.inside:
            d = True
        out[i] = 1 if d else 0
        for w in e.w:
            data[w] = d
        if e.kind == "call" and not e.inside:
            for r in CALLER_SAVED:
                data[r] = True
    return out


def liveness_pieces(T, ondata, data, live_at_end=(), live_in=None):
    """liveness for one piece of a path.  Roots: stores, computed jumps, calls, branches that decide on
    loaded data, and the registers the next piece needs (live_at_end).  An instruction that works on
    nothing loaded is kept only when its result is needed by the next piece or by something that works
    on loaded data - arithmetic made of the handler's noise does not keep its sources alive"""
    n = len(T)
    use = bytearray(n)
    needflags = bytearray(n)
    wanted = set()
    live = set(live_at_end)
    hand = set(live_at_end)
    for i in range(n - 1, -1, -1):
        e = T[i]
        k = e.kind
        needflags[i] = 1 if NZCV in live else 0
        if k == "branch":
            if ondata[i]:
                use[i] = 1
                live |= e.r
            continue
        if k in ("indirect", "call", "store"):
            use[i] = 1
            live |= e.r
            continue
        if k == "load":
            if e.w & live:
                use[i] = 1
                live -= e.w
                live |= e.r
                for ev in e.mem:
                    if ev[0] in "RF":
                        wanted.update(x for x in ev[4] if x >= 0)
            continue
        w = e.w
        if w & live and (data[i] or w & hand or not e.f):
            use[i] = 1
            live -= w
            live |= e.r
        else:
            live -= w
    if live_in is not None:
        live_in.clear()
        live_in.update(live)
    return use, needflags, wanted


def sweep(T, use, needflags, wanted, ondata, branch_credit=False, pieces=False):
    """forward again. A value that does not descend from anything loaded from memory carries no data
    of this run: the instruction that makes it is dropped and its concrete value is printed where it
    is used. What stays computes with loaded data, or moves it, or jumps.
    pieces: the trace is one handler's run cut out of the path: memory and the registers alive at its end
    are what it hands to the next one, so stores stay and so does everything still alive at the end"""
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
            if pieces or i in wanted or loaded:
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
        if not d and not (pieces and use[i]):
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


# ---------------------------------------------------------------- the lifted program
# The reduced path as assignments between the cells of the frame, and a check of every assignment
# against the value the trace recorded. A register that is written once and read once is substituted;
# one that is read more often gets a name (t12).

M = {8: 0xffffffffffffffff, 4: 0xffffffff, 2: 0xffff, 1: 0xff}
NAME = {8: "M64", 4: "M32", 2: "M16", 1: "M8"}
FLAGSET = ("adds", "subs", "adcs", "sbcs", "ands", "bics", "cmp", "cmn", "tst")
CONDSEL = ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg")
COND = {"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"}


def cond_hold(cc, F):
    n, z, c, v = F
    return {"eq": z == 1, "ne": z == 0, "cs": c == 1, "hs": c == 1, "cc": c == 0, "lo": c == 0, "mi": n == 1, "pl": n == 0,
            "vs": v == 1, "vc": v == 0, "hi": c == 1 and z == 0, "ls": c == 0 or z == 1, "ge": n == v, "lt": n != v,
            "gt": z == 0 and n == v, "le": z == 1 or n != v, "al": True}[cc]


def sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def compute(m, o, R, F, bits):
    """the value the instruction writes into its first operand, and its flags (N, Z, C, V) or None"""
    mask = (1 << bits) - 1
    if m in ("cmp", "cmn", "tst"):
        srcs = o[:2]
    else:
        srcs = [x for x in o[1:] if x not in COND]       # the condition code is not an operand

    def val(opnd):
        if "," in opnd:
            reg, suf = [x.strip() for x in opnd.split(",", 1)]
        else:
            reg, suf = opnd, None
        if reg.startswith("#"):
            v = int(reg[1:], 0)
        else:
            r = reg_of(reg)
            if r is None:
                if reg in ("sp",):
                    v = R(SP)
                else:
                    raise ValueError("operand %s" % reg)
            else:
                v = R(r)
        if suf is None:
            return v & mask
        t = suf.split()
        k = int(t[1].strip("#"), 0) if len(t) > 1 else 0
        if t[0] in ("uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"):
            w = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
            v = (sext(v, w) if t[0][0] == "s" else v & ((1 << w) - 1)) & 0xffffffffffffffff
            if len(t) > 1:
                v <<= int(t[1].strip("#"), 0)
            return v & mask
        v &= mask
        if t[0] == "lsl":
            return (v << (k % bits)) & mask
        if t[0] == "lsr":
            return v >> (k % bits)
        if t[0] == "asr":
            return sext(v, bits) >> (k % bits) & mask
        if t[0] == "ror":
            k %= bits
            return ((v >> k) | (v << (bits - k))) & mask if k else v
        if t[0] == "mul":
            return (v * val(t[1])) & mask
        raise ValueError("shift %s" % suf)

    A = val(srcs[0]) if srcs else None
    B = val(srcs[1]) if len(srcs) > 1 else None
    if m == "mov":
        return A, None
    if m == "mvn":
        return (~A) & mask, None
    if m == "neg":
        return (-A) & mask, None
    if m in ("add", "adds", "cmn"):
        r = (A + B) & mask
        return (r, (r >> (bits - 1), 1 if r == 0 else 0, 1 if A + B > mask else 0, 1 if ((~(A ^ B)) & (A ^ r)) >> (bits - 1) & 1 else 0)) if m != "add" else (r, None)
    if m in ("sub", "subs", "cmp"):
        r = (A - B) & mask
        return (r, (r >> (bits - 1), 1 if r == 0 else 0, 1 if A >= B else 0, 1 if ((A ^ B) & (A ^ r)) >> (bits - 1) & 1 else 0)) if m != "sub" else (r, None)
    if m in ("adc", "adcs"):
        if F is None:
            raise ValueError("flags not known")
        c = F[2]
        r = (A + B + c) & mask
        return (r, (r >> (bits - 1), 1 if r == 0 else 0, 1 if A + B + c > mask else 0, 1 if ((~(A ^ B)) & (A ^ r)) >> (bits - 1) & 1 else 0)) if m == "adcs" else (r, None)
    if m in ("sbc", "sbcs"):
        if F is None:
            raise ValueError("flags not known")
        b = 1 - F[2]
        r = (A - B - b) & mask
        return (r, (r >> (bits - 1), 1 if r == 0 else 0, 1 if A >= B + b else 0, 1 if ((A ^ B) & (A ^ r)) >> (bits - 1) & 1 else 0)) if m == "sbcs" else (r, None)
    if m in ("and", "ands", "tst"):
        r = A & B
        return (r, (r >> (bits - 1), 1 if r == 0 else 0, 0, 0)) if m != "and" else (r, None)
    if m in ("bic", "bics"):
        r = A & ~B & mask
        return (r, (r >> (bits - 1), 1 if r == 0 else 0, 0, 0)) if m == "bics" else (r, None)
    if m == "orr":
        return (A | B) & mask, None
    if m == "orn":
        return (A | ~B) & mask, None
    if m == "msr" and o[-1].strip() in ("nzcv",):
        return None, ((A >> 31) & 1, (A >> 30) & 1, (A >> 29) & 1, (A >> 28) & 1)
    if m == "mrs" and o[1].strip() == "nzcv":
        return ((F[0] << 31) | (F[1] << 30) | (F[2] << 29) | (F[3] << 28)) if F else None, None
    if m == "eor":
        return (A ^ B) & mask, None
    if m == "eon":
        return (A ^ ~B) & mask, None
    if m == "mul":
        return (sext(A, bits) * sext(B, bits)) & mask, None
    if m == "madd":
        return (sext(A, bits) * sext(B, bits) + val(srcs[2])) & mask, None
    if m == "msub":
        return (-sext(A, bits) * sext(B, bits) + val(srcs[2])) & mask, None
    if m in ("lsl", "lsr", "asr", "ror"):
        k = B % bits
        if m == "lsl":
            return (A << k) & mask, None
        if m == "lsr":
            return A >> k, None
        if m == "asr":
            return (sext(A, bits) >> k) & mask, None
        return (((A >> k) | (A << (bits - k))) & mask) if k else A, None
    if m == "rev":
        return int.from_bytes(A.to_bytes(bits // 8, "little"), "big") if bits in (32, 64) else A, None
    if m == "rev16":
        return int.from_bytes(A.to_bytes(bits // 8, "little")[:2] + b"\0" * (bits // 8 - 2), "big"), None
    if m == "rev32":
        b = A.to_bytes(8, "little")
        return int.from_bytes(b[4:] + b[:4], "little"), None
    if m == "rbit":
        return int(format(A, "0%db" % bits)[::-1], 2), None
    if m == "clz":
        return bits if A == 0 else bits - A.bit_length(), None
    if m in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
        w = {"uxtb": 8, "uxth": 16, "sxtb": 8, "sxth": 16, "sxtw": 32}[m]
        return (sext(A, w) if m[0] == "s" else A & ((1 << w) - 1)) & mask, None
    if m == "bfi":
        lsb, width = int(o[2].strip("#"), 0), int(o[3].strip("#"), 0)
        d = R(reg_of(o[0])) & mask
        return ((d & ~(((1 << width) - 1) << lsb)) | ((A & ((1 << width) - 1)) << lsb)) & mask, None
    if m in ("ubfx", "sbfx", "ubfiz", "sbfiz"):
        lsb, width = int(o[2].strip("#"), 0), int(o[3].strip("#"), 0)
        if m[1:] in ("bfiz",):
            return ((A & ((1 << width) - 1)) << lsb) & mask, None
        x = (A >> lsb) & ((1 << width) - 1)
        return (sext(x, width) & mask) if m[0] == "s" else x, None
    if m in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
        cc = o[-1]
        if cc not in COND:
            raise ValueError("condition %s" % cc)
        if F is None:
            raise ValueError("flags not known")
        hold = cond_hold(cc, F)
        if m == "csel":
            return (A if hold else B) & mask, None
        if m == "csinc":
            return (A if hold else (B + 1)) & mask, None
        if m == "csinv":
            return (A if hold else ~B) & mask, None
        if m == "csneg":
            return (A if hold else -B) & mask, None
        if m == "cset":
            return (1 if hold else 0), None
        if m == "csetm":
            return (mask if hold else 0), None
        inv = {"eq": "ne", "ne": "eq", "cs": "cc", "hs": "lo", "cc": "cs", "lo": "hs", "mi": "pl", "pl": "mi", "vs": "vc",
               "vc": "vs", "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge", "gt": "le", "le": "gt"}[cc]
        hold = cond_hold(inv, F)
        if m == "cinc":
            return (A if hold else (A + 1)) & mask, None
        if m == "cinv":
            return (A if hold else ~A) & mask, None
        return (A if hold else -A) & mask, None
    raise ValueError("instruction %s" % m)


def cond_text(cc, kind, a, b):
    """the condition, written on the operands of the instruction that set the flags"""
    def pick(table):
        return table[cc] % (a, b) if cc in table else "%s (%s, %s)" % (cc, a, b)
    if kind in ("cmp", "sub", "subs"):
        return pick({"eq": "%s == %s", "ne": "%s != %s", "lt": "%s <s %s", "le": "%s <=s %s", "gt": "%s >s %s", "ge": "%s >=s %s",
                     "lo": "%s <u %s", "ls": "%s <=u %s", "hi": "%s >u %s", "hs": "%s >=u %s", "cs": "%s >=u %s", "cc": "%s <u %s",
                     "mi": "(%s - %s) <s 0", "pl": "(%s - %s) >=s 0"})
    if kind in ("cmn", "add", "adds"):
        return "%s (%s + %s)" % (cc, a, b)
    return pick({"eq": "(%s & %s) == 0", "ne": "(%s & %s) != 0", "mi": "(%s & %s) <s 0", "pl": "(%s & %s) >=s 0"})


def blocks_of(T, kept):
    """per fetched field: its number, the register it is loaded into, the decoded value's number in the
    sequence, the decode steps, the fold, and the rest - the pieces of code between two fetches"""
    n = len(T)
    marks = [i for i, e in enumerate(T) if any(ev[0] == "F" for ev in e.mem)]
    out = []
    for b, start in enumerate(marks):
        end = marks[b + 1] if b + 1 < len(marks) else n
        o = ops_of(T[start].text)
        fr = reg_of(o[0]) if o else None
        dec, rest, fold = set(), [], None
        for j in range(start + 1, end):
            e = T[j]
            if not kept[j]:
                continue
            if fold is None and e.kind == "other" and not e.mem and e.f == frozenset([fr]) and fr in e.reads:
                dec.add(j)
            elif fold is None and e.kind == "other" and not e.mem and fr in e.reads and fr not in e.f and len(e.f) == 1:
                fold = j
            else:
                rest.append(j)
        out.append((b + 1, start, end, fr, dec, fold, rest))
    return marks, out


def lift(T, kept, vals, K, base, out):
    """the reduced path as assignments between the cells of the frame; every kept instruction is
    checked against the value the trace recorded. The decode of the fields is left out: a field's
    piece starts with the value the field decodes to"""
    n = len(T)
    # 1. the flags along the whole trace, and the check of every kept instruction
    F = None
    FL = [None] * n
    stat = collections.Counter()
    unmodelled = collections.Counter()
    bad = []
    for i, e in enumerate(T):
        if e.kind in ("load", "store", "indirect", "branch"):
            continue
        if e.m == "bl":
            if not e.inside:
                F = None
            continue
        o = ops_of(e.text)
        try:
            v, f = compute(e.m, o, lambda r: e.reads.get(r, 0), F, 32 if o and o[0][:1] == "w" else 64)
        except (ValueError, KeyError, IndexError, TypeError):
            unmodelled[e.m] += 1
            if e.m in FLAGSET or e.m == "msr":
                F = None
            if kept[i] and e.f:
                stat["kept but not modelled (%s)" % e.m] += 1
            continue
        if f is not None:
            F = f
            got = e.writes.get(NZCV)
            if got is not None and ((f[0] << 31) | (f[1] << 30) | (f[2] << 29) | (f[3] << 28)) != got:
                stat["flags computed differently from the trace (%s)" % e.m] += 1
                if len(bad) < 6:
                    bad.append("flags %s reads %s trace %x model %s" % (e.text, {k: hex(x) for k, x in e.reads.items()}, got, f))
                F = ((got >> 31) & 1, (got >> 30) & 1, (got >> 29) & 1, (got >> 28) & 1)     # the trace is right
        FL[i] = F
        if kept[i] and e.f and v is not None:
            d = next(iter(e.f))
            bits = 32 if o[0][:1] == "w" else 64
            if (e.writes.get(d, 0) & ((1 << bits) - 1)) == v:
                stat["kept instructions checked against the trace"] += 1
            else:
                stat["MISMATCH against the trace (%s)" % e.m] += 1
                if len(bad) < 6:
                    bad.append("%s reads %s writes %s model %x" % (e.text, {k: hex(x) for k, x in e.reads.items()}, {k: hex(x) for k, x in e.writes.items()}, v))
    # 2. how often each kept definition is read by later kept instructions
    uses = collections.Counter()
    last = {}
    for i, e in enumerate(T):
        if not kept[i]:
            continue
        for r in e.r:
            if r in last and e.kind != "indirect":    # a computed jump is not a use: its target is not printed
                uses[last[r]] += 1
        for r in e.w:
            last[r] = i
    # 3. the statements
    E = {}                       # register -> (text, width) of what the kept code last put there; None: not known
    state = {"F": None, "temp": 0, "field": 0, "i": 0}
    lines = []

    def use(e, r, bits):
        if r == SP:
            return "sp", None
        cur = E.get(r)
        if cur:
            text, w = cur
            if w == 64 and bits == 32:
                return "(%s & 0xffffffff)" % text, None
            return text, None
        v = e.reads.get(r, 0) & ((1 << bits) - 1)
        return "#0x%x" % v, v

    def operand(e, opnd, bits):
        reg, _, suf = [x.strip() for x in opnd.partition(",")]
        if reg.startswith("#"):
            text, val = reg, int(reg[1:].split()[0], 0)
        elif reg in ("wzr", "xzr"):
            text, val = "#0x0", 0
        else:
            r = reg_of(reg)
            text, val = use(e, r, 32 if reg[:1] == "w" else 64) if r is not None else (reg, None)
        if not suf:
            return text, val
        t = suf.split()
        k = int(t[1].strip("#"), 0) if len(t) > 1 and t[1].startswith("#") else None
        if t[0] in ("lsl", "lsr", "asr", "ror"):
            sym = {"lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}[t[0]]
            inner = "(%s %s %s)" % (text, sym, t[1])
        elif t[0][:2] == "ux":
            width = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
            inner = "(%s & 0x%x)" % (text, (1 << width) - 1) if width < 64 else text
            if len(t) > 1:
                inner = "(%s << %s)" % (inner, t[1])
            if val is not None:
                val &= (1 << width) - 1
                if len(t) > 1:
                    val <<= int(t[1].strip("#"), 0)
        else:
            width = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
            inner = "sext%d(%s)" % (width, text)
            val = sext(val, width) & 0xffffffffffffffff if val is not None else None
        return inner, val

    def define(e, r, text, val, width):
        if uses.get(state["i"], 0) == 0:            # read by nothing but a computed jump, or by nothing
            E[r] = None
            stat["definitions without a reader (not printed)"] += 1
            return
        if val is not None:
            E[r] = ("#0x%x" % (val & ((1 << width) - 1)), width)
        elif uses.get(state["i"], 0) <= 1 and len(text) <= 110:
            E[r] = (text, width)
        else:
            state["temp"] += 1
            name = "t%d" % state["temp"]
            lines.append("   %s = %s   // = %#x" % (name, text, e.writes.get(r, 0) & ((1 << width) - 1)))
            E[r] = (name, width)

    def place(e, ev):
        off = ev[1] - e.sp
        if abs(off) < 0x10000:
            return "sp%+#x" % off
        return "E+%#x" % (ev[1] - base) if base <= ev[1] < base + 0x8000000 else "%#x" % ev[1]

    def statement(i, tail):
        e = T[i]
        state["i"] = i
        o = ops_of(e.text)
        if e.kind in ("load", "store"):
            datas = [x for x in o if REG.match(x) and "[" not in x]
            evs = [ev for ev in e.mem if ev[0] != "F"]
            for d, ev in zip(datas, evs):
                r = reg_of(d)
                cell = "%s[%s]" % (NAME[ev[2]], place(e, ev))
                if e.kind == "load":
                    text = "sext(%s)" % cell if e.m in ("ldrsw", "ldrsh", "ldursw", "ldursh") else cell
                    define(e, r, text, None, 32 if d[:1] == "w" else 64)
                else:
                    src, _ = use(e, r, 32 if d[:1] == "w" else 64)
                    if ev[2] < 8 and not src.startswith("#"):
                        src = "(%s & 0x%x)" % (src, (1 << (8 * ev[2])) - 1)
                    lines.append("   %s = %s   // = %#x%s" % (cell, src, ev[3], tail))
                    stat["stores"] += 1
            for r in e.w:
                if r not in [reg_of(d) for d in datas]:
                    E[r] = None
            if e.kind == "load":
                stat["loads"] += 1
            return
        if e.kind == "indirect":
            if e.m == "blr":
                lines.append("   call %s%s" % (use(e, next(iter(e.r)), 64)[0], tail))
                for r in list(range(0, 18)) + [30]:
                    E[r] = None
                state["F"] = None
            else:
                stat["computed jumps (not printed)"] += 1
            return
        if e.m in ("paciasp", "autiasp", "pacibsp", "autibsp", "retaa", "retab"):
            E[30] = None
            return
        if e.kind == "branch" or not o or not REG.match(o[0]):
            if e.kind != "branch":
                stat["without a register destination (%s)" % e.m] += 1
            return
        if e.m == "bl":
            lines.append("   %s%s" % ("call E+%#x" % e.target if e.inside else "call out of the engine", tail))
            for r in (list(range(0, 18)) + [30] if not e.inside else [30]):
                E[r] = None
            if not e.inside:
                state["F"] = None
            return
        bits = 32 if o[0][:1] == "w" else 64
        m = e.m
        r = reg_of(o[0])
        mask = (1 << bits) - 1
        if m in FLAGSET:
            srcs = o[:2] if m in ("cmp", "cmn", "tst") else o[1:3]
            a, b = operand(e, srcs[0], bits), operand(e, srcs[1], bits)
            if a[1] is not None and b[1] is not None:
                state["F"] = (m, "#0x%x" % a[1], "#0x%x" % b[1])
            else:
                state["F"] = (m, a[0], b[0])
            if m in ("cmp", "cmn", "tst"):
                lines.append("   flags: %s %s %s%s" % (state["F"][1], {"cmp": "versus", "cmn": "versus -", "tst": "&"}[m], state["F"][2], tail))
                stat["comparisons"] += 1
                return
        if m in CONDSEL:
            if state["F"] is None:
                text, val = "select(%s: flags not known)" % e.text, None
                stat["selects with flags not known"] += 1
            else:
                kind, a, b = state["F"]
                cond = cond_text(o[-1], kind, a, b)
                s1 = operand(e, o[1], bits) if len(o) > 1 else ("#0x0", 0)
                s2 = operand(e, o[2], bits) if len(o) > 2 else ("#0x0", 0)
                text, val = {"csel": "(%s) ? %s : %s" % (cond, s1[0], s2[0]),
                             "csinc": "(%s) ? %s : %s + 1" % (cond, s1[0], s2[0]),
                             "csinv": "(%s) ? %s : ~(%s)" % (cond, s1[0], s2[0]),
                             "csneg": "(%s) ? %s : -(%s)" % (cond, s1[0], s2[0]),
                             "cset": "(%s) ? 1 : 0" % cond, "csetm": "(%s) ? -1 : 0" % cond,
                             "cinc": "(%s) ? %s : %s + 1" % (cond, s1[0], s1[0]),
                             "cinv": "(%s) ? %s : ~(%s)" % (cond, s1[0], s1[0]),
                             "cneg": "(%s) ? %s : -(%s)" % (cond, s1[0], s1[0])}[m], None
                try:
                    v, _ = compute(m, o, lambda rr: e.reads.get(rr, 0), FL[i], bits)
                    val = v
                except Exception:
                    val = None
            define(e, r, text, val, bits)
            stat["selects"] += 1
            return
        s1 = operand(e, o[1], bits) if len(o) > 1 else ("#0x0", 0)
        s2 = operand(e, o[2], bits) if len(o) > 2 else ("#0x0", 0)
        sym = {"add": "+", "sub": "-", "and": "&", "orr": "|", "eor": "^", "mul": "*", "adds": "+", "subs": "-", "ands": "&",
               "lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}
        neg = {"bic": "& ~", "orn": "| ~", "eon": "^ ~", "bics": "& ~"}
        if m in sym or m in neg or m in ("adc", "sbc", "adcs", "sbcs"):
            if m in sym:
                text = "(%s %s %s)" % (s1[0], sym[m], s2[0])
            elif m in neg:
                text = "(%s %s %s)" % (s1[0], neg[m], "(%s)" % s2[0])
            else:
                text = "(%s %s %s %s)" % (s1[0], "+" if m[0] == "a" else "-", s2[0], "+ carry" if m[0] == "a" else "- borrow")
        elif m == "mov":
            text = s1[0]
        elif m == "mvn":
            text = "~(%s)" % s1[0]
        elif m == "neg":
            text = "-(%s)" % s1[0]
        elif m in UN:
            x = s1[0]
            text = "(%s & 0xff)" % x if m == "uxtb" else "(%s & 0xffff)" % x if m == "uxth" else "%s(%s)" % (UN[m], x)
        elif m == "bfi":
            text = "bfi(%s, %s, %s, %s)" % (use(e, r, bits)[0], s1[0], o[2], o[3])
        elif m in ("ubfx", "sbfx", "ubfiz", "sbfiz"):
            text = "%s(%s, %s, %s)" % (m, s1[0], o[2], o[3])
        else:
            text = e.text
            stat["not modelled (%s)" % m] += 1
        if m in FLAGSET:
            state["F"] = (m, s1[0], s2[0])
        val = (e.writes.get(r) or 0) & mask if (s1[1] is not None and (s2[1] is not None or len(o) <= 2) and m not in CONDSEL) else None
        define(e, r, text, val, bits)
        stat["computations"] += 1

    marks, blocks = blocks_of(T, kept)
    for i in range(marks[0]):
        if kept[i]:
            statement(i, "   // before the first field")
    for number, start, end, fr, dec, fold, rest in blocks:
        decoded = K.get(number, (None,))[0]
        E[fr] = (("#0x%x" % decoded), 32 if ops_of(T[start].text)[0][:1] == "w" else 64) if decoded is not None else None
        tail = "   // field %d" % number
        last = start
        for j in rest:
            for k in range(last + 1, j):             # a dropped instruction that sets the flags breaks the chain
                if T[k].m in FLAGSET or T[k].m == "msr":
                    state["F"] = None
            last = j
            statement(j, tail)
    for line in lines:
        out.write(line + "\n")
    out.write("\n# lift: %d lines; %s\n# not modelled in the whole trace: %s\n" % (
        len(lines), ", ".join("%s %d" % kv for kv in sorted(stat.items())),
        ", ".join("%s %d" % kv for kv in unmodelled.most_common(14)) or "none"))
    for x in bad:
        out.write("# mismatch: %s\n" % x)
    return len(lines)


# ---------------------------------------------------------------- three-address code for the decompiler

def sfx_value(v, suf, bits):
    """a constant operand with its shift or extend"""
    mask = (1 << bits) - 1
    v &= mask
    t = suf.split()
    k = int(t[1].strip("#"), 0) if len(t) > 1 else 0
    if t[0] in ("uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"):
        w = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
        v = (sext(v, w) if t[0][0] == "s" else v & ((1 << w) - 1)) & 0xffffffffffffffff
        if len(t) > 1:
            v <<= int(t[1].strip("#"), 0)
        return v & 0xffffffffffffffff
    if t[0] == "lsl":
        return (v << (k % bits)) & mask
    if t[0] == "lsr":
        return v >> (k % bits)
    if t[0] == "asr":
        return (sext(v, bits) >> (k % bits)) & mask
    if t[0] == "ror":
        k %= bits
        return ((v >> k) | (v << (bits - k))) & mask if k else v
    if t[0] == "mul":
        return (v * int(t[1].strip("#"), 0)) & mask
    raise ValueError("shift %s" % suf)


IRTRACE = []                      # (index in the IR, index in the trace) of every statement


def vname(opnd):
    """the name of a vector register without its arrangement: q0.16b, v0.2d and q0 are one register"""
    n = opnd.split(".")[0]
    return ("v" + n[1:]) if n[:1] == "q" else n


def build_ir(T, kept, K, base):
    """the reduced path as three-address code (the input of decomp.py): every value the kept code
    computes is a statement; values that carry no data are constants"""
    marks, blocks = blocks_of(T, kept)
    ir = []
    IRTRACE[:] = []
    defined = {}                  # register -> width while its current definition is kept code
    fresh = [1000]
    last_flags = [None]
    stat = collections.Counter()

    def operand(e, opnd, want):
        """('c', value) or ('r', register); a shifted or extended register operand becomes a statement of its own"""
        reg, _, suf = [x.strip() for x in opnd.partition(",")]
        bits = 32 if reg[:1] == "w" else 64
        val = None
        if reg in ("wzr", "xzr"):
            val = 0
        elif reg == "sp":
            val = e.reads.get(SP, 0)
        elif reg.startswith("#"):
            val = int(reg[1:].split()[0], 0)
        else:
            r = reg_of(reg)
            if r is None:
                raise ValueError("operand %s" % opnd)
            if r not in defined:
                val = e.reads.get(r, 0)
        if val is not None:
            if suf:
                val = sfx_value(val, suf, bits)
            return ("c", val & ((1 << want) - 1))
        if not suf:
            return ("r", r)
        fresh[0] += 1
        ir.append(("sfx", fresh[0], ("r", r), suf, bits))
        return ("r", fresh[0])

    def place(e, ev):
        off = ev[1] - e.sp
        if abs(off) < 0x10000:
            return ("sp", off)
        if base <= ev[1] < base + 0x8000000:
            return ("E", ev[1] - base)
        return ("abs", ev[1])

    vsrc = {}                   # vector register -> (place, size) of what was loaded into it, or "zero"

    def statement(i, field):
        e = T[i]
        o = ops_of(e.text)
        IRTRACE.append((len(ir), i))
        if e.kind in ("load", "store") and o and o[0][:1] in "qvdsbh" and any(x[0] != "F" for x in e.mem):
            evs = [x for x in e.mem if x[0] != "F"]
            ev, total = evs[0], sum(x[2] for x in evs)       # unicorn reports a 16-byte access as two of 8
            v = vname(o[0])
            if e.kind == "load":
                vsrc[v] = (place(e, ev), total)
            elif vsrc.get(v) == "zero":
                ir.append(("store", total, place(e, ev), ("c", 0), ev[3], field, i))
            elif v in vsrc and vsrc[v][1] == total:
                ir.append(("copy", place(e, ev), vsrc[v][0], total, field))
            else:
                ir.append(("store", total, place(e, ev), ("c", ev[3]), ev[3], field, i))
                stat["vector stores of an unknown value (taken from the trace)"] += 1
            return
        if e.m in ("movi", "movz", "mov") and o and o[0][:1] in "qv":
            vsrc[vname(o[0])] = "zero"
            return
        if e.kind in ("load", "store"):
            datas = [x for x in o if REG.match(x) and "[" not in x]
            evs = [ev for ev in e.mem if ev[0] != "F"]
            for d, ev in zip(datas, evs):
                r = reg_of(d)
                width = 32 if d[:1] == "w" else 64
                if e.kind == "load":
                    ir.append(("load", r, ev[2], place(e, ev), ev[3], e.m in ("ldrsw", "ldrsh", "ldursw", "ldursh", "ldrsb", "ldursb"), width, field))
                    defined[r] = width
                else:
                    ir.append(("store", ev[2], place(e, ev), operand(e, d, 64), ev[3], field, i))
            for r in e.w:
                if r not in [reg_of(d) for d in datas]:
                    defined.pop(r, None)
            return
        if e.kind == "indirect":
            if e.m == "blr":
                ir.append(("callout", operand(e, e.text.split(None, 1)[1].strip(), 64), field))
                for r in list(range(0, 18)) + [30]:
                    defined.pop(r, None)
                last_flags[0] = None
            return
        if e.kind == "branch":
            return
        if e.m in ("paciasp", "autiasp", "pacibsp", "autibsp"):
            defined.pop(30, None)
            return
        if e.m == "bl":
            if e.inside:
                ir.append(("call", e.target, field))
                defined.pop(30, None)
            else:
                ir.append(("callout", None, field))
                for r in list(range(0, 18)) + [30]:
                    defined.pop(r, None)
                last_flags[0] = None
            return
        if not o or not REG.match(o[0]):
            return
        m = e.m
        r = reg_of(o[0])
        bits = 32 if o[0][:1] == "w" else 64
        val = e.writes.get(r, 0) & ((1 << bits) - 1)
        if m in FLAGSET:
            srcs = o[:2] if m in ("cmp", "cmn", "tst") else o[1:3]
            a, b = operand(e, srcs[0], bits), operand(e, srcs[1], bits)
            dst = None if m in ("cmp", "cmn", "tst") else r
            prev = last_flags[0]
            last_flags[0] = len(ir)
            ir.append(("flags", dst, m, a, b, bits, e.writes.get(NZCV, 0), val if dst is not None else None, prev, field))
            if dst is not None:
                defined[dst] = bits
            return
        if m in CONDSEL:
            s1 = operand(e, o[1], bits) if len(o) >= 3 else ("c", 0)        # o = dest, x, y, condition (cinc: dest, x, condition)
            s2 = operand(e, o[2], bits) if len(o) >= 4 else s1
            ir.append(("sel", r, m, s1, s2, o[-1], last_flags[0], bits, val, field))
            defined[r] = bits
            return
        a = operand(e, o[1], bits) if len(o) > 1 else ("c", 0)
        b = operand(e, o[2], bits) if len(o) > 2 else ("c", 0)
        if m == "mov":
            if a[0] == "c":
                defined.pop(r, None)                      # a constant: nothing to compute
                stat["moves of a constant"] += 1
                e.reads[r] = a[1]                          # (the recorder's value: the same number)
            else:
                ir.append(("mov", r, a, bits, val, field))
                defined[r] = bits
            return
        sym = {"add": "+", "sub": "-", "and": "&", "orr": "|", "eor": "^", "mul": "*", "lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror",
               "adcs": "adc", "sbcs": "sbc", "adc": "adc", "sbc": "sbc"}
        neg = {"bic": "&~", "orn": "|~", "eon": "^~", "bics": "&~"}
        un = {"mvn": "~", "neg": "-", "uxtb": "uxt8", "uxth": "uxt16", "sxtb": "sext8", "sxth": "sext16", "sxtw": "sext32",
              "rev": "bswap32", "rev16": "bswap16", "rev32": "rev32", "rbit": "rbit", "clz": "clz"}
        if m in sym:
            fl = last_flags[0] if m in ("adc", "sbc", "adcs", "sbcs") else None
            if m in ("adcs", "sbcs"):
                last_flags[0] = len(ir)
            ir.append(("bin", r, sym[m], a, b, bits, val, fl, field))
        elif m in neg:
            ir.append(("bin", r, neg[m], a, b, bits, val, None, field))
        elif m in un:
            ir.append(("un", r, un[m], a, bits, val, field))
        elif m == "bfi":
            ir.append(("bfi", r, ("r", r), a, int(o[2].strip("#"), 0), int(o[3].strip("#"), 0), bits, val, field))
        elif m in ("ubfx", "sbfx", "ubfiz", "sbfiz"):
            ir.append(("bits", r, m, a, int(o[2].strip("#"), 0), int(o[3].strip("#"), 0), bits, val, field))
        else:
            ir.append(("other", e.text, r, val, field))
            stat["not modelled (%s)" % m] += 1
        defined[r] = bits

    for i in range(marks[0]):
        if kept[i]:
            statement(i, 0)
        else:
            for r in T[i].w:
                defined.pop(r, None)
    for number, start, end, fr, dec, fold, rest in blocks:
        decoded = K.get(number, (None,))[0]
        o = ops_of(T[start].text)
        if decoded is not None:
            ir.append(("field", fr, decoded, 32 if o[0][:1] == "w" else 64, number))
            defined[fr] = 32 if o[0][:1] == "w" else 64
        else:
            defined.pop(fr, None)
        skip = dec | ({fold} if fold is not None else set())
        for k in range(start + 1, end):                # everything that is not a statement of the block drops
            if k in skip or not kept[k]:               # the definitions it invalidated (the decode and the fold too)
                ek = T[k]
                ok_ = ops_of(ek.text)
                if ek.kind == "load" and ok_ and ok_[0][:1] in "qvdsbh" and any(x[0] != "F" for x in ek.mem):
                    evk = [x for x in ek.mem if x[0] != "F"]
                    vsrc[vname(ok_[0])] = (place(ek, evk[0]), sum(x[2] for x in evk))
                elif ek.m == "movi" and ok_ and ok_[0][:1] in "qv":
                    vsrc[vname(ok_[0])] = "zero"
                if T[k].m in FLAGSET or T[k].m == "msr":
                    last_flags[0] = None
                for r in T[k].w:
                    defined.pop(r, None)
            else:
                statement(k, number)
    return ir, stat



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
    if "--lift" in args:
        lout = open(args[args.index("--lift") + 1], "w")
        nl = lift(T, kept, vals, K, base, lout)
        lout.close()
        print("lifted: %d lines" % nl)
    if "--decomp" in args or "--ir" in args:
        ir, istat = build_ir(T, kept, K, base)
        if "--ir" in args:
            iout = open(args[args.index("--ir") + 1], "w")
            for st in ir:
                iout.write(repr(st) + "\n")
            iout.close()
        if "--decomp" in args:
            import decomp
            dout = open(args[args.index("--decomp") + 1], "w")
            decomp.run(ir, dout, base)
            dout.close()
        print("ir: %d statements; %s" % (len(ir), ", ".join("%s %d" % kv for kv in sorted(istat.items())) or "all modelled"))
    if "--program" in args:
        pout = open(args[args.index("--program") + 1], "w")
        nb = program(T, kept, vals, K, base, pout)
        pout.close()
        if out is not sys.stdout:
            print("program view: %d fields" % nb)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
