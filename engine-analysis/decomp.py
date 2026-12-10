#!/usr/bin/env python3
"""Decompiler for the IR that lively.py builds (lively.py --decomp FILE).

The IR is three-address code over the physical registers and the cells of the frame. This turns it
into something to read:

  * every definition gets its own name (single assignment);
  * a load is replaced by the value of the store that last wrote those bytes when that is known,
    byte for byte; every other load is a read of a cell and keeps its name (M64[sp+0x30], M32[E+0x243f568]);
  * definitions nothing live reads disappear, again and again (the arithmetic that only computes an
    address, the moves through the working registers, stores nothing reads back);
  * constants are folded, negations are pushed inward, the identities of & | ^ are applied, so that
    chains of "not (a and b)" gates become ordinary expressions;
  * every statement that is left is computed again from the values the trace recorded for its operands
    and compared with its recorded result.

What comes out is the path as assignments to the cells of the frame, with the value each one had in
the trace and the number of the field whose piece of code wrote it.

Node layout (k, a, b, c, d, w):
  c    value, width                         mem    size, space, address, signed
  v    definition index                     sfx    suffix, operand, bits
  bin  symbol, left, right, flags, width    un     symbol, operand, width
  bfi  old, source, lsb, field width, width bits   kind, source, lsb, width, width
  sel  kind, x, y, cond, width              cond   flags statement, left, right, condition
  fl   flags statement, width               ret    register
"""
import collections
import sys

sys.setrecursionlimit(200000)
M = {8: (1 << 64) - 1, 4: (1 << 32) - 1, 2: (1 << 16) - 1, 1: (1 << 8) - 1}      # by size in bytes ...
M.update({64: M[8], 32: M[4], 16: M[2]})                                           # ... and by width in bits
SB = {16: (1 << 128) - 1, 8: M[8], 4: M[4], 2: M[2], 1: M[1]}                        # by size in bytes
NAME = {16: "M128", 8: "M64", 4: "M32", 2: "M16", 1: "M8"}
INV = {"eq": "ne", "ne": "eq", "cs": "cc", "hs": "lo", "cc": "cs", "lo": "hs", "mi": "pl", "pl": "mi", "vs": "vc",
       "vc": "vs", "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge", "gt": "le", "le": "gt"}


def sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def cond_hold(cc, F):
    n, z, c, v = F
    return {"eq": z == 1, "ne": z == 0, "cs": c == 1, "hs": c == 1, "cc": c == 0, "lo": c == 0, "mi": n == 1, "pl": n == 0,
            "vs": v == 1, "vc": v == 0, "hi": c == 1 and z == 0, "ls": c == 0 or z == 1, "ge": n == v, "lt": n != v,
            "gt": z == 0 and n == v, "le": z == 1 or n != v, "al": True}[cc]


def nzcv_tuple(x):
    return ((x >> 31) & 1, (x >> 30) & 1, (x >> 29) & 1, (x >> 28) & 1)


class Node(object):
    __slots__ = ("k", "a", "b", "c", "d", "w")

    def __init__(self, k, a=None, b=None, c=None, d=None, w=64):
        self.k, self.a, self.b, self.c, self.d, self.w = k, a, b, c, d, w

    def key(self):
        return (self.k, self.a, self.b, self.c, self.d, self.w)


def C(v, w=None):
    v &= M[8]
    return Node("c", v, w=w or (64 if (v >> 32) or w == 64 else 32))


class Def(object):
    __slots__ = ("node", "value", "field", "si", "width", "alias", "inline", "live")


def sfx_eval(text, x, bits):
    t = text.split()
    k = int(t[1].strip("#"), 0) if len(t) > 1 and t[1].startswith("#") else 0
    x &= M[8]
    if t[0] in ("uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"):
        wd = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
        v = (sext(x, wd) if t[0][0] == "s" else x & M[wd]) & M[8]
        return (v << int(t[1].strip("#"), 0)) & M[8] if len(t) > 1 else v
    x &= M[bits]
    if t[0] == "lsl":
        return (x << (k % bits)) & M[bits]
    if t[0] == "lsr":
        return x >> (k % bits)
    if t[0] == "asr":
        return (sext(x, bits) >> (k % bits)) & M[bits]
    if t[0] == "ror":
        k %= bits
        return (((x >> k) | (x << (bits - k))) & M[bits]) if k else x
    raise ValueError(text)


def bin_eval(sym, x, y, w, carry=0):
    mask = M[w]
    if w == 32:
        x &= mask
        y &= mask
    if sym == "+":
        r = x + y
    elif sym == "-":
        r = x - y
    elif sym == "&":
        r = x & y
    elif sym == "|":
        r = x | y
    elif sym == "^":
        r = x ^ y
    elif sym == "&~":
        r = x & ~y
    elif sym == "|~":
        r = x | ~y
    elif sym == "^~":
        r = x ^ ~y
    elif sym == "*":
        r = sext(x, w) * sext(y, w)
    elif sym == "<<":
        r = sext(x, w) << (y % w)
    elif sym == ">>":
        r = x >> (y % w)
    elif sym == ">>s":
        r = sext(x, w) >> (y % w)
    elif sym == "ror":
        k = y % w
        r = ((x >> k) | (x << (w - k))) if k else x
    elif sym == "adc":
        r = x + y + carry
    elif sym == "sbc":
        r = x - y - (1 - carry)
    else:
        raise ValueError(sym)
    return r & mask


def un_eval(sym, x, w):
    mask = M[w]
    if w == 32:
        x &= mask
    if sym == "~":
        return ~x & mask
    if sym == "-":
        return -x & mask
    if sym[:4] == "sext":
        return sext(x, int(sym[4:])) & M[8]
    if sym[:3] == "uxt":
        return x & M[int(sym[3:])]
    if sym == "bswap32":
        return int.from_bytes(x.to_bytes(4, "little"), "big")
    if sym == "bswap16":
        return int.from_bytes((x & M[2]).to_bytes(2, "little"), "big")
    if sym == "rev32":
        b = (x & M[8]).to_bytes(8, "little")
        return int.from_bytes(b[4:] + b[:4], "little")
    if sym == "rbit":
        return int(format(x & mask, "0%db" % w)[::-1], 2)
    if sym == "clz":
        return w if (x & mask) == 0 else w - (x & mask).bit_length()
    raise ValueError(sym)


def sel_operands(kind, x, y, width):
    """a select as 'condition ? X : Y'"""
    mask = M[width]
    if kind == "csel":
        return x, y
    if kind == "csinc":
        return x, (y + 1) & mask
    if kind == "csinv":
        return x, ~y & mask
    if kind == "csneg":
        return x, -y & mask
    if kind == "cset":
        return 1, 0
    if kind == "csetm":
        return mask, 0
    if kind == "cinc":
        return (y + 1) & mask, y
    if kind == "cinv":
        return ~y & mask, y
    return -y & mask, y


DEBUG = {}


def run(ir, out, base=0):
    stat = collections.Counter()
    bad = []
    defs = []
    stmts = []
    cur = {}
    writer = {}
    fwd = {}
    last_flags = None
    memval = {}
    contributors = {}
    copyref = {}                 # byte of a copied block -> the byte it came from

    def through_copies(addr, size):
        """the address a load of `size` bytes at `addr` really reads, once the copies are followed"""
        seen = 0
        while seen < 16:
            ws = {writer.get(x) for x in range(addr, addr + size)}
            ws.discard(None)
            if len(ws) != 1:
                return addr, None
            widx = next(iter(ws))
            if stmts[widx][0] != "copy":
                return addr, widx
            src = copyref.get(addr)
            if src is None or any(copyref.get(addr + k) != src + k for k in range(size)):
                return addr, widx
            addr = src
            seen += 1
        return addr, None

    def node_of(op):
        if op is None:
            return C(0)
        if op[0] == "c":
            return C(op[1])
        di = cur.get(op[1])
        if di is None:
            stat["reads without a definition (0 taken)"] += 1
            return C(0)
        return Node("v", di, w=defs[di].width)

    def define(reg, node, value, field, width):
        d = Def()
        while node.k == "v" and defs[node.a].si < 0:      # a rename of a constant is that constant
            node = defs[node.a].node
        d.node, d.value, d.field, d.width, d.alias, d.inline, d.live = node, value, field, width, None, False, False
        d.si = -1 if node.k == "c" else len(stmts)
        defs.append(d)
        if d.si >= 0:
            stmts.append(("def", len(defs) - 1))
        cur[reg] = len(defs) - 1
        return len(defs) - 1

    def flags_node(idx, kind, a, b, width, nzcv, value, prev, field):
        carry = 0
        if kind in ("adcs", "sbcs"):
            carry = (stmts[prev][6] >> 29) & 1 if prev is not None else 0
        if a.k == "c" and b.k == "c" and (kind not in ("adcs", "sbcs") or prev is not None):
            n = C(bin_eval({"adds": "+", "subs": "-", "ands": "&", "bics": "&~", "adcs": "adc", "sbcs": "sbc"}[kind], a.a, b.a, width, carry), width)
            stat["folded"] += 1
            if value is not None and n.a != value:
                stat["FOLDED DIFFERENTLY FROM THE TRACE"] += 1
                if len(bad) < 5:
                    bad.append("flags %s %x %x width %d -> %x, trace %x" % (kind, a.a, b.a, width, n.a, value))
            return n
        return Node("fl", idx, w=width)

    flmap = {}                    # index of a flags statement in the IR -> its index in stmts
    for iidx, st in enumerate(ir):
        k = st[0]
        if k == "field":
            define(st[1], C(st[2], st[3]), st[2], st[4], st[3])
        elif k == "sfx":
            x = node_of(st[2])
            n = C(sfx_eval(st[3], x.a, st[4])) if x.k == "c" else Node("sfx", st[3], x, w=64)
            define(st[1], n, None, None, 64)
        elif k == "mov":
            n = node_of(st[2])
            define(st[1], n, st[4], st[5], st[3])
        elif k == "bin":
            a, b = node_of(st[3]), node_of(st[4])
            carry = (stmts[flmap[st[7]]][6] >> 29) & 1 if st[7] is not None and st[7] in flmap else 0
            if a.k == "c" and b.k == "c" and (st[2] not in ("adc", "sbc") or (st[7] is not None and st[7] in flmap)):
                n = C(bin_eval(st[2], a.a, b.a, st[5], carry), st[5])
                stat["folded"] += 1
                if n.a != st[6]:
                    stat["FOLDED DIFFERENTLY FROM THE TRACE"] += 1
                    if len(bad) < 5:
                        bad.append("%s %x %x -> %x, trace %x" % (st[2], a.a, b.a, n.a, st[6]))
            else:
                n = Node("bin", st[2], a, b, st[7], st[5])
            define(st[1], n, st[6], st[8], st[5])
        elif k == "un":
            a = node_of(st[3])
            if a.k == "c":
                n = C(un_eval(st[2], a.a, st[4]), st[4])
                stat["folded"] += 1
                if n.a != st[5]:
                    stat["FOLDED DIFFERENTLY FROM THE TRACE"] += 1
            else:
                n = Node("un", st[2], a, w=st[4])
            define(st[1], n, st[5], st[6], st[4])
        elif k == "bfi":
            d, a = node_of(st[2]), node_of(st[3])
            if d.k == "c" and a.k == "c":
                n = C(((d.a & ~(((1 << st[5]) - 1) << st[4])) | ((a.a & ((1 << st[5]) - 1)) << st[4])) & M[st[6]], st[6])
                stat["folded"] += 1
                if n.a != st[7]:
                    stat["FOLDED DIFFERENTLY FROM THE TRACE"] += 1
            else:
                n = Node("bfi", d, a, st[4], st[5], st[6])
            define(st[1], n, st[7], st[8], st[6])
        elif k == "bits":
            a = node_of(st[3])
            lsb, wd, bits = st[4], st[5], st[6]
            if a.k == "c":
                if st[2] in ("ubfiz", "sbfiz"):
                    v = ((a.a & ((1 << wd) - 1)) << lsb) & M[bits]
                else:
                    x = (a.a >> lsb) & ((1 << wd) - 1)
                    v = (sext(x, wd) if st[2][0] == "s" else x) & M[bits]
                n = C(v, bits)
                stat["folded"] += 1
                if n.a != st[7]:
                    stat["FOLDED DIFFERENTLY FROM THE TRACE"] += 1
            else:
                n = Node("bits", st[2], a, lsb, wd, bits)
            define(st[1], n, st[7], st[8], bits)
        elif k == "flags":
            a, b = node_of(st[3]), node_of(st[4])
            idx = len(stmts)
            stmts.append(("flags", st[1], st[2], a, b, st[5], st[6], st[7], st[8], st[9]))
            last_flags = idx
            flmap[iidx] = idx
            if st[1] is not None:
                define(st[1], flags_node(idx, st[2], a, b, st[5], st[6], st[7], st[8], st[9]), st[7], st[9], st[5])
        elif k == "sel":
            a, b = node_of(st[3]), node_of(st[4])
            f = stmts[flmap[st[6]]] if st[6] is not None and st[6] in flmap else None
            if f is None:
                n = Node("sel", st[2], a, b, None, st[7])
                stat["selects whose flags are not known"] += 1
            else:
                cc = INV[st[5]] if st[2] in ("cinc", "cinv", "cneg") else st[5]
                kind = st[2]
                n = Node("sel", kind, a, b, Node("cond", flmap[st[6]], f[3], f[4], cc), st[7])
                if a.k == "c" and b.k == "c":
                    hold = cond_hold(cc, nzcv_tuple(f[6]))
                    x, y = sel_operands(kind, a.a, b.a, st[7])
                    n2 = C(x if hold else y, st[7])
                    stat["folded"] += 1
                    if n2.a != st[7]:
                        stat["FOLDED DIFFERENTLY FROM THE TRACE"] += 1
                    n = n2
            define(st[1], n, st[8], st[9], st[7])
        elif k == "load":
            size, space, addr, value, signed, width, field = st[2], st[3][0], st[3][1], st[4], st[5], st[6], st[7]
            n = None
            if space == "sp" and not signed:
                addr, widx = through_copies(addr, size)
                if widx is not None:
                    s = stmts[widx]
                    if s[0] == "store" and s[2] == space and s[1] == size and s[3] == addr:
                        n, di = s[4], len(defs)
                        fwd[di] = (widx, None)
                        stat["loads replaced by the value stored there"] += 1
                    elif s[0] == "store" and s[2] == space and s[1] > size and s[3] <= addr and addr + size <= s[3] + s[1]:
                        n = Node("bin", "&", Node("bin", ">>", s[4], C((addr - s[3]) * 8, 32), None, 64), C(M[size]), None, 64)
                        fwd[len(defs)] = (widx, None)
                        stat["loads taken out of a wider cell"] += 1
                elif widx is not None and stmts[widx][0] == "copy":
                    fwd[len(defs)] = (widx, None)       # a copy that leads to bytes no statement wrote
            if n is None:
                n = Node("mem", size, space, addr, signed)
                memval[id(n)] = value
                stat["reads of a cell"] += 1
                if space == "sp":
                    contributors[len(stmts)] = {writer.get(x) for x in range(addr, addr + size)} - {None}
            define(st[1], n, value, field, width)
        elif k == "store":
            n = node_of(st[3])
            stmts.append(("store", st[1], st[2][0], st[2][1], n, st[4], st[5]))
            if st[2][0] == "sp":
                for x in range(st[2][1], st[2][1] + st[1]):
                    writer[x] = len(stmts) - 1
        elif k == "copy":
            (spc, a), (spc2, b), size = st[1], st[2], st[3]
            stmts.append(("copy", st[1], st[2], size, st[4]))
            if spc == "sp" and spc2 == "sp":
                for x in range(size):
                    copyref[a + x] = b + x
                    writer[a + x] = len(stmts) - 1
            else:
                writer.clear()
                stat["copies outside the frame"] += 1
        elif k in ("call", "callout"):
            stmts.append((k, st[1], st[2]))
            if k == "callout":
                for r in range(0, 18):
                    if r in cur:
                        define(r, Node("ret", r), None, None, 64)
                last_flags = None
                writer.clear()                 # memory may have changed
        elif k == "other":
            stmts.append(("other", st[1], None))
        else:
            raise ValueError(k)
    # flags statements that nothing reads are not needed either: a select refers to them by index
    # ------------------------------------------------------------------ what is live
    ns = len(stmts)
    refs = collections.defaultdict(set)

    def walk(si, node):
        k = node.k
        if k == "v":
            if defs[node.a].si >= 0:
                refs[si].add(defs[node.a].si)
        elif k == "bin":
            walk(si, node.b)
            walk(si, node.c)
            if node.d is not None and node.d in flmap:
                refs[si].add(flmap[node.d])            # the carry: the flags statement this one reads
        elif k in ("un", "sfx"):
            walk(si, node.b)
        elif k == "bfi":
            walk(si, node.a)
            walk(si, node.b)
        elif k == "bits":
            walk(si, node.b)
        elif k == "sel":
            walk(si, node.b)
            walk(si, node.c)
            if node.d is not None:
                refs[si].add(node.d.a)
        elif k == "fl":
            refs[si].add(node.a)

    for si, s in enumerate(stmts):
        if s[0] == "def":
            walk(si, defs[s[1]].node)
        elif s[0] == "store":
            walk(si, s[4])
        elif s[0] == "flags":
            walk(si, s[3])
            walk(si, s[4])
    for di, (widx, _) in fwd.items():
        if defs[di].si >= 0:
            refs[defs[di].si].add(widx)
    for si in contributors:                     # a load that could not be forwarded depends on the stores of its bytes
        for widx in contributors[si]:
            refs[si].add(widx)
    effect = bytearray(ns)
    for si, s in enumerate(stmts):
        if s[0] in ("call", "callout", "other"):
            effect[si] = 1
    for widx in set(writer.values()):
        effect[widx] = 1                     # the last writer of a byte: it may be read after the trace ends
    users = collections.defaultdict(set)
    for u, targets in refs.items():
        for t in targets:
            users[t].add(u)
    live = bytearray(ns)
    for si in range(ns - 1, -1, -1):         # live: an effect, or read by a later live statement
        if effect[si] or any(live[u] for u in users[si]):
            live[si] = 1
    for d in defs:
        d.live = d.si < 0 or bool(live[d.si])
    usecount = collections.Counter()
    for si in range(ns):
        if live[si]:
            for t in refs[si]:
                usecount[t] += 1
    stat["statements before"] = ns
    stat["statements left"] = sum(live)

    # ------------------------------------------------------------------ evaluation and simplification
    def flags_of(node):
        return stmts[node.a] if node.a is not None and node.a < ns else None

    def ev(node):
        k = node.k
        if k == "c":
            return node.a
        if k == "mem":
            v = memval.get(id(node))
            return (sext(v, 8 * node.a) & M[8]) if (v is not None and node.d) else v
        if k == "v":
            d = defs[node.a]
            return d.value if d.value is not None else ev(d.node)
        if k == "bin":
            x, y = ev(node.b), ev(node.c)
            if x is None or y is None:
                return None
            carry = (stmts[flmap[node.d]][6] >> 29) & 1 if node.d is not None and node.d in flmap else 0
            return bin_eval(node.a, x, y, node.w, carry)
        if k == "un":
            x = ev(node.b)
            return None if x is None else un_eval(node.a, x, node.w)
        if k == "sfx":
            x = ev(node.b)
            return None if x is None else sfx_eval(node.a, x, node.w)
        if k == "bfi":
            d, v = ev(node.a), ev(node.b)
            if d is None or v is None:
                return None
            return ((d & ~(((1 << node.d) - 1) << node.c)) | ((v & ((1 << node.d) - 1)) << node.c)) & M[node.w]
        if k == "bits":
            v = ev(node.b)
            if v is None:
                return None
            lsb, wd, bits = node.c, node.d, node.w
            if node.a in ("ubfiz", "sbfiz"):
                return ((v & ((1 << wd) - 1)) << lsb) & M[bits]
            x = (v >> lsb) & ((1 << wd) - 1)
            return (sext(x, wd) if node.a[0] == "s" else x) & M[bits]
        if k == "sel":
            f = stmts[node.d.a] if node.d is not None else None
            if f is None:
                return None
            x, y = ev(node.b), ev(node.c)
            if x is None or y is None:
                return None
            return sel_eval(node.a, x, y, node.d.d, f[2], f[6])
        if k == "cond":
            return None
        if k == "fl":
            return stmts[node.a][7]
        return None

    def sel_eval(kind, x, y, cc, fkind, nzcv):
        w = 64
        hold = cond_hold(cc, nzcv_tuple(nzcv))
        if kind == "csel":
            return x if hold else y
        if kind == "csinc":
            return (x if hold else y + 1) & M[8]
        if kind == "csinv":
            return (x if hold else ~y) & M[8]
        if kind == "csneg":
            return (x if hold else -y) & M[8]
        if kind == "cset":
            return 1 if hold else 0
        if kind == "csetm":
            return (M[8] if hold else 0)
        if kind == "cinc":
            return (y + 1 if hold else y) & M[8]
        if kind == "cinv":
            return (~y if hold else y) & M[8]
        return (-y if hold else y) & M[8]

    def width(node):
        k = node.k
        if k in ("c", "bin", "un", "sel", "fl", "bfi", "bits", "cond"):
            return node.w
        if k == "mem":
            return 64
        if k == "v":
            return defs[node.a].width
        return 64

    def N(node):
        return node

    checked = collections.Counter()
    for d in defs:
        if d.si >= 0 and live[d.si] and d.value is not None:
            v = ev(d.node)
            if v is None:
                stat["not re-evaluated (unknown operand)"] += 1
                continue
            if (v & M[d.width]) == d.value:
                checked["definitions re-evaluated like the trace"] += 1
            else:
                stat["DEFINITIONS RE-EVALUATED DIFFERENTLY"] += 1
                if len(bad) < 6:
                    ref = ""
                    if d.node.k == "v":
                        r = defs[d.node.a]
                        ref = " refers to def %d (value %s, width %s, node %s %s, field %s)" % (d.node.a, None if r.value is None else hex(r.value), r.width, r.node.k, r.node.a if r.node.k in ("c", "v", "fl") else "", r.field)
                    bad.append("def width %s value %s re-evaluated %s node %s%s field %s" % (d.width, hex(d.value), hex(v & M[8]), d.node.k, ref, d.field))
    for si in range(ns):
        if not live[si]:
            continue
        s = stmts[si]
        if s[0] == "store":
            v = ev(s[4])
            if v is None:
                stat["stores not re-evaluated"] += 1
            elif (v & SB[s[1]]) == (s[5] & SB[s[1]]):
                checked["stores re-evaluated like the trace"] += 1
            else:
                stat["STORES RE-EVALUATED DIFFERENTLY"] += 1
                if len(bad) < 8:
                    bad.append("store %x" % s[3])
    # ------------------------------------------------------------------ printing
    def fmt_const(v):
        v &= M[8]
        if v < 10:
            return str(v)
        if v >> 48 == 0xffff:
            return "-0x%x" % ((1 << 64) - v)
        return "0x%x" % v

    def memname(node):
        size, space, addr = node.a, node.b, node.c
        nm = NAME.get(size, "M%d" % (8 * size))
        if space == "sp":
            return "%s[sp%+#x]" % (nm, addr)
        if space == "E":
            return "%s[E+0x%x]" % (nm, addr)
        return "%s[0x%x]" % (nm, addr)

    for di, d in enumerate(defs):
        if d.si >= 0 and live[d.si]:
            d.inline = usecount[d.si] <= 1
            if not d.inline:
                d.alias = "t%d" % (di + 1)

    lines = []
    printed = set()

    def cut(x, w):
        return "(%s & 0xffffffff)" % R(x) if w == 32 and width(x) == 64 and x.k != "c" else R(x)

    def R(node):
        k = node.k
        if k == "c":
            return fmt_const(node.a)
        if k == "mem":
            return memname(node)
        if k == "v":
            d = defs[node.a]
            if d.si < 0:
                return fmt_const(d.node.a)
            if d.inline:
                return R(d.node)
            if node.a not in printed:
                printed.add(node.a)
                emit_def(node.a)
            return d.alias
        if k == "bin":
            sym = node.a
            if sym in ("adc", "sbc"):
                return "(%s %s %s %s)" % (cut(node.b, node.w), "+" if sym == "adc" else "-", cut(node.c, node.w), "+ carry" if sym == "adc" else "- borrow")
            if sym in ("&~", "|~", "^~"):
                return "(%s %s ~(%s))" % (cut(node.b, node.w), sym[0], cut(node.c, node.w))
            return "(%s %s %s)" % (cut(node.b, node.w), sym, cut(node.c, node.w))
        if k == "un":
            x = cut(node.b, node.w)
            return "~(%s)" % x if node.a == "~" else "-(%s)" % x if node.a == "-" else "%s(%s)" % (node.a, x)
        if k == "sfx":
            t = node.a.split()
            if t[0][:2] == "ux" or t[0][0] == "s":
                wd = {"b": 8, "h": 16, "w": 32, "x": 64}[t[0][3]]
                inner = "sext%d(%s)" % (wd, R(node.b)) if t[0][0] == "s" else "(%s & 0x%x)" % (R(node.b), M[wd])
                return inner + (" << %s" % t[1] if len(t) > 1 else "")
            return "(%s %s %s)" % (R(node.b), {"lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}[t[0]], t[1])
        if k == "bfi":
            return "bfi(%s, %s, %d, %d)" % (R(node.a), R(node.b), node.c, node.d)
        if k == "bits":
            return "%s(%s, %d, %d)" % (node.a, R(node.b), node.c, node.d)
        if k == "sel":
            if node.d is None:
                return "%s(%s, %s: flags not known)" % (node.a, R(node.b), R(node.c))
            return "(%s) ? %s : %s" % (R(node.d), R(node.b), R(node.c))
        if k == "cond":
            f = stmts[node.a]
            kind, cc = f[2], node.d
            sym = {"eq": "==", "ne": "!=", "lt": "<s", "le": "<=s", "gt": ">s", "ge": ">=s", "lo": "<u", "ls": "<=u", "hi": ">u",
                   "hs": ">=u", "cs": ">=u", "cc": "<u", "mi": "<s 0 of", "pl": ">=s 0 of"}.get(cc, cc)
            op = {"cmp": "-", "subs": "-", "cmn": "+", "adds": "+", "adcs": "+", "ands": "&", "bics": "& ~", "tst": "&", "sbcs": "-"}[kind]
            return "%s %s %s %s" % (R(node.b), op, R(node.c), sym)
        if k == "fl":
            return "flags_value(%d)" % node.a
        if k == "ret":
            return "call_result"
        return "?"

    def emit_def(di):
        d = defs[di]
        lines.append("   %s = %s%s%s" % (d.alias, R(d.node), "   // = %s" % fmt_const(d.value) if d.value is not None else "",
                                         "   field %d" % d.field if d.field else ""))

    def cellname(place, size=None):
        space, addr = place if isinstance(place, tuple) else (None, None)
        if space == "sp":
            return "sp%+#x" % addr
        if space == "E":
            return "E+0x%x" % addr
        return "0x%x" % addr

    for si in range(ns):
        if not live[si]:
            continue
        s = stmts[si]
        if s[0] == "store":
            cell = "%s[sp%+#x]" % (NAME[s[1]], s[3]) if s[2] == "sp" else "%s[E+0x%x]" % (NAME[s[1]], s[3])
            src = R(s[4])
            if s[1] < 8 and width(s[4]) > 8 * s[1] and s[4].k != "c":
                src = "(%s & 0x%x)" % (src, SB[s[1]])
            lines.append("   %s = %s   // = %s   field %s" % (cell, src, fmt_const(s[5]), s[6]))
        elif s[0] == "copy":
            lines.append("   copy %s <- %s, %d byte(s)   // field %s" % (cellname(s[1], s[3]), cellname(s[2], s[3]), s[3], s[4]))
        elif s[0] == "call":
            lines.append("   call E+0x%x   // field %s" % (s[1], s[2]))
        elif s[0] == "callout":
            lines.append("   call out of the engine   // field %s" % (s[2],))
        elif s[0] == "other":
            lines.append("   %s" % s[1])
    out.write("\n".join(lines) + "\n")
    for kk, vv in checked.items():
        stat[kk] = vv
    out.write("\n# decomp: %s\n" % ", ".join("%s %d" % kv for kv in sorted(stat.items())))
    for x in bad:
        out.write("# %s\n" % x)
    return len(lines)
