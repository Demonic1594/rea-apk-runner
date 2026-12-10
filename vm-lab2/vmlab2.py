#!/usr/bin/env python3
"""
vmlab2 - the second sample pack: functions protected the way the Kawaii engine protects its licence logic.

There is no interpreter loop and no opcode table any more. Every instruction of a protected function is its
own piece of code (a handler), and:

  - the program is a stream of FIELDS (1, 2, 4 or 8 bytes) that is read DOWNWARD: the fetch pointer starts
    at the end of a piece and every field moves it down by its width;
  - every field is XORed with one rolling key, goes through a bit permutation, and is then folded into the
    key itself - so the key of a field depends on every field decoded before it in the same block;
  - a decoded byte or 16-bit field names a variable: a slot of the function's frame; 32- and 64-bit fields
    are immediates;
  - the handler ends by jumping to the next handler through a computed address (a table indexed by a field);
  - between the fields the handler churns several scratch registers with arithmetic that has nothing to do
    with its work;
  - the stream is cut into pieces that lie between the handlers; a jump leaves to another piece and
    re-keys the stream there;
  - the handlers of every function are unique code.

  vmlab2.py gen --trees DIR --out DIR [--shard S --shards N] [--seed 20261210]
        DIR holds the syntax trees (NNNN.json) and the test vectors (NNNN.io) that vmlab.py gen wrote.
        Writes NNNN.c (the protected function), table_NNNN.c (its entry for the tool), NNNN.ir (the
        instruction list before protection - the answer side) and index.tsv; checks every sample three
        ways in Python (the instruction list against the tree, the encoded stream against the list, the
        stream against the vectors).
"""
import argparse
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vm-lab"))
import vmlab  # noqa: E402  (the syntax trees, the tree walker and the C of the answers)

MASK = (1 << 64) - 1
OPS_BIN = ("add", "sub", "mul", "div", "mod", "and", "or", "xor", "shl", "shr", "eq", "ne", "lt", "le", "gt", "ge")


# ---------------------------------------------------------------- bit helpers (the same as vm2.h)
def ror(x, r, bits):
    m = (1 << bits) - 1
    x &= m
    r &= bits - 1
    return ((x >> r) | (x << (bits - r))) & m if r else x


def rol(x, r, bits):
    return ror(x, (bits - (r & (bits - 1))) & (bits - 1), bits)


def ror64(x, r):
    r &= 63
    return ((x >> r) | (x << (64 - r))) & MASK if r else x


def rev32(x):
    return int.from_bytes((x & 0xffffffff).to_bytes(4, "little"), "big")


def bswap64(x):
    return int.from_bytes((x & MASK).to_bytes(8, "little"), "big")


# ---------------------------------------------------------------- the field decoders, and their inverses
def dec(v, K, w, R, V):
    """w = width in bytes; returns (decoded, new key). Mirrors vm2_f8/f16/f32/f64."""
    bits = w * 8
    x = (v ^ (K & ((1 << bits) - 1))) & ((1 << bits) - 1)
    if w in (1, 2):
        if V == 0:
            x = ror(x, R, bits)
        elif V == 1:
            x = rol(x, R, bits)
        else:
            x = ror((x - ((K >> (64 - bits)) & ((1 << bits) - 1))) & ((1 << bits) - 1), R, bits)
        return x, K ^ x
    if w == 4:
        if V == 0:
            x = ror(x, R, 32)
        elif V == 1:
            x = rev32(x)
        else:
            x = rol(x, R, 32)
        return x, K ^ x
    if V == 0:
        x = ror64(x, R)
    elif V == 1:
        x = bswap64(x)
    else:
        x = ror64(x, (64 - (R & 63)) & 63)
    return x, K ^ x


def enc(d, K, w, R, V):
    """the field whose decoding with the key K gives d; returns (field bytes, new key)"""
    bits = w * 8
    d &= (1 << bits) - 1
    if w in (1, 2):
        if V == 0:
            x = rol(d, R, bits)
        elif V == 1:
            x = ror(d, R, bits)
        else:
            x = (rol(d, R, bits) + ((K >> (64 - bits)) & ((1 << bits) - 1))) & ((1 << bits) - 1)
        f = x ^ (K & ((1 << bits) - 1))
    elif w == 4:
        x = rol(d, R, 32) if V == 0 else rev32(d) if V == 1 else ror(d, R, 32)
        f = x ^ (K & 0xffffffff)
    else:
        x = rol(d, R, 64) if V == 0 else bswap64(d) if V == 1 else ror64(d, R & 63)
        f = x ^ K
    got, K2 = dec(f, K, w, R, V)
    assert got == d, "encoder: width %d recipe %d/%d" % (w, R, V)
    return f, K2


def le(f, w):
    return (f & ((1 << (8 * w)) - 1)).to_bytes(w, "little")


# ---------------------------------------------------------------- the lowering: syntax tree -> instruction list
class Lowering:
    """the function as a list of basic blocks of slot-machine instructions"""

    def __init__(self, p):
        self.p = p
        self.arity = p["arity"]
        self.nlocals = p["nlocals"]
        self.s_arg, self.s_loc, self.s_tmp = 0, p["arity"], p["arity"] + p["nlocals"]
        self.blocks = [[]]
        self.hwm = [0]                       # temporaries used per block
        self.edges = []                      # (from, to, kind): kind "fall" (no instruction), "jmp", "br"
        self.tmpc = [0]

    def block(self):
        self.blocks.append([])
        self.hwm.append(0)
        self.tmpc.append(0)
        return len(self.blocks) - 1

    def tmp(self, B):
        t = self.s_tmp + self.tmpc[B]
        self.tmpc[B] += 1
        self.hwm[B] = max(self.hwm[B], self.tmpc[B])
        assert t < 64, "out of slots"
        return t

    def expr(self, e, dst, B):
        I = self.blocks[B]
        t = e[0]
        if t == "k":
            I.append(["li", dst, e[1]])
        elif t == "a":
            I.append(["mov", dst, self.s_arg + e[1]])
        elif t == "l":
            I.append(["mov", dst, self.s_loc + e[1]])
        elif t == "u":
            self.expr(e[2], dst, B)
            I.append(["un", e[1], dst, dst])
        else:
            op, x, y = e[1], e[2], e[3]
            self.expr(x, dst, B)
            if y[0] == "k" and -(1 << 31) <= y[1] < (1 << 31) and op not in ("shl", "shr"):
                I.append(["bini", op, dst, dst, y[1]])
            else:
                tmp = self.tmp(B)
                self.expr(y, tmp, B)
                I.append(["bin", op, dst, dst, tmp])

    def run(self):
        p = self.p
        B = 0
        for s in p["stmts"]:
            if s[0] == "let":
                self.expr(s[2], self.s_loc + s[1], B)
            elif s[0] == "ite":
                cond, i, et, ee = s[1], s[2], s[3], s[4]
                t = self.tmp(B)
                self.expr(cond, t, B)
                Bt, Be, Bn = self.block(), self.block(), self.block()
                self.blocks[B].append(["brz", t, Be])
                self.edges.append((B, Bt, "fall"))
                self.edges.append((B, Be, "br"))
                self.expr(et, self.s_loc + i, Bt)
                self.edges.append((Bt, Bn, "fall"))
                self.expr(ee, self.s_loc + i, Be)
                self.edges.append((Be, Bn, "fall"))
                B = Bn
            else:
                _, i_idx, i_acc, start, count, step, init, body = s
                sidx, sacc = self.s_loc + i_idx, self.s_loc + i_acc
                self.expr(start, sidx, B)
                self.blocks[B].append(["li", sacc, init])
                Bc, Bb, Bx = self.block(), self.block(), self.block()
                self.edges.append((B, Bc, "fall"))
                t = self.tmp(Bc)
                self.expr(start, t, Bc)
                self.blocks[Bc].append(["bin", "sub", t, sidx, t])
                t3 = self.tmp(Bc)
                self.expr(count, t3, Bc)
                self.blocks[Bc].append(["bini", "and", t3, t3, 15])
                self.blocks[Bc].append(["bin", "lt", t, t, t3])
                self.blocks[Bc].append(["brz", t, Bx])
                self.edges.append((Bc, Bb, "fall"))
                self.edges.append((Bc, Bx, "br"))
                self.expr(body, sacc, Bb)
                t2 = self.tmp(Bb)
                self.blocks[Bb].append(["bini", "add", t2, sidx, step])
                self.blocks[Bb].append(["mov", sidx, t2])
                self.blocks[Bb].append(["jmp", Bc])
                self.edges.append((Bb, Bc, "jmp"))
                B = Bx
        t = self.tmp(B)
        self.expr(p["ret"], t, B)
        self.blocks[B].append(["ret", t])
        return self


def run_lowering(L, args):
    """the instruction list, executed: the reference for everything the protection does"""
    slot = [0] * 64
    for i, a in enumerate(args):
        slot[L.s_arg + i] = a & MASK
    B = 0
    steps = 0
    while True:
        taken = False
        for ins in L.blocks[B]:
            steps += 1
            if steps > 100000:
                raise SystemExit("the instruction list does not terminate")
            op = ins[0]
            if op == "li":
                slot[ins[1]] = ins[2] & MASK
            elif op == "mov":
                slot[ins[1]] = slot[ins[2]]
            elif op in ("un",):
                slot[ins[2]] = (~slot[ins[3]] if ins[1] == "not" else -slot[ins[3]]) & MASK
            elif op in ("bin", "bini"):
                o, d, a = ins[1], ins[2], ins[3]
                b = slot[ins[4]] if op == "bin" else ins[4] & MASK
                slot[d] = alu(o, slot[a], b)
            elif op == "brz":
                if slot[ins[1]] == 0:
                    B = ins[2]
                    taken = True
                    break
            elif op == "jmp":
                B = ins[1]
                taken = True
                break
            elif op == "ret":
                return vmlab.s64(slot[ins[1]])
        if not taken:
            below = L.below.get(B)
            if below is None:
                raise SystemExit("block %d runs off the end" % B)
            B = below


def alu(o, a, b):
    sa, sb = vmlab.s64(a), vmlab.s64(b)
    if o == "add":
        r = (a + b) & MASK
    elif o == "sub":
        r = (a - b) & MASK
    elif o == "mul":
        r = (a * b) & MASK
    elif o == "div":
        if sb == 0:
            raise ZeroDivisionError
        r = a if (sb == -1 and sa == -(1 << 63)) else vmlab.c_div(sa, sb) & MASK
    elif o == "mod":
        if sb == 0:
            raise ZeroDivisionError
        r = 0 if sb == -1 else vmlab.c_mod(sa, sb) & MASK
    elif o == "and":
        r = a & b
    elif o == "or":
        r = a | b
    elif o == "xor":
        r = a ^ b
    elif o == "shl":
        r = (a << (b & 63)) & MASK
    elif o == "shr":
        r = (sa >> (b & 63)) & MASK
    elif o == "eq":
        r = int(sa == sb)
    elif o == "ne":
        r = int(sa != sb)
    elif o == "lt":
        r = int(sa < sb)
    elif o == "le":
        r = int(sa <= sb)
    elif o == "gt":
        r = int(sa > sb)
    else:
        r = int(sa >= sb)
    return r


# ---------------------------------------------------------------- the protection: layout, fields, keys, handlers
JUNK = [
    "{a} ^= {b} + {c};",
    "{a} = vm2_ror64({a}, {b} & 63) ^ {c};",
    "{a} += {b} * {c};",
    "{a} = (-{a}) ^ {b};",
    "{a} = ({a} - {b}) * {c};",
    "{a} ^= {b} >> ({c0} & 31);",
    "{a} = {a} * 0x9E3779B97F4A7C15ULL + {b};",
    "{a} = ({a} ^ ({a} >> 29)) + {c};",
    "{a} = ({a} < {b}) ? {a} + {c} : {a} - {c};",
    "{a} = ({a} & {b}) | (~{a} & {c0});",
    "{a} = (uint64_t)vm2_rev32((uint32_t){a}) | ({b} << 32);",
    "{a} = (uint64_t)((int64_t)(int32_t){a} * (int64_t)(int32_t){b} + {c});",
    "{a} ^= ({b} == {c0}) ? {c} : {c} ^ 0x5A5A5A5A5A5A5A5AULL;",
    "{a} = {a} ^ (({b} + {c}) & 0xFFFFFFFF00000000ULL);",
    "{a} = vm2_rol((uint32_t){a}, {c0} & 31, 32) | ({b} & 0xFFFFFFFF00000000ULL);",
]
C_OP = {"add": "VM2_ADD", "sub": "VM2_SUB", "mul": "VM2_MUL", "div": "VM2_DIV", "mod": "VM2_MOD", "and": "&", "or": "|",
        "xor": "^", "shl": "VM2_SHL", "shr": "VM2_SHR"}
CMP = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def c_const(c):
    c &= MASK
    return "(int64_t)%dLL" % vmlab.s64(c)


class Protected:
    """one function: its blocks laid out into pieces of stream, its fields encoded, its handlers written"""

    def __init__(self, p, rng):
        self.rng = rng
        self.p = p
        L = Lowering(p).run()
        self.L = L
        self.layout(L)
        self.number(L)
        self.plan(L)

    # ---- where the blocks lie
    def layout(self, L):
        rng = self.rng
        n = len(L.blocks)
        order = list(range(n))
        rng.shuffle(order)
        frags = []                                   # pieces of stream, each a list of blocks from the top down
        i = 0
        while i < n:
            k = min(len(order) - i, rng.choice((1, 1, 2, 2, 3)))
            frags.append(order[i:i + k])
            i += k
        self.frags = frags
        self.place = {}
        for f, blks in enumerate(frags):
            for k, b in enumerate(blks):
                self.place[b] = (f, k)
        below = {}
        for blks in frags:
            for a, b in zip(blks, blks[1:]):
                below[a] = b
        L.below = below
        # every fall-through whose target is not the block right below becomes an explicit jump
        fall = {}
        for (a, b, kind) in L.edges:
            if kind == "fall":
                assert a not in fall
                fall[a] = b
        self.explicit = set()
        for a, b in fall.items():
            if below.get(a) != b:
                L.blocks[a].append(["jmp", b])
                self.explicit.add(a)

    # ---- every instruction gets its handler number
    def number(self, L):
        self.h = 0
        self.hnum = {}
        self.first = {}
        for b, ins in enumerate(L.blocks):
            self.first[b] = self.h
            for k in range(len(ins)):
                self.hnum[(b, k)] = self.h
                self.h += 1
        self.nh = self.h

    def next_of(self, b, k):
        ins = self.L.blocks[b]
        if k + 1 < len(ins):
            return self.hnum[(b, k + 1)]
        return self.first[self.L.below[b]]

    # ---- the fields of every handler, and their decode recipes
    def recipe(self, w):
        return (self.rng.randrange(1, 8 * w), self.rng.randrange(3)) if w < 8 else (self.rng.randrange(1, 64), self.rng.randrange(3))

    def slotfield(self, s):
        """a variable: a byte with its index, or a 16-bit field with its offset in the frame"""
        if self.rng.random() < 0.55:
            return {"kind": "slot", "w": 1, "d": s, "r": self.recipe(1)}
        return {"kind": "slot", "w": 2, "d": s * 8, "r": self.recipe(2)}

    def immfield(self, v):
        v &= MASK
        if -(1 << 31) <= vmlab.s64(v) < (1 << 31):
            return {"kind": "i32", "w": 4, "d": v & 0xffffffff, "r": self.recipe(4)}
        return {"kind": "i64", "w": 8, "d": v, "r": self.recipe(8)}

    def plan(self, L):
        self.fields = {}
        rng = self.rng
        for b, ins in enumerate(L.blocks):
            for k, I in enumerate(ins):
                h = self.hnum[(b, k)]
                op = I[0]
                if op == "li":
                    first = self.slotfield(I[1])
                    rest = [dict(self.immfield(I[2]), role="imm")]
                elif op == "mov":
                    first = self.slotfield(I[1])
                    rest = [dict(self.slotfield(I[2]), role="a")]
                elif op == "un":
                    first = self.slotfield(I[2])
                    rest = [dict(self.slotfield(I[3]), role="a")]
                elif op == "bin":
                    first = self.slotfield(I[2])
                    rest = [dict(self.slotfield(I[3]), role="a"), dict(self.slotfield(I[4]), role="b")]
                elif op == "bini":
                    first = self.slotfield(I[2])
                    rest = [dict(self.slotfield(I[3]), role="a"), dict(self.immfield(I[4]), role="imm")]
                elif op in ("brz", "brnz"):
                    first = self.slotfield(I[1])
                    rest = []                                   # filled in below: two paths
                elif op == "jmp":
                    first = {"kind": "blk", "w": 4, "d": I[1], "r": self.recipe(4)}
                    rest = []
                else:                                            # ret
                    first = self.slotfield(I[1])
                    rest = []
                F = {"first": first, "rest": rest, "op": I}
                if op not in ("ret", "jmp"):
                    F["next"] = {"kind": "idx", "w": 2, "d": self.next_of(b, k), "r": self.recipe(2)}
                if op in ("brz", "brnz", "jmp"):
                    tgt = I[2] if op in ("brz", "brnz") else I[1]
                    F["target"] = {"kind": "blk", "w": 4, "d": tgt, "r": self.recipe(4)}
                    F["tidx"] = {"kind": "idx", "w": 2, "d": self.first[tgt], "r": self.recipe(2)}
                rng.shuffle(F["rest"])
                self.fields[h] = F

    # ---- the keys and the bytes
    def encode(self):
        """
        A piece of stream is encoded from its top down. A block that is entered by falling off the block
        above it continues that block's key (nothing runs in between that could change it); every other
        block starts with a key of its own, which the handlers of the jumps to it load from the table.
        """
        rnd = self.rng
        own = {}
        fall_target = {}
        for (a, b, kind) in self.L.edges:
            if kind == "fall" and self.L.below.get(a) == b:
                fall_target[b] = a
        self.keys = {}
        self.stream = []
        self.blk = {}
        for f, blks in enumerate(self.frags):
            fields = []                              # (block, field) in execution order, top of the piece first
            starts = []
            K = None
            for b in blks:
                if b not in fall_target:
                    K = rnd.getrandbits(64)
                self.keys[b] = K
                start = len(fields)
                starts.append((b, start))
                for k, I in enumerate(self.L.blocks[b]):
                    h = self.hnum[(b, k)]
                    F = self.fields[h]
                    K = self.emit(F["first"], K, fields, b, "first")
                    op = I[0]
                    if op in ("brz", "brnz"):
                        Kt = self.emit(F["target"], K, fields, b, "target")
                        Kt = self.emit(F["tidx"], Kt, fields, b, "tidx")
                        K = self.emit(F["next"], K, fields, b, "next")
                    elif op == "jmp":
                        K = self.emit(F["target"], K, fields, b, "target")
                        K = self.emit(F["tidx"], K, fields, b, "tidx")
                    else:
                        for x in F["rest"]:
                            K = self.emit(x, K, fields, b, "rest")
                        if "next" in F:
                            K = self.emit(F["next"], K, fields, b, "next")
            self.stream.append(b"".join(le(x[1], x[3]) for x in reversed(fields)))
            for b, start in starts:                      # the fetch pointer of a block: everything above it in the piece, itself included
                self.blk[b] = (f, sum(x[3] for x in fields[start:]), self.keys[b])

    def emit(self, fld, K, fields, b, role):
        f, K2 = enc(fld["d"], K, fld["w"], fld["r"][0], fld["r"][1])
        fields.append((b, f, K, fld["w"], role, fld))
        return K2

    # ---- the handlers as C
    def handlers_c(self, stem):
        rng = self.rng
        out = []
        for b, ins in enumerate(self.L.blocks):
            for k, I in enumerate(ins):
                h = self.hnum[(b, k)]
                E = _Emitter(rng, self.fields[h], I)
                out.append("static int __attribute__((noinline)) h_%s_%d(vm2_state *S) {\n%s}\n" % (stem, h, E.body()))
        return "\n".join(out)

    def c(self, stem):
        L = self.L
        out = ['/* %s: a protected function - generated by vmlab2.py */' % stem, '#include "vm2.h"', ""]
        for f, data in enumerate(self.stream):
            out.append("static const uint8_t __attribute__((section(\".text\"), aligned(4), used)) c_%s_%d[%d] = {" % (stem, f, len(data)))
            for i in range(0, len(data), 16):
                out.append("    " + ", ".join("0x%02x" % x for x in data[i:i + 16]) + ",")
            out.append("};")
        out.append("")
        out.append("static const vm2_blk BLK[] = {")
        for b in range(len(L.blocks)):
            f, ip, key = self.blk[b]
            out.append("    { c_%s_%d, %d, 0x%016xULL }," % (stem, f, ip, key))
        out.append("};")
        out.append("")
        for h in range(self.nh):
            out.append("static int h_%s_%d(vm2_state *S);" % (stem, h))
        out.append("static const vm2_fn T[] = {")
        for h in range(self.nh):
            out.append("    h_%s_%d," % (stem, h))
        out.append("};")
        out.append("")
        out.append("static vm2_state ST_%s;" % stem)
        out.append("")
        out.append(self.handlers_c(stem))
        out.append("__attribute__((visibility(\"default\"))) int64_t vm2_%s(const int64_t *args, int n) {" % stem)
        out.append("    vm2_state *S = &ST_%s;" % stem)
        out.append("    unsigned i;")
        out.append("    if (n != %d) return -1;" % self.p["arity"])
        out.append("    memset(S->slot, 0, sizeof S->slot);")
        out.append("    for (i = 0; i < (unsigned)n; i++) S->slot[i] = args[i];")
        for k in range(8):
            out.append("    S->j[%d] = 0x%016xULL;" % (k, self.rng.getrandbits(64)))
        out.append("    S->code = BLK[0].code; S->ip = BLK[0].ip; S->K = BLK[0].key;")
        out.append("    T[%d](S);" % self.first[0])
        out.append("    return S->result;")
        out.append("}")
        return "\n".join(out) + "\n"

    def ir_text(self):
        L = self.L
        out = []
        for f, blks in enumerate(self.frags):
            out.append("piece %d (read from its top down): %s" % (f, " > ".join("block %d" % b for b in blks)))
        for b, ins in enumerate(L.blocks):
            f, ip, key = self.blk[b]
            out.append("block %d  (piece %d, offset %d, key %016x)%s" % (b, f, ip, key, "  [entry]" if b == 0 else ""))
            for k, I in enumerate(ins):
                out.append("   h%-3d %s" % (self.hnum[(b, k)], " ".join(str(x) for x in I)))
        return "\n".join(out) + "\n"

    # ---- the protected function as the machine would run it: a check of layout, keys and encoders
    def run(self, args):
        slot = [0] * 64
        for i, a in enumerate(args):
            slot[self.L.s_arg + i] = a & MASK
        f, ip, K = self.blk[0]
        code = self.stream[f]
        h = self.first[0]
        steps = 0
        while True:
            steps += 1
            if steps > 100000:
                raise SystemExit("the protected function does not terminate")
            F = self.fields[h]
            I = F["op"]

            def rd(x):
                nonlocal ip, K
                ip -= x["w"]
                v = int.from_bytes(code[ip:ip + x["w"]], "little")
                d, K = dec(v, K, x["w"], x["r"][0], x["r"][1])
                assert d == x["d"] & ((1 << (8 * x["w"])) - 1), "field decoded to %x, planned %x" % (d, x["d"])
                return d
            d = rd(F["first"])
            d = d >> 3 if F["first"]["w"] == 2 else d
            op = I[0]
            if op in ("li", "mov", "un", "bin", "bini"):
                vals = {x["role"]: rd(x) for x in F["rest"]}
                idx = {r: (v >> 3 if x["w"] == 2 and x["kind"] == "slot" else v) for x in F["rest"] for r, v in ((x["role"], vals[x["role"]]),)}
                if "imm" in vals:                           # a 32-bit immediate is a signed int32
                    x = [y for y in F["rest"] if y["role"] == "imm"][0]
                    if x["kind"] == "i32" and vals["imm"] & 0x80000000:
                        vals["imm"] |= 0xffffffff00000000
                if op == "li":
                    slot[d] = vals["imm"] & MASK
                elif op == "mov":
                    slot[d] = slot[idx["a"]]
                elif op == "un":
                    slot[d] = (~slot[idx["a"]] if I[1] == "not" else -slot[idx["a"]]) & MASK
                elif op == "bin":
                    slot[d] = alu(I[1], slot[idx["a"]], slot[idx["b"]])
                else:
                    slot[d] = alu(I[1], slot[idx["a"]], vals["imm"] & MASK)
                h = rd(F["next"])
            elif op == "ret":
                return vmlab.s64(slot[d])
            elif op in ("brz", "brnz"):
                cond = slot[d] == 0
                if cond == (op == "brz"):
                    b = rd(F["target"])
                    t = rd(F["tidx"])
                    f, ip, K = self.blk[b]
                    code = self.stream[f]
                    assert t == self.first[b], "the target's handler field is wrong"
                    h = t
                else:
                    ip -= F["target"]["w"] + F["tidx"]["w"]
                    h = rd(F["next"])
            else:
                b = rd(F["target"])
                t = rd(F["tidx"])
                f, ip, K = self.blk[b]
                code = self.stream[f]
                assert t == self.first[b]
                h = t


def cf(x):
    """a field read in C"""
    w = x["w"]
    fn = {1: "vm2_f8", 2: "vm2_f16", 4: "vm2_f32", 8: "vm2_f64"}[w]
    return "%s(S, %d, %d)" % (fn, x["r"][0], x["r"][1])


def binexpr(op, a, b):
    if op in ("add", "sub", "mul", "div", "mod", "shl", "shr"):
        return "%s(%s, %s)" % (C_OP[op], a, b)
    if op in CMP:
        return "(((int64_t)(%s) %s (int64_t)(%s)) ? 1 : 0)" % (a, CMP[op], b)
    return "(int64_t)((uint64_t)(%s) %s (uint64_t)(%s))" % (a, C_OP[op], b)


class _Emitter:
    """the C body of one handler: the fields in their order, the work, the junk around it, the jump"""

    def __init__(self, rng, F, I):
        self.rng, self.F, self.I = rng, F, I
        self.L = []
        self.js = rng.randrange(8)
        self.budget = rng.randrange(6, 13)

    def junk(self, n=None):
        for _ in range(self.rng.randint(1, 2) if n is None else n):
            if self.budget <= 0:
                return
            self.budget -= 1
            t = JUNK[self.rng.randrange(len(JUNK))]
            self.L.append("    " + t.format(a="j%d" % self.rng.randrange(4), b="j%d" % self.rng.randrange(4),
                                             c="0x%016xULL" % self.rng.getrandbits(64), c0="0x%xULL" % self.rng.getrandbits(32)))

    def read(self, x):
        """a local with the decoded field: the index of a variable, or an immediate"""
        nm = "v%d" % self.nv
        self.nv += 1
        if x["kind"] == "i32":
            self.L.append("    int32_t %s = %s;" % (nm, cf(x)))
        elif x["kind"] == "i64":
            self.L.append("    uint64_t %s = %s;" % (nm, cf(x)))
        else:
            self.L.append("    uint32_t %s = (%s)%s;" % (nm, cf(x), " >> 3" if x["w"] == 2 else ""))
        return nm

    def store(self):
        j = self.js
        self.L.append("    S->j[%d] = j0; S->j[%d] = j1; S->j[%d] = j2; S->j[%d] = j3;" % (j, (j + 1) % 8, (j + 2) % 8, (j + 3) % 8))

    def body(self):
        F, I, rng = self.F, self.I, self.rng
        self.nv = 0
        L = self.L
        j = self.js
        L.append("    VM2_ANTITRACE();")
        L.append("    uint64_t j0 = S->j[%d], j1 = S->j[%d], j2 = S->j[%d], j3 = S->j[%d];" % (j, (j + 1) % 8, (j + 2) % 8, (j + 3) % 8))
        self.junk()
        L.append("    uint32_t d = (%s)%s;" % (cf(F["first"]), " >> 3" if F["first"]["w"] == 2 else ""))
        self.junk()
        op = I[0]
        if op in ("li", "mov", "un", "bin", "bini"):
            names = {}
            for x in F["rest"]:
                self.junk()
                names[x["role"]] = self.read(x)
            A, B, IM = names.get("a"), names.get("b"), names.get("imm")
            self.junk()
            if op == "li":
                L.append("    S->slot[d] = (int64_t)%s;" % IM)
            elif op == "mov":
                L.append("    S->slot[d] = S->slot[%s];" % A)
            elif op == "un":
                L.append("    S->slot[d] = (int64_t)%s(uint64_t)S->slot[%s];" % ("~" if I[1] == "not" else "0 - ", A))
            elif op == "bin":
                L.append("    S->slot[d] = %s;" % binexpr(I[1], "S->slot[%s]" % A, "S->slot[%s]" % B))
            else:
                L.append("    S->slot[d] = %s;" % binexpr(I[1], "S->slot[%s]" % A, IM))
            self.junk()
            L.append("    uint32_t n = %s;" % cf(F["next"]))
            self.store()
            L.append("    return T[n](S);")
        elif op == "ret":
            self.junk()
            L.append("    S->result = S->slot[d];")
            self.store()
            L.append("    return 1;")
        elif op in ("brz", "brnz"):
            skip = F["target"]["w"] + F["tidx"]["w"]
            L.append("    if (S->slot[d] %s 0) {" % ("==" if op == "brz" else "!="))
            L.append("        uint32_t b = %s, t;" % cf(F["target"]))
            self.junk()
            L.append("        t = %s;" % cf(F["tidx"]))
            L.append("        S->code = BLK[b].code; S->ip = BLK[b].ip; S->K = BLK[b].key;")
            self.L.append("        S->j[%d] = j0; S->j[%d] = j1; S->j[%d] = j2; S->j[%d] = j3;" % (j, (j + 1) % 8, (j + 2) % 8, (j + 3) % 8))
            L.append("        return T[t](S);")
            L.append("    }")
            L.append("    S->ip -= %d;" % skip)
            self.junk()
            L.append("    uint32_t n = %s;" % cf(F["next"]))
            self.store()
            L.append("    return T[n](S);")
        else:
            L.append("    uint32_t b = %s, t;" % cf(F["target"]))
            self.junk()
            L.append("    t = %s;" % cf(F["tidx"]))
            L.append("    S->code = BLK[b].code; S->ip = BLK[b].ip; S->K = BLK[b].key;")
            self.store()
            L.append("    return T[t](S);")
        return "\n".join(L) + "\n"


def load_vectors(path):
    out = []
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        left, right = line.split(" -> ")
        out.append(([int(x) for x in left.split()], int(right)))
    return out


def generate(trees, out, seed, ids):
    os.makedirs(out, exist_ok=True)
    index = []
    table = []
    for i in ids:
        stem = "%04d" % i
        p = json.load(open(os.path.join(trees, "answers", stem + ".json")))
        vectors = load_vectors(os.path.join(trees, "samples", stem + ".io"))
        rng = random.Random("%d:%d" % (seed, i))
        P = Protected(p, rng)
        P.encode()
        # 1. the instruction list against the tree
        for args, want in vectors:
            got = run_lowering(P.L, args)
            if got != want:
                raise SystemExit("%s: the instruction list gives %d, the tree %d, args %r" % (stem, got, want, args))
        # 2. the encoded stream against the list
        for args, want in vectors:
            got = P.run(args)
            if got != want:
                raise SystemExit("%s: the protected function gives %d, the tree %d, args %r\n%s" % (stem, got, want, args, P.ir_text()))
        open(os.path.join(out, stem + ".c"), "w").write(P.c(stem))
        open(os.path.join(out, "ir_%s.txt" % stem), "w").write(P.ir_text())
        table.append('    { "%s", %d, vm2_%s },' % (stem, p["arity"], stem))
        kinds = [F["op"][0] for F in P.fields.values()]
        nfields = sum(1 + len(F["rest"]) + (1 if "next" in F else 0) + (2 if "target" in F else 0) for F in P.fields.values())
        index.append({"id": stem, "arity": p["arity"], "handlers": P.nh, "blocks": len(P.L.blocks), "pieces": len(P.frags),
                      "fields": nfields, "stream_bytes": sum(len(s) for s in P.stream), "jmp": kinds.count("jmp"),
                      "br": kinds.count("brz") + kinds.count("brnz")})
        print("%s: %d handler(s), %d block(s) in %d piece(s), %d field(s), %d byte(s) of stream" % (
            stem, P.nh, len(P.L.blocks), len(P.frags), nfields, sum(len(s) for s in P.stream)), flush=True)
    return index, table


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--trees", required=True, help="the directory vmlab.py gen wrote (samples/ and answers/)")
    g.add_argument("--out", required=True)
    g.add_argument("--seed", type=int, default=20261210)
    g.add_argument("--shard", type=int, default=0)
    g.add_argument("--shards", type=int, default=1)
    g.add_argument("--ids", default="", help="comma separated sample numbers instead of a shard")
    h = sub.add_parser("header")
    h.add_argument("--shards", type=int, required=True)
    h.add_argument("--out", required=True)
    h.add_argument("--weak", default=None, help="also write a C file with empty weak definitions of every shard table (a binary that holds only some shards links with them)")
    a = ap.parse_args()
    if a.cmd == "header":
        with open(a.out, "w") as f:
            f.write("/* generated by vmlab2.py header --shards %d */\n" % a.shards)
            for k in range(a.shards):
                f.write("void vm2_shard_%d(const struct vm2_sample **out, unsigned *n);\n" % k)
            f.write("#define VM2_SHARDS { %s }\n" % ", ".join("vm2_shard_%d" % k for k in range(a.shards)))
        if a.weak:
            with open(a.weak, "w") as f:
                f.write('#include "vm2.h"\n#include "vm2main.h"\n')
                for k in range(a.shards):
                    f.write("__attribute__((weak)) void vm2_shard_%d(const struct vm2_sample **out, unsigned *n) { *out = 0; *n = 0; }\n" % k)
    elif a.cmd == "gen":
        all_ids = sorted(int(f[:-5]) for f in os.listdir(os.path.join(a.trees, "answers")) if f.endswith(".json") and f[0].isdigit())
        if a.ids:
            ids = [int(x) for x in a.ids.split(",")]
        else:
            ids = [x for k, x in enumerate(all_ids) if k % a.shards == a.shard]
        index, table = generate(a.trees, a.out, a.seed, ids)
        with open(os.path.join(a.out, "index_%d.tsv" % a.shard), "w") as f:
            keys = list(index[0].keys())
            f.write("\t".join(keys) + "\n")
            for row in index:
                f.write("\t".join(str(row[k]) for k in keys) + "\n")
        with open(os.path.join(a.out, "table_%d.c" % a.shard), "w") as f:
            f.write('#include "vm2.h"\n#include "vm2main.h"\n')
            for row in index:
                f.write("int64_t vm2_%s(const int64_t *args, int n);\n" % row["id"])
            f.write("static const struct vm2_sample SHARD[] = {\n")
            f.write("\n".join(table))
            f.write("\n};\n")
            f.write("void vm2_shard_%d(const struct vm2_sample **out, unsigned *n) { *out = SHARD; *n = (unsigned)(sizeof SHARD / sizeof SHARD[0]); }\n" % a.shard)
        print("generated %d sample(s) for shard %d of %d" % (len(ids), a.shard, a.shards))


if __name__ == "__main__":
    main()
