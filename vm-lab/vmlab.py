#!/usr/bin/env python3
"""
vmlab - the tools around vm.c: assembler, encryptor, reference machine, random program generator,
C emitter (the answer key), disassembler.

  vmlab.py gen --n 500 --seed 20261209 --out samples --answers answers [--embed K]
  vmlab.py run FILE [arg ...]            runs a program with the reference machine
  vmlab.py dis FILE                      disassembles a program (the answer side of the world)
  vmlab.py check DIR_SAMPLES DIR_ANSWERS compares the .io files with the reference machine
  vmlab.py driver DIR_ANSWERS OUT.c      one C file with every answer function and a main that reads
                                         "index nargs a0 a1 ..." lines and prints the results
  vmlab.py embed FILE OUT.c NAME         a C file holding one program as data, for the shared libraries
"""
import argparse
import json
import os
import random
import struct
import sys

MASK = (1 << 64) - 1
MAGIC = b"KVML"

OPC = {
    "pushi": 0x7B, "arg": 0x14, "load": 0xC6, "store": 0x39,
    "add": 0x52, "sub": 0xE1, "mul": 0x2D, "div": 0x94, "mod": 0x48, "neg": 0xB3,
    "and": 0x61, "or": 0xD8, "xor": 0x0A, "not": 0x85, "shl": 0x3E, "shr": 0xF2,
    "eq": 0x27, "ne": 0x9C, "lt": 0x55, "le": 0xAA, "gt": 0x11, "ge": 0x76,
    "jmp": 0xCB, "jz": 0x40, "jnz": 0xBD,
    "pop": 0x6F, "dup": 0x1E, "swap": 0xE7,
    "ret": 0x99,
}
NAMES = {v: k for k, v in OPC.items()}
KEY_MASK0 = 0x5C3A9E17B4D2F608
KEY_MASK1 = 0xA6E3C0F71D9B4582


# ---------------------------------------------------------------- reference machine
def ks_init(k0, k1, iv):
    return ((k0 ^ k1 ^ iv) & MASK, (iv >> 56) & 0xFF)


def ks_step(s, prev):
    s = (s * 0xD6E8FEB86659FD93 + 0x9E3779B97F4A7C15) & MASK
    s ^= (prev * 0xFF51AFD7ED558CCD) & MASK
    s = ((s << 31) | (s >> 33)) & MASK
    s ^= s >> 29
    return s


def ks_byte(s, i):
    return ((s >> 24) ^ s ^ (i * 0x5B)) & 0xFF


def encrypt(code, k0, k1, iv):
    """the keystream is chained over the ciphertext: byte i needs every ciphertext byte before it"""
    s, prev = ks_init(k0, k1, iv)
    out = bytearray()
    for i, p in enumerate(code):
        s = ks_step(s, prev)
        c = p ^ ks_byte(s, i)
        out.append(c)
        prev = c
    return bytes(out)


def decrypt(cipher, k0, k1, iv):
    s, prev = ks_init(k0, k1, iv)
    out = bytearray()
    for i, c in enumerate(cipher):
        s = ks_step(s, prev)
        out.append(c ^ ks_byte(s, i))
        prev = c
    return bytes(out)


def pack(code, arity, nlocals, key=None):
    rng = random.Random(key) if key is not None else random.SystemRandom()
    k0 = rng.getrandbits(64)
    k1 = rng.getrandbits(64)
    iv = rng.getrandbits(64)
    body = encrypt(code, k0, k1, iv)
    return MAGIC + bytes([1, arity, nlocals, 0]) + struct.pack(">QQQ", k0 ^ KEY_MASK0, k1 ^ KEY_MASK1, iv) + body


def unpack(image):
    if image[:4] != MAGIC or image[4] != 1:
        raise ValueError("not a program of this machine")
    arity, nlocals = image[5], image[6]
    k0, k1, iv = struct.unpack(">QQQ", image[8:32])
    return {"arity": arity, "nlocals": nlocals, "k0": k0 ^ KEY_MASK0, "k1": k1 ^ KEY_MASK1,
            "iv": iv, "cipher": image[32:], "code": decrypt(image[32:], k0 ^ KEY_MASK0, k1 ^ KEY_MASK1, iv)}


def s64(v):
    v &= MASK
    return v - (1 << 64) if v >> 63 else v


def c_div(a, b):
    """division the way C does it: truncation toward zero, exact for the whole 64-bit range"""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def c_mod(a, b):
    return a - c_div(a, b) * b


class VmError(Exception):
    pass


def run_code(code, args, budget=2000000):
    """the reference machine: the same semantics as vm_run() in vm.c"""
    st = []
    locals_ = [0] * 64
    args = [a & MASK for a in args]
    pc = 0

    def fetch():
        nonlocal pc
        if pc >= len(code):
            raise VmError("pc")
        b = code[pc]
        pc += 1
        return b

    def varint():
        result = 0
        shift = 0
        while True:
            b = fetch()
            if shift < 64:
                result |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if shift < 64 and b & 0x40:
                    result |= (MASK << shift) & MASK
                return s64(result)
            if shift > 70:
                raise VmError("code")

    def rel32():
        nonlocal pc
        start = pc - 1
        v = int.from_bytes(bytes(fetch() for _ in range(4)), "little", signed=True)
        return start + v

    def pop():
        if not st:
            raise VmError("stack")
        return st.pop()

    def push(v):
        if len(st) >= 256:
            raise VmError("stack")
        st.append(v & MASK)

    def binary(op):
        b, a = pop(), pop()
        sa, sb = s64(a), s64(b)
        if op == "add":
            r = (a + b) & MASK
        elif op == "sub":
            r = (a - b) & MASK
        elif op == "mul":
            r = (a * b) & MASK
        elif op == "div":
            if sb == 0:
                raise VmError("div")
            r = a if (sa == -(1 << 63) and sb == -1) else c_div(sa, sb) & MASK
        elif op == "mod":
            if sb == 0:
                raise VmError("div")
            r = 0 if (sa == -(1 << 63) and sb == -1) else c_mod(sa, sb) & MASK
        elif op == "and":
            r = a & b
        elif op == "or":
            r = a | b
        elif op == "xor":
            r = a ^ b
        elif op == "shl":
            r = (a << (b & 63)) & MASK
        elif op == "shr":
            r = (sa >> (b & 63)) & MASK
        elif op == "eq":
            r = int(sa == sb)
        elif op == "ne":
            r = int(sa != sb)
        elif op == "lt":
            r = int(sa < sb)
        elif op == "le":
            r = int(sa <= sb)
        elif op == "gt":
            r = int(sa > sb)
        elif op == "ge":
            r = int(sa >= sb)
        else:
            raise VmError("op")
        push(r)

    for _ in range(budget):
        op = fetch()
        name = NAMES.get(op)
        if name is None:
            raise VmError("code")
        if name == "pushi":
            push(varint())
        elif name == "arg":
            i = fetch()
            push(args[i])
        elif name == "load":
            push(locals_[fetch()])
        elif name == "store":
            locals_[fetch()] = pop()
        elif name == "neg":
            push(-pop() & MASK)
        elif name == "not":
            push(~pop() & MASK)
        elif name in ("jmp", "jz", "jnz"):
            target = rel32()
            if name == "jmp":
                pc = target
            elif name == "jz":
                if pop() == 0:
                    pc = target
            else:
                if pop() != 0:
                    pc = target
        elif name == "pop":
            pop()
        elif name == "dup":
            if not st:
                raise VmError("stack")
            push(st[-1])
        elif name == "swap":
            if len(st) < 2:
                raise VmError("stack")
            st[-1], st[-2] = st[-2], st[-1]
        elif name == "ret":
            return s64(pop())
        else:
            binary(name)
    raise VmError("budget")


def run_image(image, args):
    p = unpack(image)
    if len(args) != p["arity"]:
        raise VmError("this program takes %d argument(s)" % p["arity"])
    return run_code(p["code"], args)


# ---------------------------------------------------------------- the program language
# expression: ("k", v) ("a", i) ("l", i) ("u", op, x) ("b", op, x, y)
# statement: ("let", i, expr) ("ite", cond, i, expr_then, expr_else)
#            ("for", i_index, i_acc, start, count, step, acc_expr)
# program:   {"arity", "nlocals", "stmts", "ret"}
CMP = ("eq", "ne", "lt", "le", "gt", "ge")
ARITH = ("add", "sub", "mul", "and", "or", "xor")


def gen_const(rng):
    r = rng.random()
    if r < 0.35:
        return rng.randint(-128, 127)
    if r < 0.6:
        return rng.randint(-65536, 65535)
    if r < 0.8:
        return rng.randint(-(1 << 31), (1 << 32) - 1)
    return rng.randint(-(1 << 63), (1 << 63) - 1)


def gen_expr(rng, depth, arity, avail):
    if depth <= 0 or rng.random() < 0.28:
        r = rng.random()
        if r < 0.38:
            return ("k", gen_const(rng))
        if r < 1.0 - (0.3 if avail else 0.0):
            return ("a", rng.randrange(arity))
        return ("l", rng.randrange(avail))
    op = rng.choice(ARITH + ("div", "mod", "shl", "shr") + CMP + ("neg", "not", "neg", "not"))
    x = gen_expr(rng, depth - 1, arity, avail)
    if op in ("neg", "not"):
        return ("u", op, x)
    if op in ("div", "mod"):
        if rng.random() < 0.6:
            y = ("k", rng.choice([1, 2, 3, 5, 7, 11, 13, 16, 17, 255, 1000, 1024, 65537]))
        else:
            y = ("b", "or", gen_expr(rng, depth - 1, arity, avail), ("k", 1))
        return ("b", op, x, y)
    if op in ("shl", "shr"):
        y = ("b", "and", gen_expr(rng, depth - 1, arity, avail), ("k", 63))
        return ("b", op, x, y)
    return ("b", op, x, gen_expr(rng, depth - 1, arity, avail))


def gen_program(rng, idx=None):
    arity = rng.randint(2, 4)
    nstmt = rng.randint(3, 7)
    stmts = []
    avail = 0
    used_for = False
    for _ in range(nstmt):
        r = rng.random()
        if r < 0.16 and not used_for and nstmt >= 4:
            used_for = True
            i_idx, i_acc = avail, avail + 1
            start = gen_expr(rng, 1, arity, avail)
            count = gen_expr(rng, 2, arity, avail)
            step = rng.randint(1, 3)
            init = gen_const(rng)
            body = gen_expr(rng, 2, arity, avail + 2)
            stmts.append(("for", i_idx, i_acc, start, count, step, init, body))
            avail += 2
        elif r < 0.42:
            cond = gen_expr(rng, 2, arity, avail)
            if cond[0] != "b" or cond[1] not in CMP:
                cond = ("b", rng.choice(CMP), cond, gen_expr(rng, 1, arity, avail))
            stmts.append(("ite", cond, avail, gen_expr(rng, 2, arity, avail), gen_expr(rng, 2, arity, avail)))
            avail += 1
        else:
            stmts.append(("let", avail, gen_expr(rng, rng.randint(2, 4), arity, avail)))
            avail += 1
    ret = gen_expr(rng, 3, arity, avail)
    if ret[0] == "b" and ret[1] in CMP and rng.random() < 0.7:
        op = rng.choice(ARITH + ("shl", "shr", "xor", "add", "mul"))
        y = gen_expr(rng, 2, arity, avail)
        ret = ("b", op, ret, (("b", "and", y, ("k", 63)) if op in ("shl", "shr") else y))
    return {"id": idx, "arity": arity, "nlocals": avail, "stmts": stmts, "ret": ret}


def eval_expr(e, args, env):
    t = e[0]
    if t == "k":
        return e[1]
    if t == "a":
        return args[e[1]]
    if t == "l":
        return env[e[1]]
    if t == "u":
        x = eval_expr(e[2], args, env)
        return ~x if e[1] == "not" else -x
    x = eval_expr(e[2], args, env)
    y = eval_expr(e[3], args, env)
    op = e[1]
    wrap = lambda v: s64(v & MASK)
    if op == "add":
        return wrap(x + y)
    if op == "sub":
        return wrap(x - y)
    if op == "mul":
        return wrap(x * y)
    if op == "div":
        return x if (x == -(1 << 63) and y == -1) else c_div(x, y)
    if op == "mod":
        return 0 if (x == -(1 << 63) and y == -1) else c_mod(x, y)
    if op == "and":
        return wrap(x & y)
    if op == "or":
        return wrap(x | y)
    if op == "xor":
        return wrap(x ^ y)
    if op == "shl":
        return wrap(x << (y & 63))
    if op == "shr":
        return wrap(x >> (y & 63))
    return int({"eq": x == y, "ne": x != y, "lt": x < y, "le": x <= y, "gt": x > y, "ge": x >= y}[op])


def eval_program(p, args):
    env = [0] * 64
    for s in p["stmts"]:
        if s[0] == "let":
            env[s[1]] = eval_expr(s[2], args, env)
        elif s[0] == "ite":
            env[s[2]] = eval_expr(s[3] if eval_expr(s[1], args, env) != 0 else s[4], args, env)
        else:
            _, i_idx, i_acc, start, count, step, init, body = s
            st = eval_expr(start, args, env)
            env[i_idx] = st
            env[i_acc] = init
            while s64(env[i_idx] - st) < (eval_expr(count, args, env) & 15):
                env[i_acc] = eval_expr(body, args, env)
                env[i_idx] = wrap_add(env[i_idx], step)
    return eval_expr(p["ret"], args, env)


def wrap_add(a, b):
    return s64((a + b) & MASK)


# ---------------------------------------------------------------- C emitter (the answer)
C_BIN = {"add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%", "and": "&", "or": "|", "xor": "^",
         "shl": "<<", "shr": ">>", "eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def c_expr(e):
    """every operand is made explicitly 64-bit, so that the C means exactly what the machine computes
    (a plain int constant shifted by more than 31 would not be)"""
    t = e[0]
    if t == "k":
        v = e[1]
        if v == -(1 << 63):
            return "(-INT64_MAX - 1)"
        return "(int64_t)%d" % v
    if t == "a":
        return "a%d" % e[1]
    if t == "l":
        return "v%d" % e[1]
    if t == "u":
        return "(%s(int64_t)(%s))" % ("~" if e[1] == "not" else "-", c_expr(e[2]))
    op = e[1]
    if op in CMP:
        return "((int64_t)((%s) %s (%s)))" % (c_expr(e[2]), C_BIN[op], c_expr(e[3]))
    if op in ("shl", "shr"):
        return "((%s) %s (((%s) & (int64_t)63)))" % (c_expr(e[2]), C_BIN[op], c_expr(e[3]))
    return "((%s) %s (%s))" % (c_expr(e[2]), C_BIN[op], c_expr(e[3]))


def c_stmt(s):
    if s[0] == "let":
        return ["int64_t v%d = %s;" % (s[1], c_expr(s[2]))]
    if s[0] == "ite":
        return ["int64_t v%d;" % s[2], "if (%s) {" % c_expr(s[1]), "    v%d = %s;" % (s[2], c_expr(s[3])),
                "} else {", "    v%d = %s;" % (s[2], c_expr(s[4])), "}"]
    _, i_idx, i_acc, start, count, step, init, body = s
    return ["int64_t v%d = %s;" % (i_idx, c_expr(start)), "int64_t v%d = %s;" % (i_acc, c_expr(("k", init))),
            "while ((v%d - %s) < ((int64_t)(%s) & 15)) {" % (i_idx, c_expr(start), c_expr(count)),
            "    v%d = %s;" % (i_acc, c_expr(body)), "    v%d += %d;" % (i_idx, step), "}"]


def emit_c(p, name):
    out = ["/* recovered with vmlab.py: a function of %d argument(s), 64-bit signed arithmetic with wraparound */" % p["arity"],
           "int64_t %s(%s) {" % (name, ", ".join("int64_t a%d" % i for i in range(p["arity"])))]
    for s in p["stmts"]:
        out += ["    " + l for l in c_stmt(s)]
    out += ["    return %s;" % c_expr(p["ret"]), "}", ""]
    return "\n".join(out)


# ---------------------------------------------------------------- assembler
class Asm:
    def __init__(self):
        self.b = bytearray()
        self.labels = {}
        self.fix = []

    def op(self, name):
        self.b.append(OPC[name])

    def byte(self, v):
        self.b.append(v)

    def varint(self, v):
        v &= MASK
        more = True
        while more:
            byte = v & 0x7F
            v >>= 7
            if (v == 0 and not byte & 0x40) or (v == MASK and byte & 0x40):
                more = False
            else:
                byte |= 0x80
            self.b.append(byte)

    def jump(self, name, label):
        self.op(name)
        self.fix.append((len(self.b), label))
        self.b += b"\0\0\0\0"

    def label(self, name):
        self.labels[name] = len(self.b)

    def finish(self):
        for pos, label in self.fix:
            rel = self.labels[label] - (pos - 1)
            self.b[pos:pos + 4] = struct.pack("<i", rel)
        return bytes(self.b)


def asm_expr(a, e):
    t = e[0]
    if t == "k":
        a.op("pushi")
        a.varint(e[1])
    elif t == "a":
        a.op("arg")
        a.byte(e[1])
    elif t == "l":
        a.op("load")
        a.byte(e[1])
    elif t == "u":
        asm_expr(a, e[2])
        a.op(e[1])
    else:
        asm_expr(a, e[2])
        asm_expr(a, e[3])
        a.op(e[1])


def compile_program(p):
    a = Asm()
    n = [0]

    def fresh(x):
        n[0] += 1
        return "%s%d" % (x, n[0])

    for s in p["stmts"]:
        if s[0] == "let":
            asm_expr(a, s[2])
            a.op("store")
            a.byte(s[1])
        elif s[0] == "ite":
            l_else, l_end = fresh("else"), fresh("end")
            asm_expr(a, s[1])
            a.jump("jz", l_else)
            asm_expr(a, s[3])
            a.op("store")
            a.byte(s[2])
            a.jump("jmp", l_end)
            a.label(l_else)
            asm_expr(a, s[4])
            a.op("store")
            a.byte(s[2])
            a.label(l_end)
        else:
            _, i_idx, i_acc, start, count, step, init, body = s
            l_cond, l_end = fresh("cond"), fresh("end")
            asm_expr(a, start)
            a.op("store")
            a.byte(i_idx)
            asm_expr(a, ("k", init))
            a.op("store")
            a.byte(i_acc)
            a.label(l_cond)
            a.op("load")
            a.byte(i_idx)
            asm_expr(a, start)
            a.op("sub")
            asm_expr(a, count)
            a.op("pushi")
            a.varint(15)
            a.op("and")
            a.op("lt")
            a.jump("jz", l_end)
            asm_expr(a, body)
            a.op("store")
            a.byte(i_acc)
            a.op("load")
            a.byte(i_idx)
            a.op("pushi")
            a.varint(step)
            a.op("add")
            a.op("store")
            a.byte(i_idx)
            a.jump("jmp", l_cond)
            a.label(l_end)
    asm_expr(a, p["ret"])
    a.op("ret")
    return a.finish()


# ---------------------------------------------------------------- disassembler
def disassemble(code):
    out = []
    pc = 0
    while pc < len(code):
        start = pc
        op = code[pc]
        pc += 1
        name = NAMES.get(op, "bad_%02x" % op)
        text = name
        if name == "pushi":
            result, shift = 0, 0
            while True:
                b = code[pc]
                pc += 1
                if shift < 64:
                    result |= (b & 0x7F) << shift
                shift += 7
                if not b & 0x80:
                    if shift < 64 and b & 0x40:
                        result |= (MASK << shift) & MASK
                    break
            text += " %d" % s64(result)
        elif name in ("arg", "load", "store"):
            text += " %d" % code[pc]
            pc += 1
        elif name in ("jmp", "jz", "jnz"):
            rel = int.from_bytes(code[pc:pc + 4], "little", signed=True)
            pc += 4
            text += " %d -> %d" % (rel, start + rel)
        out.append("%4d: %s" % (start, text))
    return "\n".join(out)


# ---------------------------------------------------------------- generator driver
def random_args(rng, arity):
    out = []
    for _ in range(arity):
        r = rng.random()
        if r < 0.4:
            out.append(rng.randint(-1000, 1000))
        elif r < 0.7:
            out.append(rng.randint(-(1 << 31), (1 << 31) - 1))
        else:
            out.append(rng.randint(-(1 << 63), (1 << 63) - 1))
    return out


def gen(n, seed, out_dir, answers_dir, embed_k=0):
    rng = random.Random(seed)
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(answers_dir, exist_ok=True)
    index = []
    embeds = []
    for i in range(n):
        p = gen_program(rng, i)
        code = compile_program(p)
        expected = None
        vectors = []
        # the program must terminate and give the same answer in the tree walker and the machine
        for _try in range(50):
            args = random_args(rng, p["arity"])
            want = eval_program(p, args)
            try:
                got = run_code(code, args, budget=200000)
            except VmError as e:
                raise SystemExit("sample %d: the machine failed: %s" % (i, e))
            if got != want:
                raise SystemExit("sample %d: machine %d, tree %d, args %r\n%s" % (i, got, want, args, disassemble(code)))
            vectors.append((args, want))
            if len(vectors) >= 5:
                break
        image = pack(code, p["arity"], p["nlocals"], key=rng.getrandbits(64))
        if run_image(image, vectors[0][0]) != vectors[0][1]:
            raise SystemExit("sample %d: the packed program does not run" % i)
        stem = "%04d" % i
        name = "sample_%s" % stem
        open(os.path.join(out_dir, stem + ".bc"), "wb").write(image)
        with open(os.path.join(out_dir, stem + ".io"), "w") as f:
            f.write("# %s: %d argument(s); one test per line: arguments -> result (64-bit signed)\n" % (name, p["arity"]))
            for args, want in vectors:
                f.write("%s -> %d\n" % (" ".join(str(a) for a in args), want))
        with open(os.path.join(answers_dir, stem + ".c"), "w") as f:
            f.write(emit_c(p, name))
        with open(os.path.join(answers_dir, stem + ".asm"), "w") as f:
            f.write(disassemble(code) + "\n")
        (json.dump(p, open(os.path.join(answers_dir, stem + ".json"), "w")))
        kinds = [s[0] for s in p["stmts"]]
        index.append({"id": stem, "arity": p["arity"], "locals": p["nlocals"], "statements": len(p["stmts"]),
                      "branch": kinds.count("ite"), "loop": kinds.count("for"), "instructions": len(disassemble(code).splitlines()),
                      "bytes": len(image)})
        if i < embed_k:
            embeds.append((stem, image))
    with open(os.path.join(answers_dir, "index.tsv"), "w") as f:
        keys = list(index[0].keys())
        f.write("\t".join(keys) + "\n")
        for row in index:
            f.write("\t".join(str(row[k]) for k in keys) + "\n")
    return index, embeds


def embed(image, out_c, name):
    """the program as data together with the machine; the one exported function is vmlab_NNNN"""
    name = name.replace("sample_", "vmlab_")
    lines = ["#include <stdint.h>", "#include <string.h>", '#include "vm.h"', "",
             "/* %s: a program of the machine as data */" % name, "static const uint8_t %s_prog[] = {" % name]
    for i in range(0, len(image), 16):
        lines.append("    " + ", ".join("0x%02x" % b for b in image[i:i + 16]) + ",")
    lines += ["};", "", "int64_t %s(const int64_t *args, int n) {" % name,
              "    static vm_ctx ctx;", "    if (vm_load(&ctx, %s_prog, sizeof %s_prog)) return -1;" % (name, name),
              "    int64_t result = 0;", "    if (n != ctx.nargs) return -2;", "    if (vm_run(&ctx, args, n, &result)) return -3;",
              "    return result;", "}", ""]
    lines = [l.replace("int64_t %s(const int64_t *args, int n) {" % name,
                       '__attribute__((visibility("default"))) int64_t %s(const int64_t *args, int n) {' % name) for l in lines]
    open(out_c, "w").write("\n".join(lines))


def driver(answers_dir, out_c):
    ids = sorted(f[:-2] for f in os.listdir(answers_dir) if f.endswith(".c"))
    parts = ["#include <stdio.h>", "#include <stdint.h>", "#include <string.h>", ""]
    for stem in ids:
        parts.append(open(os.path.join(answers_dir, stem + ".c")).read())
    parts.append("static const char *const names[] = {%s};" % ", ".join('"%s"' % s for s in ids))
    parts.append("typedef int64_t (*fn_t)(int64_t, int64_t, int64_t, int64_t);")
    parts.append("static fn_t const fns[] = {%s};" % ", ".join(
        "(fn_t)sample_%s" % s for s in ids))
    parts.append(r"""
int main(void) {
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        char *p = line, *end;
        long idx = strtol(p, &end, 10);
        if (end == p) continue;
        p = end;
        long n = strtol(p, &end, 10);
        p = end;
        long long a[8] = {0};
        for (int i = 0; i < n && i < 8; i++) { a[i] = strtoll(p, &end, 10); p = end; }
        int64_t r = fns[idx](a[0], a[1], a[2], a[3]);
        printf("%lld\n", (long long)r);
    }
    return 0;
}
""")
    parts.insert(0, "#include <stdlib.h>")
    open(out_c, "w").write("\n".join(parts))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--n", type=int, default=500)
    g.add_argument("--seed", type=int, default=20261209)
    g.add_argument("--out", default="samples")
    g.add_argument("--answers", default="answers")
    g.add_argument("--embed", type=int, default=0)
    g.add_argument("--embed-dir", default="embedded")
    for name in ("run", "dis"):
        s = sub.add_parser(name)
        s.add_argument("file")
        if name == "run":
            s.add_argument("args", nargs="*", type=int)
    c = sub.add_parser("check")
    c.add_argument("samples")
    c.add_argument("answers")
    d = sub.add_parser("driver")
    d.add_argument("answers")
    d.add_argument("out")
    e = sub.add_parser("embed")
    e.add_argument("file")
    e.add_argument("out")
    e.add_argument("name")
    a = ap.parse_args()
    if a.cmd == "gen":
        index, embeds = gen(a.n, a.seed, a.out, a.answers, a.embed)
        os.makedirs(a.embed_dir, exist_ok=True)
        for stem, image in embeds:
            embed(image, os.path.join(a.embed_dir, "sample_%s.c" % stem), "sample_%s" % stem)
        loops = sum(r["loop"] for r in index)
        print("generated %d samples (%d with a loop, %d with a branch); %d for embedding; bytes %d..%d" % (
            len(index), loops, sum(1 for r in index if r["branch"]), len(embeds), min(r["bytes"] for r in index), max(r["bytes"] for r in index)))
    elif a.cmd == "run":
        print(run_image(open(a.file, "rb").read(), a.args))
    elif a.cmd == "dis":
        p = unpack(open(a.file, "rb").read())
        print("arity %d, locals %d, %d bytes of code" % (p["arity"], p["nlocals"], len(p["code"])))
        print(disassemble(p["code"]))
    elif a.cmd == "check":
        bad = 0
        for f in sorted(os.listdir(a.samples)):
            if not f.endswith(".io"):
                continue
            image = open(os.path.join(a.samples, f[:-3] + ".bc"), "rb").read()
            for line in open(os.path.join(a.samples, f)):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                left, right = line.split(" -> ")
                got = run_image(image, [int(x) for x in left.split()])
                if got != int(right):
                    bad += 1
        print("check: %d mismatches" % bad)
        sys.exit(1 if bad else 0)
    elif a.cmd == "driver":
        driver(a.answers, a.out)
    elif a.cmd == "embed":
        embed(open(a.file, "rb").read(), a.out, a.name)


if __name__ == "__main__":
    main()
