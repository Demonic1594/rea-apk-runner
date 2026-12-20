#!/usr/bin/env python3
"""Decode every obfuscated string literal of a smali tree by RUNNING its decoders.

The vendor's builds (Kawaii, the Kawaii Launcher) encode their string literals and decode them at run time with small
static methods that take their constants out of a static long[] key: a few arithmetic templates, each class its own
key, and different decoders per class. This reads the methods as Dalvik and interprets them (the subset these decoders
use: integer and long arithmetic, array and static field access, StringBuilder and String), so no template has to be
recognised: <clinit> of a class is run for its key, and then each decoder is run on every literal the tree hands to it.

   dexdec.py TREE [CLASS ...]          prints  <class of the literal>  <decoder>  <decoded text>
                                        (CLASS: only the literals written in these classes)
   dexdec.py TREE --find WORD ...      only the decoded texts that contain one of the words (case-insensitive)
A literal that is plain ASCII is left alone. A decoding that holds characters outside 32..126 is marked (odd)."""
import glob
import os
import re
import sys

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


def s32(x):
    x &= MASK32
    return x - (1 << 32) if x & 0x80000000 else x


def s64(x):
    x &= MASK64
    return x - (1 << 64) if x & (1 << 63) else x


def u32(x):
    return x & MASK32


class Unsupported(Exception):
    pass


class Obj:
    def __init__(self, kind, **kw):
        self.kind = kind
        self.__dict__.update(kw)


class Class:
    def __init__(self, path, root):
        self.path = path
        self.name = "L" + os.path.relpath(path, root)[:-6].replace(os.sep, "/") + ";"
        self.text = open(path, encoding="utf-8").read()
        self.statics = {}
        self.methods = {}
        for m in re.finditer(r"^\.method ([^\n]*)\n(.*?)^\.end method", self.text, re.S | re.M):
            header = m.group(1)
            sig = header.split()[-1]
            name = re.match(r"([\w$<>]+)(\([^)]*\))", sig)
            if not name:
                continue
            self.methods[(name.group(1), name.group(2))] = Method(self, header, m.group(2))

    def clinit(self, world):
        key = ("<clinit>", "()")
        if key in self.methods and not self.statics.get("\0clinit"):
            self.statics["\0clinit"] = True                   # marked first: a decoder read while it runs must not start it again
            try:
                self.methods[key].run(world, [])
            except Unsupported:
                pass                                           # its key is usually stored before what cannot run here (a library load, a looper)


class Method:
    def __init__(self, cls, header, body):
        self.cls = cls
        self.header = header
        self.static = "static" in header
        self.isize = re.search(r"\.registers (\d+)", body)
        self.locals = re.search(r"\.locals (\d+)", body)
        # the parameter words of the method (an instance method has its receiver first; longs and doubles take two)
        words, i, pl = (0 if self.static else 1), 0, (re.search(r"\(([^)]*)\)", header.split()[-1]).group(1) if "(" in header else "")
        while i < len(pl):
            if pl[i] == "L":
                i = pl.index(";", i) + 1
            else:
                i += 1
            while i < len(pl) and pl[i] == "[":
                i += 1
            words += 2 if pl[i - 1] in "JD" and (i < 2 or pl[i - 2] != "[") else 1
        self.params = words
        self.ins = []
        self.labels = {}
        for raw in re.sub(r"\n[ \t]*\n", "\n", body).split("\n"):
            l = raw.strip()
            if not l or l.startswith((".line", ".registers", ".locals", ".param", ".annotation", ".end annotation", ".prologue", ".source", "#", ".catch", ".catchall")):
                continue
            if l.startswith(":"):
                self.labels[l.split()[0]] = len(self.ins)
                continue
            self.ins.append(l)

    def reg(self, r, args):
        if r.startswith("v"):
            return int(r[1:])
        n = int(self.isize.group(1)) if self.isize else (int(self.locals.group(1)) + self.params)
        return n - self.params + int(r[1:])

    def run(self, world, args, trace=None):
        R = {}
        for i, a in enumerate(args):
            R[n - self.params + i if (n := (int(self.isize.group(1)) if self.isize else int(self.locals.group(1)) + self.params)) and False else 0] = a   # placeholder, set below
        # parameter registers: the last `params` registers
        n = int(self.isize.group(1)) if self.isize else int(self.locals.group(1)) + self.params
        for i in range(n):
            R.setdefault(i, 0)
        for i, a in enumerate(args):
            R[n - self.params + i] = a
        pc = 0
        steps = 0
        while pc < len(self.ins):
            steps += 1
            if steps > 200000:
                raise Unsupported("too many steps")
            l = self.ins[pc].split("#")[0].strip()            # baksmali writes the float reading of an int literal as a comment
            mm = re.match(r"(\S+)(?:\s+(.*))?$", l)
            op, rest = mm.group(1), (mm.group(2) or "").strip()
            if op.startswith("invoke-"):
                m = re.match(r"\{([^}]*)\}, (\S+)", rest)
                regs, ref = m.group(1), m.group(2)
                if ".." in regs:                                  # invoke-*/range {v0 .. v3}
                    a, b = regs.split("..")
                    rl = list(range(self.reg(a.strip(), None), self.reg(b.strip(), None) + 1))
                else:
                    rl = [self.reg(x.strip(), None) for x in regs.split(",") if x.strip()] if regs.strip() else []
                clsname, meth = ref.split("->")
                mname, mproto, _ = re.match(r"([\w$<>]+)(\([^)]*\))(.*)", meth).group(1, 2, 3)
                vals = [R.get(x, 0) for x in rl]
                res = world.invoke(self, clsname, mname, mproto, vals)
                nxt = self.ins[pc + 1] if pc + 1 < len(self.ins) else ""
                if nxt.startswith("move-result"):
                    d = self.reg(nxt.split()[1].split(",")[0], None)
                    R[d] = res if res is not None else 0
                    if nxt.startswith("move-result-wide"):
                        R[d + 1] = (res or 0) >> 32
                    pc += 2
                    continue
                pc += 1
                continue
            if op.startswith("goto"):
                target = rest.split()[-1]
                pc = self.labels[target]
                continue
            if op.startswith("if-"):
                m = re.match(r"(\S+), (\S+)(?:, (:?\S+))?$", rest)
                kind = op[3:]
                a = R.get(self.reg(m.group(1), None), 0)
                b = R.get(self.reg(m.group(2), None), 0) if kind in ("eq", "ne", "lt", "ge", "gt", "le") else 0
                take = {"eq": a == b, "ne": a != b, "lt": s32(a) < s32(b), "ge": s32(a) >= s32(b), "gt": s32(a) > s32(b), "le": s32(a) <= s32(b),
                        "eqz": a == 0, "nez": a != 0, "ltz": s32(a) < 0, "gez": s32(a) >= 0, "gtz": s32(a) > 0, "lez": s32(a) <= 0}[kind]
                if take:
                    pc = self.labels[m.group(3) if m.group(3) else m.group(2)]
                    continue
                pc += 1
                continue
            if op in ("return-void", "return", "return-wide", "return-object"):
                return R.get(self.reg(rest, None), 0) if rest else None
            if op == "nop" or op.startswith("check-cast") or op.startswith("."):
                pc += 1
                continue
            m = re.match(r'(\S+), ("(?:[^"\\]|\\.)*")$', rest)
            if m:                                             # const-string with its literal
                dst, parts = m.group(1), [m.group(2)]
            else:
                dst, parts = rest.split(",")[0].strip(), [x.strip() for x in rest.split(",")[1:]]
            d = self.reg(dst, None)
            base, _, mode = op.partition("/")
            lit = lambda s: int(s.replace("L", "").replace("l", ""), 0)
            src = lambda i: R.get(self.reg(parts[i], None), 0)
            BIN = {"add": lambda x, y: x + y, "sub": lambda x, y: x - y, "mul": lambda x, y: x * y,
                   "div": lambda x, y: (abs(x) // abs(y)) * (1 if (x < 0) == (y < 0) else -1) if y else 0,
                   "rem": lambda x, y: x - y * ((abs(x) // abs(y)) * (1 if (x < 0) == (y < 0) else -1)) if y else 0,
                   "and": lambda x, y: x & y, "or": lambda x, y: x | y, "xor": lambda x, y: x ^ y,
                   "shl": lambda x, y: x << (y & 63), "shr": lambda x, y: x >> (y & 63), "ushr": lambda x, y: (x & MASK32) >> (y & 31)}
            try:
                if op.startswith("const-string"):
                    raw = parts[0][1:-1]
                    out_, i = [], 0
                    while i < len(raw):
                        if raw[i] == "\\" and i + 1 < len(raw):
                            n_ = raw[i + 1]
                            if n_ == "u":
                                j = i + 2
                                while j < len(raw) and j < i + 6 and raw[j] == "u":
                                    j += 1
                                out_.append(chr(int(raw[j:j + 4], 16)))
                                i = j + 4
                                continue
                            out_.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}[n_])
                            i += 2
                        else:
                            out_.append(raw[i])
                            i += 1
                    R[d] = "".join(out_)
                elif base == "const" or op == "const/4":
                    R[d] = lit(parts[0]) & MASK32
                elif base == "const-wide":
                    v = lit(parts[0])
                    if mode == "16":
                        v = v - 0x10000 if v & 0x8000 else v
                    elif mode == "32":
                        v = v - 0x100000000 if v & 0x80000000 else v
                    elif mode == "high16":
                        v = (v & 0xFFFF) << 48
                    R[d] = v & MASK64
                elif base in ("move", "move-object", "move-wide"):
                    R[d] = src(0)
                    if base == "move-wide" or (base == "move" and mode not in ("object",)):
                        R[d + 1] = R.get(self.reg(parts[0], None) + 1, 0)
                elif op == "new-array":
                    R[d] = [0] * s32(src(0))
                elif op == "array-length":
                    R[d] = len(R.get(self.reg(parts[0], None), []))
                elif base.startswith("aget"):
                    arr = R.get(self.reg(parts[0], None))
                    if not isinstance(arr, list):
                        raise Unsupported("aget on %r" % (arr,))
                    R[d] = arr[s32(src(1))]
                elif base.startswith("aput"):
                    R[self.reg(parts[0], None)][s32(src(1))] = R.get(d, 0)
                elif base.startswith("sget"):
                    ref = parts[0]
                    cls_, fld = ref.split("->")
                    R[d] = world.static(cls_, fld.split(":")[0])
                elif base.startswith("sput"):
                    ref = parts[0]
                    cls_, fld = ref.split("->")
                    world.set_static(cls_, fld.split(":")[0], R.get(d, 0))
                elif base.startswith("iget") or base.startswith("iput"):
                    raise Unsupported(op)
                elif op == "new-instance":
                    R[d] = Obj("instance", type=parts[0])
                elif op == "long-to-int":
                    R[d] = u32(src(0))
                elif op == "int-to-long":
                    R[d] = u32(src(0))
                    R[d + 1] = 0
                elif op in ("int-to-char", "int-to-short"):
                    R[d] = src(0) & 0xFFFF
                elif op == "int-to-byte":
                    R[d] = u32(s32(src(0) & 0xFF << 24) >> 24) if (src(0) & 0x80) else src(0) & 0xFF
                elif op == "not-int":
                    R[d] = u32(~src(0))
                elif op == "neg-int":
                    R[d] = u32(-s32(src(0)))
                elif op == "not-long":
                    R[d] = (~src(0)) & MASK64
                elif op.endswith("long") and base.split("-")[0] in BIN and base.split("-")[1] == "long":
                    pass
                elif base in ("add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int",
                              "add-long", "sub-long", "mul-long", "div-long", "rem-long", "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long"):
                    kind = base.split("-")[0]
                    if mode == "2addr":
                        a_, b_ = R.get(d, 0), src(0)
                    elif mode in ("lit8", "lit16"):
                        a_, b_ = src(0), lit(parts[1])
                    else:
                        a_, b_ = src(0), src(1)
                    if base.endswith("long"):
                        R[d] = BIN[kind](s64(a_), s64(b_)) & MASK64
                    else:
                        R[d] = u32(BIN[kind](s32(a_), s32(b_)))
                elif op == "add-int/lit8":
                    R[d] = u32(s32(src(0)) + lit(parts[1]))
                elif op in ("shr-int/lit8", "shl-int/lit8", "shr-int/lit16", "shl-int/lit16", "ushr-int/lit8"):
                    R[d] = u32(BIN[op.split("-")[0]](s32(src(0)), lit(parts[1])))
                elif op == "int-to-float" or op == "float-to-int" or op.startswith("float") or op.startswith("double"):
                    raise Unsupported(op)
                elif op == "filled-new-array" or op == "sparse-switch" or op == "packed-switch":
                    raise Unsupported(op)
                else:
                    raise Unsupported(op)
            except Unsupported:
                raise
            except Exception as ex:                       # noqa
                raise Unsupported("%s (%s)" % (op, ex))
            pc += 1
        return None


class World:
    def __init__(self, classes):
        self.classes = classes

    def class_of(self, name):
        c = self.classes.get(name)
        if c is None:
            raise Unsupported("unknown class %s" % name)
        return c

    def static(self, cls, field):
        c = self.class_of(cls)
        c.clinit(self)
        if field not in c.statics:
            v = c.statics.get(field)                                           # a long[] read before it is filled: give a zero array
            if v is None:
                c.statics[field] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            return c.statics[field]
        return c.statics[field]

    def set_static(self, cls, field, value):
        self.class_of(cls).statics[field] = value

    def invoke(self, method, cls, name, proto, vals):
        if cls == "Ljava/lang/StringBuilder;":
            me = vals[0]
            if name == "<init>":
                me.__dict__["sb"] = []
                return None
            if name == "append":
                v = vals[1]
                if isinstance(v, int):
                    if proto.startswith("(I)"):
                        v = str(s32(v))
                    elif proto.startswith("(J)"):
                        v = str(s64(v))
                    elif proto.startswith("(C)"):
                        v = chr(v & 0xFFFF)
                    elif proto.startswith("(Z)"):
                        v = "true" if v else "false"
                me.sb.append(v if isinstance(v, str) else self.to_text(v))
                return me
            if name == "toString":
                return "".join(me.sb)
        if cls == "Ljava/lang/Object;" and name == "<init>":
            return None
        if cls == "Ljava/lang/String;" and isinstance(vals[0], str):
            s = vals[0]
            if name == "length":
                return len(s)
            if name == "charAt":
                return ord(s[s32(vals[1])])
            if name == "isEmpty":
                return int(len(s) == 0)
            if name == "concat":
                return s + vals[1]
            if name == "equals":
                return int(s == vals[1])
            if name == "hashCode":
                h = 0
                for ch in s:
                    h = (31 * h + ord(ch)) & MASK32
                return h
            if name == "indexOf":
                return s.find(vals[1], s32(vals[2]) if len(vals) > 2 else 0)
            if name == "substring":
                return s[s32(vals[1]):s32(vals[2]) if len(vals) > 2 else len(s)]
        if cls == "Ljava/lang/Math;":
            a = [s32(v) for v in vals]
            return {"abs": abs(a[0]), "max": max(a), "min": min(a)}[name] if name in ("abs", "max", "min") else None
        if cls == "Ljava/lang/Integer;" and name in ("valueOf", "intValue", "parseInt"):
            return vals[0] if name != "parseInt" else int(vals[0], 16 if len(vals) > 1 else 10)
        c = self.classes.get(cls)
        if c is None:
            raise Unsupported("invoke %s->%s" % (cls, name))
        c.clinit(self)
        m = c.methods.get((name, proto))
        if m is None:
            raise Unsupported("invoke %s->%s%s" % (cls, name, proto))
        return m.run(self, vals)

    def to_text(self, v):
        return str(v)


def main():
    root = sys.argv[1]
    args = sys.argv[2:]
    if args and args[0] == "--find":
        words = [w.lower() for w in args[1:]]
        wanted = None
    else:
        words = None
        wanted = args or None
    classes = {}
    for f in glob.glob(os.path.join(root, "**", "*.smali"), recursive=True):
        if "/androidx/" in f or "/kotlin" in f or "/com/google" in f or "/org/" in f:
            continue
        c = Class(f, root)
        classes[c.name] = c
    world = World(classes)
    n = ok = odd = uns = 0
    call = re.compile(r'^\s*const-string(?:/jumbo)? (\S+), "((?:[^"\\]|\\.)*)"\n\s*(?:\.line -?\d+\n\s*)*invoke-static(?:/range)? \{([^}]*)\}, (L[\w/$]+;)->([\w$<>]+)(\(Ljava/lang/String;[^)]*\))Ljava/lang/String;', re.M)
    for cname in sorted(classes):
        c = classes[cname]
        if wanted and not any(w in cname for w in wanted):
            continue
        for m in call.finditer(c.text):
            n += 1
            regs = [x.strip() for x in m.group(3).split(",")]
            if regs != [m.group(1)]:
                continue                                   # other arguments than the literal: a decoder with more input
            raw = m.group(2)
            if "\\u" not in raw:
                continue
            try:
                meth = Method(c, "", '.registers 4\n' + m.group(0).strip() + "\n    move-result-object v0\n    return-object v0\n")
                out = meth.run(world, [])
            except Unsupported as ex:
                uns += 1
                out = None
                if os.environ.get("DEXDEC_DEBUG") and uns <= 25:
                    sys.stderr.write("not run: %s -> %s.%s : %s | %s\n" % (cname.split("/")[-1][:-1], m.group(4).split("/")[-1][:-1], m.group(5), ex, m.group(2)[:50]))
            if out is None or not isinstance(out, str):
                continue
            ok += 1
            tag = "  (odd)" if any(ord(ch) < 32 or ord(ch) > 0x7e for ch in out) else ""
            if tag:
                odd += 1
            if words is None or any(w in out.lower() for w in words):
                print("%-28s %-22s %s%s" % (cname.split("/")[-1][:-1][:28], (m.group(4).split("/")[-1][:-1] + "." + m.group(5))[:22], out[:170].replace("\n", "\\n"), tag))
    sys.stderr.write("%d literal(s) handed to decoders, %d decoded, %d odd, %d not run\n" % (n, ok, odd, uns))


if __name__ == "__main__":
    main()
