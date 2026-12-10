#!/usr/bin/env python3
"""
vmtrace.py - the virtual machine of the Kawaii 1.9.1 engine, read out of emulated runs.

The licence logic of the engine is not ordinary code: it is an interpreter whose handlers are scattered
over the executable image and whose program is a byte stream that is walked DOWNWARD (the instruction
pointer decreases). Every handler loads the operand of its instruction just below the pointer (1, 2, 4
or 8 bytes), decodes it (mostly XOR with a rolling key register) and moves the pointer by the length of
the instruction. This tool reads the access lists that emu/ctx.py writes (STEM.reads.txt: every memory
read with the instruction that made it) and turns them into:

  fetch      a read of the program stream (address inside the executable image, outside the state tables)
  dispatch   a read of the state table at engine+0x22a6000..0x22a7000 (indirect jumps of the flattening)
  data       a read of the engine's data (the flags, the capability, the locks)
  stack      a read of the thread's stack or of the engine's hidden stack (copies of the capability ...)
  import     a read of the engine's import table (engine+0x6038000..)

  vmtrace.py summary RUN.reads.txt [RUN2.reads.txt ...]        one section per run
  vmtrace.py fetch  RUN.reads.txt [--from N] [--count N]       the program stream in execution order
  vmtrace.py diff   A.reads.txt B.reads.txt                    where two runs stop doing the same thing
  vmtrace.py tsv    RUN.reads.txt OUT.tsv                      every event as a table
  vmtrace.py dispatch RUN.taint                                 how the machine decides where to go (taint table)
  vmtrace.py decode  RUN.reads.txt RUN.regs [--from N --count N]  every fetched field with its decoded value
  vmtrace.py keys    RUN.keys                                  what the decoded fields of a run look like
  vmtrace.py instr   RUN.keys RUN.regs [--count N]               the fields grouped into instructions
"""
import argparse
import os
import collections
import re
import sys

LINE = re.compile(r"^E\+0x([0-9a-f]+)\s+(.*?)\s+\[0x([0-9a-f]+)(?: \(E\+0x([0-9a-f]+)\))?\] (\d+) = 0x([0-9a-f]+)")
CODE_LO, CODE_HI = 0x2451000, 0x3820000            # the executable image (dump-b6)
DATA_LO, DATA_HI = 0x2210000, 0x2451000            # the engine's data (dump-b4: 0x2210000..)
STATE_LO, STATE_HI = 0x22a6000, 0x22a7000          # the state table of the flattened dispatch
IMPORT_LO = 0x6038000


def kind(off):
    if off is None:
        return "outside"
    if STATE_LO <= off < STATE_HI:
        return "dispatch"
    if off >= IMPORT_LO:
        return "import"
    if DATA_LO <= off < DATA_HI:
        return "data"
    if CODE_LO <= off < CODE_HI:
        return "fetch"
    return "other"


def load(path):
    rows = []
    for i, l in enumerate(open(path, encoding="utf-8", errors="replace")):
        m = LINE.match(l.rstrip("\n"))
        if not m:
            continue
        addr, off = int(m.group(3), 16), (int(m.group(4), 16) if m.group(4) else None)
        ins = m.group(2).split(" | ")
        rows.append({"step": len(rows), "pc": int(m.group(1), 16), "ins": ins, "addr": addr, "off": off,
                     "size": int(m.group(5)), "value": int(m.group(6), 16), "kind": kind(off)})
    return rows


def ranges(addrs):
    out = []
    for a in sorted(addrs):
        if out and a - out[-1][1] <= 64:
            out[-1][1] = a
        else:
            out.append([a, a])
    return out


def summary(path):
    rows = load(path)
    print("== %s" % path)
    print("   %d reads: %s" % (len(rows), ", ".join("%s %d" % kv for kv in sorted(collections.Counter(r["kind"] for r in rows).items()))))
    f = [r for r in rows if r["kind"] == "fetch"]
    if f:
        handlers = collections.Counter(r["pc"] for r in f)
        sizes = collections.Counter(r["size"] for r in f)
        dec = collections.Counter()
        for r in f:
            for ins in r["ins"][1:]:
                m = re.match(r"(\w+)", ins)
                if m:
                    dec[m.group(1)] += 1
        print("   fetches: %d from %d handler(s); operand sizes %s" % (len(f), len(handlers), dict(sorted(sizes.items()))))
        print("   program regions: %s" % ", ".join("E+0x%x..0x%x" % tuple(rg) for rg in ranges({r["off"] for r in f})))
        print("   the handlers' most frequent instructions after the load: %s" % ", ".join("%s %d" % kv for kv in dec.most_common(10)))
        top = handlers.most_common(12)
        print("   the handlers seen most: %s" % ", ".join("E+0x%x (%d)" % kv for kv in top))
        # how the pointer moves: the distance from one operand to the next
        moves = collections.Counter()
        jumps = []
        for a, b in zip(f, f[1:]):
            d = a["off"] - b["off"]
            moves[d] += 1
            if d < 0 or d > 32:
                jumps.append((b["step"], a["off"], b["off"], d))
        print("   pointer moves from one operand to the next, most frequent first (negative = a jump, positive = the usual small step down): %s" % ", ".join("%+d x%d" % kv for kv in moves.most_common(14)))
        print("   %d jump(s) (a move that is not a small step downward)" % len(jumps))
        for st, frm, to, d in jumps[:12]:
            print("      step %6d: E+0x%x -> E+0x%x (%+d)" % (st, frm, to, -d))
    d = [r for r in rows if r["kind"] == "data"]
    if d:
        by = collections.OrderedDict()
        for r in d:
            by.setdefault((r["off"], r["size"]), []).append(r)
        print("   engine data read: %d distinct address(es); in order of first read:" % len(by))
        for (off, size), rs in list(by.items())[:24]:
            print("      E+0x%-8x %d byte(s) x%-3d first at step %-5d values %s" % (off, size, len(rs), rs[0]["step"], " ".join("%x" % (r["value"] & ((1 << (8 * size)) - 1)) for r in rs[:6])))
    s = [r for r in rows if r["kind"] == "dispatch"]
    if s:
        print("   state table: %s" % ", ".join("E+0x%x" % r["off"] for r in s))
    out = [r for r in rows if r["kind"] == "import"]
    if out:
        print("   import table: %s" % ", ".join(sorted({"E+0x%x" % r["off"] for r in out})))


def fetch_list(path, start, count):
    rows = load(path)
    f = [r for r in rows if r["kind"] == "fetch"]
    for a, b in zip(f, f[1:]):
        a["move"] = a["off"] - b["off"]
    if f:
        f[-1]["move"] = 0
    for r in f[start:start + count]:
        print("%6d  handler E+0x%-8x operand E+0x%-8x %d byte(s) = %-16s next is %+4d away   %s" % (
            r["step"], r["pc"], r["off"], r["size"], "%x" % r["value"], -r.get("move", 0), " | ".join(r["ins"][:3])[:90]))


def diff(pa, pb):
    a, b = load(pa), load(pb)
    fa = [r for r in a if r["kind"] == "fetch"]
    fb = [r for r in b if r["kind"] == "fetch"]
    print("A: %d reads, %d fetches   B: %d reads, %d fetches" % (len(a), len(fa), len(b), len(fb)))
    n = 0
    while n < min(len(fa), len(fb)) and (fa[n]["pc"], fa[n]["off"], fa[n]["size"], fa[n]["value"]) == (fb[n]["pc"], fb[n]["off"], fb[n]["size"], fb[n]["value"]):
        n += 1
    print("the program stream is executed identically for %d of %d / %d fetches" % (n, len(fa), len(fb)))
    for label, rows in (("A", fa), ("B", fb)):
        if n < len(rows):
            r = rows[n]
            print("   %s continues with: handler E+0x%x, operand E+0x%x, %d byte(s) = %x   %s" % (label, r["pc"], r["off"], r["size"], r["value"], " | ".join(r["ins"][:3])[:80]))
    # the same with the operand VALUES ignored (where does control flow itself diverge?)
    m = 0
    while m < min(len(fa), len(fb)) and (fa[m]["pc"], fa[m]["off"], fa[m]["size"]) == (fb[m]["pc"], fb[m]["off"], fb[m]["size"]):
        m += 1
    print("ignoring the values: identical for %d fetches" % m)
    da = collections.OrderedDict()
    db = collections.OrderedDict()
    for r in a:
        if r["kind"] == "data":
            da.setdefault(r["off"], r)
    for r in b:
        if r["kind"] == "data":
            db.setdefault(r["off"], r)
    only_a = [off for off in da if off not in db]
    only_b = [off for off in db if off not in da]
    print("engine data read only by A: %s" % ", ".join("E+0x%x" % x for x in only_a[:16]))
    print("engine data read only by B: %s" % ", ".join("E+0x%x" % x for x in only_b[:16]))
    common = [off for off in da if off in db and da[off]["value"] != db[off]["value"]]
    print("read by both with different values: %s" % ", ".join("E+0x%x (%x -> %x)" % (x, da[x]["value"], db[x]["value"]) for x in common[:16]))
    sa = [r for r in a if r["kind"] == "stack"]
    sb = [r for r in b if r["kind"] == "stack"]
    print("stack reads: A %d, B %d" % (len(sa), len(sb)))


def lift(reads, regs, out, start=0, count=0):
    """every executed instruction of the machine with its effect: the handler, the operand, the register
    that pointed at the operand, and every register the handler changed (old -> new)"""
    rows = [r for r in load(reads) if r["kind"] == "fetch"]
    lines = [l.split() for l in open(regs) if l.strip()]
    if len(lines) != len(rows):
        print("lift: %d fetches but %d register lines - the files are not from the same run" % (len(rows), len(lines)), file=sys.stderr)
    prev = None
    out_lines = ["step  handler       operand          size  value            pointer register(s)   registers changed since the previous fetch (old -> new)"]
    for r, l in zip(rows, lines):
        regs = [int(x, 16) for x in l[2:]]
        a = r["addr"]
        ptrs = ["x%d" % i for i, v in enumerate(regs) if a <= v < a + 0x40]
        if prev is not None:
            ch = []
            for i, (p, v) in enumerate(zip(prev, regs)):
                if p != v:
                    d = (v - p) & 0xFFFFFFFFFFFFFFFF
                    ds = ("%+d" % (d - (1 << 64))) if d >= 0x8000000000000000 else ("+%d" % d)
                    tag = "x%d" % i if i < 31 else "sp"
                    if a <= v < a + 0x40 or a <= p < a + 0x40:
                        ch.append("%s=%x (%s) *" % (tag, v, ds))
                    else:
                        ch.append("%s (%s)" % (tag, ds))
            changes = " ".join(ch)
        else:
            changes = "(first)"
        prev = regs
        out_lines.append("%5d  E+0x%-8x  E+0x%-8x  %d     %-16s %-20s %s" % (r["step"], r["pc"], r["off"], r["size"], "%x" % r["value"], ",".join(ptrs), changes))
    open(out, "w").write("\n".join(out_lines) + "\n")
    for l in out_lines[:1 + count]:
        print(l[:230])


def dispatch(path):
    """the statistics of a taint table (emu/ctx.py --taint): how the machine decides where to go"""
    import collections
    import statistics
    rows = []
    trailer = ""
    for l in open(path, encoding="utf-8", errors="replace"):
        if l.startswith("# indirect"):
            trailer = l.strip()
            continue
        if l.startswith("#") or not l.strip():
            continue
        rows.append(l.rstrip("\n").split("\t"))
    sizes = collections.Counter(int(r[3]) for r in rows)
    lengths = [int(r[5]) for r in rows if r[5].isdigit()]
    decided = 0
    points = collections.Counter()
    sinks = collections.Counter()
    carry = [0, 0, 0]
    for r in rows:
        any_dep = False
        for g, cell in enumerate(r[6:9]):
            data, _, ctrl = cell.partition("/")
            for x in data.split(","):
                if x and x != "-":
                    sinks[x] += 1
                    carry[g] += 1
            if ctrl and ctrl != "-":
                any_dep = True
                for c in ctrl.split(","):
                    points[c.split("(")[0]] += 1
        decided += any_dep
    print("== %s" % path)
    print("   %d fetches; field sizes %s" % (len(rows), dict(sorted(sizes.items()))))
    if lengths:
        print("   engine instructions between two fetches: min %d, median %d, max %d, mean %.0f (%d in total)" % (
            min(lengths), statistics.median(lengths), max(lengths), sum(lengths) / len(lengths), sum(lengths)))
    print("   a fetched field decides a branch or an indirect jump before the next fetch in %d of %d cases; %d distinct decision points" % (decided, len(rows), len(points)))
    for pc, n in points.most_common(10):
        print("      %-12s %d" % (pc, n))
    print("   registers that hold something of a field one fetch later (most frequent): %s" % ", ".join("%s %d" % kv for kv in sinks.most_common(10)))
    print("   fields still alive in registers 1, 2 and 3 fetches later: %d, %d, %d register mentions" % tuple(carry))
    if trailer:
        print("   " + trailer)


# ---------------------------------------------------------------- the key, and what every field decodes to
IMAGE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "work", "kawaii-nokey", "dump-b6", "zstdmid.2451000.r-x.13d0000.bin")
IMAGE_BASE = 0x2451000


def load_image(path=None):
    path = path or IMAGE
    return (open(path, "rb").read(), IMAGE_BASE) if os.path.exists(path) else (None, IMAGE_BASE)


def decode(reads, regs, image=None, start=0, count=0):
    """Every fetched field with its decoded value.

    A handler starts with the load of its field, and the next thing it does with the loaded register is
    (nearly always) an XOR with the key register (`eor w7, w7, w20`). The key is folded with every decoded
    field (`eor x20, x20, x7`), so the decoded value is the key before the fold XOR the key after it - and
    both are in the register trace: at this fetch and at the next. Nothing has to be guessed about the bit
    permutation in between: its result IS the folded value."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    img, ibase = load_image(image) if image is None else (open(image, "rb").read(), IMAGE_BASE)
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    rows = [r for r in load(reads) if r["kind"] == "fetch"]
    lines = [l.split() for l in open(regs) if l.strip()]
    n = min(len(rows), len(lines))
    out = []
    import collections
    stat = collections.Counter()
    for i in range(start, min(n, start + count) if count else n):
        r = rows[i]
        if i + 1 >= n:
            break
        x = [int(v, 16) for v in lines[i][2:]]
        x2 = [int(v, 16) for v in lines[i + 1][2:]]
        pc = r["pc"]
        key = None
        dest = None
        if img is not None and ibase <= pc < ibase + len(img):
            off = pc - ibase
            ins = list(md.disasm(img[off:off + 20], pc))
            dest = None
            if ins and ins[0].mnemonic.startswith("ld"):
                dest = ins[0].op_str.split(",")[0].strip()
                stat["load"] += 1
                for k in ins[1:4]:
                    ops = [o.strip() for o in k.op_str.split(",")]
                    if k.mnemonic == "eor" and len(ops) == 3 and ops[0] == dest and dest in ops[1:3]:
                        other = ops[1] if ops[2] == dest else ops[2]
                        if other.startswith(("x", "w")) and other[1:].isdigit():
                            key = int(other[1:])
            elif ins:
                stat["not a load"] += 1
        rec = {"step": r["step"], "pc": pc, "addr": r["off"], "size": r["size"], "raw": r["value"], "dest": dest, "key": key}
        if key is not None:
            before, after = x[key], x2[key]
            dec = before ^ after
            rec["k0"], rec["k1"] = before, after
            rec["decoded"] = dec
            stat["key found"] += 1
            if dec >= (1 << r["size"] * 8):
                stat["decoded wider than the field (more than one fold, or the key register changed otherwise"] += 1
            elif r["size"] in (1, 2):
                stat["1-2 byte fields decoded"] += 1
                if dec % 8 == 0:
                    stat["... a multiple of 8 (an offset in the frame)"] += 1
                if dec < 64:
                    stat["... below 64 (an index)"] += 1
        else:
            stat["no key"] += 1
        out.append(rec)
    return out, stat


def print_decode(reads, regs, start, count, image=None):
    recs, stat = decode(reads, regs, image, start, count)
    print("%5s %-11s %-4s %-16s %-5s %-18s %-18s %s" % ("step", "handler", "size", "raw", "key", "key before", "key after", "decoded"))
    for rec in recs:
        if "decoded" in rec:
            print("%5d E+0x%-8x %-4d %-16x x%-4d %016x %016x %x %s" % (
                rec["step"], rec["pc"], rec["size"], rec["raw"], rec["key"], rec["k0"], rec["k1"], rec["decoded"],
                "(frame offset %d = slot %d)" % (rec["decoded"], rec["decoded"] // 8) if rec["size"] <= 2 and rec["decoded"] % 8 == 0 and rec["decoded"] < 4096 else ""))
        else:
            print("%5d E+0x%-8x %-4d %-16x %s" % (rec["step"], rec["pc"], rec["size"], rec["raw"], "(no XOR with a register found)" if "dest" in rec else ""))
    print("--- %d fetches: %s" % (len(recs), ", ".join("%s %d" % kv for kv in sorted(stat.items()))))


def keys_summary(path):
    """what the decoded fields of a run look like (emu/ctx.py --keys)"""
    import collections
    rows = []
    for l in open(path, encoding="utf-8", errors="replace"):
        if l.startswith("#") or not l.strip():
            continue
        p = l.rstrip("\n").split("\t")
        rows.append((int(p[0]), int(p[1].replace("E+0x", ""), 16), int(p[2]), int(p[3].replace("x", "")), int(p[4], 16), int(p[5], 16), int(p[6], 16)))
    print("== %s: %d decoded fields" % (path, len(rows)))
    by = collections.defaultdict(list)
    for r in rows:
        by[r[2]].append(r)
    for w in sorted(by):
        v = [r[6] for r in by[w]]
        c = collections.Counter()
        for x in v:
            if w <= 2:
                if x == 0:
                    c["zero"] += 1
                elif x % 8 == 0 and x < 0x2000:
                    c["multiple of 8 below 0x2000 (an offset in the frame)"] += 1
                elif x < 0x100:
                    c["below 0x100"] += 1
                else:
                    c["other"] += 1
            elif w == 4:
                if x == 0:
                    c["zero"] += 1
                elif x >= 0xff000000:
                    c["negative (>= 0xff000000)"] += 1
                elif x < 0x10000:
                    c["below 0x10000"] += 1
                else:
                    c["0x10000 .. 0xfeffffff"] += 1
            else:
                if 0x2451000 <= x < 0x3820000:
                    c["a pointer into the code image (the stream, a handler)"] += 1
                elif x >= (1 << 63):
                    c["negative"] += 1
                else:
                    c["other"] += 1
        print("   %d byte(s): %d fields: %s" % (w, len(v), ", ".join("%s %d" % kv for kv in c.most_common())))
        top = collections.Counter(v).most_common(6)
        print("      most frequent values: %s" % ", ".join("%#x x%d" % kv for kv in top))
    kregs = collections.Counter(r[3] for r in rows)
    print("   key registers: %s" % ", ".join("x%d %d" % kv for kv in kregs.most_common(8)))


def instructions(keys, regs, image=None):
    """the fetched fields grouped into instructions.

    A handler reads the fields of its instruction through one pointer register that does not move while
    it reads, and moves down by the length of the instruction when it is done. So fields read through the
    same pointer value belong to one instruction; the pointer's move to the next instruction is its length
    (when the next instruction is read through the same register)."""
    import collections
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    img, ibase = load_image(image)
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    lines = [l.split() for l in open(regs) if l.strip()]
    rows = []
    for l in open(keys, encoding="utf-8", errors="replace"):
        if l.startswith("#") or not l.strip():
            continue
        p = l.rstrip("\n").split("\t")
        rows.append({"seq": int(p[0]), "pc": int(p[1].replace("E+0x", ""), 16), "size": int(p[2]), "kreg": int(p[3][1:]),
                    "k0": int(p[4], 16), "k1": int(p[5], 16), "d": int(p[6], 16)})
    groups, cur, prev = [], [], None
    for r in rows:
        k = None
        if img is not None and ibase <= r["pc"] < ibase + len(img):
            ins = next(md.disasm(img[r["pc"] - ibase:r["pc"] - ibase + 4], r["pc"]), None)
            if ins is not None and "[" in ins.op_str:
                mem = ins.op_str[ins.op_str.index("[") + 1:].split(",")[0].strip()
                k = int(mem[1:]) if mem[:1] == "x" and mem[1:].isdigit() else None
        r["preg"] = k
        if r["seq"] - 1 < len(lines) and k is not None and k < 31:
            r["pval"] = int(lines[r["seq"] - 1][2 + k], 16)
        else:
            r["pval"] = None
        if k is None or r["pval"] is None or prev is None or k != prev[0] or r["pval"] != prev[1]:
            if cur:
                groups.append(cur)
            cur = []
        cur.append(r)
        prev = (k, r["pval"]) if k is not None and r["pval"] is not None else None
    if cur:
        groups.append(cur)
    for i, g in enumerate(groups):
        nxt = groups[i + 1][0] if i + 1 < len(groups) else None
        ok = nxt is not None and nxt["preg"] == g[0]["preg"] and g[0]["pval"] is not None and nxt["pval"] is not None
        g[0]["len"] = (g[0]["pval"] - nxt["pval"]) if ok else None
    return rows, [g for g in groups if g]


def print_instructions(keys, regs, count, image=None):
    import collections
    rows, groups = instructions(keys, regs, image)
    print("%d decoded fields in %d instructions" % (len(rows), len(groups)))
    print("fields per instruction: %s" % ", ".join("%d x%d" % (k, n) for k, n in sorted(collections.Counter(len(g) for g in groups).items())))
    pat = collections.Counter(tuple(f["size"] for f in g) for g in groups)
    print("field patterns (widths in reading order): %s" % ", ".join("%s x%d" % ("+".join(str(x) for x in k), n) for k, n in pat.most_common(12)))
    lens = collections.Counter(g[0]["len"] for g in groups if g[0]["len"] is not None)
    print("instruction lengths (bytes the pointer moved down): %s" % ", ".join("%d x%d" % kv for kv in sorted(lens.items())))
    bad = sum(1 for g in groups if g[0]["len"] is not None and (g[0]["len"] <= 0 or g[0]["len"] > 64))
    print("instructions whose pointer moved oddly (a jump inside the same register): %d" % bad)
    print("pointer registers: %s" % ", ".join("x%s %d" % (kv[0] if kv[0] is not None else "?", kv[1]) for kv in collections.Counter(g[0]["preg"] for g in groups).most_common(8)))
    print("--- the first instructions")
    for g in groups[:count]:
        cells = []
        for f in g:
            d = f["d"]
            if f["size"] <= 2 and d % 8 == 0 and 0 < d < 0x2000:
                t = "sp+%#x" % d
            elif f["size"] == 8 and 0x2451000 <= d < 0x3820000:
                t = "E+%#x" % d
            elif f["size"] == 4 and d >= 0x80000000:
                t = "%d" % (d - (1 << 32))
            else:
                t = "%#x" % d
            cells.append("[%dB %s]" % (f["size"], t))
        print("  x%-2s len %3s  %s" % (g[0]["preg"] if g[0]["preg"] is not None else "?", g[0]["len"] if g[0]["len"] is not None else "jump", "  ".join(cells)))


def tsv(path, out):
    rows = load(path)
    with open(out, "w") as f:
        f.write("step\tkind\thandler_pc\taddress_engine\tnumeric_address\tsize\tvalue\tinstructions\n")
        for r in rows:
            f.write("%d\t%s\tE+0x%x\t%s\t0x%x\t%d\t0x%x\t%s\n" % (
                r["step"], r["kind"], r["pc"], ("E+0x%x" % r["off"]) if r["off"] is not None else "",
                r["addr"], r["size"], r["value"], " | ".join(r["ins"]).replace("\t", " ")))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("summary")
    s.add_argument("files", nargs="+")
    f = sub.add_parser("fetch")
    f.add_argument("file")
    f.add_argument("--from", dest="start", type=int, default=0)
    f.add_argument("--count", type=int, default=80)
    d = sub.add_parser("diff")
    d.add_argument("a")
    d.add_argument("b")
    li = sub.add_parser("lift")
    li.add_argument("reads")
    li.add_argument("regs")
    li.add_argument("out")
    li.add_argument("--count", type=int, default=40)
    di = sub.add_parser("dispatch")
    di.add_argument("files", nargs="+")
    ins_ = sub.add_parser("instr")
    ins_.add_argument("keys")
    ins_.add_argument("regs")
    ins_.add_argument("--image", default=None)
    ins_.add_argument("--count", type=int, default=30)
    ke = sub.add_parser("keys")
    ke.add_argument("files", nargs="+")
    de = sub.add_parser("decode")
    de.add_argument("reads")
    de.add_argument("regs")
    de.add_argument("--image", default=None)
    de.add_argument("--from", dest="start", type=int, default=0)
    de.add_argument("--count", type=int, default=0)
    t = sub.add_parser("tsv")
    t.add_argument("file")
    t.add_argument("out")
    a = ap.parse_args()
    if a.cmd == "summary":
        for p in a.files:
            summary(p)
    elif a.cmd == "fetch":
        fetch_list(a.file, a.start, a.count)
    elif a.cmd == "diff":
        diff(a.a, a.b)
    elif a.cmd == "lift":
        lift(a.reads, a.regs, a.out, count=a.count)
    elif a.cmd == "dispatch":
        for f in a.files:
            dispatch(f)
    elif a.cmd == "instr":
        print_instructions(a.keys, a.regs, a.count, a.image)
    elif a.cmd == "keys":
        for f in a.files:
            keys_summary(f)
    elif a.cmd == "decode":
        print_decode(a.reads, a.regs, a.start, a.count, a.image)
    elif a.cmd == "tsv":
        tsv(a.file, a.out)


if __name__ == "__main__":
    main()
