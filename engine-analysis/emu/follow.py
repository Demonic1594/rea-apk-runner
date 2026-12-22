#!/usr/bin/env python3
"""follow.py LIVE LINE REG [MAXSTEPS]     a value's way back through the machine's cells: the value that register REG holds at
the instruction LIVE:LINE (LINE is the index in the first column), step by step through the copies (a store into a cell and
the load of it, a move) until an instruction that MAKES the value: printed with its inputs. Then the same from each input that
is not a small constant, depth first (the indentation is the depth), at most MAXSTEPS steps (default 400).

The machine keeps its working memory in cells on the thread's stack: a value goes through dozens of cells between its making
and its use, and slice.py stops at each cell ("cell"): this walks through them. A line of the output: index, depth,
instruction, reads -> writes, and what kind of step it is; MAKER is where the value is computed.
"""
import re
import sys

path, n0, reg0 = sys.argv[1], int(sys.argv[2]), sys.argv[3]
maxsteps = int(sys.argv[4]) if len(sys.argv) > 4 else 400
L = []
for raw in open(path, encoding="utf-8", errors="replace"):
    f = raw.rstrip("\n").split("\t")
    if len(f) < 7 or not f[0].isdigit():
        continue
    reads = dict(x.split("=", 1) for x in f[3].split(",") if "=" in x)
    writes = dict(x.split("=", 1) for x in f[4].split(",") if "=" in x)
    L.append((int(f[0]), f[1], f[2], reads, writes, f[5]))
idx = {l[0]: i for i, l in enumerate(L)}
LOADS = ("ldr", "ldur", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldp", "ldtr", "ldar", "ldxr", "ldaxr", "ldapr", "ldapr", "ldnp", "ldpsw", "ldtrb", "ldtrh", "ldursb", "ldursh", "ldurb", "ldurh")
MOVES = ("mov", "sxtw", "sxth", "sxtb", "uxtw", "uxth", "uxtb")
steps = [0]
out = []


def writer_of(reg, n):
    for i in range(idx[n] - 1, -1, -1):
        w = L[i][4]
        if reg in w and w[reg] != L[i][3].get(reg):
            return i
    return None


def follow(n, reg, depth, seen):
    if steps[0] >= maxsteps or (n, reg) in seen or len(seen) > 80:
        return
    seen = seen | {(n, reg)}
    steps[0] += 1
    ind = "  " * depth
    w = writer_of(reg, n)
    if w is None:
        out.append("%s%d d%d %s: made before the recording (or never written)" % (ind, n, depth, reg))
        return
    line = L[w]
    m, reads, writes, mem = line[2].split(" ")[0], line[3], line[4], line[5]
    val = writes.get(reg, "?")
    tag = "%d d%d %s  %s -> %s" % (line[0], depth, line[2], ",".join("%s=%s" % kv for kv in reads.items()), ",".join("%s=%s" % kv for kv in writes.items()))
    if m in MOVES:
        out.append("%s%s   (a move)" % (ind, tag))
        srcs = [r for r in reads if r != "31"]
        if srcs:
            follow(line[0], srcs[0], depth, seen)
        return
    if m in LOADS:
        for mk in re.finditer(r"R([0-9a-f]+)\.(\d+)\.([0-9a-f]+)\.([0-9+\-]+)", mem):
            if int(mk.group(3), 16) != int(val, 16) if val != "?" else True:
                continue
            addr = int(mk.group(1), 16)
            ws = [int(x) for x in mk.group(4).split("+") if x not in ("", "-")]
            if 0x76f0a00000 <= addr < 0x76f0c00000 and ws:      # a cell on the thread's stack, written inside the recording
                out.append("%s%s   (the cell 0x%x, written at %s)" % (ind, tag, addr, mk.group(4)))
                # the writer stored this value from one of its registers: the one whose read value is the value
                wl = L[idx[ws[0]]]
                cands = [r for r, v in wl[3].items() if v == val and r != "31"]
                if cands:
                    follow(ws[0], cands[0], depth, seen)
                else:
                    out.append("%s   (the writer at %d did not have the value in a register: %s)" % (ind, ws[0], wl[2]))
                return
        out.append("%s%s   (a load from 0x%x: not a cell: MAKER)" % (ind, tag, addr if 'addr' in dir() else 0))
        return
    # a maker
    out.append("%s%s   MAKER%s" % (ind, tag, ("  " + mem.strip()[:120]) if mem.strip() else ""))
    for r in reads:
        if r in ("31", "32"):
            continue
        try:
            iv = int(reads[r], 16)
        except ValueError:
            continue
        if iv < 0x10000:
            continue                                   # a small constant: not followed
        follow(line[0], r, depth + 1, seen)


follow(n0, reg0, 0, set())
print("\n".join(out))
print("(%d step(s))" % steps[0])
