#!/usr/bin/env python3
"""The program of the engine's machine as a listing: the run of the field log (ctx.py --fetchlog) with every
handler replaced by what it does (engine-analysis/pieces.py --templates), cut into blocks at the handlers
that follow more than one handler, or more than one place, and printed once each with how often it ran.

The machine is threaded code: the handler (the piece of native code that fetches a field of the stream) is
the operation, the field gives it its operand: a handler that stores a scratch register reads the operand
(therecipient) from its field, the handler before it loads the scratch register from a cell of the frame.
[sp+0xNN] with NN below 0x200 is printed as r(NN/8): a register of the machine.

Usage: vmprogram.py FETCHLOG TEMPLATES [-o OUT] [--blocks N]
"""
import collections
import re
import sys

SLOT = re.compile(r"\[sp\+(field|0x[0-9a-f]+)\]")
ADDR = re.compile(r"^E\+([0-9a-f]+)\s+(.*)$")


def templates(path):
    out, h = {}, None
    for line in open(path):
        if line.startswith("H "):
            f = line.rstrip("\n").split("\t")
            h = int(f[0].split()[1][4:], 16)
            out[h] = []
        elif h is not None and line.startswith("   "):
            out[h].append(line[3:].rstrip("\n"))
        elif not line.strip():
            h = None
    return out


def slot(m, field):
    """[sp+0xNN]: a register of the machine when NN is a multiple of 8 below 0x200, else a cell of the frame"""
    v = m.group(1)
    n = field if v == "field" else int(v, 16)
    if isinstance(n, int):
        return "r%d" % (n // 8) if n % 8 == 0 and n < 0x200 else "[sp+0x%x]" % n
    return "[sp+field]"


def render(lines, field):
    """what a handler does, without the jumps inside it (the flattening of its code) and the concrete values"""
    parsed = []
    for l in lines:
        m = ADDR.match(l)
        if m:
            parsed.append((int(m.group(1), 16), m.group(2)))
        else:
            parsed.append((None, l))
    out = []
    for k, (a, t) in enumerate(parsed):
        t = re.sub(r"\s+\(0x[0-9a-f]+\)$", "", t)
        t = re.sub(r"   = 0x[0-9a-f]+$", "", t)
        t = re.sub(r"   = (0x[0-9a-f]+)$", r"   = \1", t)
        if t.startswith("goto "):
            continue
        if field is not None:
            t = SLOT.sub(lambda m: slot(m, field), t)
        out.append(t)
    return out


def merge(ls):
    """`xN = rA` followed by `rB = xN` is `rB = rA`"""
    out, last = [], {}
    for l in ls:
        m = re.match(r"^(x\d+) = (r\d+|\[sp\+[^\]]+\])$", l)
        if m:
            last[m.group(1)] = (m.group(2), len(out))
            out.append(l)
            continue
        m = re.match(r"^(r\d+|\[sp\+[^\]]+\]) = (x\d+)$", l)
        if m and m.group(2) in last:
            src, k = last[m.group(2)]
            out[k] = None
            out.append("%s = %s" % (m.group(1), src))
            del last[m.group(2)]
            continue
        for r in list(last):
            if re.search(r"\b%s\b" % r, l):
                del last[r]
        out.append(l)
    return [l for l in out if l]


def main(argv):
    args = argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    out = open(args[args.index("-o") + 1], "w") if "-o" in args else sys.stdout
    nblocks = int(args[args.index("--blocks") + 1]) if "--blocks" in args else 10 ** 9
    T = templates(args[1])
    path, dec = [], []
    for line in open(args[0]):
        if line.startswith("#"):
            continue
        f = line.rstrip("\n").split("\t")
        if len(f) < 8:
            continue
        path.append(int(f[1][4:], 16))
        dec.append(int(f[6], 16) if f[6] != "?" else None)
    n = len(path)
    succ, pred = collections.defaultdict(collections.Counter), collections.defaultdict(set)
    for a, b in zip(path, path[1:]):
        succ[a][b] += 1
        pred[b].add(a)
    leader = {path[0]}
    for h in set(path):
        if len(pred[h]) != 1 or len(succ[h]) != 1:
            leader.add(h)
        elif len(succ[next(iter(pred[h]))]) != 1:
            leader.add(h)
    chains, runs, cur = {}, collections.Counter(), None      # leader -> (first index, chain length)

    def close(start, end):
        runs[path[start]] += 1
        chains.setdefault(path[start], (start, end - start))

    start = 0
    for i in range(1, n):
        if path[i] in leader:
            close(start, i)
            start = i
    close(start, n)
    order = list(chains)
    index = {h: k for k, h in enumerate(order)}
    out.write("# %d fetches, %d handlers (%d lifted), %d blocks\n" % (n, len(set(path)), sum(1 for h in set(path) if h in T), len(order)))
    seen = collections.defaultdict(set)
    for p, d in zip(path, dec):
        seen[p].add(d)
    varying = sum(1 for v in seen.values() if len(v) > 1)
    out.write("# handlers whose field varies: %d of %d\n" % (varying, len(set(path))))
    for k, h in enumerate(order[:nblocks]):
        s, ln = chains[h]
        end = path[s + ln - 1]
        nxt = collections.Counter()
        for x in succ[end]:
            nxt[index.get(x, -1)] += succ[end][x]
        pr = sorted({index.get(p, -1) for p in pred[h]})
        out.write("\nB%d: %d run(s), %d handler(s); from %s; to %s\n" % (
            k, runs[h], ln, ",".join("B%d" % p for p in pr if p >= 0) or "-", ",".join("B%d x%d" % (x, c) for x, c in sorted(nxt.items())) or "end"))
        body = []
        for j in range(s, s + ln):
            t = T.get(path[j])
            if t is None:
                body.append("(handler E+0x%x not lifted)" % path[j])
            else:
                body.extend(render(t, dec[j]) or ["(nothing that matters)"])
        out.writelines("   %s\n" % l for l in merge(body))   # a value one handler loads and the next stores: one move
    if out is not sys.stdout:
        out.close()
    print("blocks: %d shown of %d; %d handlers" % (min(nblocks, len(order)), len(order), len(set(path))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
