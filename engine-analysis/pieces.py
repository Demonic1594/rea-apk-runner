#!/usr/bin/env python3
"""What every handler of the engine's machine does, from the pieces ctx.py --firstsight records.

A piece is one run of a handler: the fetch of its field, then the blocks it goes through until the next
fetch, every instruction with the registers it reads and writes (evaluated from the registers each block
starts with, and checked against real execution by emu/checkpieces.py).  Here each piece is reduced as
lively.py reduces a whole path - only what works on loaded data and is read again, loads, stores, computed
jumps, and the branches that decide on loaded data - but per handler, with a liveness that runs over the
whole run at the level of the pieces: backwards over the field log (which handler ran at every fetch),
what is still needed after a piece is what the piece after it needs at its start; what a handler needs is
the union over all the times it ran.  The result is printed per piece: the field's decode as a formula,
its fold into the key register, then what the handler does, the registers it comes in with by name and
the value of its field as "field".  --templates writes one entry per handler (its first run).

Usage: pieces.py PIECES --keys FETCHLOG [-o OUT] [--templates FILE] [--limit N] [--skip N]
                        [--handler E+0x..,...] [--stats]
       --keys       the field log of the same run: the handler of every fetch, in order
"""
import collections
import io
import sys

import lively

ALL = (1 << 33) - 1                          # every register, the stack pointer and the flags
NZCV = 1 << 32
NZCV_BIT = 32
KIND = {"other": 0, "load": 1, "store": 2, "call": 3, "indirect": 4, "branch": 5}


def pieces(path):
    """(heading fields, instruction lines) per piece, read one at a time"""
    head, p = None, []
    for line in open(path):
        if line.startswith("# piece\tfetch"):
            continue
        if line.startswith("# piece"):
            head = line.rstrip("\n").split("\t")
            p = []
        elif line.startswith("# end"):
            if head is not None:
                yield head, p
            head = None
        elif line.startswith("#"):
            continue
        elif head is not None:
            p.append(line)
    return


def load(lines):
    T = [lively.Ins(l) for l in lines]
    for k, e in enumerate(T):
        if e.kind == "call":
            e.inside = k + 1 < len(T) and T[k + 1].pc == e.target
    return T


def mask(s):
    m = 0
    for r in s:
        m |= 1 << r
    return m


def names(m):
    out = []
    for r in range(33):
        if m >> r & 1:
            out.append("nzcv" if r == 32 else "sp" if r == 31 else "x%d" % r)
    return ",".join(out) or "-"


def compact(T):
    """per instruction: (kind, the registers read, the registers written, the flags written, does it decide on loaded data)"""
    ondata = lively.dependence(T)
    data = lively.is_data(T)
    out = []
    for i, e in enumerate(T):
        out.append((KIND[e.kind], mask(e.r), mask(e.w), mask(e.f), ondata[i], data[i]))
    return out


def obfuscation(T):
    """the registers the handler's decode works with besides its field (the masks the field is mixed with, the
    registers that address the stream) and the key register: arithmetic on only those is the machine's hiding, not its program"""
    fetch = next((e for e in T if any(ev[0] == "F" for ev in e.mem)), None)
    if fetch is None:
        return 0, 0
    fr = mask(fetch.w - {NZCV_BIT})
    regs, key = mask(fetch.r), 0
    for e in T[T.index(fetch) + 1:]:
        if e.kind not in ("other", "load"):
            continue
        if fr and mask(e.f) == fr and fr & mask(e.r):
            regs |= mask(e.r) & ~fr                 # an instruction of the decode: what else it reads is a mask
        elif fr and fr & mask(e.r) and not (fr & mask(e.f)) and len(e.f) == 1:
            key = mask(e.f)
            break
    return regs, key


def transfer(C, live):
    """backwards through a piece: which of its instructions are needed (a bit per instruction) and what the piece
    needs at its start, when the registers in `live` are needed after it.  Roots: stores, computed jumps, calls,
    branches that decide on loaded data.  Arithmetic made of nothing loaded is kept only when its result is
    needed after the piece or by something that works on loaded data."""
    hand = live
    use = 0
    for k in range(len(C) - 1, -1, -1):
        kind, r, w, f, ondata, data = C[k]
        if kind == 5:
            if ondata:
                use |= 1 << k
                live |= r
            continue
        if kind in (2, 3, 4):
            use |= 1 << k
            live |= r
            continue
        if kind == 1:
            if w & live:
                use |= 1 << k
                live = (live & ~w) | r
            continue
        if w & live and (data or (w & hand) or not f):
            use |= 1 << k
            live = (live & ~w) | r
        else:
            live &= ~w
    return use, live


CALL = __import__("re").compile(r"\s+E\+([0-9a-f]+)\s+call (.*)$")


def flatten(T, lines, starts):
    """drop the `bl` instructions the flattening of the handler's code uses as jumps to its next block; a call
    anywhere else is a call and stays, with where it goes"""
    import re
    blk, k, target = {}, 0, {}            # instruction address -> its block in the run, -> where a call goes
    for e in T:
        if k + 1 < len(starts) and e.pc == starts[k + 1]:
            k += 1
        blk[e.pc] = k
        if e.kind == "call" and e.target is not None:
            target[e.pc] = e.target
    out = []
    for l in lines:
        m = CALL.match(l)
        if not m:
            out.append(l)
            continue
        a = int(m.group(1), 16)
        mt = re.search(r"E\+0x([0-9a-f]+)", m.group(2))
        k = blk.get(a)
        if mt and k is not None and k + 1 < len(starts) and starts[k + 1] == int(mt.group(1), 16):
            continue                                   # the next block of the piece: a jump
        if a in target:
            out.append("   call E+0x%x" % target[a])   # a call into the engine's own code
        else:
            out.append("   call (outside the engine)")
    return out


def reduce(T, a, decoded, base, hide=0, starts=()):
    """the piece without its noise, as text"""
    ondata, data, use, needflags, wanted, live_in = a
    for i, e in enumerate(T):                       # arithmetic on the hiding's registers alone is not shown
        if use[i] and e.kind == "other" and mask(e.w) & ~(hide | (1 << 32)) == 0 and mask(e.r) & ~hide == 0:
            use[i] = 0
    kept, kind, vals, stats = lively.sweep(T, use, needflags, wanted, ondata, True, pieces=True)
    for i, v in enumerate(vals):
        if v:
            vals[i] = {r: x for r, x in v.items() if not (live_in >> r & 1)}
    buf = io.StringIO()
    lively.program(T, kept, vals, {1: (decoded, None)}, base, buf)
    lines = []
    for l in buf.getvalue().split("\n"):
        if l.startswith("# field") or l.startswith("# summary") or not l.strip():
            continue
        l = l.replace("   value = field, then ", "   decode: ")
        if decoded:
            l = l.replace("#0x%x" % decoded, "field").replace("+0x%x]" % decoded, "+field]")
        lines.append(l)
    return flatten(T, lines, starts), stats


def leaves(T, use, live_at_end):
    """the registers the piece writes that are needed after it"""
    out = 0
    for i, e in enumerate(T):
        if use[i]:
            out |= mask(e.w) & live_at_end
    return out


def main(argv):
    args = argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    out = open(args[args.index("-o") + 1], "w") if "-o" in args else sys.stdout
    keysf = args[args.index("--keys") + 1] if "--keys" in args else None
    tmpl = open(args[args.index("--templates") + 1], "w") if "--templates" in args else None
    limit = int(args[args.index("--limit") + 1]) if "--limit" in args else 10 ** 9
    skip = int(args[args.index("--skip") + 1]) if "--skip" in args else 0
    only = set(int(x[3:], 16) for x in args[args.index("--handler") + 1].split(",")) if "--handler" in args else None
    with open(args[0]) as fh:
        base = int(fh.readline().split()[2], 16)
    # 1. every piece as masks; the registers the machine hides its fields with
    comp = collections.defaultdict(list)          # handler -> [compact instructions] per run
    hide = 0
    for head, lines in pieces(args[0]):
        T = load(lines)
        comp[int(head[2][4:], 16)].append(compact(T))
        hide |= obfuscation(T)[0]
    # 2. backwards over the run: what each handler needs at its start and after its end
    path = []
    if keysf:
        for line in open(keysf):
            if line.startswith("#"):
                continue
            f = line.rstrip("\n").split("\t")
            if len(f) >= 7:
                path.append(int(f[1][4:], 16))
    need_start, need_end = collections.defaultdict(int), collections.defaultdict(int)
    memo = {}
    live = 0
    for h in reversed(path):
        cs = comp.get(h)
        if not cs:
            live = ALL
            continue
        key = (h, live)
        r = memo.get(key)
        if r is None:
            u, s = 0, 0
            for C in cs:
                u1, s1 = transfer(C, live)
                u |= u1
                s |= s1
            r = memo[key] = (u, s)
        need_end[h] |= live
        live = r[1]
        need_start[h] |= live
    # 3. what every handler does
    total, shown, seen = collections.Counter(), 0, set()
    for n, (head, lines) in enumerate(pieces(args[0]), 1):
        handler = int(head[2][4:], 16)
        if only and handler not in only:
            continue
        if n <= skip or (shown >= limit and not (tmpl is not None and handler not in seen)):
            continue
        T = load(lines)
        live_at_end = need_end[handler] if keysf else ALL
        ondata = lively.dependence(T)
        data = lively.is_data(T)
        live_in = set()
        use, needflags, wanted = lively.liveness_pieces(T, ondata, data, [r for r in range(33) if live_at_end >> r & 1], live_in)
        decoded = int(head[6], 16) if head[6] != "?" else None
        starts = [int(x, 16) for x in head[9].split(",") if x] if len(head) > 9 else []
        text, st = reduce(T, (ondata, data, use, needflags, wanted, mask(live_in)), decoded, base, hide, starts)
        total.update(st)
        if tmpl is not None and handler not in seen:
            seen.add(handler)
            tmpl.write("H %s\t%s byte(s)\tneeds %s\tleaves %s%s\n" % (
                head[2], head[3], names(need_start[handler]) if keysf else names(mask(live_in)),
                names(leaves(T, use, live_at_end)), ("\tdecoded %#x" % decoded) if decoded else ""))
            tmpl.writelines(l + "\n" for l in text if not l.startswith("   decode:"))
            tmpl.write("\n")
        if shown >= limit:
            continue
        shown += 1
        out.write("\n== piece %d: fetch %s, handler %s, %s byte(s) at %s raw %s, decoded %s (key %s), %s block(s): %s%s\n" % (
            n, head[1], head[2], head[3], head[4], head[5], head[6], head[7], head[8], head[9],
            "" if len(head) < 11 else ", ends before E+0x" + head[10]))
        out.write("   needs at its start: %s\n" % names(mask(live_in)))
        out.writelines(l + "\n" for l in text)
    if out is not sys.stdout:
        out.close()
    if tmpl is not None:
        tmpl.close()
    print("pieces: %d handlers (%d runs)%s; %d shown; %s" % (
        len(comp), sum(len(v) for v in comp.values()), (", %d fetches in the field log, %d of their handlers lifted" % (len(path), len({h for h in path if h in comp}))) if path else "",
        shown, ", ".join("%s %d" % kv for kv in sorted(total.items()))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
