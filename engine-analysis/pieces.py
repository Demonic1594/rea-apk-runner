#!/usr/bin/env python3
"""What every handler of the engine's machine does, from the pieces ctx.py --firstsight records.

A piece is one run of a handler: the fetch of its field, then the blocks it goes through until the next
fetch, every instruction with the registers it reads and writes (evaluated from the registers each block
starts with, and checked against real execution by emu/checkpieces.py).  Here each piece is reduced as
lively.py reduces a whole path - only what works on loaded data and is read again, loads, stores, computed
jumps, and the branches that decide on loaded data - but on its own: what is still needed when the piece
ends is what the handler that follows it reads before it writes anything (its inputs, worked out the same
way, again and again until that settles; unknown handlers need everything).  The result is printed per
piece: the field's decode as a formula, its fold into the key register, then what the handler does.

Usage: pieces.py PIECES --keys FETCHLOG [-o OUT] [--limit N] [--skip N] [--handler E+0x..,...] [--rounds N]
       --keys   the field log of the same run: which handler follows each piece (a piece's heading has the
                decoded value and the key register of its own fetch)
"""
import collections
import io
import sys

import lively

ALL = frozenset(range(33))


def pieces(path):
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


def handlers_of(path):
    """fetch number -> handler of the fetch that follows it, and fetch number -> (decoded, key register)"""
    nxt, keys, prev = {}, {}, None
    for line in open(path):
        if line.startswith("#"):
            continue
        f = line.rstrip("\n").split("\t")
        if len(f) < 7:
            continue
        if prev is not None:
            nxt[prev] = int(f[1][4:], 16)
        if f[6] != "?":
            keys[prev] = (int(f[6], 16), f[3])
        try:
            prev = int(f[0])
        except ValueError:
            prev = None
    return nxt, keys


class Piece:
    def __init__(self, head, lines):
        self.head = head
        self.fetch = int(head[1])
        self.handler = int(head[2][4:], 16)
        self.T = [lively.Ins(l) for l in lines]
        for k, e in enumerate(self.T):
            if e.kind == "call":
                e.inside = k + 1 < len(self.T) and self.T[k + 1].pc == e.target
        self.ondata = lively.dependence(self.T)
        self.data = lively.is_data(self.T)
        self.inputs = set()
        self.use = self.needflags = self.wanted = None

    def analyse(self, live_at_end):
        live_in = set()
        self.use, self.needflags, self.wanted = lively.liveness_pieces(self.T, self.ondata, self.data, live_at_end, live_in)
        self.inputs = live_in


def reduce(piece, live_at_end, K, base):
    piece.analyse(live_at_end)
    kept, kind, vals, stats = lively.sweep(piece.T, piece.use, piece.needflags, piece.wanted, piece.ondata, True, pieces=True)
    buf = io.StringIO()
    k1 = {1: (int(piece.head[6], 16), piece.head[7]) if piece.head[6] != "?" else K.get(piece.fetch, (None, None))}
    lively.program(piece.T, kept, vals, k1, base, buf)
    text = buf.getvalue()
    text = "\n".join(l for l in text.split("\n") if not l.startswith("# summary"))
    text = text.replace("\n# field 1: ", "   field: ").rstrip("\n")
    return text.replace("call out of the engine", "call (the piece ends with it)"), stats


def main(argv):
    args = argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    out = open(args[args.index("-o") + 1], "w") if "-o" in args else sys.stdout
    keysf = args[args.index("--keys") + 1] if "--keys" in args else None
    limit = int(args[args.index("--limit") + 1]) if "--limit" in args else 10 ** 9
    skip = int(args[args.index("--skip") + 1]) if "--skip" in args else 0
    rounds = int(args[args.index("--rounds") + 1]) if "--rounds" in args else 6
    only = set(int(x[3:], 16) for x in args[args.index("--handler") + 1].split(",")) if "--handler" in args else None
    with open(args[0]) as fh:
        base = int(fh.readline().split()[2], 16)
    nxt, K = handlers_of(keysf) if keysf else ({}, {})
    K = {}
    P = [Piece(h, l) for h, l in pieces(args[0])]
    by_handler = collections.defaultdict(list)
    for p in P:
        by_handler[p.handler].append(p)
    for _ in range(rounds):                            # what a handler needs at its start decides what the one before it must keep
        inputs = {h: set().union(*[p.inputs for p in ps]) if any(p.inputs for p in ps) else set() for h, ps in by_handler.items()}
        for p in P:
            p.analyse(inputs.get(nxt.get(p.fetch), ALL))
    total, shown = collections.Counter(), 0
    for n, p in enumerate(P, 1):
        if only and p.handler not in only:
            continue
        if n <= skip:
            continue
        if shown >= limit:
            break
        shown += 1
        head = p.head
        out.write("\n== piece %d: fetch %d, handler %s, %s byte(s) at %s raw %s, decoded %s (key %s), %s block(s): %s%s\n" % (
            n, p.fetch, head[2], head[3], head[4], head[5], head[6], head[7], head[8], head[9],
            "" if len(head) < 11 else ", ends before E+0x" + head[10]))
        text, st = reduce(p, ALL if p.inputs is None else inputs.get(nxt.get(p.fetch), ALL), K, base)
        out.write(text + "\n")
        total.update(st)
    if out is not sys.stdout:
        out.close()
    print("pieces: %d shown of %d (%d handlers); %s" % (shown, len(P), len(by_handler), ", ".join("%s %d" % kv for kv in sorted(total.items()))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
