"""The fields the engine's virtual machine fetches, with their decoded values, logged without following every
instruction (so that a run of hundreds of millions of instructions can be logged) - and the first run of
every handler lifted.

A handler of the machine loads a field of the program stream (a read of 1, 2, 4 or 8 bytes in the stream
region), XORs it with the key register, turns the result into the field's value (rotates, adds ...: armeval
works them back) and folds that value into the key register (`eor K, K, D'`), which is the running XOR of
every value decoded so far.  The rules are those of taint.py (whose keys file is the reference): the XOR
with the field's register names the key register K, and the first instruction after it that writes K is the
fold; the decoded field is the value of K before the fold XOR its value after it.

Nothing is traced per instruction.  At every block the instructions are looked at as text (decoded once per
block and kept as one number per instruction): when the block with the fold is entered, the registers are
read (33 of them) and the key's value before and after the fold is computed backwards from them.

With --firstsight the first run of every handler is recorded whole (and every later run that takes another
path through the blocks): the blocks it executes, with the registers each of them starts with, are evaluated
instruction by instruction (armeval) as soon as the block is over and its memory is still as it left it, and
written as a "piece" in the format of `ctx.py --live`, between a "# piece" and an "# end" line, for
engine-analysis/pieces.py.

Usage (through ctx.py):  --fetchlog OUT [--fetch-first N --fetch-last N] [--firstsight OUT] [--fetch-light]
Output of the field log: "fetch  handler(E+..)  size  key_register  key_before  key_after  decoded  address(E+..)";
a line with "?" is a fetch whose key could not be followed.

--fetch-light writes the same columns with the key's four left empty: a fetch then costs one callback and no
register is read (the full log reads 36 of them for each fetch and works the key back through the handler's
blocks). engine-analysis/pipeline.py, which reads only the number, the handler and the address, runs with it.

With --live-at N:L (ctx.py) the fetch log tells window.py, from the memory hook of fetch N's load, that fetch N is being
made; the run stops there and is taken up again with the recording's hooks, and records L instructions from that load on
(window.py: the two ways of stopping, and what is put back between the runs). Before the window nothing is called per
instruction or per block: the hooks used to be called for every instruction and every memory access of the whole run.
"""
import array
import os
import re
import sys
import sys

from unicorn import UC_HOOK_MEM_READ
from unicorn import arm64_const

import armeval
import emu
import lively

STREAM = (0x2459000, 0x37D7000)          # where the machine's program stream is read
REG = re.compile(r"^[xw](\d+|zr)$")
MAX_BLOCKS = 96                          # a handler runs 4 to 10 blocks, a few of them 20 to 30
MAX_PIECE_BLOCKS = 96                    # a handler that calls something long is cut there
MAX_CACHE = 3000000                      # blocks kept decoded
RMW = ("cas", "casal", "casl", "casa", "swp", "swpal")


def inside(a):
    return emu.BASE <= a < emu.BASE + emu.ENGINE_SIZE


def end_of_block(uc, a):
    """the address after the instruction that ends the block the instruction at a is in"""
    b = a
    while b < a + 512:
        try:
            ins = next(lively.md().disasm(bytes(uc.mem_read(b, 4)), b - emu.BASE))
        except StopIteration:
            break
        b += 4
        m = ins.mnemonic.split(".")[0]
        if m in ("b", "br", "blr", "bl", "ret", "cbz", "cbnz", "tbz", "tbnz") or ins.mnemonic.startswith("b."):
            break
    return b


class FetchLog:
    def __init__(self, e, out, first=0, last=(1 << 62), pieces=None, paths_in=None, paths_out=None, light=False):
        self.e = e
        self.out = out
        self.first, self.last = first, last
        self.light = light                  # light: only the number, the handler and the address of a fetch are written; no key is followed
        self.stop_before = None             # the number of the fetch at which the window of ctx.py --live-at opens
        self.on_stop = None                 # ... and what is called, with the load's address, when that fetch is being made (window.py); True: the run stops inside the load, the fetch is not counted
        self.stopping = False               # the run is stopping inside a fetch's load: a fetch seen until the window takes the run up again is that one, again
        lively.bind(arm64_const)
        self.blocks = {}                  # first address of a block -> one number per instruction: the registers it writes, and the register an `eor` names
        self.dcache = {}                  # address -> (mnemonic, operands, reads, writes)
        self.n = 0                        # fetches seen
        self.written = 0                  # fetches decoded and written
        self.bad = 0                      # fetches whose key could not be followed
        self.f = None                     # the fetch being followed: [number, pc, loaded register, size, address, raw]
        self.kreg = None                  # the key register
        self.walked = 0                   # blocks walked since the fetch's own block
        self.entry = None                 # the registers at the entry of the block being walked
        self.errors = {}
        self.bstart = self.bsize = 0      # the block being executed
        self.out.write("# fetch\thandler\tsize\tkey\tbefore\tafter\tdecoded\taddress\n")
        # the first run of a handler
        self.pieces = open(pieces, "w") if pieces else None
        self.paths = {}                   # handler -> the paths through the blocks that its runs took and that are lifted
        self.pid = {}                     # handler -> {path: number}
        self.occ = {}                     # handler -> the number of the path of each of its runs, in order
        self.table = {}                   # pass 2: handler -> [its paths], [the path number of each of its runs]
        self.cnt = {}                     # pass 2: the runs of each handler so far
        self.lifted = set()               # pass 2: (handler, path) lifted
        self.mismatch = 0                 # pass 2: runs that did not take the path pass 1 saw
        if paths_in:
            self.load_table(paths_in)
        self.seq = []                     # the blocks run since the fetch's own block
        self.prev = None                  # the handler of the fetch before this one
        self.piece = None                 # the run being recorded
        self.plines = []                  # its instructions, written with its heading once it is over
        self.npieces = 0
        self.pidx = 0
        self.perr = 0
        self.lastline = None              # (fetch number, decoded, key register) of the last line written
        self.debug = {int(x) for x in os.environ.get("FETCHLOG_DEBUG", "").split(",") if x}     # fetches whose fold block is dumped
        self.paths_out = paths_out
        if self.pieces:
            self.pieces.write("# base %x\n" % emu.BASE)
            self.pieces.write("# piece\tfetch\thandler\tsize\taddress\traw\tdecoded\tkey\tblocks\tblock starts\tends before\n")

    def install(self):
        self.e.uc.hook_add(UC_HOOK_MEM_READ, self.on_read, begin=emu.BASE + STREAM[0], end=emu.BASE + STREAM[1] - 1)

    def regs(self, uc):
        """x0..x30, sp, the flags, and TPIDR_EL0"""
        return [uc.reg_read(r) for r in emu.REGS] + [uc.reg_read(emu.SP), uc.reg_read(arm64_const.UC_ARM64_REG_NZCV),
                                                     uc.reg_read(arm64_const.UC_ARM64_REG_TPIDR_EL0)]

    # ---------------------------------------------------------------- the field log

    def decode(self, a, uc):
        d = self.dcache.get(a)
        if d is None:
            try:
                ins = next(lively.md().disasm(bytes(uc.mem_read(a, 4)), a - emu.BASE))
            except StopIteration:
                ins = None
            d = ("?", "?", (), ()) if ins is None else lively.classify(ins)
            if len(self.dcache) < 400000:
                self.dcache[a] = d
        return d

    def blockinfo(self, uc, start, end):
        """per instruction of [start, end): a bit per register it writes (0..32), and in the high bits the register an `eor` writes (-1 if it is not one)"""
        info = self.blocks.get(start)
        if info is None:
            info = array.array("q")
            for ins in lively.md().disasm(bytes(uc.mem_read(start, end - start)), start - emu.BASE):
                m, ops, reads, writes = lively.classify(ins)
                wm = 0
                for r in writes:
                    if r < 60:                        # x, w, sp and the flags; a vector register is no key
                        wm |= 1 << r
                nm = writes[0] if m == "eor" and len(writes) == 1 and writes[0] < 60 else -1
                info.append(wm | ((nm & 0xFFFF) << 40))
            if len(self.blocks) >= MAX_CACHE:
                self.blocks.clear()
            self.blocks[start] = info
        return info

    def line(self, f, kreg, before, after):
        self.written += 1
        if after is None or before is None:
            self.out.write("%d\tE+0x%x\t%d\tx%s\t%r\t?\t?\tE+0x%x\n" % (f[0], f[1], f[3], kreg, before, f[4]))
            self.lastline = (f[0], None, None)
            return
        self.out.write("%d\tE+0x%x\t%d\tx%d\t%x\t%x\t%x\tE+0x%x\n" % (f[0], f[1], f[3], kreg, before, after, before ^ after, f[4]))
        self.lastline = (f[0], before ^ after, kreg)

    def give_up(self):
        self.bad += 1
        self.line(self.f, self.kreg if self.kreg is not None else "?", None, None)
        self.f = None

    def fold(self, uc, a, start):
        """the instruction at a writes the key register: its value before and after it, worked back from the block's entry"""
        ev = armeval.Eval(uc, emu.BASE, self.entry, start, shared=True)
        i = ev.instruction(a)
        if i is None:
            self.give_up()
            return
        if self.f[0] in self.debug:
            keep, self.pieces = self.pieces, sys.stderr
            self.evaluate(uc, start, end_of_block(uc, a), self.entry)
            sys.stderr.write("".join(t for _, t, _b in self.plines) + "# ---- fold of fetch %d at E+0x%x, key x%d\n" % (self.f[0], a - emu.BASE, self.kreg))
            self.plines, self.pieces = [], keep
        try:
            before = ev.value(a, self.kreg)
            after = ev.compute(i, a)[0]
            if after is None:
                raise NotImplementedError(i.mnemonic)
        except Exception as ex:
            self.note(ex)
            self.give_up()
            return
        self.line(self.f, self.kreg, before, after)
        self.f = None

    def walk(self, uc, start, end, fetchblock):
        """the instructions from start to the end of their block: the XOR that names the key, the fold"""
        f = self.f
        info = self.blockinfo(uc, start, end)
        for k in range(len(info)):
            v = info[k]
            if self.kreg is None:
                if ((v >> 40) & 0xFFFF) != f[2] or f[2] == 0xFFFF:
                    continue
                parts = [q.strip() for q in self.decode(start + 4 * k, uc)[1].split(",")]
                if len(parts) == 3:
                    other = parts[1] if parts[2][1:] == parts[0][1:] else parts[2]
                    if REG.match(other) and other[1:] != "zr" and int(other[1:]) != f[2]:
                        self.kreg = int(other[1:])
            elif (v >> self.kreg) & 1:
                a = start + 4 * k
                if fetchblock:                         # the registers as the fetch made them, the field in its register
                    self.entry = list(self.piece["regs"][0]) if self.piece is not None else self.regs(uc)
                    m = self.decode(start - 4, uc)[0]
                    loaded = f[5]
                    if m.endswith("sw") or m.endswith("sb") or m.endswith("sh") or "rsb" in m or "rsh" in m or "rsw" in m:
                        loaded = armeval.sx(loaded, 8 * f[3]) & armeval.M64          # a sign-extending load
                    elif self.decode(start - 4, uc)[1].split(",")[0].strip().startswith("w"):
                        loaded &= 0xFFFFFFFF                                          # a 32-bit load
                    self.entry[f[2]] = loaded
                else:                                  # the block's entry: we are there
                    self.entry = self.regs(uc)
                self.fold(uc, a, start)
                return

    def on_read(self, uc, access, address, size, value, ud):
        if self.stopping:
            return
        if size not in (1, 2, 4, 8):
            return
        pc = uc.reg_read(emu.PC)
        m, ops, reads, writes = self.decode(pc, uc)
        if not m.startswith("ld") or not writes:
            return
        if self.stop_before is not None and self.n == self.stop_before - 1:
            # this is the fetch at which the window of ctx.py --live-at opens (window.py). Stopped from inside this load,
            # the fetch is not counted here: the load is made again after the resume and is counted then. Stopped at the
            # entry of the next block, the load has run to its end: it is counted like any other.
            self.stop_before = None
            if self.on_stop(pc):
                self.stopping = True
                return
        if self.light:
            self.n += 1
            if self.first <= self.n <= self.last:
                self.out.write("%d\tE+0x%x\t%d\t\t\t\t\tE+0x%x\n" % (self.n, pc - emu.BASE, size, address - emu.BASE))
                self.written += 1
            return
        value = int.from_bytes(self.rd(address, size), "little")      # the hook's own value is not always that of the bytes read
        if self.piece is not None:                     # the run being recorded ends before this fetch
            self.close_piece(uc, pc)
        elif (self.pieces or self.paths_out) and self.prev is not None:   # the path of the run that ends here is now complete
            self.note_path(self.prev[0], tuple(self.seq))
        self.seq = []
        self.n += 1
        if self.f is not None:                         # the previous fetch was not closed
            self.give_up()
        handler = pc - emu.BASE
        if not (self.first <= self.n <= self.last):
            self.f = None
            self.prev = None
            return
        self.f = [self.n, handler, writes[0], size, address - emu.BASE, value & ((1 << (8 * size)) - 1)]
        self.kreg = None
        self.walked = 0
        self.prev = (handler,)
        if self.pieces and self.lift_this_run(handler):
            self.begin_piece(uc, pc, address, size, value)
        end = self.bstart + self.bsize if self.bstart <= pc < self.bstart + self.bsize else pc + 4 + 256
        if pc + 4 < end:                               # the rest of the fetch's own block
            self.walk(uc, pc + 4, end, True)

    def on_block(self, uc, address, size):
        """every block the engine runs (called from ctx.py's block hook)"""
        self.bstart, self.bsize = address, size
        if self.piece is not None:
            self.record_block(uc, address, size)
        if self.f is not None or self.pieces or self.paths_out:
            self.seq.append(address)
        if self.f is None or not inside(address):
            return
        self.walked += 1
        if self.walked > MAX_BLOCKS:
            self.give_up()
            return
        self.walk(uc, address, address + size, False)

    # ---------------------------------------------------------------- lifting the runs of the handlers
    # Pass 1 (--paths-out): every run of a handler is noted for the path it takes through the blocks (cheap);
    # a handler is lifted the first time it runs at all.  Pass 2 (--paths-in): the run is replayed with the
    # table of pass 1, so that every path is lifted at its first occurrence, exactly (each block is evaluated
    # as it starts, with the memory as the block is about to find it).  The path of a run is the list of the
    # blocks it enters after the one of its fetch, up to the next fetch.

    def pathid(self, handler, path):
        d = self.pid.setdefault(handler, {})
        if path not in d:
            d[path] = len(d)
        return d[path]

    def note_path(self, handler, path):
        """a run of the handler that was not recorded went through these blocks"""
        pid = self.pathid(handler, path)
        self.occ.setdefault(handler, array.array("i")).append(pid)

    def begin_piece(self, uc, pc, address, size, value):
        """record this run of the handler"""
        handler = pc - emu.BASE
        self.piece = {"handler": handler, "fetch": self.f[0], "size": size, "addr": address - emu.BASE,
                      "raw": value & ((1 << (8 * size)) - 1), "starts": [], "regs": [self.regs(uc)]}
        self.plines = []
        end = self.bstart + self.bsize if self.bstart <= pc < self.bstart + self.bsize else pc + 4
        self.piece["starts"].append(handler)
        self.evaluate(uc, pc, end, self.piece["regs"][0], 0)

    def lift_this_run(self, handler):
        """pass 1: the first time a handler runs.  pass 2: a run whose path was not lifted yet"""
        if not self.table:
            return handler not in self.occ
        k = self.cnt.get(handler, 0)
        self.cnt[handler] = k + 1
        t = self.table.get(handler)
        if t is None or k >= len(t[1]) or t[1][k] >= len(t[0]):
            return True                                 # a run pass 1 did not see
        return (handler, t[0][t[1][k]]) not in self.lifted

    def record_block(self, uc, address, size):
        """a block of the run being recorded starts: evaluate it now, from the registers it starts with and
        the memory as it is before it runs (a load overwritten later in the block still reads the old bytes)"""
        p = self.piece
        if not inside(address):
            self.plines.append((address, "# outside\t%x\n" % address, -1))
            return
        p["starts"].append(address - emu.BASE)
        if len(p["starts"]) > MAX_PIECE_BLOCKS:
            return                                   # enough of this one
        self.evaluate(uc, address, address + size, self.regs(uc), len(p["starts"]) - 1)

    def close_piece(self, uc, pc):
        """the run being recorded ends before the fetch at pc: what was lifted beyond it never ran"""
        p = self.piece
        path = tuple(self.seq)
        self.note_path(p["handler"], path)
        if self.table:
            k = self.cnt[p["handler"]] - 1
            t = self.table.get(p["handler"])
            if t is None or k >= len(t[1]) or t[0][t[1][k]] != path:
                self.mismatch += 1                    # the run did not take the path pass 1 saw
        elif path in self.paths.get(p["handler"], ()):
            self.piece = None                         # a path lifted already
            self.plines = []
            return
        self.lifted.add((p["handler"], path))
        self.paths.setdefault(p["handler"], set()).add(path)
        dec, kreg = None, None
        if self.lastline is not None and self.lastline[0] == p["fetch"]:
            dec, kreg = self.lastline[1], self.lastline[2]
        self.pieces.write("# piece\t%d\tE+0x%x\t%d\tE+0x%x\t%x\t%s\t%s\t%d\t%s\t%x\n" % (
            p["fetch"], p["handler"], p["size"], p["addr"], p["raw"],
            ("%x" % dec) if dec is not None else "?", ("x%d" % kreg) if kreg is not None else "?",
            len(p["starts"]), ",".join("%x" % b for b in p["starts"]), pc - emu.BASE))
        last = len(p["starts"]) - 1
        self.pieces.writelines(t for a, t, b in self.plines if b != last or a < pc)     # in the last block, beyond the fetch, nothing ran
        self.pieces.write("# end\n")
        self.plines = []
        self.piece = None
        self.npieces += 1

    def load_table(self, path):
        """the paths of pass 1: per handler its paths, and for each of its runs in order which path it took"""
        h = None
        for line in open(path):
            f = line.split()
            if f[0] == "P":
                h = int(f[1], 16)
                self.table.setdefault(h, [[], array.array("i")])[0].append(tuple(int(x, 16) for x in f[3:]))
            elif f[0] == "O":
                h = int(f[1], 16)
                self.table.setdefault(h, [[], array.array("i")])[1].extend(int(x) for x in f[2:])

    def save_table(self, path):
        with open(path, "w") as out:
            for handler, d in sorted(self.pid.items()):
                ids = sorted(d, key=d.get)
                for pid, pth in enumerate(ids):
                    out.write("P %x %d %s\n" % (handler, pid, " ".join("%x" % b for b in pth)))
            for handler, occ in sorted(self.occ.items()):
                for k in range(0, len(occ), 2000):
                    out.write("O %x %s\n" % (handler, " ".join(str(x) for x in occ[k:k + 2000])))

    def evaluate(self, uc, start, end, entry, block=0):
        """the instructions of [start, end) with the registers they read and write, evaluated from the block's entry;
        block: which block of the piece it is (its last one may be cut where the next fetch is)"""
        shadow = {}                                   # what the instructions of this piece evaluated before stored: byte address -> value

        def srd(ad, size):                             # a load reads what was stored before it in this piece, the rest from memory
            v = shadow.get(ad)
            if v is None:
                return self.rd(ad, size)
            data = bytearray(self.rd(ad, size))
            for k in range(size):
                b = shadow.get(ad + k)
                if b is not None:
                    data[k] = b
            return bytes(data)

        ev = armeval.Eval(uc, emu.BASE, entry, start, reader=srd)
        ev.tpidr = entry[33] if len(entry) > 33 else 0
        for a in range(start, end, 4):
            i = ev.instruction(a)
            if i is None:
                self.perr += 1
                continue
            m, ops, reads, writes = ev.classify(a)
            rv, wv, unknown = {}, {}, False
            for r in reads:
                try:
                    rv[r] = ev.value(a, r)
                except Exception as ex:
                    rv[r] = 0
                    unknown = True
                    self.note(ex, a)
            for r in writes:
                try:
                    wv[r] = ev.value(a + 4, r)
                except Exception as ex:
                    wv[r] = 0
                    unknown = True
                    self.note(ex, a)
            try:
                mem = self.memory(ev, a, i, m)
            except Exception as ex:
                mem = []
                unknown = True
                self.note(ex, a)
            for x in mem:                              # remember the stores: a load after them in this piece reads the new bytes
                if x[0] == "W":
                    ad, sz, vl = x[1:].rstrip(";").split(".")
                    for k, b in enumerate(int(vl, 16).to_bytes(int(sz), "little")):
                        shadow[int(ad, 16) + k] = b
            if unknown:
                self.perr += 1
                mem.append("Z0.1.0;")                  # something in this line could not be worked out
            self.plines.append((a, "%d\t%x\t%s\t%s\t%s\t%s\t%x\n" % (
                self.pidx, a - emu.BASE, (m + " " + ops).strip(),
                ",".join("%d=%x" % (r, rv[r] & armeval.M64) for r in reads),
                ",".join("%d=%x" % (r, wv[r] & armeval.M64) for r in writes),
                "".join(mem), entry[31] & armeval.M64), block))
            self.pidx += 1

    def note(self, ex, a=None):
        k = "%s: %s%s" % (ex.__class__.__name__, str(ex)[:60], (" at E+0x%x" % (a - emu.BASE)) if a is not None else "")
        self.errors[k] = self.errors.get(k, 0) + 1

    def memory(self, ev, a, i, m):
        """what the load or store at a accesses, as events: F/R address.size.value;  W address.size.value"""
        base = m.split(".")[0]
        rmw = base in RMW or base.startswith(("ldadd", "ldclr", "ldset", "ldeor", "ldsmax", "ldsmin", "ldumax", "ldumin"))
        is_load = base.startswith("ld") or rmw
        is_store = base.startswith("st") or rmw
        if not (is_load or is_store):
            return []
        names = [i.reg_name(x.reg) for x in i.operands if x.type == 1]
        out = []
        addr, after = ev.address(i, a)
        if addr is None:                               # a literal (capstone prints its address as decoded: engine-relative)
            size = 8 if armeval.wide(names[0]) else 4
            ad = (emu.BASE + i.operands[1].imm) & armeval.M64
            return ["R%x.%d.%x;" % (ad, size, int.from_bytes(self.rd(ad, size), "little"))]
        if is_load:
            for k, n in enumerate(names[:1] if rmw else names):
                size = self.size(base, n)
                ad = addr + size * k & armeval.M64
                kind = "F" if emu.BASE + STREAM[0] <= ad < emu.BASE + STREAM[1] else "R"
                out.append("%s%x.%d.%x;" % (kind, ad, size, int.from_bytes(self.rd(ad, size), "little")))
        if is_store:
            data = names[1:2] if rmw else names[1:] if base.startswith("stx") else names
            for k, n in enumerate(data):
                size = self.size(base, n)
                v = ev.value(a, lively.ridx(n)) & ((1 << (8 * size)) - 1)
                out.append("W%x.%d.%x;" % ((addr + size * k) & armeval.M64, size, v))
        return out

    def rd(self, ad, size):
        """size bytes at ad as the engine would read them: the tag of the address ignored, a saved window
        of memory that is not mapped yet brought in, anything else zero (as the emulator would map it)"""
        try:
            return self.e.uc.mem_read(ad & armeval.M64, size)
        except Exception:
            pass
        plain = ad & 0x0000FFFFFFFFFFFF
        try:
            self.e.ensure(plain)
            return self.e.uc.mem_read(plain, size)
        except Exception:
            return bytes(size)

    def size(self, m, name):
        """the width a load or store of register `name` (x, w, fp, lr, q, d, s, h, b) accesses"""
        tail = m[3:] if m.startswith("ld") else m[2:]
        if "sb" in tail or ("b" in tail and "sw" not in tail and "rh" not in tail) or "lb" in tail:
            return 1
        if "h" in tail:
            return 2
        if armeval.wide(name):
            return 8
        if name.startswith("w"):
            return 4
        return {"q": 16, "d": 8, "s": 4, "h": 2, "b": 1}[name[0]]

    def finish(self):
        self.out.close()
        if self.paths_out:
            self.save_table(self.paths_out)
        if self.pieces:
            self.pieces.close()
        if self.errors:
            self.e.calls.append(("fetchlog: not evaluated: " + "; ".join("%s x%d" % (k, v) for k, v in sorted(self.errors.items(), key=lambda kv: -kv[1])[:8]), ""))
        if self.errors and self.pieces:
            sys.stderr.write("fetchlog: not evaluated: " + "; ".join("%s x%d" % (k, v) for k, v in sorted(self.errors.items(), key=lambda kv: -kv[1])[:12]) + "\n")
