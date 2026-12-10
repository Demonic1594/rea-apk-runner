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

Usage (through ctx.py):  --fetchlog OUT [--fetch-first N --fetch-last N] [--firstsight OUT]
Output of the field log: "fetch  handler(E+..)  size  key_register  key_before  key_after  decoded  address(E+..)";
a line with "?" is a fetch whose key could not be followed.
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
MAX_TRIES = 12                           # runs of one handler recorded to catch a path seen before it could be recorded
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
    def __init__(self, e, out, first=0, last=(1 << 62), pieces=None):
        self.e = e
        self.out = out
        self.first, self.last = first, last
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
        self.handlers = set()             # the handlers (the address of their fetch) that have run
        self.paths = {}                   # handler -> the paths through the blocks that its runs took and that are known
        self.pending = {}                 # handler -> the paths known but not lifted yet
        self.tries = {}                   # handler -> how many runs were recorded to catch a pending path
        self.seq = []                     # the blocks run since the fetch's own block
        self.prev = None                  # the handler of the fetch before this one
        self.piece = None                 # the run being recorded
        self.plines = []                  # its instructions, written with its heading once it is over
        self.npieces = 0
        self.pidx = 0
        self.perr = 0
        self.lastline = None              # (fetch number, decoded, key register) of the last line written
        self.debug = {int(x) for x in os.environ.get("FETCHLOG_DEBUG", "").split(",") if x}     # fetches whose fold block is dumped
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
                    wm |= 1 << r
                nm = writes[0] if m == "eor" and len(writes) == 1 else -1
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
        ev = armeval.Eval(uc, emu.BASE, self.entry, start)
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
        if size not in (1, 2, 4, 8):
            return
        value = int.from_bytes(self.rd(address, size), "little")      # the hook's own value is not always that of the bytes read
        pc = uc.reg_read(emu.PC)
        m, ops, reads, writes = self.decode(pc, uc)
        if not m.startswith("ld") or not writes:
            return
        if self.piece is not None:                     # the run being recorded ends before this fetch
            self.close_piece(uc, pc)
        elif self.pieces and self.prev is not None:    # the path of the run that ends here is now complete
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
        if self.pieces:
            self.begin_piece(uc, pc, address, size, value)
        end = self.bstart + self.bsize if self.bstart <= pc < self.bstart + self.bsize else pc + 4 + 256
        if pc + 4 < end:                               # the rest of the fetch's own block
            self.walk(uc, pc + 4, end, True)

    def on_block(self, uc, address, size):
        """every block the engine runs (called from ctx.py's block hook)"""
        self.bstart, self.bsize = address, size
        if self.piece is not None:
            self.record_block(uc, address, size)
        if self.f is not None or self.pieces:
            self.seq.append(address)
        if self.f is None or not inside(address):
            return
        self.walked += 1
        if self.walked > MAX_BLOCKS:
            self.give_up()
            return
        self.walk(uc, address, address + size, False)

    # ---------------------------------------------------------------- the first run of a handler

    def note_path(self, handler, path):
        """a run of the handler went through these blocks after the one of its fetch"""
        if handler not in self.handlers:
            self.handlers.add(handler)
            self.paths.setdefault(handler, set()).add(path)
        elif path not in self.paths.setdefault(handler, set()):
            self.paths[handler].add(path)
            self.pending.setdefault(handler, set()).add(path)

    def begin_piece(self, uc, pc, address, size, value):
        """record this run of the handler: the first time it runs, or to catch a path that was seen before it could be recorded"""
        handler = pc - emu.BASE
        new = handler not in self.handlers
        chase = not new and self.pending.get(handler) and self.tries.get(handler, 0) < MAX_TRIES
        if not (new or chase):
            return
        if chase:
            self.tries[handler] = self.tries.get(handler, 0) + 1
        self.piece = {"handler": handler, "fetch": self.f[0], "size": size, "addr": address - emu.BASE,
                      "raw": value & ((1 << (8 * size)) - 1), "starts": [], "regs": [self.regs(uc)]}
        self.plines = []
        end = self.bstart + self.bsize if self.bstart <= pc < self.bstart + self.bsize else pc + 4
        self.piece["starts"].append(handler)
        self.evaluate(uc, pc, end, self.piece["regs"][0], 0)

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
        if p["handler"] in self.handlers and path in self.paths.get(p["handler"], ()):
            self.piece = None                        # a path lifted already
            self.plines = []
            return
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
        self.handlers.add(p["handler"])
        self.paths.setdefault(p["handler"], set()).add(path)
        self.pending.get(p["handler"], set()).discard(path)

    def evaluate(self, uc, start, end, entry, block=0):
        """the instructions of [start, end) with the registers they read and write, evaluated from the block's entry;
        block: which block of the piece it is (its last one may be cut where the next fetch is)"""
        ev = armeval.Eval(uc, emu.BASE, entry, start, reader=self.rd)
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
        if self.pieces:
            self.pieces.close()
        if self.errors:
            self.e.calls.append(("fetchlog: not evaluated: " + "; ".join("%s x%d" % (k, v) for k, v in sorted(self.errors.items(), key=lambda kv: -kv[1])[:8]), ""))
        if self.errors and self.pieces:
            sys.stderr.write("fetchlog: not evaluated: " + "; ".join("%s x%d" % (k, v) for k, v in sorted(self.errors.items(), key=lambda kv: -kv[1])[:12]) + "\n")
