#!/usr/bin/env python3
"""Static cross-references in the engine's native code.

Follows adrp / add / mov (register) and loads and stores with an unsigned offset, and lists every
instruction that forms the address of a given data word or reads or writes it (or a word within
8 bytes before it). Pure integer decoding of AArch64; nothing is executed.

Usage: xref.py IMAGE BASE_PC ADDR=NAME... [DATA_DUMPS]   (addresses are relative to the engine's base;
       DATA_DUMPS = comma-separated data segments of the same run, to follow pointers kept in data)
"""
import array
import collections
import os
import re
import struct
import sys
import time


def load(path):
    w = array.array("I")
    w.frombytes(open(path, "rb").read())
    if struct.pack("<I", 1) != struct.pack("=I", 1):
        w.byteswap()
    return w


BRANCH = (0x14000000, 0x94000000)                       # b, bl (the 64-bit forms of 0x14 / 0x94)


def is_branch(ins):
    if (ins & 0x7C000000) == 0x14000000:                # b, bl
        return True
    if (ins & 0xFF000010) == 0x54000000:                # b.cond
        return True
    if (ins & 0x7E000000) in (0x34000000, 0x36000000):  # cbz, cbnz, tbz, tbnz
        return True
    if (ins & 0xFFFFFC1F) in (0xD61F0000, 0xD65F0000):  # br, blr, ret
        return True
    return False


def memop(ins):
    """(size, 'ldr' or 'str') for a load or store with an unsigned immediate offset, else None"""
    c = ins & 0xFFC00000
    if c == 0xF9400000:
        return 8, "ldr"
    if c == 0xF9000000:
        return 8, "str"
    if c == 0xB9400000:
        return 4, "ldr"
    if c == 0xB9000000:
        return 4, "str"
    if c == 0x79400000:
        return 2, "ldr"
    if c == 0x79000000:
        return 2, "str"
    if (ins & 0xFFE00C00) == 0x39400000:
        return 1, "ldr"
    if (ins & 0xFFE00C00) == 0x39000000:
        return 1, "str"
    return None


def data_reader(paths, engine_base=0x774308c000, engine_size=0x6265000):
    """data(address, n) -> bytes and pointer(address) -> engine-relative address, from runtime dumps"""
    segs = []
    for path in paths:
        m = re.match(r"[^.]+\.([0-9a-f]+)\.[rwx-]{3}\.[0-9a-f]+\.bin", os.path.basename(path))
        if m:
            segs.append((int(m.group(1), 16), open(path, "rb").read()))

    def data(a, n):
        for off, b in segs:
            if off <= a and a + n <= off + len(b):
                return b[a - off:a - off + n]
        return None

    def pointer(a):
        b = data(a, 8)
        if b is None:
            return None
        v = int.from_bytes(b, "little")
        return v - engine_base if engine_base <= v < engine_base + engine_size else None
    return data, pointer


def scan(words, base_pc, targets, before=8, after=0x20, pointer=None):
    near = {}                                           # address -> (target, its name)
    for a, name in targets.items():
        for d in range(-before, after + 1, 4):
            near.setdefault(a + d, (a, name))
    regs = {}                                           # register -> engine-relative address it holds
    hits = collections.defaultdict(list)
    for i in range(len(words)):
        ins = int(words[i])
        if ins == 0:
            continue
        pc = base_pc + 4 * i
        if (ins & 0x9F000000) == 0x90000000:            # adrp
            imm = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
            if imm & 0x100000:
                imm -= 0x200000
            regs[ins & 31] = (pc & ~0xFFF) + (imm << 12)
            continue
        op = ins & 0xFF000000
        rn, rd = (ins >> 5) & 31, ins & 31
        if op in (0x91000000, 0x91400000):              # add (immediate, 64 bit): also mov
            if rn in regs:
                a = regs[rn] + (((ins >> 10) & 0xFFF) << (12 if op == 0x91400000 else 0))
                regs[rd] = a
                if a in targets:
                    hits[targets[a]].append((pc, "address", 0, 0))
            else:
                regs.pop(rd, None)
            continue
        if op in (0xD1000000, 0xD1400000, 0x51000000, 0x51400000, 0x11000000, 0x11400000, 0x31000000,
                  0x71000000, 0xF1000000, 0xF1400000):  # sub, adds, subs: the destination no longer holds an address
            regs.pop(rd, None)
            continue
        m = memop(ins)
        if m:
            size, kind = m
            a = None
            if rn in regs:
                a = regs[rn] + ((ins >> 10) & 0xFFF) * size
                if a in near:
                    t, name = near[a]
                    hits[name].append((pc, kind, size, a - t))
            if kind == "ldr":
                v = pointer(a) if (a is not None and size == 8 and pointer is not None) else None
                if v is not None:
                    regs[rd] = v                          # a pointer kept in the engine's data
                else:
                    regs.pop(rd, None)
            continue
        if is_branch(ins):
            if op == 0x94000000:                        # bl writes x30
                regs.pop(30, None)
            continue
        if (ins & 0xFFE0FC00) == 0xD503201F or ins == 0xD503201F:   # nop
            continue
        regs.pop(rd, None)                              # conservative: it may write its Rd field
    return hits


if __name__ == "__main__":
    words = load(sys.argv[1])
    base_pc = int(sys.argv[2], 0)
    targets = {}
    for arg in sys.argv[3:-1] if len(sys.argv) > 4 else sys.argv[3:]:
        a, name = arg.split("=")
        targets[int(a, 16)] = name
    data, pointer = (data_reader(sys.argv[4].split(",")) if len(sys.argv) > 4 else (None, None))
    t0 = time.time()
    hits = scan(words, base_pc, targets, pointer=pointer)
    print("scanned %d instructions in %.0f s" % (len(words), time.time() - t0))
    for a, name in sorted(targets.items()):
        h = hits.get(name, [])
        pcs = sorted(set(x[0] for x in h))
        c = collections.Counter((x[1], x[2], x[3]) for x in h)
        print("E+0x%-9x %-14s %4d references at %3d places: %s" % (
            a, name, len(h), len(pcs), ", ".join("%s%s%s x%d" % (
                k[0], " %dB" % k[1] if k[1] else "", "%+#x" % k[2] if k[2] else "", v) for k, v in c.most_common(6))))
        print("      " + " ".join("E+0x%x" % p for p in pcs[:14]) + (" ... (%d)" % len(pcs) if len(pcs) > 14 else ""))
