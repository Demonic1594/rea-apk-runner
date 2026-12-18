#!/usr/bin/env python3
"""Compares two plain images of Delta's engine function by function (the dumps of the dump builds, as library files).

Usage: fdiff.py A.so B.so [--list N]        A is Delta's engine, B Delta-C's

The functions come from the unwind table (.eh_frame_hdr: the start of every function), as in the files: the first segment
is read-only data at the same addresses. Each function is hashed over its words with what changes between two builds
of one program masked out: the targets of branches (b, bl, b.cond, cbz, tbz), of adr/adrp and of literal loads, and the
low 12 bits of the address an adrp works with (add, ldr, str on the adrp's register). What is left differs only where
the code differs. Prints how many functions match, and lists those of one build without a partner in the other.
"""
import collections
import struct
import sys


def segments(d):
    phoff, = struct.unpack_from("<Q", d, 32)
    phentsize, phnum = struct.unpack_from("<HH", d, 54)
    out = []
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", d, phoff + phentsize * i)
        if p_type == 1:
            out.append((p_vaddr, p_memsz, p_flags))
    return out


def functions(d):
    """[(start, size)] from .eh_frame_hdr, and the address of the executable segment's start"""
    # .eh_frame_hdr is found through PT_GNU_EH_FRAME
    phoff, = struct.unpack_from("<Q", d, 32)
    phentsize, phnum = struct.unpack_from("<HH", d, 54)
    hdr = None
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from("<IIQQ", d, phoff + phentsize * i)
        if p_type == 0x6474e550:
            hdr = p_vaddr
    assert hdr is not None, "no PT_GNU_EH_FRAME"
    version, e1, e2, e3 = d[hdr:hdr + 4]
    assert version == 1 and e3 in (0x3b, 0x1b, 0x03), (version, e1, e2, e3)
    count, = struct.unpack_from("<I", d, hdr + 8)
    starts = []
    for k in range(count):
        o = hdr + 12 + 8 * k
        loc, = struct.unpack_from("<i", d, o)
        starts.append(o + loc)
    starts.sort()
    return [(s, (starts[i + 1] if i + 1 < len(starts) else s + 4) - s) for i, s in enumerate(starts)], count


def normalized(d, start, size):
    """the function's words with what changes between builds masked; returns bytes"""
    n = size // 4
    w = list(struct.unpack_from("<%dI" % n, d, start))
    for i in range(n):
        x = w[i]
        top6 = x >> 26
        if top6 in (0b000101, 0b100101):                         # b, bl
            w[i] = x & ~0x03FFFFFF
        elif (x >> 25) in (0b0101010, 0b0110100, 0b0110101):     # b.cond (0101 0100), cbz (0110 1000), cbnz (0110 1001)
            w[i] = x & ~(0x7FFFF << 5)
        elif (x >> 24) in (0b01101100, 0b01101101):              # tbz, tbnz
            w[i] = x & ~(0x3FFF << 5)
        elif (x >> 24) & 0x1F == 0b10000:                        # adr, adrp
            w[i] = x & ~(0x3 << 29) & ~(0x7FFFF << 5)
            if (x >> 31) & 1 and i + 1 < n:                      # adrp: the low 12 bits of the address come with the next instruction
                rd = x & 31
                y = w[i + 1]
                rn = (y >> 5) & 31
                is_add_imm = (y >> 24) in (0x11, 0x91) and ((y >> 22) & 3) == 0 and rn == rd      # add (immediate), no shift
                is_ldst_unsigned = (y & 0x39000000) == 0x39000000 and rn == rd                  # ldr/str of every width, unsigned offset
                if is_add_imm or is_ldst_unsigned:
                    w[i + 1] = y & ~(0xFFF << 10)
        elif (x & 0x3B000000) == 0x18000000 or (x & 0xFF000000) == 0x98000000:   # ldr literal, ldrsw literal
            w[i] = x & ~(0x7FFFF << 5)
    return struct.pack("<%dI" % n, *w)


def table(d):
    segs = segments(d)
    xsegs = [(v, m) for v, m, f in segs if f & 1]
    funcs, count = functions(d)
    lo = min(v for v, m in xsegs)
    hi = max(v + m for v, m in xsegs)
    inside = [(s, z) for s, z in funcs if lo <= s < hi]
    out = collections.defaultdict(list)
    for s, z in inside:
        out[(z, normalized(d, s, z))].append(s)
    return out, len(funcs), len(inside), (lo, hi)


def main():
    args, listing, k = [], 40, 1
    while k < len(sys.argv):
        if sys.argv[k] == "--list" and k + 1 < len(sys.argv):
            listing, k = int(sys.argv[k + 1]), k + 2
        else:
            args.append(sys.argv[k])
            k += 1
    if len(args) != 2:
        sys.exit(__doc__)
    A, ca, ia, ra = table(open(args[0], "rb").read())
    B, cb, ib, rb = table(open(args[1], "rb").read())
    both = sum(min(len(A[k]), len(B[k])) for k in A if k in B)
    onlyA = [(k[0], s) for k, v in A.items() for s in v if k not in B or len(B.get(k, ())) < 1]
    onlyB = [(k[0], s) for k, v in B.items() for s in v if k not in A]
    # a key present in both but with more copies in one: the extra copies
    for k, v in A.items():
        if k in B and len(v) > len(B[k]):
            onlyA += [(k[0], s) for s in sorted(v)[:-len(B[k])]] if len(B[k]) else []
    for k, v in B.items():
        if k in A and len(v) > len(A[k]):
            onlyB += [(k[0], s) for s in sorted(v)[:-len(A[k])]] if len(A[k]) else []
    print("A: %s: %d function(s) in the unwind table, %d in the code 0x%x..0x%x" % (args[0].split("/")[-1], ca, ia, ra[0], ra[1]))
    print("B: %s: %d function(s) in the unwind table, %d in the code 0x%x..0x%x" % (args[1].split("/")[-1], cb, ib, rb[0], rb[1]))
    print("functions with a partner in the other build (same size, same words once addresses are masked): %d" % both)
    print("only in A: %d (%d bytes); only in B: %d (%d bytes)" % (len(onlyA), sum(z for z, s in onlyA), len(onlyB), sum(z for z, s in onlyB)))
    for tag, only in (("only in A", sorted(onlyA, key=lambda t: -t[0])), ("only in B", sorted(onlyB, key=lambda t: -t[0]))):
        sizes = collections.Counter()
        for z, s in only:
            sizes["<= 16 bytes" if z <= 16 else "<= 64" if z <= 64 else "<= 256" if z <= 256 else "<= 1 KiB" if z <= 1024 else "> 1 KiB"] += 1
        print("   %s by size: %s" % (tag, ", ".join("%s: %d" % kv for kv in sizes.items())))
        for z, s in only[:listing]:
            print("      0x%08x  %5d bytes" % (s, z))


if __name__ == "__main__":
    main()
