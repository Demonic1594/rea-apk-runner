#!/usr/bin/env python3
"""Turns a dump of the engine (engine-analysis/delta/README.md: the dump's format) back into a library file.

Usage: undump.py DUMP OUT.so [ENGINE.so]

The engine's segments keep the addresses they have in the file (in this library the file offset of a byte is its
virtual address), so the memory written at offset vaddr gives a file with the ELF header and the program headers of
the library: Ghidra, readelf and objdump read it as they read the engine's file. What was encrypted in the file is
what the engine ran when the dump was taken.

With the engine's file as the third argument, says for every segment how much of it differs from the file (the
code segment: all of it, if it was packed) and how many of its instructions decode."""
import collections
import math
import struct
import sys


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    dump, out = sys.argv[1:3]
    engine = open(sys.argv[3], "rb").read() if len(sys.argv) == 4 else None
    d = open(dump, "rb").read()
    magic, version, nseg = struct.unpack_from("<8sII", d, 0)
    base, when = struct.unpack_from("<QQ", d, 16)
    name = d[32:288].split(b"\0")[0].decode("utf-8", "replace")
    if magic != b"DELTADMP" or version != 1 or not 0 < nseg <= 24:
        sys.exit("%s is not a dump of version 1" % dump)
    segs = [struct.unpack_from("<QQQQ", d, 288 + 32 * i) for i in range(nseg)]
    end = max(s[0] + s[1] for s in segs)
    image = bytearray(end)
    at = 288 + 32 * 24
    print("%s: the engine %s at 0x%x, %d segment(s), taken at %d ms" % (dump, name, base, nseg, when))
    for vaddr, memsz, filesz, flags in segs:
        part = d[at:at + memsz]
        if len(part) != memsz:
            sys.exit("the dump ends inside a segment")
        image[vaddr:vaddr + memsz] = part
        at += memsz
        text = "   vaddr 0x%-9x %9d bytes in memory, %9d in the file, %s%s%s" % (vaddr, memsz, filesz, "r" if flags & 4 else "-", "w" if flags & 2 else "-", "x" if flags & 1 else "-")
        if engine is not None and flags & 1:
            filepart = engine[vaddr:vaddr + min(memsz, len(engine) - vaddr)]
            same = sum(1 for k in range(0, min(len(filepart), len(part)) - 4, 4) if filepart[k:k + 4] == part[k:k + 4])
            total = max(1, min(len(filepart), len(part)) // 4)
            zeros = part.count(0) / max(1, len(part))
            try:
                import capstone
                md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
                step, ok, n = 4096, 0, 0
                for k in range(0, len(part) - 4, step):        # one instruction every 4 KiB: is it code now?
                    n += 1
                    ok += next(md.disasm(part[k:k + 4], vaddr + k), None) is not None
                text += "; against the file: %.1f%% of the words equal; zero bytes %.1f%%; instructions that decode (one word in every 4 KiB): %d of %d" % (100 * same / total, 100 * zeros, ok, n)
            except ImportError:
                text += "; against the file: %.1f%% of the words equal; zero bytes %.1f%%" % (100 * same / total, 100 * zeros)
        print(text)
    open(out, "wb").write(image)
    print("written: %s (%d bytes)" % (out, len(image)))


if __name__ == "__main__":
    main()
