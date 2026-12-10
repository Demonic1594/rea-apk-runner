#!/usr/bin/env python3
"""The vendor's JNI natives with their addresses, from the runtime image of the engine.

The engine scrambles its ELF header in memory (the program headers carry impossible offsets) and is
packed on disk, so neither can be read the usual way. One program header is still usable - PT_DYNAMIC, with
its size in the place of p_memsz - and the dynamic section it points to names the symbol and string
tables; from those the natives are listed.

Needs the runtime dumps of the engine (dump-b4/ in the kawaii-nokey work directory, not in the
repository). KAWAII_WORK names that directory (default: ../work/kawaii-nokey next to this one).

Usage: jnisym.py            (prints "E+0xADDRESS size SIZE NAME" per native)
"""
import os
import re
import struct
import sys

WORK = os.environ.get("KAWAII_WORK", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "work", "kawaii-nokey"))
DUMP = os.path.join(WORK, "dump-b4")
ENGINE_END = 0x6265000


def load():
    segs = []
    for fn in sorted(os.listdir(DUMP)):
        m = re.match(r"zstd\.([0-9a-f]+)\.[rwx-]{3}\.[0-9a-f]+\.bin", fn)
        if m:
            segs.append((int(m.group(1), 16), open(os.path.join(DUMP, fn), "rb").read()))
    return segs


def main():
    segs = load()

    def mem(a, n):
        for off, b in segs:
            if off <= a and a + n <= off + len(b):
                return b[a - off:a - off + n]
        return None

    phoff = struct.unpack_from("<Q", mem(0, 0x40), 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", mem(0x36, 4), 0)
    dyn = None
    for k in range(phnum):
        p_type, _, _, p_vaddr, p_filesz, p_memsz = struct.unpack("<IIQQQQ", mem(phoff + k * phentsize, 40))
        if p_type == 2 and 0x1000 < p_vaddr < ENGINE_END and 0 < p_memsz < 0x1000 and mem(p_vaddr, p_memsz):
            dyn = p_vaddr, p_memsz                      # (the scrambled entries carry the size in p_memsz)
    if dyn is None:
        sys.exit("no sane PT_DYNAMIC among the program headers")
    tags = {}
    for k in range(dyn[1] // 16):
        tag, val = struct.unpack("<qQ", mem(dyn[0] + k * 16, 16))
        if tag == 0:
            break
        tags[tag] = val
    symtab, strtab = tags[6], tags[5]
    nbuckets, _, bloom_size, _ = struct.unpack("<IIII", mem(tags[0x6ffffef5], 16))
    buckets = struct.unpack("<%dI" % nbuckets, mem(tags[0x6ffffef5] + 16 + 8 * bloom_size, 4 * nbuckets))
    n = max(buckets)
    while not struct.unpack("<I", mem(symtab + n * 24, 4))[0] & 1:     # the GNU hash chain of the last bucket ends the table
        n += 1
    rows = []
    for k in range(n + 1):
        st_name, _, _, _, st_value, st_size = struct.unpack("<IBBHQQ", mem(symtab + k * 24, 24))
        if st_name == 0 or not st_value:
            continue
        s = mem(strtab + st_name, 200)
        name = s[:s.index(b"\0")].decode(errors="replace")
        if name.startswith("Java_su_paramore"):
            rows.append((st_value, st_size, name))
    print("# %d dynamic symbols (table at E+0x%x, strings at E+0x%x); %d natives of the vendor" % (
        n + 1, symtab, strtab, len(rows)))
    for val, sz, name in sorted(rows):
        print("E+0x%-8x size %-6d %s" % (val, sz, name.replace("Java_su_paramore_kawaiilua_", "")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
