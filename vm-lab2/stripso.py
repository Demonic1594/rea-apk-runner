#!/usr/bin/env python3
"""Take out of an ELF what the Kawaii engine's library does not have either: the symbol table, the
debug sections, and the unwind tables (.eh_frame, .eh_frame_hdr, and the program header that points at
them). What is loaded at run time - the PT_LOAD segments minus the unwind tables, the dynamic section,
the relocations - is not touched.

After it the file has the same four section headers as the engine's library: none, .dynstr, .dynamic
and .shstrtab, and the exported and imported symbols of the dynamic symbol table remain.

Usage: stripso.py IN [-o OUT]        (without -o the file is rewritten)
"""
import struct
import sys

PT_LOAD, PT_DYNAMIC, PT_GNU_EH_FRAME = 1, 2, 0x6474e550
SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 2, 3, 8


def parse(b):
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "not a little-endian 64-bit ELF"
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum,
     e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", b, 0x10)
    phdrs = [list(struct.unpack_from("<IIQQQQQQ", b, e_phoff + k * e_phentsize)) for k in range(e_phnum)]
    shdrs = []
    for k in range(e_shnum):
        shdrs.append(list(struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + k * e_shentsize)))
    names = []
    if e_shnum:
        st = shdrs[e_shstrndx]
        strtab = b[st[4]:st[4] + st[5]]
        for h in shdrs:
            names.append(strtab[h[0]:strtab.index(b"\0", h[0])].decode())
    return dict(phoff=e_phoff, phentsize=e_phentsize, phnum=e_phnum, shoff=e_shoff, shentsize=e_shentsize,
                shnum=e_shnum, shstrndx=e_shstrndx, phdrs=phdrs, shdrs=shdrs, names=names)


def in_load(phdrs, off, size):
    return any(p[0] == PT_LOAD and p[2] <= off and off + size <= p[2] + p[5] for p in phdrs)


def strip(data):
    b = bytearray(data)
    e = parse(b)
    phdrs, shdrs, names = e["phdrs"], e["shdrs"], e["names"]
    gone = []
    blank = {n for n in names if n in (".eh_frame", ".eh_frame_hdr") and n}          # loaded: zeroed
    drop_names = {n for n in names if n in (".comment",) or n.startswith(".debug_")}  # not loaded: zeroed
    drop_names -= blank
    for h in shdrs:                                            # the string table of the symbol table
        if h[1] == SHT_SYMTAB:
            drop_names.add(names[h[6]])
    gone = []
    # 1. the unwind tables lie in a loaded segment: their bytes are replaced by zeros, nothing else moves
    for h, n in zip(shdrs, names):
        if n in (".eh_frame", ".eh_frame_hdr") and h[1] != SHT_NOBITS and h[5]:
            b[h[4]:h[4] + h[5]] = b"\0" * h[5]
            gone.append(n)
    # 2. the symbol table, its string table and the debug sections are not loaded: zero them
    for h, n in zip(shdrs, names):
        if (h[1] in (SHT_SYMTAB,) or n in drop_names) and h[1] != SHT_NOBITS and h[5] and h[4]:
            assert not in_load(phdrs, h[4], h[5]), "%s lies in a loaded segment" % n
            b[h[4]:h[4] + h[5]] = b"\0" * h[5]
            gone.append(n)
    # 3. the old section header table goes; a new one with the four entries the engine's library has
    if e["shoff"] and e["shnum"]:
        b[e["shoff"]:e["shoff"] + e["shnum"] * e["shentsize"]] = b"\0" * (e["shnum"] * e["shentsize"])
    wanted = (".dynstr", ".dynamic", ".shstrtab")
    idx = {n: [k for k, x in enumerate(names) if x == n] for n in wanted}
    assert all(len(v) == 1 for v in idx.values()), "expected one .dynstr, .dynamic and .shstrtab: %s" % idx
    keep = [shdrs[idx[n][0]] for n in wanted]
    # .shstrtab (not loaded) now holds only the three names that are left
    st = shdrs[idx[".shstrtab"][0]]
    table = b"\0"
    place = {}
    for w in wanted:
        place[w] = len(table)
        table += w.encode() + b"\0"
    assert len(table) <= st[5], "the new .shstrtab does not fit into the old one"
    b[st[4]:st[4] + st[5]] = b"\0" * st[5]
    b[st[4]:st[4] + len(table)] = table
    for h, w in zip(keep, wanted):
        h[0] = place[w]
        if h[1] == SHT_STRTAB and w == ".shstrtab":
            h[5] = len(table)
    while len(b) % 8:
        b.append(0)
    shoff = len(b)
    for h in [[0] * 10] + keep:
        b += struct.pack("<IIQQQQIIQQ", *h)
    struct.pack_into("<Q", b, 0x28, shoff)
    struct.pack_into("<HHH", b, 0x3a, e["shentsize"], 1 + len(keep), 1 + wanted.index(".shstrtab"))
    # 4. the program header that announces the unwind tables becomes PT_NULL, in place: the others must
    #    not move (the loaded segments cover the table)
    for k, p in enumerate(phdrs):
        if p[0] == PT_GNU_EH_FRAME:
            b[e["phoff"] + k * e["phentsize"]:e["phoff"] + (k + 1) * e["phentsize"]] = b"\0" * e["phentsize"]
            gone.append("PT_GNU_EH_FRAME")
    return bytes(b), gone


def check(before, after):
    """what a loader maps is the same, except for what was removed on purpose"""
    a, c = parse(before), parse(after)
    masks = [(0x28, 0x30), (0x3a, 0x40)]                       # e_shoff, e_shnum + e_shstrndx
    for h, n in zip(a["shdrs"], a["names"]):
        if n in (".eh_frame", ".eh_frame_hdr") and h[1] != SHT_NOBITS:
            masks.append((h[4], h[4] + h[5]))
    masks.append((a["phoff"], a["phoff"] + a["phnum"] * a["phentsize"]))   # the program header table itself
    def loaded(data, e):
        out = []
        for p in e["phdrs"]:
            if p[0] != PT_LOAD:
                continue
            seg = bytearray(data[p[2]:p[2] + p[5]])
            for lo, hi in masks:
                l, h = max(p[2], lo), min(p[2] + p[5], hi)
                if l < h:
                    seg[l - p[2]:h - p[2]] = b"\0" * (h - l)
            out.append(bytes(seg))
        return out
    assert loaded(before, a) == loaded(after, c), "the loaded segments changed"
    assert not any(h[1] == SHT_SYMTAB for h in c["shdrs"]), "a symbol table is left"
    assert c["names"][1:] == [".dynstr", ".dynamic", ".shstrtab"], c["names"]
    assert [p for p in a["phdrs"] if p[0] != PT_GNU_EH_FRAME] == [p for p in c["phdrs"] if p[0] != 0], "a program header changed"
    assert any(p[0] == PT_DYNAMIC for p in c["phdrs"]), "no dynamic section"
    return c["names"], sum(1 for p in c["phdrs"] if p[0] != 0)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    src = argv[1]
    out = argv[argv.index("-o") + 1] if "-o" in argv else src
    before = open(src, "rb").read()
    after, gone = strip(before)
    names, nph = check(before, after)
    open(out, "wb").write(after)
    print("%s: removed %s; sections now %s; %d program header(s); %d -> %d bytes" % (
        src, ", ".join(gone), names, nph, len(before), len(after)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
