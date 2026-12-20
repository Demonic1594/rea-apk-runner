#!/usr/bin/env python3
"""Looks into dumps of an engine (the format: "The dump's format" in the README; undump.py writes one back as a
file) without turning them into files, for the first look at a new vendor build.

  lookdump.py INFO DUMP...
        the segments of each dump, and for the executable ones whether they hold plain code now: the share of
        the instruction words that decode (one word in every 64) and the share of zero words
  lookdump.py AT DUMP OFFSET[:COUNT[:NAME]]...
        the first instructions (COUNT, 10 by default) at OFFSET, counted from the engine's load address
  lookdump.py FIND DUMP WORD...
        where a sequence of instruction words (hexadecimal, as they are written in C) stands in the executable
        segments; the longest partial match is told when the whole is not there
  lookdump.py DIFF DUMP_A DUMP_B
        what changed between two dumps of one engine, segment by segment: the ranges that differ

Needs capstone for INFO and AT.
"""
import struct
import sys

HEADER = 288 + 32 * 24


def load(path):
    d = open(path, "rb").read()
    magic, version, nseg = struct.unpack_from("<8sII", d, 0)
    if magic != b"DELTADMP" or version != 1 or not 0 < nseg <= 24:
        sys.exit("%s is not a dump of version 1" % path)
    base, when = struct.unpack_from("<QQ", d, 16)
    name = d[32:288].split(b"\0")[0].decode("utf-8", "replace")
    segs = [struct.unpack_from("<QQQQ", d, 288 + 32 * i) for i in range(nseg)]
    at, out = HEADER, []
    for vaddr, memsz, filesz, flags in segs:
        part = d[at:at + memsz]
        if len(part) != memsz:
            sys.exit("%s ends inside a segment" % path)
        out.append((vaddr, memsz, filesz, flags, part))
        at += memsz
    return {"path": path, "base": base, "when": when, "name": name, "segs": out}


def flags_text(flags):
    return "".join(c for c, b in zip("rwx", (flags & 4, flags & 2, flags & 1)) if b)


def at(dump, vaddr, n):
    """the n bytes at vaddr, or None where no segment holds them"""
    for v, memsz, filesz, flags, part in dump["segs"]:
        if v <= vaddr and vaddr + n <= v + memsz:
            return part[vaddr - v:vaddr - v + n]
    return None


def info(dump):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    print("%s: the engine %s at 0x%x, taken at %d ms, %d segment(s)" % (
        dump["path"], dump["name"].rsplit("/", 1)[-1], dump["base"], dump["when"], len(dump["segs"])))
    for v, memsz, filesz, flags, part in dump["segs"]:
        text = "   vaddr 0x%-9x %10d bytes in memory, %10d in the file, %s" % (v, memsz, filesz, flags_text(flags))
        if flags & 1:
            words = struct.unpack_from("<%dI" % (len(part) // 4), part)
            step, ok, n = 64, 0, 0
            for k in range(0, len(words), step):
                n += 1
                ok += next(md.disasm(part[4 * k:4 * k + 4], v + 4 * k), None) is not None
            zeros = sum(1 for w in words[::16] if w == 0) / max(1, len(words[::16]))
            text += "; instructions that decode (one word in every 64): %5.1f%%; zero words: %5.1f%%  -> %s" % (
                100.0 * ok / max(1, n), 100.0 * zeros, "plain code" if ok > 0.9 * n and zeros < 0.2 else "NOT plain code (or not code)")
        print(text)


def show(dump, spec):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    f = spec.split(":")
    vaddr, count = int(f[0], 0), int(f[1], 0) if len(f) > 1 and f[1] else 10
    label = f[2] if len(f) > 2 else ""
    code = at(dump, vaddr, 4 * count)
    print("--- engine+0x%x %s: %s" % (vaddr, label, "no segment holds this address" if code is None else ""))
    if code is None:
        return
    for i in md.disasm(code, vaddr):
        print("   %08x  %08x  %s %s" % (i.address, struct.unpack_from("<I", code, i.address - vaddr)[0], i.mnemonic, i.op_str))


def find(dump, words):
    needle = b"".join(struct.pack("<I", w) for w in words)
    hits, best = [], (0, [])
    for v, memsz, filesz, flags, part in dump["segs"]:
        if not flags & 1:
            continue
        at_ = part.find(needle)
        while at_ >= 0:
            hits.append(v + at_)
            at_ = part.find(needle, at_ + 1)
        for k in range(len(words) - 1, best[0], -1):            # the longest head of the sequence that is there
            where = part.find(needle[:4 * k])
            if where >= 0:
                best = max(best, (k, [(v, where)]))
    if hits:
        print("the %d words stand %d time(s): %s" % (len(words), len(hits), ", ".join("engine+0x%x" % h for h in hits)))
    else:
        k, where = best
        print("the %d words are not there as a sequence; the longest head that is: %d word(s)%s" % (
            len(words), k, (", at %s" % ", ".join("engine+0x%x" % (v + w) for v, w in where)) if k else ""))


def ranges(a, b):
    """the ranges of bytes in which a and b differ, those less than 256 bytes apart taken together"""
    out, start, last, n = [], None, None, 0
    for k in range(min(len(a), len(b))):
        if a[k] != b[k]:
            n += 1
            if start is None:
                start = k
            elif k - last > 256:
                out.append((start, last))
                start = k
            last = k
    if start is not None:
        out.append((start, last))
    return n, out


def diff(x, y):
    if len(x["segs"]) != len(y["segs"]):
        sys.exit("the dumps do not have the same number of segments")
    print("A = %s (taken at %d ms), B = %s (taken at %d ms)" % (x["path"], x["when"], y["path"], y["when"]))
    for (v, memsz, filesz, flags, a), (_, _, _, _, b) in zip(x["segs"], y["segs"]):
        n, out = ranges(a, b)
        text = "   vaddr 0x%-9x %s %10d bytes: %d byte(s) differ" % (v, flags_text(flags), memsz, n)
        if n:
            text += " in %d range(s): %s%s" % (len(out), ", ".join("0x%x-0x%x (%d)" % (v + s, v + e, e - s + 1) for s, e in out[:8]), " ..." if len(out) > 8 else "")
        print(text)


def main():
    a = sys.argv[1:]
    if not a or a[0] not in ("INFO", "AT", "FIND", "DIFF"):
        sys.exit(__doc__)
    if a[0] == "INFO":
        if len(a) < 2:
            sys.exit(__doc__)
        for p in a[1:]:
            info(load(p))
    elif a[0] == "AT":
        if len(a) < 3:
            sys.exit(__doc__)
        dump = load(a[1])
        for spec in a[2:]:
            show(dump, spec)
    elif a[0] == "FIND":
        if len(a) < 3:
            sys.exit(__doc__)
        find(load(a[1]), [int(w, 0) for w in a[2:]])
    else:
        if len(a) != 3:
            sys.exit(__doc__)
        diff(load(a[1]), load(a[2]))


if __name__ == "__main__":
    main()
