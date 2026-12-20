#!/usr/bin/env python3
"""Renames an APK's application in its binary manifest: the package, and what is named after it.

Usage: rename.py APK.in APK.out PACKAGE [LABEL]   (or: import rename; rename.manifest(bytes, package, label) -> bytes)

LABEL, if given, becomes the application's name on the screen as a literal in the manifest (it was a resource).

Roblox's client (and Delta's, which is Roblox's client) is com.roblox.client. Under another package it installs
beside it instead of over it. What has to change is in AndroidManifest.xml alone: the package, the authorities of the
providers and the names of the permissions the app declares (all three must be unique on a phone), and a task affinity
if one is written out. The classes keep their names: they are written in full in this manifest, and the code has the
package name as a value in three places only (checks of the *calling* app's name in two providers).

The string pool of the binary XML is rebuilt (strings are referred to by number, so their lengths are free); the rest
of the manifest is kept byte for byte. verify() reads the result back with a reader of its own.
"""
import struct
import sys

OLD = "com.roblox.client"


def _pool(b, off):
    typ, hsize, size, nstr, nsty, flags, start, styles = struct.unpack_from("<HHIIIIII", b, off)
    assert typ == 0x0001, "not a string pool"
    out = []
    for i in range(nstr):
        p = off + start + struct.unpack_from("<I", b, off + hsize + 4 * i)[0]
        if flags & 0x100:
            n = b[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7f) << 8) | b[p]
                p += 1
            n8 = b[p]
            p += 1
            if n8 & 0x80:
                n8 = ((n8 & 0x7f) << 8) | b[p]
                p += 1
            out.append(b[p:p + n8].decode("utf-8"))
        else:
            n = struct.unpack_from("<H", b, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7fff) << 16) | struct.unpack_from("<H", b, p)[0]
                p += 2
            out.append(b[p:p + 2 * n].decode("utf-16-le"))
    return out, flags, nsty, size


def _elements(b, strings):
    """[(tag, [(attribute name, value or None, typed data)] ...)] in document order"""
    _, hsize, _ = struct.unpack_from("<HHI", b, 0)
    off, out = hsize, []
    while off + 8 <= len(b):
        ctyp, chsize, csize = struct.unpack_from("<HHI", b, off)
        if ctyp == 0x0102:
            ns, name, astart, asize, acount = struct.unpack_from("<IIHHH", b, off + 16)
            attrs = []
            for k in range(acount):
                a = off + 16 + astart + k * asize
                _, aname, raw = struct.unpack_from("<III", b, a)
                dtype, data = struct.unpack_from("<BI", b, a + 15)
                attrs.append((strings[aname], strings[raw] if raw != 0xffffffff else None, dtype, data))
            out.append((strings[name], attrs))
        off += csize
    return out


def _build_pool(strings, flags, nsty):
    assert nsty == 0, "the manifest's string pool has styles: not handled"
    utf8 = bool(flags & 0x100)
    data, offsets = bytearray(), []
    for s in strings:
        offsets.append(len(data))
        if utf8:
            raw = s.encode("utf-8")
            n16 = len(s.encode("utf-16-le")) // 2
            for n in (n16, len(raw)):                      # uleb128, one byte while it fits: all these strings fit
                assert n < 0x80
                data.append(n)
            data += raw + b"\0"
        else:
            units = s.encode("utf-16-le")
            assert len(s) < 0x8000
            data += struct.pack("<H", len(s)) + units + b"\0\0"
    while len(data) % 4:
        data.append(0)
    start = 28 + 4 * len(strings)
    size = start + len(data)
    flags &= ~0x1                                           # not sorted any more, if it was
    chunk = struct.pack("<HHIIIIII", 0x0001, 28, size, len(strings), 0, flags, start, 0)
    chunk += struct.pack("<%dI" % len(strings), *offsets) + bytes(data)
    assert len(chunk) == size
    return chunk


def _named_after_package(b):
    """the strings that must change with the package: authorities, the declared permissions' names, task affinities"""
    strings, flags, nsty, size = _pool(b, 8)
    elements = _elements(b, strings)
    out = set()
    for tag, attrs in elements:
        for name, raw, dtype, data in attrs:
            if raw is None:
                continue
            if name in ("authorities", "taskAffinity"):
                out.update(p for p in raw.split(";") if p)
            elif name == "permission" or (name == "name" and tag in ("permission", "permission-tree", "permission-group")):
                out.add(raw)
    return out, strings, elements


def _set_literal(b, tag, attr, index):
    """in the element <tag>, the attribute attr becomes the literal string number index (it was a resource)"""
    _, hsize, size = struct.unpack_from("<HHI", b, 0)
    off, done = hsize, False
    while off + 8 <= len(b):
        ctyp, chsize, csize = struct.unpack_from("<HHI", b, off)
        if ctyp == 0x0102:
            ns, name, astart, asize, acount = struct.unpack_from("<IIHHH", b, off + 16)
            strings, _, _, _ = _pool(b, 8)
            if strings[name] == tag:
                for k in range(acount):
                    a = off + 16 + astart + k * asize
                    if strings[struct.unpack_from("<I", b, a + 4)[0]] == attr:
                        struct.pack_into("<I", b, a + 8, index)                  # rawValue
                        struct.pack_into("<BI", b, a + 15, 0x03, index)         # TYPE_STRING, the string's number
                        done = True
        off += csize
    assert done, "no %s attribute in a <%s> element" % (attr, tag)
    return b


def manifest(b, package, label=None):
    """the binary manifest with the package renamed (and the application's label made the literal `label`, if one is
    given); refuses a manifest that is not as expected"""
    typ, hsize, size = struct.unpack_from("<HHI", b, 0)
    assert typ == 0x0003 and size == len(b), "not a binary XML document"
    assert struct.unpack_from("<H", b, 8)[0] == 0x0001, "the first chunk is not the string pool"
    named, strings, elements = _named_after_package(b)
    assert strings.count(OLD) >= 1, "the package %s is not in the manifest" % OLD
    assert package and package.replace(".", "").replace("_", "").isalnum() and not package.startswith(".") and ".." not in package, "not a package name: %r" % package
    assert package != OLD
    new = list(strings)
    for i, s in enumerate(strings):
        if s == OLD:
            new[i] = package
        elif s in named and s.startswith(OLD + "."):
            new[i] = package + s[len(OLD):]
    _, flags, nsty, psize = _pool(b, 8)
    if label:
        new.append(label)
    pool = _build_pool(new, flags, nsty)
    out = b[:8] + pool + b[8 + psize:]                         # the pool is the first chunk, at the header's end (8)
    out = out[:4] + struct.pack("<I", len(out)) + out[8:]
    if label:
        out = _set_literal(bytearray(out), "application", "label", len(new) - 1)
        out = bytes(out)
    verify(b, out, package, label)
    return out


def verify(old, new, package, label=None):
    """reads both manifests back: the same elements and attributes, the package and what is named after it changed
    (and the application's label became `label`), the classes (every android:name of a component) the same, no
    authority or permission of the old package left"""
    so, _, _, _ = _pool(old, 8)
    sn, _, _, _ = _pool(new, 8)
    eo, en = _elements(old, so), _elements(new, sn)
    assert len(eo) == len(en), "the element count changed"
    components = ("application", "activity", "activity-alias", "service", "receiver", "provider", "instrumentation")
    changed = 0
    for (to, ao), (tn, an) in zip(eo, en):
        assert to == tn and len(ao) == len(an)
        for (no, ro, dto, do), (nn, rn, dtn, dn) in zip(ao, an):
            assert no == nn
            if no == "label" and to == "application" and label is not None:
                # it was a reference to a resource (Delta: no raw value) or a literal (Kawaii 2.0.0 names itself "Kawaii <3")
                assert (ro is None and dto == 0x01) or (isinstance(ro, str) and dto == 0x03), "the application's label was neither a resource nor a literal: %r (type 0x%x)" % (ro, dto)
                assert rn == label and dtn == 0x03, "the application's label is not the literal asked for"
                changed += 1
                continue
            assert dto == dtn
            if ro != rn:
                assert ro == OLD or ro.startswith(OLD + "."), "%s changed: %r" % (no, ro)
                assert rn == package or rn.startswith(package + "."), "%s became %r" % (no, rn)
                changed += 1
                assert not (no == "name" and to in components), "a component was renamed: %r" % ro
    assert changed >= 2, "nothing was renamed"
    root = dict((a[0], a[1]) for a in en[0][1])
    assert root.get("package") == package, "the package did not change"
    for tag, attrs in en:
        for name, raw, dtype, data in attrs:
            if raw and (raw == OLD or raw.startswith(OLD + ".")):
                assert not (name in ("authorities", "taskAffinity", "permission") or (name == "name" and tag in ("permission", "permission-tree", "permission-group"))), \
                    "%s still names the old package: %r" % (name, raw)
    return changed


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    import zipfile
    src, dst, package = sys.argv[1:4]
    label = sys.argv[4] if len(sys.argv) > 4 else None
    zin = zipfile.ZipFile(src)
    manifest_bytes = zin.read("AndroidManifest.xml")
    renamed = manifest(manifest_bytes, package, label)
    with zipfile.ZipFile(dst, "w", allowZip64=True) as zout:
        for info in zin.infolist():
            kind = zipfile.ZIP_STORED if info.compress_type == zipfile.ZIP_STORED else zipfile.ZIP_DEFLATED
            entry = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            entry.compress_type = kind
            entry.external_attr = info.external_attr
            entry.create_system = info.create_system
            zout.writestr(entry, renamed if info.filename == "AndroidManifest.xml" else zin.read(info.filename))
    print("renamed to %s%s: %d value(s) in AndroidManifest.xml (%d bytes before, %d after)" % (package, ", labelled %r" % label if label else "", verify(manifest_bytes, renamed, package, label), len(manifest_bytes), len(renamed)))


if __name__ == "__main__":
    main()
