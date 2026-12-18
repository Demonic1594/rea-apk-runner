#!/usr/bin/env python3
"""Puts the dump shim in the place of the engine library of an APK. The engine is kept next to it, renamed.

Usage: repack.py APK SHIM OUT [--package NAME [--label TEXT]]

Nothing else of the APK changes: every entry keeps its bytes and its way of being stored (stored or deflated). The old
signature's files go: the APK is signed again after this (zipalign, apksigner), and the signature blocks that live
between the entries and the central directory are not carried over by a rewrite anyway.

--package NAME renames the application in its manifest (rename.py): the build then installs beside the app it was
taken from instead of over it.
"""
import sys
import zipfile
import rename

ENGINE = "lib/arm64-v8a/libzstd-jni-1.5.7-6.so"
REAL = "lib/arm64-v8a/libzstd-jni-1.5.7-6.real.so"
OLD_SIGNATURE = (".SF", ".RSA", ".DSA", ".EC")


def is_old_signature(name):
    upper = name.upper()
    return name.startswith("META-INF/") and (upper.endswith(OLD_SIGNATURE) or upper == "META-INF/MANIFEST.MF")


def main():
    args, package, label, skip = [], None, None, set()
    for k, a in enumerate(sys.argv):
        if a in ("--package", "--label") and k + 1 < len(sys.argv):
            skip.update((k, k + 1))
            if a == "--package":
                package = sys.argv[k + 1]
            else:
                label = sys.argv[k + 1]
    args = [a for k, a in enumerate(sys.argv[1:]) if k + 1 not in skip]
    if label and not package:
        sys.exit("--label comes with --package")
    if len(args) != 3:
        sys.exit(__doc__)
    apk, shim, out = args
    engine = open(shim, "rb").read()
    source = zipfile.ZipFile(apk)
    names = source.namelist()
    if REAL in names:
        sys.exit("the APK holds %s already: it is a dump build" % REAL)
    if ENGINE not in names:
        sys.exit("no %s in the APK" % ENGINE)
    kept = dropped = replaced = 0
    with zipfile.ZipFile(out, "w", allowZip64=True) as target:
        for info in source.infolist():
            name = info.filename
            if is_old_signature(name):
                dropped += 1
                continue
            kind = zipfile.ZIP_STORED if info.compress_type == zipfile.ZIP_STORED else zipfile.ZIP_DEFLATED
            data = source.read(name)
            if package and name == "AndroidManifest.xml":
                data = rename.manifest(data, package, label)
            if name == ENGINE:
                data, replaced = engine, len(data)
                kind = zipfile.ZIP_DEFLATED
            entry = zipfile.ZipInfo(name, date_time=info.date_time)
            entry.compress_type = kind
            entry.external_attr = info.external_attr
            entry.create_system = info.create_system
            target.writestr(entry, data)
            if name == ENGINE:
                real = zipfile.ZipInfo(REAL, date_time=info.date_time)
                real.compress_type = zipfile.ZIP_DEFLATED
                real.external_attr = info.external_attr
                real.create_system = info.create_system
                target.writestr(real, source.read(ENGINE))
            kept += 1
    if package:
        print("the application is renamed to %s in its manifest%s" % (package, ", and labelled %r" % label if label else ""))
    check = zipfile.ZipFile(out)
    for name in check.namelist():
        if name not in (ENGINE, REAL, "AndroidManifest.xml") and not is_old_signature(name):
            if check.getinfo(name).CRC != source.getinfo(name).CRC:
                sys.exit("%s did not survive the repack" % name)
    if package:
        rename.verify(source.read("AndroidManifest.xml"), check.read("AndroidManifest.xml"), package, label)
    elif check.read("AndroidManifest.xml") != source.read("AndroidManifest.xml"):
        sys.exit("AndroidManifest.xml did not survive the repack")
    if check.read(REAL) != source.read(ENGINE) or check.read(ENGINE) != engine:
        sys.exit("the engine or the shim is not as it should be in %s" % out)
    print("repacked: %d entries kept (%d of the old signature dropped); %s is now the shim (%d bytes) and the engine is %s (%d bytes)" % (
        kept, dropped, ENGINE, len(engine), REAL, replaced))


if __name__ == "__main__":
    main()
