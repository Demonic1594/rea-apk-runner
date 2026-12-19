#!/usr/bin/env python3
"""Make the header of a build's bundle from the bundle's directory.

A bundle is what a build is to set up by itself on a phone, so that nothing has to be copied there by hand: the
licence this build brings (made under a fixed device id, so that it belongs to no phone), and the settings that go
with it. It is kept sealed on the release `targets` (a tar made of a directory, sealed with tools/assets.sh's
`sealdir`), opened on the runner, and turned by this script into a C header that build.sh compiles into the shim
(DELTA_BUNDLE_H in its environment). The header holds a key: it is never committed, never printed, and is made in
the runner's work directory only.

Usage: bundle.py BUNDLE_DIR OUT.h

The directory may hold:
    licence/.license, licence/license   the licence's two files, as they lie in Delta's folder
    licence/seen-at                      the moment the licence was first seen (the hold is counted from it)
    device-id                            sixteen hexadecimal characters
    device-profile                       lines "name value": sdk, width, height, dpi, serial
    hold-hours                           a number
    tick-shift                           a number (hours)
    standin-records                      the recordings of the shim's stand-in for the key service (the file
                                         standin-records of a phone's trace folder: what the real service answered
                                         there while the key held): a phone where the build is installed fresh
                                         answers from them, and never asks the real service

Each becomes a macro (BUNDLE_...); what the directory does not hold is left to the shim's own defaults, or to the
trace folder's files, which stand above the bundle.
"""
import os
import sys


def read(d, *parts):
    p = os.path.join(d, *parts)
    if not os.path.isfile(p):
        return None
    with open(p, "rb") as f:
        return f.read()


def main():
    if len(sys.argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    src, out = sys.argv[1], sys.argv[2]
    if not os.path.isdir(src):
        sys.stderr.write("bundle.py: %s is not a directory\n" % src)
        return 1
    L = ["/* Made by bundle.py from this build's bundle. It holds a key: never commit it, never print it. */", ""]
    n = 0

    def arr(mac, data):
        L.append("#define %s_LEN %d" % (mac, len(data)))
        L.append("#ifndef __ASSEMBLER__                               /* the forwarders' assembly file is given this header too */")
        L.append("static const unsigned char %s[] = {%s};" % (mac, ",".join("0x%02x" % b for b in data)))
        L.append("#endif")
        L.append("")

    dot, key = read(src, "licence", ".license"), read(src, "licence", "license")
    seen = read(src, "licence", "seen-at")
    if dot is not None and key is not None and seen is not None and len(dot) >= 64 and 4 <= len(key) <= 4096:
        try:
            moment = int(float(seen.split()[0]))
        except (ValueError, IndexError):
            sys.stderr.write("bundle.py: licence/seen-at is not a moment\n")
            return 1
        arr("BUNDLE_LICENCE_DOT", dot)
        arr("BUNDLE_LICENCE_KEY", key)
        L.append("#define BUNDLE_SEEN_AT %d" % moment)
        L.append("")
        n += 1
    elif dot is not None or key is not None or seen is not None:
        sys.stderr.write("bundle.py: the licence is not complete or not of a licence's shape: no licence is bundled\n")
        return 1

    devid = read(src, "device-id")
    if devid is not None:
        text = devid.decode("ascii", "replace").strip()
        if len(text) != 16 or any(c not in "0123456789abcdefABCDEF" for c in text):
            sys.stderr.write("bundle.py: device-id is not sixteen hexadecimal characters\n")
            return 1
        L.append('#define BUNDLE_DEVICE_ID "%s"' % text)
        n += 1

    prof = read(src, "device-profile")
    if prof is not None:
        got = {}
        for line in prof.decode("utf-8", "replace").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0] in ("sdk", "width", "height", "dpi", "serial"):
                got[parts[0]] = parts[1]
            elif parts and parts[0] == "serial":
                got["serial"] = ""                                  # `serial` alone: the empty property, as on Android 10 and later
        for name in ("sdk", "width", "height", "dpi"):
            if name in got:
                try:
                    v = int(got[name])
                except ValueError:
                    sys.stderr.write("bundle.py: %s in device-profile is not a number\n" % name)
                    return 1
                if v <= 0:
                    continue
                L.append("#define BUNDLE_%s %d" % (name.upper(), v))
                n += 1
        if "serial" in got:
            s = got["serial"]
            L.append("#define BUNDLE_SERIAL \"%s\"" % "".join("\\x%02x" % b if not (32 <= b < 127) or b in (34, 37, 92) else chr(b) for b in s.encode("utf-8")))
            n += 1
        L.append("")

    for name, mac in (("hold-hours", "BUNDLE_HOLD_HOURS"), ("tick-shift", "BUNDLE_TICK_SHIFT")):
        t = read(src, name)
        if t is None:
            continue
        try:
            v = float(t.split()[0])
        except (ValueError, IndexError):
            sys.stderr.write("bundle.py: %s is not a number\n" % name)
            return 1
        L.append("#define %s %r" % (mac, v))
        n += 1
    L.append("")
    rec = read(src, "standin-records")
    if rec is not None:
        if len(rec) < 13 or rec[:8] != b"STANDIN0":
            sys.stderr.write("bundle.py: standin-records is not the stand-in's recordings (they begin with STANDIN01 or STANDIN02)\n")
            return 1
        arr("BUNDLE_STANDIN_RECORDS", rec)
        n += 1
    with open(out, "w") as f:
        f.write("\n".join(L) + "\n")
    # What is said of the bundle is its shape only.
    print("the bundle: %s (%d thing(s)%s)" % (os.path.basename(src.rstrip("/")), n, ", with a licence" if dot is not None else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
