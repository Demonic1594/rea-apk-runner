#!/bin/sh
# Builds BearSSL 0.6 — the TLS of the stand-in (standin.c) — as a static library.
# Usage: bearssl.sh <compiler> "<flags for each file>" <out dir> [<archiver>]
#   The library comes out as <out dir>/libbearssl.a.
#   The sources are BEARSSL_SRC if the environment names the unpacked bearssl-0.6; else the tarball bearssl-0.6.tar.gz is
#   looked for in <out dir>, downloaded there from bearssl.org when it is not there, and refused unless its sha256 is the
#   one pinned here (the release of 18 Sep 2018; MIT licence: LICENSE.txt in the tarball). Where the sources are is
#   written to <out dir>/src-dir, for whoever compiles against them.
set -eu
CC="$1"
FLAGS="$2"
OUT="$3"
AR="${4:-ar}"
URL="https://www.bearssl.org/bearssl-0.6.tar.gz"
SHA="6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14"
mkdir -p "$OUT"
if [ -n "${BEARSSL_SRC:-}" ]; then
    SRC="$BEARSSL_SRC"
else
    TGZ="$OUT/bearssl-0.6.tar.gz"
    if [ ! -f "$TGZ" ]; then
        rm -f "$TGZ.part"
        curl -sS -L -m 300 -o "$TGZ.part" "$URL"
        mv "$TGZ.part" "$TGZ"
    fi
    echo "$SHA  $TGZ" | sha256sum -c - > /dev/null || { echo "bearssl.sh: $TGZ is not BearSSL 0.6 as released (sha256 $SHA)"; exit 1; }
    rm -rf "$OUT/bearssl-0.6" "$OUT/bearssl.unpack"
    mkdir -p "$OUT/bearssl.unpack"
    tar -xzf "$TGZ" -C "$OUT/bearssl.unpack"
    mv "$OUT/bearssl.unpack/bearssl-0.6" "$OUT/bearssl-0.6"
    rmdir "$OUT/bearssl.unpack"
    SRC="$OUT/bearssl-0.6"
fi
[ -f "$SRC/inc/bearssl_ssl.h" ] && [ -f "$SRC/src/inner.h" ] || { echo "bearssl.sh: $SRC does not hold BearSSL's sources"; exit 1; }
printf '%s\n' "$SRC" > "$OUT/src-dir"                      # where the sources are, for whoever compiles against them
OBJ="$OUT/bearssl-obj"
rm -rf "$OBJ"
mkdir -p "$OBJ"
# shellcheck disable=SC2086
n=0
for f in "$SRC"/src/*.c "$SRC"/src/*/*.c; do
    o="$OBJ/$(echo "$f" | sed 's/[^A-Za-z0-9]/_/g').o"
    # shellcheck disable=SC2086
    "$CC" $FLAGS -I"$SRC/inc" -I"$SRC/src" -c "$f" -o "$o"
    n=$((n + 1))
done
"$AR" rcs "$OUT/libbearssl.a" "$OBJ"/*.o
echo "bearssl.sh: $n file(s) of $(basename "$SRC") -> $OUT/libbearssl.a ($(stat -c %s "$OUT/libbearssl.a") bytes)"
