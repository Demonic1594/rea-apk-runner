#!/bin/sh
# Builds the dump shim for arm64 with the Android NDK (on the runner: $ANDROID_NDK_LATEST_HOME).
# Usage: build.sh <ndk dir> <output .so> [tag]
#   tag  names the shim's files on the phone (engine-<tag>-t1.dmp, <tag>-log.txt): letters, digits, - and _ (default: delta)
#   DELTA_KEEP_LICENCE in the environment: 1 (the default) the shim keeps Delta's licence and holds the engine's clock, so
#   that the licence does not run out; 0 for a build that only traces
#   DELTA_BUNDLE_H in the environment: the header bundle.py makes of the build's bundle (a licence made under a fixed
#   device id, and the settings that go with it), so that the build sets itself up on a phone. It holds a key: it is made
#   in the work directory and kept nowhere
# The shim is refused unless it exports exactly the functions of exports.txt (besides the toolchain's own _init and _fini).
set -eu
NDK="$1"
OUT="$2"
TAG="${3:-delta}"
KEEP="${DELTA_KEEP_LICENCE:-1}"
BH="${DELTA_BUNDLE_H:-}"
HERE=$(cd "$(dirname "$0")" && pwd)
case "$KEEP" in 0|1) ;; *) echo "DELTA_KEEP_LICENCE is 0 or 1: '$KEEP'"; exit 1 ;; esac
case "$TAG" in ''|*[!A-Za-z0-9_-]*) echo "the tag may hold letters, digits, - and _ only: '$TAG'"; exit 1 ;; esac
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
[ -x "$BIN/clang" ] || { echo "no clang in $BIN"; exit 1; }
set -- --target=aarch64-linux-android26 -std=gnu11 -O2 -fPIC -shared -fno-stack-protector -fno-omit-frame-pointer -Wall -Wextra \
    -Wno-unused-parameter -DBUILD_TAG="\"$TAG\"" -DDELTA_KEEP_LICENCE="$KEEP" -Wl,--build-id=none -Wl,-z,max-page-size=16384
[ -n "$BH" ] && set -- -include "$BH" "$@"                         # what the build brings
"$BIN/clang" "$@" -o "$OUT" "$HERE/shim.c" "$HERE/forwarders.S" -ldl -llog -lm
"$BIN/llvm-readelf" --dyn-syms -W "$OUT" | awk 'NR>3 && $7 != "UND" && $8 != "" && $8 !~ /^_init$/ && $8 !~ /^_fini$/ {sub(/@.*/, "", $8); print $8}' | sort -u > "$OUT.exported"
sort -u "$HERE/exports.txt" > "$OUT.expected"
if ! cmp -s "$OUT.exported" "$OUT.expected"; then
    echo "the shim does not export exactly the engine's functions (expected against exported):"
    diff "$OUT.expected" "$OUT.exported" || true
    exit 1
fi
echo "the shim exports the engine's $(wc -l < "$OUT.expected" | tr -d ' ') functions and nothing else: $(stat -c %s "$OUT") bytes, tag $TAG, keeps the licence: $KEEP, brings a bundle: $([ -n "$BH" ] && echo yes || echo no)"
"$BIN/llvm-objdump" -d --section=.text "$OUT" | grep -A6 "<JNI_OnLoad>:" | head -n 7
rm -f "$OUT.exported" "$OUT.expected"
