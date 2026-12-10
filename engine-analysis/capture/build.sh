#!/bin/sh
# Builds minihook.so for arm64 with the Android NDK (on the runner: $ANDROID_NDK_LATEST_HOME).
# Usage: build.sh <ndk dir> <output .so>
set -eu
NDK="$1"
OUT="$2"
HERE=$(cd "$(dirname "$0")" && pwd)
CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
"$CLANG" --target=aarch64-linux-android26 -std=gnu11 -O2 -fPIC -shared -fno-stack-protector -Wl,--build-id=none -Wl,-z,max-page-size=16384 -o "$OUT" "$HERE/minihook.c"
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objdump" -d "$OUT" | grep -A22 "<minihook_stub>:" | head -n 24
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objdump" -d "$OUT" | grep -A50 "<minihook_capstub>:" | head -n 52
ls -la "$OUT"
